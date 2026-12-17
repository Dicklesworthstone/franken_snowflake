//! Dataset-aware server-side exports through the shared write-intent ladder.
//!
//! Source rows remain in Snowflake; the local row/byte budget applies only to
//! COPY's result metadata. Exact SQL and typed values stay in memory through
//! planning and admission, while output carries source provenance and shapes.

use std::collections::BTreeMap;

use franken_snowflake_core::error::{SnowflakeError, SnowflakeErrorCode};
use franken_snowflake_core::guardrails::{DEFAULT_MAX_RESULT_BYTES, DEFAULT_MAX_RESULT_ROWS};
use franken_snowflake_core::redact::redact;
use franken_snowflake_export::{
    CopyCompression, CopyIntoOptions, CopyIntoPlan, CopySource, ExportFormat,
};
use serde_json::{Value, json};

use crate::catalog_surface::ExportPlanSpec;
use crate::query_options::{self, QueryBinding, QueryTagPolicy};
use crate::write_context::WriteContext;
use crate::{Body, Json, Outcome, OutputFormat, QueryRunOptions};

const PLAN_COMMAND: &str = "export.plan";
const PLAN_CONTRACT: &str = "fsnow.export.plan.v1";
const COPY_COMMAND: &str = "export.copy";
const COPY_CONTRACT: &str = "fsnow.export.copy.v1";
const COPY_EXAMPLE: &str =
    "franken-snowflake export copy --dataset <dataset-id> --location @stage/path --dry-run --json";

/// Exact values deliberately have no Debug or Serialize implementation here.
struct PreparedCopy {
    plan: CopyIntoPlan,
    sql: String,
    profile: Option<String>,
    bindings: Option<BTreeMap<String, QueryBinding>>,
    source_context: Value,
    context: WriteContext,
    warnings: Vec<Json>,
}

pub(crate) fn plan_outcome(
    format: OutputFormat,
    request_id: String,
    spec: ExportPlanSpec,
    options: &QueryRunOptions,
) -> Outcome {
    if spec.location.is_none()
        && spec.sql.is_none()
        && spec.query_id.is_none()
        && !options.require_live
        && legacy_plan(&spec, options)
    {
        return crate::catalog_surface::export_plan_outcome(format, request_id, spec);
    }
    if let Err(error) = validate_options(&spec, options) {
        return failure(
            format,
            PLAN_COMMAND,
            PLAN_CONTRACT,
            request_id,
            spec.profile,
            error,
        );
    }
    if options.require_live {
        return failure(
            format,
            PLAN_COMMAND,
            PLAN_CONTRACT,
            request_id,
            spec.profile,
            usage("export plan is offline; --require-live applies to export copy"),
        );
    }
    // Keep the documented SQL-only plan and query-write recipe for old callers.
    // Parameterized sources must still have values before any executable recipe
    // can be offered, even when the legacy renderer handles the envelope.
    if legacy_plan(&spec, options) {
        let source = raw_source(&spec);
        let checked = source
            .to_sql()
            .map_err(|error| usage(error.to_string()))
            .and_then(|sql| {
                query_options::resolve_statement_bindings(&sql, None, None, &|_| None).map(|_| ())
            });
        if let Err(error) = checked {
            return failure(
                format,
                PLAN_COMMAND,
                PLAN_CONTRACT,
                request_id,
                spec.profile,
                error,
            );
        }
        return crate::catalog_surface::export_plan_outcome(format, request_id, spec);
    }
    let prepared = match prepare(
        format,
        PLAN_COMMAND,
        PLAN_CONTRACT,
        &request_id,
        &spec,
        options,
        false,
    ) {
        Ok(prepared) => prepared,
        Err(outcome) => return outcome,
    };
    let receipt = match prepared
        .plan
        .plan_receipt(crate::local_store::now_unix_ms())
    {
        Ok(receipt) => receipt,
        Err(error) => {
            return failure(
                format,
                PLAN_COMMAND,
                PLAN_CONTRACT,
                request_id,
                prepared.profile,
                usage(error.to_string()),
            );
        }
    };
    let command = copy_command(&spec, options, prepared.profile.as_deref(), None, false);
    let statement_kind = crate::classify_write_statement(&prepared.sql);
    let mut envelope = crate::base_envelope(
        true,
        "success",
        PLAN_COMMAND,
        PLAN_CONTRACT,
        request_id,
        Json::from_serde(json!({
            "plan_contract_id": franken_snowflake_export::COPY_INTO_PLAN_CONTRACT_ID,
            "plan_sql": redact(&prepared.sql),
            "plan_hash": receipt.plan_hash,
            "copy_plan_hash": prepared.context.confirmation_context,
            "source_plan_id": prepared.plan.source_plan_id,
            "location": prepared.plan.location,
            "options": prepared.plan.options,
            "receipt": receipt,
            "server_copy": true,
            "source_context": prepared.source_context,
            "binding_count": prepared.bindings.as_ref().map_or(0, BTreeMap::len),
            "bindings": binding_shapes(prepared.bindings.as_ref()),
            "binding_values_included": false,
            "execution_enabled": false,
            "will_submit": false,
            "provider_network": false,
            "execute_with": {
                "command": command,
                "statement_kind": statement_kind.as_token(),
                "safety_class": crate::safety_class_token(statement_kind.safety_class()),
                "requires": ["the profile's existing write policy", "a binary built with --features live", "profile credential handles"]
            },
        })),
    );
    envelope.profile_id = prepared.profile.clone();
    envelope.data_source = if spec.dataset.is_some() {
        crate::catalog_surface::DATA_SOURCE_CACHE
    } else {
        "empty"
    };
    envelope.warnings = prepared.warnings;
    envelope.safe_next_commands = vec![
        copy_command(&spec, options, prepared.profile.as_deref(), None, true),
        command,
    ];
    Outcome {
        status: crate::CoreExitCode::Success,
        body: Body::Envelope { envelope, format },
    }
}

pub(crate) fn copy_outcome(
    format: OutputFormat,
    request_id: String,
    spec: ExportPlanSpec,
    options: &QueryRunOptions,
    dry_run: bool,
    confirm: Option<String>,
) -> Outcome {
    if dry_run && confirm.is_some() {
        return failure(
            format,
            COPY_COMMAND,
            COPY_CONTRACT,
            request_id,
            spec.profile,
            usage("choose either --dry-run or --confirm for export copy"),
        );
    }
    let prepared = match prepare(
        format,
        COPY_COMMAND,
        COPY_CONTRACT,
        &request_id,
        &spec,
        options,
        true,
    ) {
        Ok(prepared) => prepared,
        Err(outcome) => return outcome,
    };
    let bindings_json = match serialize_bindings(prepared.bindings.as_ref()) {
        Ok(encoded) => encoded,
        Err(error) => {
            return failure(
                format,
                COPY_COMMAND,
                COPY_CONTRACT,
                request_id,
                prepared.profile,
                error,
            );
        }
    };
    let outcome = crate::query_write_prepared_outcome(
        format,
        request_id,
        prepared.profile.clone(),
        Some(prepared.sql.clone()),
        None,
        bindings_json,
        dry_run,
        confirm,
        &prepared.context,
    );
    wrap_copy_outcome(outcome, &prepared, &spec, options, dry_run)
}

fn legacy_plan(spec: &ExportPlanSpec, options: &QueryRunOptions) -> bool {
    spec.dataset.is_none()
        && options.bindings_env.is_none()
        && options.bindings_json.is_none()
        && options.role.is_none()
        && options.warehouse.is_none()
        && options.statement_timeout.is_none()
        && options.query_tag.is_none()
        && options.result_byte_cap.is_none()
        && options.catalog_profile_fingerprint.is_none()
        && !options.progress
        && !spec.progress
}

fn validate_options(
    spec: &ExportPlanSpec,
    options: &QueryRunOptions,
) -> Result<(), SnowflakeError> {
    if [
        spec.dataset.is_some(),
        spec.sql.is_some(),
        spec.query_id.is_some(),
    ]
    .into_iter()
    .filter(|present| *present)
    .count()
        != 1
    {
        return Err(usage(
            "provide exactly one export source: --dataset, --sql, or --query-id",
        ));
    }
    if spec
        .profile
        .as_deref()
        .is_some_and(|profile| !crate::is_valid_profile_id(profile))
    {
        return Err(usage(
            "export profile must be 1-128 ASCII letters, digits, dots, dashes or underscores",
        ));
    }
    if options.allow_multiple_statements || options.raw_cells || spec.max_rows.is_some() {
        return Err(usage(
            "server-side export does not accept batch controls, --raw-cells or local --max-rows; use an explicit dataset --limit or source SQL LIMIT",
        ));
    }
    if options.limit.is_some()
        && !spec
            .dataset
            .as_ref()
            .is_some_and(|dataset| options.limit == dataset.limit)
    {
        return Err(usage(
            "server-side --limit must belong to a dataset selection; for raw SQL put LIMIT in the source query",
        ));
    }
    if options.bindings_env.is_some() && options.bindings_json.is_some() {
        return Err(usage(
            "choose one raw binding input; a bindings environment handle and inline bindings cannot both be supplied",
        ));
    }
    if spec.dataset.is_some() {
        query_options::validate_dataset_options(options)?;
    }
    if spec.query_id.is_some()
        && (options.bindings_env.is_some() || options.bindings_json.is_some())
    {
        return Err(usage(
            "--query-id reuses a completed result and does not accept new bind values",
        ));
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn prepare(
    format: OutputFormat,
    command: &'static str,
    contract: &'static str,
    request_id: &str,
    spec: &ExportPlanSpec,
    options: &QueryRunOptions,
    require_profile: bool,
) -> Result<PreparedCopy, Outcome> {
    let failed = |error| {
        failure(
            format,
            command,
            contract,
            request_id.to_owned(),
            spec.profile.clone(),
            error,
        )
    };
    validate_options(spec, options).map_err(&failed)?;
    let location = spec
        .location
        .as_ref()
        .ok_or_else(|| failed(usage("server-side export requires --location @stage/path")))?;
    let export_options = copy_options(spec).map_err(&failed)?;
    // Validate destination/codecs before opening the catalog or a binding handle.
    CopyIntoPlan::new(
        location,
        CopySource::Query {
            sql: "SELECT 1".to_owned(),
        },
    )
    .with_options(export_options.clone())
    .to_sql()
    .map_err(|error| failed(usage(error.to_string())))?;

    let (source, source_plan_id, profile, bindings, mut source_context, mut context, warnings) =
        if let Some(dataset) = &spec.dataset {
            let mut dataset = dataset.clone();
            if let (Some(outer), Some(inner)) = (&spec.profile, &dataset.profile)
                && outer != inner
            {
                return Err(failed(usage(
                    "export profile and dataset profile must agree",
                )));
            }
            dataset.profile = dataset.profile.or_else(|| spec.profile.clone());
            let planned = crate::dataset_mode::plan_dataset_copy(
                format, command, contract, request_id, &dataset, options,
            )?;
            let bindings: BTreeMap<_, _> = planned
                .plan
                .bindings
                .iter()
                .map(|(position, binding)| {
                    (
                        position.clone(),
                        QueryBinding {
                            value_type: binding.binding_type.clone(),
                            value: binding.value.clone(),
                        },
                    )
                })
                .collect();
            let bindings = (!bindings.is_empty()).then_some(bindings);
            let mut summary = crate::dataset_mode::submission_summary(&planned);
            summary["source_row_limit"] = json!(planned.source_row_limit);
            summary["pushdown"] = json!(planned.plan.pushdown);
            summary["rights_class"] = json!(planned.dataset.manifest.rights_class);
            let context = WriteContext {
                session: planned.settings.session.clone(),
                query_tag_policy: Some(planned.settings.query_tag_policy.clone()),
                catalog_profile_fingerprint: Some(
                    planned
                        .dataset
                        .manifest
                        .provenance
                        .profile_fingerprint
                        .clone(),
                ),
                result_row_cap: Some(
                    usize::try_from(planned.plan.guardrails.result_row_cap).map_err(|_| {
                        failed(usage(
                            "COPY response row cap exceeds this platform's supported range",
                        ))
                    })?,
                ),
                result_byte_cap: Some(planned.plan.guardrails.result_byte_cap),
                progress: options.progress || spec.progress,
                server_copy: true,
                ..Default::default()
            };
            let warnings = planned.plan.warnings.iter().map(Json::from_value).collect();
            (
                CopySource::Query {
                    sql: planned.plan.sql.clone(),
                },
                planned.plan.plan_id.clone(),
                Some(planned.profile),
                bindings,
                summary,
                context,
                warnings,
            )
        } else {
            if require_profile && spec.profile.is_none() {
                return Err(failed(usage(
                    "export copy requires --profile or FRANKEN_SNOWFLAKE_DEFAULT_PROFILE for raw SQL and RESULT_SCAN sources",
                )));
            }
            let source = raw_source(spec);
            let source_sql = source
                .to_sql()
                .map_err(|error| failed(usage(error.to_string())))?;
            let (bindings, source_plan_id, summary, context) = prepare_raw_source(
                &source_sql,
                spec.query_id.as_deref(),
                spec.profile.as_deref(),
                options,
                &|name| std::env::var(name).ok(),
            )
            .map_err(&failed)?;
            (
                source,
                source_plan_id,
                spec.profile.clone(),
                bindings,
                summary,
                context,
                Vec::new(),
            )
        };
    source_context["bindings"] = binding_shapes(bindings.as_ref());
    source_context["binding_count"] = json!(bindings.as_ref().map_or(0, BTreeMap::len));
    source_context["binding_values_included"] = json!(false);
    source_context = redact_value(source_context);
    let mut plan = CopyIntoPlan::new(location, source)
        .with_options(export_options)
        .with_source_plan_id(source_plan_id);
    if let Some(profile) = &profile {
        plan = plan.with_profile_ref_redacted(profile);
    }
    let sql = plan
        .to_sql()
        .map_err(|error| failed(usage(error.to_string())))?;
    // Recheck the complete wrapper's placeholder count, not only its source.
    let encoded = serialize_bindings(bindings.as_ref()).map_err(&failed)?;
    query_options::resolve_statement_bindings(&sql, None, encoded.as_deref(), &|_| None)
        .map_err(&failed)?;
    let plan_hash = plan
        .plan_hash()
        .map_err(|error| failed(usage(error.to_string())))?;
    context.confirmation_context = Some(plan_hash.clone());
    context.receipt_context = Some(json!({
        "server_copy": true,
        "copy_plan_hash": plan_hash,
        "source_plan_id": plan.source_plan_id,
        "location": redact(&plan.location),
        "format": plan.options.format,
        "source_context": source_context,
    }));
    context.progress |= spec.progress;
    Ok(PreparedCopy {
        plan,
        sql,
        profile,
        bindings,
        source_context,
        context,
        warnings,
    })
}

type RawSource = (
    Option<BTreeMap<String, QueryBinding>>,
    String,
    Value,
    WriteContext,
);

fn prepare_raw_source(
    sql: &str,
    query_id: Option<&str>,
    profile: Option<&str>,
    options: &QueryRunOptions,
    lookup: &impl Fn(&str) -> Option<String>,
) -> Result<RawSource, SnowflakeError> {
    let bindings = query_options::resolve_statement_bindings(
        sql,
        options.bindings_env.as_deref(),
        options.bindings_json.as_deref(),
        lookup,
    )?;
    let mut session = query_options::session_overrides(options, None, None)?;
    let setting = |key: &str| {
        profile.and_then(|profile| {
            crate::normalized_env_setting(lookup(&format!(
                "{}_{key}",
                crate::profile_env_prefix(profile)
            )))
        })
    };
    session.database = setting("DATABASE");
    session.schema = setting("SCHEMA");
    session.role = session.role.or_else(|| setting("ROLE"));
    session.warehouse = session.warehouse.or_else(|| setting("WAREHOUSE"));
    let timeout_raw = setting("STATEMENT_TIMEOUT_SECONDS");
    let timeout =
        query_options::resolve_statement_timeout(session.statement_timeout, timeout_raw.as_deref());
    session.statement_timeout = Some(timeout);
    // Match the shared resolver: validate profile policy even with a flag.
    let profile_tag = query_options::query_tag_policy(setting("QUERY_TAG").as_deref())?;
    let tag = match options.query_tag.as_deref() {
        Some(value) => QueryTagPolicy::Fixed(query_options::validate_query_tag(value)?),
        None => profile_tag,
    };
    let configured_bytes = match setting("MAX_RESULT_BYTES") {
        Some(value) => value
            .parse::<u64>()
            .ok()
            .filter(|value| *value > 0)
            .ok_or_else(|| {
                SnowflakeError::new(
                    SnowflakeErrorCode::ProfileInvalid,
                    "MAX_RESULT_BYTES must be a positive integer byte count",
                )
            })?,
        None => DEFAULT_MAX_RESULT_BYTES,
    };
    let byte_cap =
        query_options::planned_result_byte_cap(configured_bytes, options.result_byte_cap)?;
    let session_json = json!({ "database": session.database, "schema": session.schema, "role": session.role, "warehouse": session.warehouse });
    let tag_identity = match &tag {
        QueryTagPolicy::Generated => json!({"mode":"generated"}),
        QueryTagPolicy::Fixed(value) => json!({"mode":"fixed","value":value}),
        QueryTagPolicy::Off => json!({"mode":"off"}),
    };
    let identity = json!({
        "contract": "fsnow.copy_source.raw.v1",
        "profile": profile,
        "account": setting("ACCOUNT"),
        "user": setting("USER"),
        "source_sql": sql,
        "query_id": query_id,
        "bindings": bindings,
        "session": session_json,
        "query_tag_policy": tag_identity,
        "statement_timeout_seconds": timeout,
        "result_row_cap": DEFAULT_MAX_RESULT_ROWS,
        "result_byte_cap": byte_cap,
        "catalog_profile_fingerprint": options.catalog_profile_fingerprint,
    });
    let source_plan_id = format!(
        "plan:{}",
        crate::local_store::blake3_hex(&identity.to_string())
    );
    let mut tag_summary = tag_identity;
    if tag == QueryTagPolicy::Generated {
        tag_summary["template"] = json!(tag.for_request(COPY_COMMAND, "<request_id>"));
    }
    let summary = json!({
        "mode": if query_id.is_some() { "result_scan" } else { "raw_sql" },
        "profile_id": profile,
        "plan_id": source_plan_id,
        "query_id": query_id,
        "session": session_json,
        "query_tag_policy": tag_summary,
        "source_row_limit": null,
        "source_row_limit_enforcement": "source_sql",
        "guardrails": {
            "statement_timeout_seconds": timeout,
            "result_row_cap": DEFAULT_MAX_RESULT_ROWS,
            "row_cap_enforcement": "copy_response_metadata",
            "result_byte_cap": byte_cap,
            "result_byte_cap_scope": "copy_response_metadata",
        },
    });
    let context =
        WriteContext {
            session,
            query_tag_policy: Some(tag),
            catalog_profile_fingerprint: options.catalog_profile_fingerprint.clone(),
            result_row_cap: Some(usize::try_from(DEFAULT_MAX_RESULT_ROWS).map_err(|_| {
                usage("COPY response row cap exceeds this platform's supported range")
            })?),
            result_byte_cap: Some(byte_cap),
            progress: options.progress,
            server_copy: true,
            ..Default::default()
        };
    Ok((bindings, source_plan_id, summary, context))
}

fn raw_source(spec: &ExportPlanSpec) -> CopySource {
    match &spec.query_id {
        Some(query_id) => CopySource::ResultScan {
            query_id: query_id.clone(),
        },
        None => CopySource::Query {
            sql: spec.sql.clone().unwrap_or_default(),
        },
    }
}

fn copy_options(spec: &ExportPlanSpec) -> Result<CopyIntoOptions, SnowflakeError> {
    let format = match spec
        .format
        .as_deref()
        .map(str::to_ascii_lowercase)
        .as_deref()
    {
        None | Some("csv") => ExportFormat::Csv,
        Some("jsonl" | "json") => ExportFormat::Jsonl,
        Some("parquet") => ExportFormat::Parquet,
        _ => return Err(usage("server-side format must be csv, jsonl or parquet")),
    };
    let compression = match spec
        .compression
        .as_deref()
        .map(str::to_ascii_lowercase)
        .as_deref()
    {
        None | Some("none") => CopyCompression::None,
        Some("gzip") => CopyCompression::Gzip,
        Some("snappy") => CopyCompression::Snappy,
        _ => {
            return Err(usage(
                "server-side compression must be none, gzip or snappy",
            ));
        }
    };
    let header = match spec
        .header
        .as_deref()
        .map(str::to_ascii_lowercase)
        .as_deref()
    {
        None | Some("true") => true,
        Some("false") => false,
        _ => return Err(usage("--header must be true or false")),
    };
    let max_file_size = match spec.max_file_size.as_deref() {
        Some(value) => Some(
            value
                .parse::<u64>()
                .ok()
                .filter(|value| *value > 0)
                .ok_or_else(|| usage("--max-file-size must be a positive byte count"))?,
        ),
        None => CopyIntoOptions::default().max_file_size,
    };
    Ok(CopyIntoOptions {
        format,
        compression,
        header,
        overwrite: spec.overwrite,
        single: spec.single,
        max_file_size,
    })
}

fn serialize_bindings(
    bindings: Option<&BTreeMap<String, QueryBinding>>,
) -> Result<Option<String>, SnowflakeError> {
    bindings
        .map(|bindings| {
            serde_json::to_string(bindings)
                .map_err(|_| usage("typed export bindings could not be encoded"))
        })
        .transpose()
}

fn binding_shapes(bindings: Option<&BTreeMap<String, QueryBinding>>) -> Value {
    json!(
        bindings
            .into_iter()
            .flat_map(|bindings| bindings.iter())
            .map(|(position, binding)| {
                (
                    position.clone(),
                    json!({"type":binding.value_type,"value_redacted":true}),
                )
            })
            .collect::<BTreeMap<_, _>>()
    )
}

fn redact_value(value: Value) -> Value {
    match value {
        Value::String(value) => Value::String(redact(&value).into_owned()),
        Value::Array(values) => Value::Array(values.into_iter().map(redact_value).collect()),
        Value::Object(values) => Value::Object(
            values
                .into_iter()
                .map(|(key, value)| (key, redact_value(value)))
                .collect(),
        ),
        value => value,
    }
}

fn copy_command(
    spec: &ExportPlanSpec,
    options: &QueryRunOptions,
    profile: Option<&str>,
    confirm: Option<&str>,
    dry_run: bool,
) -> String {
    let mut command = format!(
        "franken-snowflake export copy --profile {}",
        crate::shell_argument(profile.unwrap_or("<profile>"))
    );
    let mut argument = |flag: &str, value: &str| {
        let value = if redact(value) == value {
            crate::shell_argument(value)
        } else {
            crate::shell_argument(&format!(
                "<the same {flag} value; sensitive content is not echoed>"
            ))
        };
        command.push_str(&format!(" {flag} {value}"));
    };
    if let Some(dataset) = &spec.dataset {
        argument("--dataset", &dataset.dataset_id);
        for (flag, value) in [
            ("--entity", &dataset.entity),
            ("--from", &dataset.from),
            ("--to", &dataset.to),
            ("--as-of", &dataset.as_of),
            ("--filter", &dataset.filter),
            ("--summarize", &dataset.summarize),
            ("--order-by", &dataset.order_by),
            ("--limit", &dataset.limit),
        ] {
            if let Some(value) = value {
                argument(flag, value);
            }
        }
        if !dataset.select.is_empty() {
            argument("--select", &dataset.select.join(","));
        }
    } else if let Some(sql) = &spec.sql {
        argument("--sql", sql);
        if let Some(name) = &options.bindings_env {
            argument("--bindings-env", name);
        } else if options.bindings_json.is_some() {
            argument(
                "--bindings-env",
                "<environment variable containing the same typed bindings>",
            );
        }
    } else if let Some(query_id) = &spec.query_id {
        argument("--query-id", query_id);
    }
    for (flag, value) in [
        ("--location", &spec.location),
        ("--format", &spec.format),
        ("--compression", &spec.compression),
        ("--header", &spec.header),
        ("--max-file-size", &spec.max_file_size),
        ("--role", &options.role),
        ("--warehouse", &options.warehouse),
        ("--statement-timeout", &options.statement_timeout),
        ("--query-tag", &options.query_tag),
    ] {
        if let Some(value) = value {
            argument(flag, value);
        }
    }
    if spec.overwrite {
        command.push_str(" --overwrite");
    }
    if spec.single {
        command.push_str(" --single");
    }
    if spec.progress || options.progress {
        command.push_str(" --progress");
    }
    if options.require_live {
        command.push_str(" --require-live");
    }
    if dry_run {
        command.push_str(" --dry-run");
    }
    if let Some(confirm) = confirm {
        command.push_str(&format!(" --confirm {}", crate::shell_argument(confirm)));
    }
    command.push_str(" --json");
    command
}

fn wrap_copy_outcome(
    mut outcome: Outcome,
    prepared: &PreparedCopy,
    spec: &ExportPlanSpec,
    options: &QueryRunOptions,
    dry_run: bool,
) -> Outcome {
    if let Body::Envelope { envelope, .. } = &mut outcome.body {
        envelope.command_id = COPY_COMMAND;
        envelope.output_contract_id = COPY_CONTRACT;
        // COPY has completed even when only its response metadata was capped.
        let success = matches!(
            outcome.status,
            crate::CoreExitCode::Success | crate::CoreExitCode::Findings
        ) && matches!(envelope.outcome_kind, "success" | "partial_success");
        let execution_enabled = matches!(&envelope.data, Json::Object(fields) if fields.iter().any(|(key, value)| key == "execution_enabled" && matches!(value, Json::Bool(true))));
        let completed = !dry_run
            && success
            && envelope.ok
            && envelope.data_source == "live"
            && execution_enabled
            && envelope
                .statement_handle
                .as_ref()
                .is_some_and(|handle| !handle.is_empty());
        let mut token = None;
        if let Json::Object(fields) = &mut envelope.data {
            token = fields
                .iter()
                .find_map(|(key, value)| match (key.as_str(), value) {
                    ("required_confirmation_token", Json::String(value)) => Some(value.clone()),
                    _ => None,
                });
            fields.retain(|(key, _)| {
                !matches!(
                    key.as_str(),
                    "server_copy"
                        | "copy_plan_hash"
                        | "copy_completed"
                        | "source_context"
                        | "source_plan_id"
                )
            });
            fields.extend([
                ("server_copy".to_owned(), Json::Bool(true)),
                (
                    "copy_plan_hash".to_owned(),
                    crate::option_json(prepared.context.confirmation_context.clone()),
                ),
                ("copy_completed".to_owned(), Json::Bool(completed)),
                (
                    "source_plan_id".to_owned(),
                    crate::option_json(prepared.plan.source_plan_id.clone()),
                ),
                (
                    "source_context".to_owned(),
                    Json::from_serde(prepared.source_context.clone()),
                ),
            ]);
            if dry_run && let Some(token) = token.as_deref() {
                fields.retain(|(key, _)| key != "confirm_command");
                fields.push((
                    "confirm_command".to_owned(),
                    crate::json_string(copy_command(
                        spec,
                        options,
                        prepared.profile.as_deref(),
                        Some(token),
                        false,
                    )),
                ));
            }
        }
        envelope.warnings.extend(prepared.warnings.clone());
        if dry_run && let Some(token) = token {
            envelope.safe_next_commands = vec![copy_command(
                spec,
                options,
                prepared.profile.as_deref(),
                Some(&token),
                false,
            )];
        } else if !completed {
            let replacement = copy_command(spec, options, prepared.profile.as_deref(), None, true);
            for next in &mut envelope.safe_next_commands {
                if next.contains(" query write ") {
                    *next = replacement.clone();
                }
            }
            if envelope.safe_next_commands.is_empty() {
                envelope.safe_next_commands.push(replacement);
            }
        }
    }
    outcome
}

fn usage(message: impl Into<String>) -> SnowflakeError {
    SnowflakeError::new(SnowflakeErrorCode::UsageError, message)
}

fn failure(
    format: OutputFormat,
    command: &'static str,
    contract: &'static str,
    request_id: String,
    profile: Option<String>,
    error: SnowflakeError,
) -> Outcome {
    crate::refusal(
        format,
        command,
        contract,
        request_id,
        profile,
        error.code,
        error.message,
        vec![COPY_EXAMPLE.to_owned()],
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    const PROFILE: &str = "copy_unit_disabled_profile";
    const BOUND_VALUE: &str = "copy-source-value-kept-in-memory";

    fn raw_spec() -> ExportPlanSpec {
        ExportPlanSpec {
            profile: Some(PROFILE.to_owned()),
            sql: Some("SELECT ? AS value".to_owned()),
            location: Some("@exports/results".to_owned()),
            ..ExportPlanSpec::default()
        }
    }

    fn bound_options(value: &str) -> QueryRunOptions {
        QueryRunOptions {
            bindings_json: Some(json!({"1":{"type":"TEXT","value":value}}).to_string()),
            ..QueryRunOptions::default()
        }
    }

    fn prepared(spec: &ExportPlanSpec, options: &QueryRunOptions) -> Result<PreparedCopy, String> {
        prepare(
            OutputFormat::Json,
            COPY_COMMAND,
            COPY_CONTRACT,
            "copy-unit-request",
            spec,
            options,
            true,
        )
        .map_err(|outcome| format!("{outcome:?}"))
    }

    fn envelope(outcome: Outcome) -> Result<Value, String> {
        match outcome.body {
            Body::Envelope { envelope, .. } => {
                serde_json::from_str(&crate::render_json(&crate::envelope_json(&envelope)))
                    .map_err(|error| error.to_string())
            }
            Body::Raw { data } => Err(format!("expected an envelope, got {data}")),
        }
    }

    #[test]
    fn exact_typed_values_stay_in_memory_and_plan_output_has_shapes() -> Result<(), String> {
        let spec = raw_spec();
        let options = bound_options(BOUND_VALUE);
        let prepared = prepared(&spec, &options)?;
        let bindings = prepared.bindings.as_ref().ok_or("missing exact bindings")?;
        assert_eq!(bindings["1"].value, BOUND_VALUE);
        assert_eq!(bindings["1"].value_type, "TEXT");
        assert!(
            prepared
                .sql
                .starts_with("COPY INTO @exports/results FROM (SELECT ? AS value)")
        );
        assert!(!prepared.source_context.to_string().contains(BOUND_VALUE));
        assert!(
            !serde_json::to_string(&prepared.context.receipt_context)
                .map_err(|error| error.to_string())?
                .contains(BOUND_VALUE)
        );

        let result = envelope(plan_outcome(
            OutputFormat::Json,
            "bound-plan".to_owned(),
            spec,
            &options,
        ))?;
        assert_eq!(result["command_id"], PLAN_COMMAND);
        assert_eq!(
            result["data"]["bindings"]["1"],
            json!({"type":"TEXT","value_redacted":true})
        );
        assert_eq!(
            result["data"]["plan_hash"],
            result["data"]["copy_plan_hash"]
        );
        assert_eq!(
            result["data"]["receipt"]["plan_hash"],
            result["data"]["copy_plan_hash"]
        );
        assert_eq!(result["data"]["binding_values_included"], false);
        assert!(!result.to_string().contains(BOUND_VALUE));
        let command = result["data"]["execute_with"]["command"]
            .as_str()
            .ok_or("missing copy recipe")?;
        assert!(command.starts_with("franken-snowflake export copy"));
        assert!(command.contains(
            "--bindings-env '<environment variable containing the same typed bindings>'"
        ));
        Ok(())
    }

    #[test]
    fn raw_identity_binds_source_values_and_effective_nonsecret_settings() -> Result<(), String> {
        let options = bound_options(BOUND_VALUE);
        let base = prepare_raw_source("SELECT ?", None, Some(PROFILE), &options, &|_| None)
            .map_err(|error| error.to_string())?;
        let same = prepare_raw_source("SELECT ?", None, Some(PROFILE), &options, &|_| None)
            .map_err(|error| error.to_string())?;
        assert_eq!(base.1, same.1);
        assert_eq!(base.1.len(), 69);
        assert_eq!(
            base.2["query_tag_policy"]["template"],
            "fsnow:export.copy:<request_id>"
        );
        assert_eq!(base.3.session.statement_timeout, Some(60));
        assert_eq!(
            base.3.result_row_cap,
            Some(DEFAULT_MAX_RESULT_ROWS as usize)
        );
        assert_eq!(
            base.2["guardrails"]["row_cap_enforcement"],
            "copy_response_metadata"
        );

        for (key, value) in [
            ("ACCOUNT", "another-account"),
            ("USER", "another-user"),
            ("DATABASE", "ANOTHER_DB"),
            ("SCHEMA", "ANOTHER_SCHEMA"),
            ("ROLE", "ANOTHER_ROLE"),
            ("WAREHOUSE", "ANOTHER_WH"),
            ("STATEMENT_TIMEOUT_SECONDS", "19"),
            ("QUERY_TAG", "copy-audit"),
            ("MAX_RESULT_BYTES", "4096"),
        ] {
            let name = format!("{}_{key}", crate::profile_env_prefix(PROFILE));
            let changed =
                prepare_raw_source("SELECT ?", None, Some(PROFILE), &options, &|lookup| {
                    (lookup == name).then(|| value.to_owned())
                })
                .map_err(|error| error.to_string())?;
            assert_ne!(base.1, changed.1, "{key} must be confirmed");
        }
        for (sql, changed_options) in [
            ("SELECT ? AS changed", bound_options(BOUND_VALUE)),
            ("SELECT ?", bound_options("another exact value")),
            (
                "SELECT ?",
                QueryRunOptions {
                    bindings_json: Some(r#"{"1":{"type":"FIXED","value":"1"}}"#.to_owned()),
                    ..QueryRunOptions::default()
                },
            ),
        ] {
            let changed = prepare_raw_source(sql, None, Some(PROFILE), &changed_options, &|_| None)
                .map_err(|error| error.to_string())?;
            assert_ne!(base.1, changed.1);
        }
        Ok(())
    }

    #[test]
    fn raw_resolution_reads_binding_handle_once_without_credentials() -> Result<(), String> {
        let names = std::cell::RefCell::new(Vec::new());
        let options = QueryRunOptions {
            bindings_env: Some("COPY_TYPED_VALUES".to_owned()),
            ..QueryRunOptions::default()
        };
        let payload = bound_options(BOUND_VALUE)
            .bindings_json
            .ok_or("missing fixture bindings")?;
        let resolved = prepare_raw_source("SELECT ?", None, Some(PROFILE), &options, &|name| {
            names.borrow_mut().push(name.to_owned());
            (name == "COPY_TYPED_VALUES").then(|| payload.clone())
        })
        .map_err(|error| error.to_string())?;
        assert_eq!(
            resolved.0.as_ref().ok_or("missing bindings")?["1"].value,
            BOUND_VALUE
        );
        let names = names.into_inner();
        assert_eq!(
            names
                .iter()
                .filter(|name| name.as_str() == "COPY_TYPED_VALUES")
                .count(),
            1
        );
        assert!(names.iter().all(|name| !name.contains("TOKEN")
            && !name.contains("PRIVATE_KEY")
            && !name.contains("PASSWORD")));
        Ok(())
    }

    #[test]
    fn destination_and_export_options_change_exact_confirmation_identity() -> Result<(), String> {
        let options = bound_options(BOUND_VALUE);
        let baseline = prepared(&raw_spec(), &options)?;
        let mut destination = raw_spec();
        destination.location = Some("@exports/elsewhere".to_owned());
        let destination = prepared(&destination, &options)?;
        let mut format = raw_spec();
        format.format = Some("parquet".to_owned());
        format.compression = Some("snappy".to_owned());
        let format = prepared(&format, &options)?;
        assert_eq!(
            baseline.plan.source_plan_id,
            destination.plan.source_plan_id
        );
        assert_eq!(baseline.plan.source_plan_id, format.plan.source_plan_id);
        assert_ne!(
            baseline.context.confirmation_context,
            destination.context.confirmation_context
        );
        assert_ne!(
            baseline.context.confirmation_context,
            format.context.confirmation_context
        );
        Ok(())
    }

    #[test]
    fn changed_timeout_invalidates_the_actual_keyed_write_confirmation() -> Result<(), String> {
        let spec = raw_spec();
        let options = bound_options(BOUND_VALUE);
        let first = prepared(&spec, &options)?;
        let changed = prepared(
            &spec,
            &QueryRunOptions {
                statement_timeout: Some("17".to_owned()),
                ..bound_options(BOUND_VALUE)
            },
        )?;
        assert_eq!(first.sql, changed.sql, "only the effective timeout changed");
        let store = crate::local_store::open_store().map_err(|error| error.message())?;
        let target = first.context.confirmation_target(PROFILE);
        let first_input =
            crate::WriteInput::with_bindings(&first.sql, [("1", "TEXT", BOUND_VALUE)])
                .with_context(first.context.confirmation_context.as_deref());
        let changed_input =
            crate::WriteInput::with_bindings(&changed.sql, [("1", "TEXT", BOUND_VALUE)])
                .with_context(changed.context.confirmation_context.as_deref());
        let kind = crate::classify_write_statement(&first.sql);
        let id = "server-copy-timeout-confirmation-test";
        crate::record_issued_confirmation(
            &store,
            "copy-confirmation-test",
            PROFILE,
            &first_input,
            kind,
            id,
            &target,
        )?;
        let token = format!("confirm:{}:{id}", kind.as_token());
        assert_eq!(
            crate::verify_confirmation(Some(&store), PROFILE, &first_input, kind, &token, &target)?,
            id
        );
        let error = crate::verify_confirmation(
            Some(&store),
            PROFILE,
            &changed_input,
            kind,
            &token,
            &target,
        )
        .err()
        .ok_or("changed COPY timeout unexpectedly accepted the old token")?;
        assert!(
            error.contains("different statement, bindings, profile, or execution target/session")
        );
        Ok(())
    }

    #[test]
    fn rejects_incompatible_options_before_catalog_or_binding_reads() -> Result<(), String> {
        let dataset = || ExportPlanSpec {
            dataset: Some(crate::dataset_mode::DatasetQuerySpec {
                dataset_id: "missing-copy-preflight-dataset".to_owned(),
                ..Default::default()
            }),
            location: Some("@exports/results".to_owned()),
            ..ExportPlanSpec::default()
        };
        let mut mixed = dataset();
        mixed.sql = Some("SELECT 1".to_owned());
        let mut local_cap = dataset();
        local_cap.max_rows = Some("100".to_owned());
        let mut scan_bindings = raw_spec();
        scan_bindings.sql = None;
        scan_bindings.query_id = Some("00000000-0000-0000-0000-000000000001".to_owned());
        for (spec, options, diagnostic) in [
            (
                mixed,
                QueryRunOptions::default(),
                "exactly one export source",
            ),
            (local_cap, QueryRunOptions::default(), "local --max-rows"),
            (
                dataset(),
                bound_options("not read"),
                "typed binding options",
            ),
            (
                dataset(),
                QueryRunOptions {
                    raw_cells: true,
                    ..Default::default()
                },
                "--raw-cells",
            ),
            (
                dataset(),
                QueryRunOptions {
                    allow_multiple_statements: true,
                    ..Default::default()
                },
                "batch controls",
            ),
            (
                scan_bindings,
                bound_options("not read"),
                "does not accept new bind values",
            ),
            (
                raw_spec(),
                QueryRunOptions {
                    limit: Some("10".to_owned()),
                    ..bound_options("not read")
                },
                "must belong to a dataset",
            ),
        ] {
            let outcome = copy_outcome(
                OutputFormat::Json,
                "copy-preflight".to_owned(),
                spec,
                &options,
                true,
                None,
            );
            assert_eq!(outcome.status, crate::CoreExitCode::Usage);
            let result = envelope(outcome)?;
            let message = result["error"]["message"]
                .as_str()
                .ok_or("missing refusal")?;
            assert!(message.contains(diagnostic), "{message}");
            assert!(
                !message.contains("not found"),
                "must refuse before catalog lookup: {message}"
            );
            assert_eq!(result["command_id"], COPY_COMMAND);
        }
        Ok(())
    }

    #[test]
    fn invalid_bindings_and_missing_placeholders_are_refused_before_write_policy()
    -> Result<(), String> {
        for options in [
            QueryRunOptions::default(),
            QueryRunOptions {
                bindings_json: Some(
                    r#"{"1":{"type":"TEXT","value":"one"},"2":{"type":"TEXT","value":"extra"}}"#
                        .to_owned(),
                ),
                ..Default::default()
            },
            QueryRunOptions {
                bindings_env: Some("DO_NOT_OPEN_THIS_HANDLE".to_owned()),
                ..bound_options(BOUND_VALUE)
            },
        ] {
            let result = copy_outcome(
                OutputFormat::Json,
                "binding-preflight".to_owned(),
                raw_spec(),
                &options,
                false,
                None,
            );
            assert_eq!(result.status, crate::CoreExitCode::Usage);
            let result = envelope(result)?;
            assert_eq!(result["command_id"], COPY_COMMAND);
            assert!(
                !result["error"]["message"]
                    .as_str()
                    .unwrap_or_default()
                    .contains("write-disabled")
            );
        }
        Ok(())
    }

    #[test]
    fn legacy_unbound_raw_plan_keeps_its_query_write_recipe() -> Result<(), String> {
        let mut spec = raw_spec();
        spec.sql = Some("SELECT 1".to_owned());
        let result = envelope(plan_outcome(
            OutputFormat::Json,
            "legacy-copy-plan".to_owned(),
            spec,
            &QueryRunOptions::default(),
        ))?;
        assert_eq!(result["ok"], true);
        assert!(
            result["data"]["execute_with"]["command"]
                .as_str()
                .ok_or("missing legacy recipe")?
                .contains(" query write ")
        );
        Ok(())
    }

    #[test]
    fn copy_uses_existing_write_policy_and_never_claims_offline_execution() -> Result<(), String> {
        let outcome = copy_outcome(
            OutputFormat::Json,
            "copy-write-policy".to_owned(),
            raw_spec(),
            &bound_options(BOUND_VALUE),
            true,
            None,
        );
        assert_eq!(outcome.status, crate::CoreExitCode::SafetyRefusal);
        let result = envelope(outcome)?;
        assert_eq!(result["command_id"], COPY_COMMAND);
        assert_eq!(result["output_contract_id"], COPY_CONTRACT);
        assert_eq!(result["data"]["execution_enabled"], false);
        assert_eq!(result["data"]["server_copy"], true);
        assert_eq!(result["data"]["copy_completed"], false);
        assert_eq!(
            result["data"]["source_context"]["bindings"]["1"]["type"],
            "TEXT"
        );
        assert!(!result.to_string().contains(BOUND_VALUE));
        assert!(
            !result["safe_next_commands"]
                .to_string()
                .contains(" query write ")
        );
        Ok(())
    }

    #[test]
    fn dry_run_wrapper_keeps_source_recipe_and_confirmation_token() -> Result<(), String> {
        let spec = raw_spec();
        let options = QueryRunOptions {
            role: Some("COPY_ROLE".to_owned()),
            warehouse: Some("COPY_WH".to_owned()),
            statement_timeout: Some("23".to_owned()),
            ..bound_options(BOUND_VALUE)
        };
        let prepared = prepared(&spec, &options)?;
        let mut dry_run = crate::base_envelope(
            true,
            "success",
            "query.write",
            "fsnow.query.write.v1",
            "copy-dry-run".to_owned(),
            Json::from_serde(json!({
                "execution_enabled":false, "will_submit":false, "required_confirmation_token":"confirm:copy_into_location:exact-id",
                "confirm_command":"franken-snowflake query write ...", "idempotency_request_id":"exact-id", "statement_kind":"copy_into_location", "safety_class":"external_file"
            })),
        );
        dry_run.safe_next_commands = vec!["franken-snowflake query write ...".to_owned()];
        let outcome = Outcome {
            status: crate::CoreExitCode::Success,
            body: Body::Envelope {
                envelope: dry_run,
                format: OutputFormat::Json,
            },
        };
        let result = envelope(wrap_copy_outcome(outcome, &prepared, &spec, &options, true))?;
        let command = result["data"]["confirm_command"]
            .as_str()
            .ok_or("missing confirmation recipe")?;
        assert!(command.starts_with("franken-snowflake export copy"));
        for expected in [
            "--sql 'SELECT ? AS value'",
            "--location @exports/results",
            "--role COPY_ROLE",
            "--warehouse COPY_WH",
            "--statement-timeout 23",
            "--bindings-env '<environment variable containing the same typed bindings>'",
            "--confirm confirm:copy_into_location:exact-id",
        ] {
            assert!(command.contains(expected), "{command}");
        }
        assert_eq!(result["safe_next_commands"], json!([command]));
        assert_eq!(result["data"]["idempotency_request_id"], "exact-id");
        assert_eq!(result["data"]["copy_completed"], false);
        assert!(!result.to_string().contains(BOUND_VALUE));
        Ok(())
    }

    #[test]
    fn semantic_copy_recipe_quotes_options_and_does_not_offer_redacted_sql() {
        let spec = ExportPlanSpec {
            dataset: Some(crate::dataset_mode::DatasetQuerySpec {
                dataset_id: "events".to_owned(),
                entity: Some("O'Reilly".to_owned()),
                from: Some("2024-01-01".to_owned()),
                as_of: Some("2024-02-01T00:00:00Z".to_owned()),
                select: vec!["EVENT_DATE".to_owned(), "VALUE".to_owned()],
                filter: Some(r#"{"column":"VALUE","op":"gt","value":5}"#.to_owned()),
                order_by: Some(r#"[{"column":"VALUE","direction":"desc"}]"#.to_owned()),
                limit: Some("12".to_owned()),
                ..Default::default()
            }),
            location: Some("@exports/results".to_owned()),
            ..Default::default()
        };
        let command = copy_command(
            &spec,
            &QueryRunOptions::default(),
            Some(PROFILE),
            Some("confirm:copy_into_location:id"),
            false,
        );
        assert!(command.contains("--entity 'O'\\''Reilly'"));
        for expected in [
            "--dataset events",
            "--from 2024-01-01",
            "--as-of 2024-02-01T00:00:00Z",
            "--select EVENT_DATE,VALUE",
            "--filter '",
            "--order-by '",
            "--limit 12",
        ] {
            assert!(command.contains(expected), "{command}");
        }
        let mut raw = raw_spec();
        let sensitive = "ghp_SERVER_COPY_SECRET_CANARY_DO_NOT_ECHO";
        raw.sql = Some(format!("SELECT '{sensitive}'"));
        let command = copy_command(&raw, &QueryRunOptions::default(), Some(PROFILE), None, true);
        assert!(!command.contains(sensitive));
        assert!(
            command.contains("--sql '<the same --sql value; sensitive content is not echoed>'")
        );
        assert!(!command.contains("[REDACTED]"));
    }

    #[test]
    fn completion_requires_live_completed_write_but_allows_truncated_metadata() -> Result<(), String>
    {
        let spec = raw_spec();
        let options = bound_options(BOUND_VALUE);
        let prepared = prepared(&spec, &options)?;
        for (status, kind, source, handle, enabled, dry_run, expected) in [
            (
                crate::CoreExitCode::Success,
                "success",
                "live",
                true,
                true,
                false,
                true,
            ),
            (
                crate::CoreExitCode::Success,
                "partial_success",
                "live",
                true,
                true,
                false,
                true,
            ),
            (
                crate::CoreExitCode::Findings,
                "partial_success",
                "live",
                true,
                true,
                false,
                true,
            ),
            (
                crate::CoreExitCode::Success,
                "success",
                "empty",
                true,
                true,
                false,
                false,
            ),
            (
                crate::CoreExitCode::Success,
                "success",
                "live",
                false,
                true,
                false,
                false,
            ),
            (
                crate::CoreExitCode::Success,
                "success",
                "live",
                true,
                false,
                false,
                false,
            ),
            (
                crate::CoreExitCode::Success,
                "success",
                "live",
                true,
                true,
                true,
                false,
            ),
            (
                crate::CoreExitCode::UpstreamError,
                "error",
                "live",
                true,
                true,
                false,
                false,
            ),
            (
                crate::CoreExitCode::QueryStillRunning,
                "running",
                "live",
                true,
                true,
                false,
                false,
            ),
        ] {
            let mut source_envelope = crate::base_envelope(
                true,
                kind,
                "query.write",
                "fsnow.query.write.v1",
                "copy-completion".to_owned(),
                Json::from_serde(
                    json!({"execution_enabled":enabled,"statement_kind":"copy_into_location","safety_class":"external_file"}),
                ),
            );
            source_envelope.data_source = source;
            source_envelope.statement_handle =
                handle.then(|| "00000000-0000-0000-0000-000000000001".to_owned());
            let outcome = Outcome {
                status,
                body: Body::Envelope {
                    envelope: source_envelope,
                    format: OutputFormat::Json,
                },
            };
            let result = envelope(wrap_copy_outcome(
                outcome, &prepared, &spec, &options, dry_run,
            ))?;
            assert_eq!(
                result["data"]["copy_completed"], expected,
                "{kind}, {source}, handle={handle}, enabled={enabled}, dry_run={dry_run}"
            );
            assert_eq!(result["data"]["execution_enabled"], enabled);
            assert_eq!(
                result["data"]["copy_plan_hash"]
                    .as_str()
                    .ok_or("missing exact hash")?
                    .len(),
                64
            );
        }
        Ok(())
    }
}
