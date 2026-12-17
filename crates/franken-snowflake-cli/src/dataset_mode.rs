//! Dataset-mode queries: `query plan|run|submit --dataset <id> [--entity] [--from]
//! [--to] [--as-of] [--select a,b | --summarize <json>] [--order-by <sort-keys-json>] [--filter <predicate-json>] [--limit N]`.
//!
//! The catalog crate's planner compiles a named dataset plus axis hints into
//! pushed-down SQL with positional typed bindings (never interpolated values),
//! a Time Travel `AT(TIMESTAMP => ...)` clause for `--as-of`, an enforced row
//! limit, and server-side guardrails. This module resolves the dataset from the
//! local store (populated by `catalog scan`), runs the planner, and shapes the
//! plan for the envelope; the live module executes it with the same bindings.

use franken_snowflake_catalog::planner::{
    DatasetQueryRequest, DatasetQueryTagPolicy, DatasetSortKey, DatasetSummary, PlanRefusal,
    QueryPlan, plan_dataset_copy_source_with_byte_cap, plan_dataset_query_with_byte_cap,
};
use franken_snowflake_catalog::predicate::PredicateAst;
use franken_snowflake_core::error::SnowflakeErrorCode;
use franken_snowflake_core::exit::ExitCode as CoreExitCode;

use crate::catalog_surface::{DATA_SOURCE_CACHE, StoredDataset, load_dataset};
use crate::local_store;
use crate::query_options::{QueryTagPolicy, ResolvedDatasetSettings};
use crate::{
    Body, Json, Outcome, OutputFormat, QueryRunOptions, base_envelope, error_info, json_array,
    json_object, json_object_owned, json_string, option_json,
};

/// Parsed dataset-mode flags.
#[derive(Clone, Debug, Default)]
pub struct DatasetQuerySpec {
    pub dataset_id: String,
    /// `--profile`; when supplied it must match the profile the dataset was
    /// scanned under. Omitting it uses that recorded profile.
    pub profile: Option<String>,
    pub entity: Option<String>,
    pub from: Option<String>,
    pub to: Option<String>,
    pub as_of: Option<String>,
    pub select: Vec<String>,
    /// Ordered array of catalog sort keys encoded as JSON.
    pub order_by: Option<String>,
    /// Server-side group keys and aggregate metrics encoded as JSON.
    pub summarize: Option<String>,
    /// Predicate AST as JSON (`{"column":..,"op":..,"value":..}` or `{"and":[..]}`).
    pub filter: Option<String>,
    pub limit: Option<String>,
}

/// A compiled dataset plan plus the store artifacts it came from.
pub struct PlannedDataset {
    pub plan: QueryPlan,
    pub dataset: StoredDataset,
    /// The profile the query will run under.
    pub profile: String,
    /// Export refusal boundary, independent of an intentional SQL `--limit`.
    #[cfg_attr(not(feature = "live"), allow(dead_code))]
    pub export_max_rows: Option<usize>,
    /// Server COPY source bounds are separate from its small response metadata.
    pub server_copy: bool,
    pub source_row_limit: Option<u64>,
    pub(crate) settings: ResolvedDatasetSettings,
    execution_command_id: &'static str,
}

enum DatasetPlanPurpose<'a> {
    Query,
    Submission,
    Export { max_rows: Option<&'a str> },
    CopySource,
}

/// Map a planner refusal code to the CLI's stable error code.
fn refusal_error_code(code: &str) -> SnowflakeErrorCode {
    match code {
        "FSNOW_RESULT_TOO_LARGE" => SnowflakeErrorCode::RowCapExceeded,
        "FSNOW_QUERY_GUARDRAIL" => SnowflakeErrorCode::SafetyLimitExceeded,
        "FSNOW_WAREHOUSE_REFUSED" => SnowflakeErrorCode::WarehouseRefused,
        _ => SnowflakeErrorCode::UsageError,
    }
}

fn refusals_outcome(
    format: OutputFormat,
    command_id: &'static str,
    output_contract_id: &'static str,
    request_id: String,
    profile: String,
    dataset_id: &str,
    refusals: Vec<PlanRefusal>,
) -> Outcome {
    let first = refusals.first();
    let code = first.map_or(SnowflakeErrorCode::UsageError, |refusal| {
        refusal_error_code(&refusal.code)
    });
    let message = refusals
        .iter()
        .map(|refusal| format!("{}: {}", refusal.code, refusal.message))
        .collect::<Vec<_>>()
        .join("; ");
    let did_you_mean = first
        .map(|refusal| refusal.did_you_mean.clone())
        .unwrap_or_default();
    let mut envelope = base_envelope(
        false,
        if matches!(code, SnowflakeErrorCode::UsageError) {
            "error"
        } else {
            "refusal"
        },
        command_id,
        output_contract_id,
        request_id,
        json_object(vec![
            ("dataset_id", json_string(dataset_id)),
            (
                "refusals",
                json_array(refusals.iter().map(Json::from_value).collect()),
            ),
        ]),
    );
    envelope.profile_id = Some(profile);
    envelope.error = Some(error_info(
        code,
        format!("dataset planner refused the request: {message}"),
        vec![json_string("catalog planner")],
    ));
    envelope.did_you_mean = did_you_mean;
    envelope.safe_next_commands = vec![format!(
        "franken-snowflake dataset inspect {dataset_id} --json"
    )];
    envelope.repair_commands = vec![format!(
        "franken-snowflake dataset inspect {dataset_id} --json"
    )];
    Outcome {
        status: code.exit_code(),
        body: Body::Envelope { envelope, format },
    }
}

/// Resolve the dataset and compile the plan, or the typed error/refusal
/// envelope for the given command surface.
pub fn plan_dataset(
    format: OutputFormat,
    command_id: &'static str,
    output_contract_id: &'static str,
    request_id: &str,
    spec: &DatasetQuerySpec,
    options: &QueryRunOptions,
) -> Result<PlannedDataset, Outcome> {
    // Preserve the general planner entry for embedded submission callers.
    let purpose = if command_id == "query.submit" {
        DatasetPlanPurpose::Submission
    } else {
        DatasetPlanPurpose::Query
    };
    plan_dataset_for(
        format,
        command_id,
        output_contract_id,
        request_id,
        spec,
        purpose,
        options,
    )
}

/// Compile an explicitly handed-off read with the same policy identity as
/// query plan/run, but a distinct submission trace in QUERY_TAG.
pub(crate) fn plan_dataset_submission(
    format: OutputFormat,
    request_id: &str,
    spec: &DatasetQuerySpec,
    options: &QueryRunOptions,
) -> Result<PlannedDataset, Outcome> {
    plan_dataset_for(
        format,
        "query.submit",
        "fsnow.query.submit.v1",
        request_id,
        spec,
        DatasetPlanPurpose::Submission,
        options,
    )
}

/// Compile a dataset directly for a local export. Without an explicit limit,
/// request one extra row so an oversized selection is refused, never silently
/// exported as the manifest's small interactive default.
pub fn plan_dataset_export(
    format: OutputFormat,
    request_id: &str,
    spec: &DatasetQuerySpec,
    max_rows: Option<&str>,
) -> Result<PlannedDataset, Outcome> {
    plan_dataset_for(
        format,
        "export.run",
        "fsnow.export.run.v1",
        request_id,
        spec,
        DatasetPlanPurpose::Export { max_rows },
        &QueryRunOptions::default(),
    )
}

/// Compile a server-side COPY source without inheriting the interactive LIMIT
/// or the local-export overflow detection row. An explicit --limit still bounds
/// the source SQL; provider response caps apply only to COPY metadata.
pub(crate) fn plan_dataset_copy(
    format: OutputFormat,
    command_id: &'static str,
    output_contract_id: &'static str,
    request_id: &str,
    spec: &DatasetQuerySpec,
    options: &QueryRunOptions,
) -> Result<PlannedDataset, Outcome> {
    plan_dataset_for(
        format,
        command_id,
        output_contract_id,
        request_id,
        spec,
        DatasetPlanPurpose::CopySource,
        options,
    )
}

fn plan_dataset_for(
    format: OutputFormat,
    command_id: &'static str,
    output_contract_id: &'static str,
    request_id: &str,
    spec: &DatasetQuerySpec,
    purpose: DatasetPlanPurpose<'_>,
    options: &QueryRunOptions,
) -> Result<PlannedDataset, Outcome> {
    let failure = |error: franken_snowflake_core::error::SnowflakeError| {
        let mut envelope = base_envelope(
            false,
            "error",
            command_id,
            output_contract_id,
            request_id.to_owned(),
            json_object(vec![("dataset_id", json_string(spec.dataset_id.clone()))]),
        );
        envelope.profile_id = spec.profile.clone();
        envelope.error = Some(error_info(error.code, error.message, vec![]));
        envelope.safe_next_commands = vec![format!(
            "franken-snowflake dataset inspect {} --json",
            spec.dataset_id
        )];
        envelope.repair_commands =
            vec!["franken-snowflake dataset describe-operator between --jsonschema".to_string()];
        Outcome {
            status: error.code.exit_code(),
            body: Body::Envelope { envelope, format },
        }
    };
    let usage = |message: String| {
        failure(franken_snowflake_core::error::SnowflakeError::new(
            SnowflakeErrorCode::UsageError,
            message,
        ))
    };
    crate::query_options::validate_dataset_options(options).map_err(&failure)?;
    if matches!(purpose, DatasetPlanPurpose::Submission) && options.raw_cells {
        return Err(usage(
            "query submit returns an accepted handle without rows; use query fetch for --raw-cells"
                .to_owned(),
        ));
    }
    if matches!(purpose, DatasetPlanPurpose::Submission)
        && let Some(limit) = &options.limit
        && spec.limit.as_ref() != Some(limit)
    {
        return Err(usage(
            "query submit --limit must match the dataset plan's explicit limit".to_owned(),
        ));
    }

    let mut limit = match spec.limit.as_deref() {
        None => None,
        Some(raw) => match raw.parse::<u64>() {
            Ok(value) if value > 0 => Some(value),
            _ => {
                return Err(usage(format!(
                    "--limit must be a positive row count (got `{raw}`)"
                )));
            }
        },
    };
    let summarize = spec.summarize.as_deref().map(|raw| {
        serde_json::from_str::<DatasetSummary>(raw).map_err(|error| {
            usage(format!("--summarize requires a JSON object with metrics, optional group_by and an optional having predicate: {error}"))
        })
    }).transpose()?;
    let order_by = match spec.order_by.as_deref() {
        Some(raw) => {
            let keys: Vec<DatasetSortKey> = serde_json::from_str(raw).map_err(|err| {
                usage(format!("--order-by requires a JSON array of sort keys with a column, optional direction (asc/desc), and optional nulls (first/last): {err}"))
            })?;
            if keys.is_empty() {
                return Err(usage(
                    "--order-by must name at least one sort column".to_owned(),
                ));
            }
            keys
        }
        None => Vec::new(),
    };
    let filter = match spec.filter.as_deref() {
        None => None,
        Some(raw) => match serde_json::from_str::<PredicateAst>(raw) {
            Ok(ast) => Some(ast),
            Err(error) => {
                return Err(usage(format!(
                    "--filter must be a predicate JSON object ({{\"column\",\"op\",\"value\"}} or {{\"and\":[...]}}): {error}"
                )));
            }
        },
    };

    let store = local_store::open_store().map_err(|error| {
        let mut envelope = base_envelope(
            false,
            "error",
            command_id,
            output_contract_id,
            request_id.to_owned(),
            json_object(vec![]),
        );
        envelope.error = Some(error_info(
            SnowflakeErrorCode::CacheError,
            error.message(),
            vec![json_string("local store")],
        ));
        envelope.repair_commands = vec!["franken-snowflake doctor --json".to_string()];
        Outcome {
            status: SnowflakeErrorCode::CacheError.exit_code(),
            body: Body::Envelope { envelope, format },
        }
    })?;
    let dataset = load_dataset(&store, &spec.dataset_id).map_err(|error| {
        crate::catalog_surface::dataset_lookup_error_outcome(
            format,
            command_id,
            output_contract_id,
            request_id.to_owned(),
            error,
        )
    })?;
    if let Some(requested_profile) = &spec.profile
        && requested_profile != &dataset.manifest.profile
    {
        return Err(usage(format!(
            "dataset `{}` belongs to profile `{}`, but --profile requested `{requested_profile}`; use its recorded profile or run `franken-snowflake catalog scan {requested_profile} --database <db> --schema <schema> --json` and use that profile's dataset id",
            dataset.manifest.id, dataset.manifest.profile
        )));
    }
    let profile = dataset.manifest.profile.clone();
    let settings = crate::query_options::resolve_dataset_settings(
        &profile,
        &dataset.manifest.database,
        &dataset.manifest.schema,
        options,
        &|name| std::env::var(name).ok(),
    )
    .map_err(&failure)?;

    let export_max_rows = match purpose {
        DatasetPlanPurpose::Query
        | DatasetPlanPurpose::Submission
        | DatasetPlanPurpose::CopySource => None,
        DatasetPlanPurpose::Export { max_rows: flag } => {
            let max_rows = crate::query_options::export_max_rows(flag, &profile)
                .map_err(|error| usage(error.message))?;
            let max_rows_u64 = u64::try_from(max_rows)
                .map_err(|_| usage("--max-rows exceeds the supported row count".to_owned()))?;
            if limit.is_some_and(|limit| limit > max_rows_u64) {
                return Err(usage(
                    "dataset export --limit must not exceed --max-rows; raise the export bound or request fewer rows".to_owned(),
                ));
            }
            if limit.is_none() {
                limit = Some(max_rows_u64.checked_add(1).ok_or_else(|| {
                    usage("--max-rows must leave room for an overflow-detection row".to_owned())
                })?);
            }
            Some(max_rows)
        }
    };

    let server_copy = matches!(purpose, DatasetPlanPurpose::CopySource);
    let source_row_limit = limit;
    let execution_command_id = if server_copy {
        "export.copy"
    } else if export_max_rows.is_some() {
        "export.run"
    } else if command_id == "query.submit" {
        "query.submit"
    } else {
        "query.run"
    };
    let request = DatasetQueryRequest {
        dataset_id: dataset.manifest.id.clone(),
        select: spec.select.clone(),
        order_by,
        summarize,
        entity: spec.entity.clone(),
        from: spec.from.clone(),
        to: spec.to.clone(),
        as_of: spec.as_of.clone(),
        filter,
        limit,
        export_mode: export_max_rows.is_some() || server_copy,
        confirmation_token: None,
        warehouse: settings.session.warehouse.clone(),
        role: settings.session.role.clone(),
        statement_timeout_seconds: Some(settings.statement_timeout_seconds),
        query_tag_policy: match &settings.query_tag_policy {
            QueryTagPolicy::Generated => DatasetQueryTagPolicy::Generated,
            QueryTagPolicy::Fixed(value) => DatasetQueryTagPolicy::Fixed(value.clone()),
            QueryTagPolicy::Off => DatasetQueryTagPolicy::Off,
        },
        profile_fingerprint: dataset.manifest.provenance.profile_fingerprint.clone(),
        command_id: command_id.to_owned(),
        trace_id: format!("fsnow:{execution_command_id}:{request_id}"),
    };
    let columns: Vec<_> = dataset
        .snapshot
        .columns_for_dataset(&dataset.manifest.id)
        .into_iter()
        .cloned()
        .collect();
    let result_byte_cap = crate::query_options::planned_result_byte_cap(
        crate::query_options::result_byte_cap(&profile, export_max_rows.is_some())
            .map_err(&failure)?,
        options.result_byte_cap,
    )
    .map_err(&failure)?;
    let planner_cx = franken_snowflake_core::capabilities::current_planner_cx();
    let planned = if server_copy {
        plan_dataset_copy_source_with_byte_cap(
            &planner_cx,
            &dataset.manifest,
            &columns,
            &dataset.snapshot.operators,
            &request,
            result_byte_cap,
        )
        .map(|source| source.plan)
    } else {
        plan_dataset_query_with_byte_cap(
            &planner_cx,
            &dataset.manifest,
            &columns,
            &dataset.snapshot.operators,
            &request,
            result_byte_cap,
        )
    };
    let plan = planned.map_err(|refusals| {
        refusals_outcome(
            format,
            command_id,
            output_contract_id,
            request_id.to_owned(),
            profile.clone(),
            &spec.dataset_id,
            refusals,
        )
    })?;
    Ok(PlannedDataset {
        plan,
        dataset,
        profile,
        export_max_rows,
        server_copy,
        source_row_limit,
        settings,
        execution_command_id,
    })
}

/// Dataset context for handoff and terminal receipts. Bound values belong
/// only in the full plan and never in this summary.
pub(crate) fn submission_summary(planned: &PlannedDataset) -> serde_json::Value {
    serde_json::json!({
        "mode": "dataset",
        "dataset_id": planned.dataset.manifest.id,
        "plan_id": planned.plan.plan_id,
        "result_row_cap": planned.plan.guardrails.result_row_cap,
        "profile_id": planned.profile,
        "session": planned.settings.session_json(),
        "guardrails": {
            "statement_timeout_seconds": planned.plan.guardrails.statement_timeout_seconds,
            "statement_timeout_source": planned.settings.statement_timeout_source,
            "result_row_cap": planned.plan.guardrails.result_row_cap,
            "row_cap_enforcement": if planned.server_copy { "copy_response_metadata" } else { "sql_limit" },
            "source_row_limit": planned.source_row_limit,
            "result_byte_cap": planned.plan.guardrails.result_byte_cap,
            "result_byte_cap_scope": if planned.server_copy {
                "copy_response_metadata"
            } else if planned.execution_command_id == "query.submit" {
                "submission_response"
            } else {
                "statement_result"
            },
            "query_tag": (!planned.plan.guardrails.query_tag.is_empty())
                .then_some(planned.plan.guardrails.query_tag.as_str()),
        },
        "query_tag_policy": planned.settings.query_tag_json(planned.execution_command_id),
        "provenance": planned.dataset.manifest.provenance,
    })
}

/// The `data` fields describing a compiled dataset plan.
pub fn plan_json(planned: &PlannedDataset) -> Vec<(&'static str, Json)> {
    let plan = &planned.plan;
    let bindings = plan
        .bindings
        .iter()
        .map(|(position, binding)| {
            (
                position.clone(),
                json_object(vec![
                    ("type", json_string(binding.binding_type.clone())),
                    ("value", json_string(binding.value.clone())),
                ]),
            )
        })
        .collect();
    vec![
        ("mode", json_string("dataset")),
        (
            "dataset_id",
            json_string(planned.dataset.manifest.id.clone()),
        ),
        ("profile_id", json_string(planned.profile.clone())),
        ("plan_id", json_string(plan.plan_id.clone())),
        ("sql", json_string(plan.sql.clone())),
        ("bindings", json_object_owned(bindings)),
        (
            "session",
            Json::from_value(&planned.settings.session_json()),
        ),
        (
            "guardrails",
            Json::from_value(&serde_json::json!({
                "statement_timeout_seconds": plan.guardrails.statement_timeout_seconds,
                "statement_timeout_source": planned.settings.statement_timeout_source,
                "result_row_cap": plan.guardrails.result_row_cap,
                "result_byte_cap": plan.guardrails.result_byte_cap,
                "query_tag": planned.settings.query_tag_policy.for_request(
                    planned.execution_command_id, "<request_id>",
                ),
            })),
        ),
        (
            "query_tag_policy",
            Json::from_value(
                &planned
                    .settings
                    .query_tag_json(planned.execution_command_id),
            ),
        ),
        ("pushdown", Json::from_value(&plan.pushdown)),
        (
            "planner_warnings",
            json_array(plan.warnings.iter().map(Json::from_value).collect()),
        ),
        (
            "object",
            json_string(format!(
                "{}.{}.{}",
                planned.dataset.manifest.database,
                planned.dataset.manifest.schema,
                planned.dataset.manifest.object
            )),
        ),
        (
            "roles_used",
            json_object(vec![
                (
                    "entity_key",
                    option_json(
                        planned
                            .dataset
                            .manifest
                            .field_by_role(franken_snowflake_catalog::model::FieldRole::EntityKey)
                            .map(|field| field.column.clone()),
                    ),
                ),
                (
                    "time_index",
                    option_json(
                        planned
                            .dataset
                            .manifest
                            .field_by_role(franken_snowflake_catalog::model::FieldRole::TimeIndex)
                            .map(|field| field.column.clone()),
                    ),
                ),
            ]),
        ),
    ]
}

/// `query plan --dataset ...`: compile and explain the plan offline.
pub fn dataset_plan_outcome(
    format: OutputFormat,
    request_id: String,
    spec: DatasetQuerySpec,
    options: &QueryRunOptions,
) -> Outcome {
    let planned = match plan_dataset(
        format,
        "query.plan",
        "fsnow.query.plan.v1",
        &request_id,
        &spec,
        options,
    ) {
        Ok(planned) => planned,
        Err(outcome) => return outcome,
    };
    let mut data = plan_json(&planned);
    data.push(("provider_network", Json::Bool(false)));
    data.push(("will_submit", Json::Bool(false)));
    let run_command = run_command_for(&spec, &planned.profile, options);
    let mut envelope = base_envelope(
        true,
        "success",
        "query.plan",
        "fsnow.query.plan.v1",
        request_id,
        json_object(data),
    );
    envelope.data_source = DATA_SOURCE_CACHE;
    envelope.profile_id = Some(planned.profile.clone());
    envelope.warnings = planned
        .plan
        .warnings
        .iter()
        .map(|warning| json_string(format!("{}: {}", warning.code, warning.message)))
        .collect();
    envelope.safe_next_commands = vec![run_command];
    Outcome {
        status: CoreExitCode::Success,
        body: Body::Envelope { envelope, format },
    }
}

/// The copy-pasteable `query run --dataset ...` form of a spec.
pub fn run_command_for(
    spec: &DatasetQuerySpec,
    profile: &str,
    options: &QueryRunOptions,
) -> String {
    let mut command = format!(
        "franken-snowflake query run --profile {} --dataset {}",
        crate::shell_argument(profile),
        crate::shell_argument(&spec.dataset_id)
    );
    for (flag, value) in [
        ("--entity", &spec.entity),
        ("--from", &spec.from),
        ("--to", &spec.to),
        ("--as-of", &spec.as_of),
        ("--order-by", &spec.order_by),
        ("--summarize", &spec.summarize),
        ("--limit", &spec.limit),
        ("--role", &options.role),
        ("--warehouse", &options.warehouse),
        ("--statement-timeout", &options.statement_timeout),
        ("--query-tag", &options.query_tag),
    ] {
        if let Some(value) = value {
            command.push_str(&format!(" {flag} {}", crate::shell_argument(value)));
        }
    }
    if !spec.select.is_empty() {
        command.push_str(&format!(
            " --select {}",
            crate::shell_argument(&spec.select.join(","))
        ));
    }
    if let Some(filter) = &spec.filter {
        command.push_str(&format!(" --filter {}", crate::shell_argument(filter)));
    }
    command.push_str(" --json");
    command
}

/// `select` list helper shared by the parser: comma-separated column names.
pub fn parse_select(raw: Option<&str>) -> Vec<String> {
    raw.map(|value| {
        value
            .split(',')
            .map(str::trim)
            .filter(|part| !part.is_empty())
            .map(str::to_owned)
            .collect()
    })
    .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn submission_rejects_raw_bindings_batches_and_row_format_before_catalog_lookup() {
        let spec = DatasetQuerySpec {
            dataset_id: "missing-submission-preflight-dataset".to_owned(),
            ..DatasetQuerySpec::default()
        };
        for (options, diagnostic) in [
            (
                QueryRunOptions {
                    bindings_env: Some("FSNOW_MISSING_SUBMISSION_BINDINGS".to_owned()),
                    ..QueryRunOptions::default()
                },
                "typed binding options",
            ),
            (
                QueryRunOptions {
                    bindings_json: Some("invalid JSON never parsed".to_owned()),
                    ..QueryRunOptions::default()
                },
                "typed binding options",
            ),
            (
                QueryRunOptions {
                    allow_multiple_statements: true,
                    ..QueryRunOptions::default()
                },
                "allow-multiple-statements",
            ),
            (
                QueryRunOptions {
                    raw_cells: true,
                    ..QueryRunOptions::default()
                },
                "query fetch",
            ),
            (
                QueryRunOptions {
                    limit: Some("3".to_owned()),
                    ..QueryRunOptions::default()
                },
                "must match the dataset plan's explicit limit",
            ),
        ] {
            let failure = plan_dataset_submission(
                OutputFormat::Json,
                "dataset-submission-preflight",
                &spec,
                &options,
            )
            .err()
            .expect("incompatible dataset submission option");
            assert_eq!(failure.status, SnowflakeErrorCode::UsageError.exit_code());
            let Body::Envelope { envelope, .. } = failure.body else {
                panic!("expected planner refusal envelope");
            };
            let json = crate::render_json(&crate::envelope_json(&envelope));
            assert!(json.contains(diagnostic), "{json}");
            assert_eq!(envelope.command_id, "query.submit");
            assert!(envelope.receipt_hash.is_none());
        }
    }

    #[test]
    fn run_command_for_quotes_values_with_whitespace() {
        let spec = DatasetQuerySpec {
            dataset_id: "analytics_orders".to_string(),
            entity: Some("CUSTOMER 123".to_string()),
            as_of: Some("2026-09-04 12:34:56".to_string()),
            limit: Some("10".to_string()),
            ..DatasetQuerySpec::default()
        };
        let cmd = run_command_for(&spec, "prod", &QueryRunOptions::default());
        assert!(cmd.contains("--entity 'CUSTOMER 123'"), "cmd: {cmd}");
        assert!(cmd.contains("--as-of '2026-09-04 12:34:56'"), "cmd: {cmd}");
        assert!(cmd.contains("--limit 10"), "cmd: {cmd}");
    }

    #[cfg(unix)]
    #[test]
    fn dataset_run_commands_round_trip_every_argument() -> Result<(), String> {
        for value in [
            "",
            "O'Brien",
            "$HOME",
            "$(printf changed)",
            "`printf changed`",
            "value; printf changed; #",
            "left\nright",
            "\"quoted\" \\ * ? [x]",
            "café",
        ] {
            let profile = format!("profile {value}");
            let dataset_id = format!("dataset {value}");
            let projection = format!("VALUE,{value}");
            let order_by = serde_json::json!([{"column":value,"direction":"desc"}]).to_string();
            let filter = serde_json::json!({
                "column": "VALUE",
                "op": "eq",
                "value": value,
            })
            .to_string();
            let spec = DatasetQuerySpec {
                dataset_id: dataset_id.clone(),
                entity: Some(value.to_owned()),
                from: Some(value.to_owned()),
                to: Some(value.to_owned()),
                as_of: Some(value.to_owned()),
                select: vec!["VALUE".to_owned(), value.to_owned()],
                order_by: Some(order_by.clone()),
                filter: Some(filter.clone()),
                limit: Some("10".to_owned()),
                ..DatasetQuerySpec::default()
            };
            let command = run_command_for(&spec, &profile, &QueryRunOptions::default());
            assert_eq!(
                crate::tests::shell_command_arguments(&command)?,
                vec![
                    "franken-snowflake",
                    "query",
                    "run",
                    "--profile",
                    profile.as_str(),
                    "--dataset",
                    dataset_id.as_str(),
                    "--entity",
                    value,
                    "--from",
                    value,
                    "--to",
                    value,
                    "--as-of",
                    value,
                    "--order-by",
                    order_by.as_str(),
                    "--limit",
                    "10",
                    "--select",
                    projection.as_str(),
                    "--filter",
                    filter.as_str(),
                    "--json",
                ]
            );
        }
        Ok(())
    }

    #[test]
    fn parse_select_splits_and_trims() {
        assert_eq!(
            parse_select(Some("a, b, c")),
            vec!["a".to_string(), "b".to_string(), "c".to_string()]
        );
        assert_eq!(parse_select(Some("")), Vec::<String>::new());
        assert_eq!(parse_select(None), Vec::<String>::new());
    }
}
