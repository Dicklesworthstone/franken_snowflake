//! Recover an uncertain raw read using its original SQL API request identity.
//!
//! Snowflake documents resubmission of the same request with the original UUID
//! and `retry=true` when delivery/execution is uncertain. This may execute the
//! read if the original was not executed; it is not a passive status lookup.
//! Source (consulted 2026-12-14):
//! <https://docs.snowflake.com/en/developer-guide/sql-api/submitting-requests#resubmitting-a-request-to-execute-sql-statements>

use super::*;
use franken_snowflake_sqlapi::driver::StatementSubmission;
use submit_query::{SubmittedQuery, submission_budget, submission_plan, submit_request_with_id};

const COMMAND: &str = "query.recover";
const CONTRACT: &str = "fsnow.query.recover.v1";

/// Surface recovery only after a matching terminal receipt was persisted. SQL
/// and bindings must be supplied again: a redacted preview is never executable
/// input, and emitting the original inputs here could expose literal secrets.
pub(super) fn terminal_recovery_hint(
    command_id: &str,
    conn: &LiveConn,
    sql: &str,
    run: &RunFacts,
    submission: &serde_json::Value,
    dataset: Option<&serde_json::Value>,
    receipt_hash: &str,
) -> Option<String> {
    if !matches!(command_id, "query.run" | "query.submit" | COMMAND)
        || dataset.is_some()
        || run.statement_handle.is_some()
        || run.remote_cancel.is_some()
        || !run.sql_api_request_id.as_deref().is_some_and(is_query_id)
        || submission["submission_status"] != "unconfirmed"
        || submission.get("accepted_by_snowflake") != Some(&serde_json::Value::Null)
        || conn.statement_timeout_seconds == 0
        || conn.max_microcredits.is_some()
        || !franken_snowflake_core::sql_lexer::is_side_effect_free_read(sql)
        || !is_digest(receipt_hash)
    {
        return None;
    }
    let identity = run.request_identity.as_ref()?;
    if identity.sql_hash != local_store::blake3_hex(sql)
        || !is_digest(&identity.request_fingerprint)
    {
        return None;
    }
    let bindings: BTreeMap<String, serde_json::Value> =
        serde_json::from_str(&identity.bindings_shape_json).ok()?;
    let statement_count = franken_snowflake_core::sql_lexer::lex(sql).statement_count();
    if statement_count > 1 && !bindings.is_empty() {
        return None;
    }
    let mut command = format!(
        "franken-snowflake query recover {} --profile {} --sql '<original-sql>' --statement-timeout {}",
        crate::shell_argument(receipt_hash),
        crate::shell_argument(&conn.profile),
        conn.statement_timeout_seconds,
    );
    for (flag, value) in [
        ("--role", conn.role.as_deref()),
        ("--warehouse", Some(conn.warehouse.as_str())),
    ] {
        if let Some(value) = value
            && crate::query_options::is_safe_sql_identifier(value)
            && redact(value).as_ref() == value
        {
            command.push_str(&format!(" {flag} {}", crate::shell_argument(value)));
        }
    }
    if !bindings.is_empty() {
        command.push_str(" --bindings-env '<original-bindings-env>'");
    }
    if statement_count > 1 {
        command.push_str(" --allow-multiple-statements");
    }
    command.push_str(" --json");
    Some(command)
}

/// Only secret-free evidence is retained. SQL and binding values must be
/// supplied again and match the exact prepared-request fingerprint.
struct RecoverySource {
    receipt_id: String,
    sql_api_request_id: String,
    request_fingerprint: String,
    sql_hash: String,
    query_tag: Option<String>,
    session: serde_json::Value,
}

pub(crate) fn recover_query_outcome(
    format: OutputFormat,
    request_id: String,
    profile: String,
    receipt_hash: &str,
    sql: &str,
    options: &QueryRunOptions,
) -> crate::Outcome {
    let fail = |error: &SnowflakeError| {
        failure_outcome(
            format,
            COMMAND,
            CONTRACT,
            request_id.clone(),
            profile.clone(),
            error,
        )
    };
    if options.limit.is_some()
        || options.raw_cells
        || options.query_tag.is_some()
        || options.catalog_profile_fingerprint.is_some()
    {
        return fail(&SnowflakeError::new(
            SnowflakeErrorCode::UsageError,
            "query recover accepts raw reads without row or dataset options and restores the original query tag from its receipt",
        ));
    }
    if let Some((code, message)) = crate::query_submit::raw_refusal(sql, options) {
        return fail(&SnowflakeError::new(code, message));
    }
    let source = match load_source(receipt_hash, &profile) {
        Ok(source) => source,
        Err(error) => return fail(&error),
    };
    if source.sql_hash != local_store::blake3_hex(sql) {
        return fail(&identity_mismatch());
    }
    let request_options = match query_request_options(
        sql,
        options.bindings_env.as_deref(),
        options.bindings_json.as_deref(),
        None,
    ) {
        Ok(options) => options,
        Err(error) => return fail(&error),
    };
    let overrides = match session_overrides(options, None, None) {
        Ok(overrides) => overrides,
        Err(error) => return fail(&error),
    };
    // Check the entire identity using only ordinary target/session settings.
    // A mismatch must not depend on a working auth lane, token file, JWT key,
    // TLS bundle, or reachable provider. The actual resolved request is checked
    // again below, so configuration cannot drift between preflight and submit.
    let prepared =
        match prepare_without_credentials(&profile, sql, &overrides, request_options, &source) {
            Ok(request) => request,
            Err(error) => return fail(&error),
        };
    let mut conn = match LiveConn::resolve(&profile, &overrides) {
        Ok(conn) => conn.with_progress(options.progress),
        Err(error) => return fail(&error),
    };
    conn.query_tag.clone_from(&source.query_tag);
    let mut request = build_request(
        &conn,
        sql,
        QueryRequestOptions {
            bindings: prepared.bindings.clone(),
            ..QueryRequestOptions::default()
        },
    );
    let statement_count = franken_snowflake_core::sql_lexer::lex(sql).statement_count();
    set_statement_count(&mut request, statement_count);
    if request != prepared
        || source.request_fingerprint != request_identity(&conn, &request).request_fingerprint
    {
        return fail(&identity_mismatch());
    }
    let mut plan = match submission_plan(&conn) {
        Ok(plan) => plan,
        Err(error) => return fail(&error),
    };
    plan.result_byte_cap = match crate::query_options::planned_result_byte_cap(
        conn.result_byte_cap,
        options.result_byte_cap,
    ) {
        Ok(cap) => Some(cap),
        Err(error) => return fail(&error),
    };
    let submitted =
        match submit_request_with_id(&conn, request, plan, source.sql_api_request_id.clone()) {
            Ok(submitted) => submitted,
            Err(error) => {
                return with_terminal_receipt_details(
                    fail(&error),
                    COMMAND,
                    &conn,
                    &request_id,
                    sql,
                    &error,
                    None,
                    Some(&source.receipt_id),
                );
            }
        };
    recovery_success(
        format,
        request_id,
        &conn,
        sql,
        submitted,
        &source,
        statement_count,
    )
}

fn ineligible() -> SnowflakeError {
    SnowflakeError::new(
        SnowflakeErrorCode::MetadataError,
        "recovery requires a verified raw query.run, query.submit, or query.recover receipt with an exact submitted identity, unconfirmed acceptance, a finite server timeout, and no statement handle; use query status/fetch for a known handle",
    )
}

fn identity_mismatch() -> SnowflakeError {
    SnowflakeError::new(
        SnowflakeErrorCode::MutationRefused,
        "recovery does not match the source receipt's exact SQL, typed bindings, profile, account, user, resolved session, or server timeout; restore the original inputs before retrying",
    )
}

fn is_digest(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn load_source(receipt_hash: &str, profile: &str) -> Result<RecoverySource, SnowflakeError> {
    let receipt_id = receipt_hash
        .trim()
        .strip_prefix("blake3:")
        .unwrap_or(receipt_hash.trim())
        .to_ascii_lowercase();
    if !is_digest(&receipt_id) {
        return Err(ineligible());
    }
    let store = local_store::open_store()
        .map_err(|error| SnowflakeError::new(SnowflakeErrorCode::CacheError, error.message()))?;
    let record = store
        .cache
        .query_receipt(&receipt_id)
        .map_err(|_| {
            SnowflakeError::new(
                SnowflakeErrorCode::CacheError,
                "the recovery source receipt could not be verified or read",
            )
        })?
        .ok_or_else(ineligible)?;
    decode_source(&record, &receipt_id, profile)
}

fn decode_source(
    record: &QueryReceiptRecord,
    receipt_id: &str,
    profile: &str,
) -> Result<RecoverySource, SnowflakeError> {
    record.receipt.verify("recovery_source").map_err(|_| {
        SnowflakeError::new(
            SnowflakeErrorCode::CacheError,
            "the recovery source receipt failed content verification",
        )
    })?;
    let body: serde_json::Value =
        serde_json::from_str(&record.receipt.canonical).map_err(|_| ineligible())?;
    let extra = &body["extra"];
    let request_id = body["sql_api_request_id"].as_str().ok_or_else(ineligible)?;
    let fingerprint = body["request_fingerprint"]
        .as_str()
        .ok_or_else(ineligible)?;
    let sql_hash = body["normalized_sql_hash"]
        .as_str()
        .ok_or_else(ineligible)?;
    let expected_state = match body["outcome_kind"].as_str() {
        Some("error") => "failed",
        Some("cancelled") => "cancelled",
        Some("timeout") => "timed_out",
        _ => return Err(ineligible()),
    };
    if record.receipt_id != receipt_id
        || record.receipt.address.digest_hex != receipt_id
        || record.profile_id != profile
        || body["profile_id"] != profile
        || body["command_id"] != record.command_id
        || !matches!(
            record.command_id.as_str(),
            "query.run" | "query.submit" | COMMAND
        )
        || record.receipt_state != expected_state
        || body["outcome_kind"] != record.outcome_kind
        || record.statement_handle.is_some()
        || record.snowflake_query_id.is_some()
        || body.get("statement_handle") != Some(&serde_json::Value::Null)
        || body.get("snowflake_query_id") != Some(&serde_json::Value::Null)
        || body["schema_version"] != "fsnow.query_receipt.v1"
        || body["identity_basis"] != "submitted_request.v1"
        || body["plan_id"] != fingerprint
        || record.plan_id != fingerprint
        || !is_digest(fingerprint)
        || !is_digest(sql_hash)
        || !is_query_id(request_id)
        || record.request_id.as_deref() != Some(request_id)
        || extra["sql_api_request_id"] != request_id
        || extra["submission_status"] != "unconfirmed"
        || extra.get("accepted_by_snowflake") != Some(&serde_json::Value::Null)
        || !extra["dataset"].is_null()
        || !extra["dataset_id"].is_null()
        || extra
            .get("mode")
            .is_some_and(|mode| !mode.is_null() && mode != "raw")
        || !extra["remote_cancel"].is_null()
        || !body["error"]["provider_failure"].is_null()
        || body.get("passive").is_some_and(|passive| passive != false)
    {
        return Err(ineligible());
    }
    let session = body
        .get("session")
        .filter(|value| value.is_object())
        .ok_or_else(ineligible)?;
    for field in ["warehouse", "database", "schema", "role"] {
        if !session
            .get(field)
            .is_some_and(|value| value.is_null() || value.is_string())
        {
            return Err(ineligible());
        }
    }
    if !session["statement_timeout_seconds"]
        .as_u64()
        .is_some_and(|seconds| seconds > 0 && u32::try_from(seconds).is_ok())
    {
        return Err(ineligible());
    }
    let query_tag = match session.get("query_tag") {
        Some(serde_json::Value::Null) => None,
        Some(serde_json::Value::String(tag)) => {
            Some(validate_query_tag(tag).map_err(|_| ineligible())?)
        }
        _ => return Err(ineligible()),
    };
    Ok(RecoverySource {
        receipt_id: receipt_id.to_owned(),
        sql_api_request_id: request_id.to_owned(),
        request_fingerprint: fingerprint.to_owned(),
        sql_hash: sql_hash.to_owned(),
        query_tag,
        session: session.clone(),
    })
}

/// Mirror the ordinary request's nonsecret settings, then compare against the
/// same canonical identity function used by every live submission. The later
/// production `build_request` must produce the identical request before I/O.
fn prepare_without_credentials(
    profile: &str,
    sql: &str,
    overrides: &SessionOverrides,
    options: QueryRequestOptions,
    source: &RecoverySource,
) -> Result<SubmitStatementRequest, SnowflakeError> {
    let prefix = crate::profile_env_prefix(profile);
    let setting = |key| env_value(&name(&prefix, key));
    let account = setting("ACCOUNT").ok_or_else(identity_mismatch)?;
    let user = setting("USER").ok_or_else(identity_mismatch)?;
    let warehouse = overrides
        .warehouse
        .clone()
        .or_else(|| setting("WAREHOUSE"))
        .ok_or_else(identity_mismatch)?;
    let mut request = SubmitStatementRequest::new(sql);
    request.warehouse = Some(WarehouseName::new(warehouse));
    request.database = overrides
        .database
        .clone()
        .or_else(|| setting("DATABASE"))
        .map(DatabaseName::new);
    request.schema = overrides
        .schema
        .clone()
        .or_else(|| setting("SCHEMA"))
        .map(SchemaName::new);
    request.role = overrides
        .role
        .clone()
        .or_else(|| setting("ROLE"))
        .map(RoleName::new);
    request.timeout = Some(resolve_statement_timeout(
        overrides.statement_timeout,
        setting("STATEMENT_TIMEOUT_SECONDS").as_deref(),
    ));
    request.bindings = options.bindings;
    request.parameters = Some(deterministic_session_parameters());
    set_statement_count(
        &mut request,
        franken_snowflake_core::sql_lexer::lex(sql).statement_count(),
    );
    if let Some(tag) = &source.query_tag {
        request
            .parameters
            .get_or_insert_with(BTreeMap::new)
            .insert("QUERY_TAG".to_owned(), tag.clone());
    }
    let session = serde_json::json!({
        "warehouse": request.warehouse,
        "database": request.database,
        "schema": request.schema,
        "role": request.role,
        "statement_timeout_seconds": request.timeout,
        "query_tag": source.query_tag,
    });
    if session != source.session
        || source.request_fingerprint
            != request_identity_for(profile, &account, &user, &request).request_fingerprint
    {
        return Err(identity_mismatch());
    }
    Ok(request)
}

fn recovery_success(
    format: OutputFormat,
    request_id: String,
    conn: &LiveConn,
    sql: &str,
    submitted: SubmittedQuery,
    source: &RecoverySource,
    statement_count: usize,
) -> crate::Outcome {
    let handle = submitted.submission.statement_handle().as_str();
    let running = submitted.submission.is_running();
    let status = if running { "running" } else { "completed" };
    let preview = crate::compact_sql(&redact(sql));
    let facts = ExecutionFacts {
        command_id: COMMAND,
        profile: &conn.profile,
        trace_id: &request_id,
        sql_preview_redacted: &preview,
        request_identity: Some(&submitted.identity),
        statement_handle: Some(handle),
        sql_api_request_id: Some(&submitted.sql_api_request_id),
        query_tag: submitted.query_tag.as_deref(),
        row_count: 0,
        partitions: &[],
        columns: &[],
        warehouse: Some(&conn.warehouse),
        database: conn.database.as_deref(),
        schema: conn.schema.as_deref(),
        role: conn.role.as_deref(),
        statement_timeout_seconds: conn.statement_timeout_seconds,
        polls: u64::from(submitted.stats.polls),
        event_kind: "statement_recovered",
        extra: serde_json::json!({
            "source_receipt_id": source.receipt_id,
            "mode": "raw",
            "statement_count": statement_count,
            "statement_handles": submitted.submission.child_handles(),
            "result_bytes": submitted.stats.result_bytes,
            "result_byte_cap": submitted.stats.result_byte_cap,
        }),
        result_completeness: None,
        terminal_failure: None,
    };
    let recorded = local_store::open_store()
        .map_err(|error| error.message())
        .and_then(|store| {
            local_store::record_statement_submission(&store, &facts, running, statement_count)
                .map_err(|error| error.to_string())
        });
    let metadata = match &submitted.submission {
        StatementSubmission::Running(_) => Json::Null,
        StatementSubmission::Completed(result) => Json::from_value(&result.result_set_meta_data),
    };
    let mut envelope = base_envelope(
        true,
        "success",
        COMMAND,
        CONTRACT,
        request_id,
        json_object(vec![
            ("source_receipt_id", json_string(&source.receipt_id)),
            ("request_id_reused", Json::Bool(true)),
            ("statement_handle", json_string(handle)),
            ("statement_status", json_string(status)),
            ("statement_count", Json::from_value(&statement_count)),
            (
                "statement_handles",
                Json::from_value(&submitted.submission.child_handles()),
            ),
            ("submission_status", json_string("accepted")),
            ("accepted_by_snowflake", Json::Bool(true)),
            ("execution_handed_off", Json::Bool(true)),
            ("rows_included", Json::Bool(false)),
            (
                "sql_api_request_id",
                json_string(&submitted.sql_api_request_id),
            ),
            (
                "statement_timeout_seconds",
                Json::Number(i64::from(conn.statement_timeout_seconds)),
            ),
            ("result_metadata", metadata),
        ]),
    );
    envelope.data_source = "live";
    envelope.profile_id = Some(conn.profile.clone());
    envelope.statement_handle = Some(handle.to_owned());
    envelope.query_id = Some(handle.to_owned());
    envelope.budget_consumed = submission_budget(&submitted.stats, statement_count);
    let handle = crate::shell_argument(handle);
    let profile = crate::shell_argument(&conn.profile);
    let source_receipt = recorded.as_ref().ok().map_or_else(String::new, |hash| {
        format!(" --source-receipt {}", crate::shell_argument(hash))
    });
    envelope.safe_next_commands = vec![
        format!(
            "franken-snowflake query status {handle} --profile {profile}{source_receipt} --json"
        ),
        format!(
            "franken-snowflake query fetch {handle} --profile {profile}{source_receipt} --json"
        ),
        format!("franken-snowflake query cancel {handle} --profile {profile} --json"),
    ];
    match recorded {
        Ok(hash) => {
            envelope
                .safe_next_commands
                .push(receipt_show_command(Some(&hash)));
            envelope.receipt_hash = Some(hash);
        }
        Err(message) => envelope
            .warnings
            .push(json_string(format!("receipt not recorded: {message}"))),
    }
    crate::Outcome {
        status: CoreExitCode::Success,
        body: Body::Envelope { envelope, format },
    }
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn recovery_hints_require_eligible_evidence_and_never_emit_sql_or_binding_values() {
        let _script = test_support::install("recovery-hint", None, None, Vec::new());
        let mut conn = LiveConn::resolve("recovery-hint", &SessionOverrides::default()).unwrap();
        conn.role = Some("READER".to_owned());
        let sql = "SELECT 'sfpat_hintLiteralMustNotAppear0123456789', ?";
        let request = build_request(
            &conn,
            sql,
            QueryRequestOptions {
                bindings: Some(BTreeMap::from([(
                    "1".to_owned(),
                    Binding::new("TEXT", "private-hint-binding"),
                )])),
                ..QueryRequestOptions::default()
            },
        );
        let original = RunFacts {
            sql_api_request_id: Some("01b2c3d4-0000-0000-0000-000000000001".to_owned()),
            request_identity: Some(request_identity(&conn, &request)),
            ..RunFacts::default()
        };
        let submission = terminal_run_json(&original);
        let receipt_hash = "ab".repeat(32);
        let hint = terminal_recovery_hint(
            "query.run",
            &conn,
            sql,
            &original,
            &submission,
            None,
            &receipt_hash,
        )
        .unwrap();
        assert!(hint.contains(&receipt_hash));
        assert!(hint.contains("--sql '<original-sql>'"));
        assert!(hint.contains("--bindings-env '<original-bindings-env>'"));
        assert!(hint.contains("--statement-timeout 60 --role READER --warehouse WH_TEST"));
        assert!(!hint.contains("sfpat_hintLiteral") && !hint.contains("private-hint-binding"));
        assert!(!hint.contains("SELECT") && !hint.contains("redacted"));
        for command in [
            "query.write",
            "query.cancel",
            "query.fetch",
            "export.run",
            "receipt.refetch",
        ] {
            assert!(
                terminal_recovery_hint(
                    command,
                    &conn,
                    sql,
                    &original,
                    &submission,
                    None,
                    &receipt_hash
                )
                .is_none()
            );
        }
        assert!(
            terminal_recovery_hint(
                "query.run",
                &conn,
                sql,
                &original,
                &submission,
                Some(&serde_json::json!({"dataset_id": "private-dataset"})),
                &receipt_hash
            )
            .is_none()
        );
        for case in ["handle", "identity", "request-id", "remote-cancel"] {
            let mut run = original.clone();
            match case {
                "handle" => run.statement_handle = Some("known-handle".to_owned()),
                "identity" => run.request_identity = None,
                "request-id" => run.sql_api_request_id = None,
                "remote-cancel" => {
                    run.remote_cancel = Some(RemoteCancelEvidence {
                        statement_handle: "recovered-handle".to_owned(),
                        acknowledged: false,
                        detail: "unconfirmed".to_owned(),
                    })
                }
                _ => unreachable!(),
            }
            assert!(
                terminal_recovery_hint(
                    "query.run",
                    &conn,
                    sql,
                    &run,
                    &submission,
                    None,
                    &receipt_hash
                )
                .is_none(),
                "hint for {case}"
            );
        }
        let mut terminal = submission.clone();
        terminal["submission_status"] = "terminal_response".into();
        assert!(
            terminal_recovery_hint(
                "query.run",
                &conn,
                sql,
                &original,
                &terminal,
                None,
                &receipt_hash
            )
            .is_none()
        );
        conn.statement_timeout_seconds = 0;
        assert!(
            terminal_recovery_hint(
                "query.run",
                &conn,
                sql,
                &original,
                &submission,
                None,
                &receipt_hash
            )
            .is_none()
        );
    }

    fn source_record() -> QueryReceiptRecord {
        let mut request = SubmitStatementRequest::new("SELECT ?");
        request.timeout = Some(60);
        request.warehouse = Some(WarehouseName::new("WH"));
        request.bindings = Some(BTreeMap::from([(
            "1".to_owned(),
            Binding::new("TEXT", "private-value"),
        )]));
        request.parameters = Some(deterministic_session_parameters());
        set_statement_count(&mut request, 1);
        let identity = request_identity_for("p", "account", "user", &request);
        let request_id = "01b2c3d4-0000-0000-0000-000000000001";
        let body = serde_json::json!({
            "schema_version": "fsnow.query_receipt.v1",
            "command_id": "query.run",
            "profile_id": "p",
            "trace_id": "source-trace",
            "plan_id": identity.request_fingerprint,
            "identity_basis": "submitted_request.v1",
            "request_fingerprint": identity.request_fingerprint,
            "normalized_sql_hash": identity.sql_hash,
            "sql_api_request_id": request_id,
            "statement_handle": null,
            "snowflake_query_id": null,
            "outcome_kind": "cancelled",
            "session": {
                "warehouse": "WH", "database": null, "schema": null, "role": null,
                "statement_timeout_seconds": 60, "query_tag": "original-tag",
            },
            "extra": {
                "sql_api_request_id": request_id,
                "submission_status": "unconfirmed",
                "accepted_by_snowflake": null,
            },
            "error": {"code": "FSNOW-4001", "message": "cancelled before acceptance was confirmed"},
        });
        let canonical = body.to_string();
        let address = CacheAddress::blake3(canonical.as_bytes());
        QueryReceiptRecord {
            receipt_id: address.digest_hex.clone(),
            plan_id: identity.request_fingerprint,
            profile_id: "p".to_owned(),
            command_id: "query.run".to_owned(),
            trace_id: "source-trace".to_owned(),
            outcome_kind: "cancelled".to_owned(),
            receipt_state: "cancelled".to_owned(),
            statement_handle: None,
            snowflake_query_id: None,
            request_id: Some(request_id.to_owned()),
            row_count: Some(0),
            receipt: VerifiedPayload { canonical, address },
            created_at_ms: 1,
        }
    }

    fn change_body(record: &mut QueryReceiptRecord, change: impl FnOnce(&mut serde_json::Value)) {
        let mut body: serde_json::Value = serde_json::from_str(&record.receipt.canonical).unwrap();
        change(&mut body);
        record.receipt.canonical = body.to_string();
        record.receipt.address = CacheAddress::blake3(record.receipt.canonical.as_bytes());
        record.receipt_id = record.receipt.address.digest_hex.clone();
    }

    #[test]
    fn recovery_admission_requires_verified_uncertain_raw_submission_evidence() {
        let original = source_record();
        let source = decode_source(&original, &original.receipt_id, "p").unwrap();
        assert_eq!(
            source.sql_api_request_id,
            original.request_id.as_deref().unwrap()
        );
        assert_eq!(source.query_tag.as_deref(), Some("original-tag"));
        for case in [
            "write",
            "passive",
            "cancel",
            "dataset",
            "malformed-mode",
            "malformed-passive",
            "not-started",
            "accepted",
            "terminal",
            "legacy",
            "missing-acceptance",
            "bad-id",
            "no-timeout",
            "no-tag-evidence",
            "known-handle",
            "completed",
        ] {
            let mut record = original.clone();
            change_body(&mut record, |body| match case {
                "write" => body["command_id"] = "query.write".into(),
                "passive" => body["command_id"] = "query.fetch".into(),
                "cancel" => body["command_id"] = "query.cancel".into(),
                "dataset" => body["extra"]["dataset"] = serde_json::json!({"dataset_id": "events"}),
                "malformed-mode" => body["extra"]["mode"] = true.into(),
                "malformed-passive" => body["passive"] = "false".into(),
                "not-started" => body["extra"]["accepted_by_snowflake"] = false.into(),
                "accepted" => body["extra"]["accepted_by_snowflake"] = true.into(),
                "terminal" => body["extra"]["submission_status"] = "terminal_response".into(),
                "legacy" => body["identity_basis"] = "unsubmitted_preview.v1".into(),
                "missing-acceptance" => {
                    body["extra"]
                        .as_object_mut()
                        .unwrap()
                        .remove("accepted_by_snowflake");
                }
                "bad-id" => body["sql_api_request_id"] = "not-a-uuid".into(),
                "no-timeout" => body["session"]["statement_timeout_seconds"] = 0.into(),
                "no-tag-evidence" => {
                    body["session"].as_object_mut().unwrap().remove("query_tag");
                }
                "known-handle" => {
                    body["statement_handle"] = "01b2c3d4-0000-0000-0000-000000000002".into()
                }
                "completed" => body["outcome_kind"] = "success".into(),
                _ => unreachable!(),
            });
            assert!(
                decode_source(&record, &record.receipt_id, "p").is_err(),
                "admitted {case}"
            );
        }
        assert!(decode_source(&original, &original.receipt_id, "other-profile").is_err());
    }

    #[test]
    fn recovery_refuses_corrupted_payloads_and_unbound_receipt_index_metadata() {
        let original = source_record();
        let mut corrupt = original.clone();
        corrupt.receipt.canonical.push(' ');
        assert!(decode_source(&corrupt, &corrupt.receipt_id, "p").is_err());
        let mut corrupt = original.clone();
        corrupt.receipt.canonical = corrupt
            .receipt
            .canonical
            .replace("original-tag", "modified-tag");
        assert!(decode_source(&corrupt, &corrupt.receipt_id, "p").is_err());
        for case in [
            "profile",
            "command",
            "request-id",
            "fingerprint",
            "state",
            "handle",
            "address",
        ] {
            let mut record = original.clone();
            match case {
                "profile" => record.profile_id = "other".to_owned(),
                "command" => record.command_id = "query.write".to_owned(),
                "request-id" => {
                    record.request_id = Some("01b2c3d4-0000-0000-0000-000000000099".to_owned())
                }
                "fingerprint" => record.plan_id = "different".to_owned(),
                "state" => record.receipt_state = "completed".to_owned(),
                "handle" => record.statement_handle = Some("known-handle".to_owned()),
                "address" => record.receipt_id = "0".repeat(64),
                _ => unreachable!(),
            }
            assert!(
                decode_source(&record, &record.receipt_id, "p").is_err(),
                "admitted changed {case}"
            );
        }
    }
}
