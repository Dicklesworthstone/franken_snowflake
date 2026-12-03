//! Explicitly submit a bounded read and return its accepted handle. The caller
//! can then inspect, fetch, or cancel it independently of this invocation.

use super::*;
use franken_snowflake_sqlapi::driver::{
    StatementSubmission, submit_read_statement_with_transport_cx,
};

const MAX_SUBMISSION_WAIT: Duration = Duration::from_secs(60);

struct SubmittedQuery {
    submission: StatementSubmission,
    stats: DriverStats,
    sql_api_request_id: String,
    identity: RequestIdentity,
    query_tag: Option<String>,
}

/// Submit a single raw read without polling it or downloading its result.
/// Successful acceptance fulfills this command even if execution is running;
/// the separate statement status and receipt state retain that distinction.
pub(crate) fn submit_query_outcome(
    format: OutputFormat,
    request_id: String,
    profile: String,
    sql: &str,
    options: &QueryRunOptions,
) -> crate::Outcome {
    let fail = |error: &SnowflakeError| {
        failure_outcome(
            format,
            "query.submit",
            "fsnow.query.submit.v1",
            request_id.clone(),
            profile.clone(),
            error,
        )
    };
    // Retain this admission check for embedded callers as well as CLI parsing.
    if options.limit.is_some()
        || options.raw_cells
        || options.allow_multiple_statements
        || options.catalog_profile_fingerprint.is_some()
    {
        return fail(&SnowflakeError::new(
            SnowflakeErrorCode::UsageError,
            "raw query submit accepts a single read without row options; use --dataset for a planned row limit, query run for batches, or query fetch for result options",
        ));
    }
    if !franken_snowflake_core::sql_lexer::is_side_effect_free_read(sql) {
        return fail(&SnowflakeError::new(
            SnowflakeErrorCode::MutationRefused,
            "query submit requires a single side-effect-free read statement",
        ));
    }
    let lexed = franken_snowflake_core::sql_lexer::lex(sql);
    if lexed.statement_count() != 1 || lexed.has_empty_statement() {
        return fail(&SnowflakeError::new(
            SnowflakeErrorCode::UsageError,
            "query submit accepts exactly one nonempty SQL statement",
        ));
    }
    let request_options = match query_request_options(
        options.bindings_env.as_deref(),
        options.bindings_json.as_deref(),
        options.query_tag.as_deref(),
    ) {
        Ok(options) => options,
        Err(error) => return fail(&error),
    };
    let overrides = match session_overrides(options, None, None) {
        Ok(overrides) => overrides,
        Err(error) => return fail(&error),
    };
    let conn = match LiveConn::resolve(&profile, &overrides) {
        Ok(conn) => conn
            .tagged("query.submit", &request_id)
            .with_statement_tag(request_options.query_tag.as_deref())
            .with_progress(options.progress),
        Err(error) => return fail(&error),
    };
    let mut poll_plan = match submission_plan(&conn) {
        Ok(plan) => plan,
        Err(error) => return fail(&error),
    };
    poll_plan.result_byte_cap = match crate::query_options::planned_result_byte_cap(
        conn.result_byte_cap,
        options.result_byte_cap,
    ) {
        Ok(cap) => Some(cap),
        Err(error) => return fail(&error),
    };
    let request = build_request(&conn, sql, request_options);
    let submitted = match submit_request(&conn, request, poll_plan) {
        Ok(submitted) => submitted,
        Err(error) => {
            return with_terminal_receipt(
                fail(&error),
                "query.submit",
                &conn,
                &request_id,
                sql,
                &error,
            );
        }
    };
    if let Err(error) = enforce_require_live(options.require_live, DataSource::Live) {
        return fail(&error);
    }
    submission_success(format, request_id, &conn, sql, submitted, None)
}

/// Submit an already validated catalog plan without dropping its source
/// authority, bound predicates, or finite server-side execution guardrails.
pub(crate) fn submit_dataset_query_outcome(
    format: OutputFormat,
    request_id: String,
    planned: crate::dataset_mode::PlannedDataset,
    options: &QueryRunOptions,
) -> crate::Outcome {
    let fail = |error: &SnowflakeError| {
        failure_outcome(
            format,
            "query.submit",
            "fsnow.query.submit.v1",
            request_id.clone(),
            planned.profile.clone(),
            error,
        )
    };
    let mut conn = match LiveConn::resolve(&planned.profile, &planned.settings.session) {
        Ok(conn) => conn.with_progress(options.progress),
        Err(error) => return fail(&error),
    };
    // The planner resolved fixed/generated/off policy against these settings.
    // An off policy must also clear any tag inherited from the live profile.
    conn.query_tag = (!planned.plan.guardrails.query_tag.is_empty())
        .then(|| planned.plan.guardrails.query_tag.clone());
    if let Err(error) = conn.require_catalog_target(
        &planned.dataset.manifest.provenance.profile_fingerprint,
    ) {
        return fail(&error);
    }
    let mut poll_plan = match submission_plan(&conn) {
        Ok(plan) => plan,
        Err(error) => return fail(&error),
    };
    poll_plan.result_byte_cap = Some(planned.plan.guardrails.result_byte_cap);
    let request = build_request(
        &conn,
        &planned.plan.sql,
        QueryRequestOptions::for_dataset(&planned.plan),
    );
    let submitted = match submit_request(&conn, request, poll_plan) {
        Ok(submitted) => submitted,
        Err(error) => {
            return with_terminal_receipt(
                fail(&error),
                "query.submit",
                &conn,
                &request_id,
                &planned.plan.sql,
                &error,
            );
        }
    };
    if let Err(error) = enforce_require_live(options.require_live, DataSource::Live) {
        return fail(&error);
    }
    submission_success(
        format,
        request_id,
        &conn,
        &planned.plan.sql,
        submitted,
        Some(&planned),
    )
}

fn submission_plan(conn: &LiveConn) -> Result<PollPlan, SnowflakeError> {
    // Do not call cost_quota(): its warehouse-rate lookup submits SQL, and a
    // detached statement cannot honor that client-side cap after handoff.
    if conn.max_microcredits.is_some() {
        return Err(SnowflakeError::new(
            SnowflakeErrorCode::SafetyLimitExceeded,
            "query submit cannot enforce a configured MAX_CREDITS ceiling after handoff; use query run with this profile",
        ));
    }
    if conn.statement_timeout_seconds == 0 {
        return Err(SnowflakeError::new(
            SnowflakeErrorCode::UsageError,
            "query submit requires a positive server-side statement timeout",
        ));
    }
    let acceptance_timeout = conn
        .execution_timeout()
        .unwrap_or(MAX_SUBMISSION_WAIT)
        .min(MAX_SUBMISSION_WAIT);
    Ok(PollPlan {
        max_polls: 0,
        ..PollPlan::default()
    }
    .with_result_byte_cap(Some(conn.result_byte_cap))
    .with_execution_timeout(Some(acceptance_timeout))
    .with_cost_quota(None))
}

fn submit_request(
    conn: &LiveConn,
    request: SubmitStatementRequest,
    poll_plan: PollPlan,
) -> Result<SubmittedQuery, SnowflakeError> {
    let identity = request_identity(conn, &request);
    let query_tag = prepared_query_tag(&request).map(str::to_owned);
    let sql_api_request_id = unique_request_id();
    let params = SubmitQueryParams {
        request_id: Some(sql_api_request_id.clone()),
        retry: true,
        asynchronous: true,
        nullable: None,
    };
    retain_prepared_identity(&identity, query_tag.as_deref());
    #[cfg(test)]
    if let Some(script) = &conn.script {
        let outcome = script.submit(request, params, poll_plan);
        LAST_RUN.with(|slot| {
            let mut facts = slot.borrow_mut();
            facts.request_identity = Some(identity.clone());
            facts.query_tag = query_tag.clone();
        });
        return outcome.map(|(submission, stats)| SubmittedQuery {
            submission,
            stats,
            sql_api_request_id,
            identity,
            query_tag,
        });
    }
    let progress = conn.progress;
    let observer_request_id = sql_api_request_id.clone();
    let observer_identity = identity.clone();
    let observer_query_tag = query_tag.clone();
    let (outcome, stats, facts) =
        with_runtime(conn, poll_plan.result_byte_cap, move |cx, client, auth| {
            Box::pin(async move {
                let transport_cx = franken_snowflake_core::capabilities::narrow_to_transport(cx);
                let mut observer = RunObserver::for_request(progress, observer_request_id)
                    .with_request_identity(observer_identity, observer_query_tag);
                let (outcome, stats) = submit_read_statement_with_transport_cx(
                    &transport_cx,
                    client,
                    auth,
                    request,
                    params,
                    poll_plan,
                    Some(&mut observer),
                )
                .await;
                Ok((outcome, stats, observer.facts))
            })
        })?;
    LAST_RUN.with(|slot| {
        *slot.borrow_mut() = RunFacts {
            result_bytes: stats.result_bytes,
            result_byte_cap: stats.result_byte_cap,
            ..facts
        };
    });
    outcome_into_result(outcome, "the submission", true).map(|submission| SubmittedQuery {
        submission,
        stats,
        sql_api_request_id,
        identity,
        query_tag,
    })
}

fn submission_success(
    format: OutputFormat,
    request_id: String,
    conn: &LiveConn,
    sql: &str,
    submitted: SubmittedQuery,
    planned: Option<&crate::dataset_mode::PlannedDataset>,
) -> crate::Outcome {
    let handle = submitted.submission.statement_handle().as_str();
    let running = submitted.submission.is_running();
    let status = if running { "running" } else { "completed" };
    let (receipt_hash, warnings) =
        record_submission(conn, &request_id, sql, &submitted, planned);
    let metadata = match &submitted.submission {
        StatementSubmission::Running(_) => Json::Null,
        StatementSubmission::Completed(result) => Json::from_value(&result.result_set_meta_data),
    };
    let mut envelope = base_envelope(
        true,
        "success",
        "query.submit",
        "fsnow.query.submit.v1",
        request_id,
        json_object(vec![
            ("statement_handle", json_string(handle)),
            ("statement_status", json_string(status)),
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
    if let Some(planned) = planned
        && let Json::Object(fields) = &mut envelope.data
    {
        fields.extend([
            ("mode".to_owned(), json_string("dataset")),
            (
                "dataset_id".to_owned(),
                json_string(&planned.dataset.manifest.id),
            ),
            ("plan_id".to_owned(), json_string(&planned.plan.plan_id)),
            (
                "result_row_cap".to_owned(),
                Json::from_value(&planned.plan.guardrails.result_row_cap),
            ),
        ]);
    }
    envelope.data_source = "live";
    envelope.profile_id = Some(conn.profile.clone());
    envelope.statement_handle = Some(handle.to_owned());
    envelope.query_id = Some(handle.to_owned());
    envelope.receipt_hash = receipt_hash.clone();
    envelope.warnings = warnings;
    envelope.budget_consumed = submission_budget(&submitted.stats);
    let quoted_handle = crate::shell_argument(handle);
    let profile = crate::shell_argument(&conn.profile);
    envelope.safe_next_commands = vec![
        format!("franken-snowflake query fetch {quoted_handle} --profile {profile} --json"),
        format!("franken-snowflake query status {quoted_handle} --profile {profile} --json"),
        format!("franken-snowflake query cancel {quoted_handle} --profile {profile} --json"),
    ];
    if let Some(hash) = receipt_hash {
        envelope
            .safe_next_commands
            .push(receipt_show_command(Some(&hash)));
    }
    crate::Outcome {
        status: CoreExitCode::Success,
        body: Body::Envelope { envelope, format },
    }
}

fn record_submission(
    conn: &LiveConn,
    trace_id: &str,
    sql: &str,
    submitted: &SubmittedQuery,
    planned: Option<&crate::dataset_mode::PlannedDataset>,
) -> (Option<String>, Vec<Json>) {
    let preview = crate::compact_sql(&redact(sql));
    let stats = &submitted.stats;
    let facts = ExecutionFacts {
        command_id: "query.submit",
        profile: &conn.profile,
        trace_id,
        sql_preview_redacted: &preview,
        request_identity: Some(&submitted.identity),
        statement_handle: Some(submitted.submission.statement_handle().as_str()),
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
        polls: u64::from(stats.polls),
        event_kind: "statement_submitted",
        extra: serde_json::json!({
            "submission_ms": stats.execution.map(duration_ms),
            "submission_timeout_ms": stats.execution_timeout.map(duration_ms),
            "result_bytes": stats.result_bytes,
            "result_byte_cap": stats.result_byte_cap,
            "mode": if planned.is_some() { "dataset" } else { "raw" },
            "dataset_id": planned.map(|value| &value.dataset.manifest.id),
            "plan_id": planned.map(|value| &value.plan.plan_id),
            "result_row_cap": planned.map(|value| value.plan.guardrails.result_row_cap),
        }),
        result_completeness: None,
        terminal_failure: None,
    };
    let recorded = local_store::open_store()
        .map_err(|error| error.message())
        .and_then(|store| {
            local_store::record_statement_submission(
                &store,
                &facts,
                submitted.submission.is_running(),
            )
            .map_err(|error| error.to_string())
        });
    match recorded {
        Ok(hash) => (Some(hash), Vec::new()),
        Err(message) => (
            None,
            vec![json_string(format!("receipt not recorded: {message}"))],
        ),
    }
}

fn duration_ms(duration: Duration) -> u64 {
    u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
}

fn submission_budget(stats: &DriverStats) -> Json {
    let mut budget = budget_consumed(stats.polls, stats, 0);
    if let Json::Object(fields) = &mut budget {
        for (key, _) in fields.iter_mut() {
            match key.as_str() {
                "execution_ms" => *key = "submission_ms".to_owned(),
                "execution_timeout_ms" => *key = "submission_timeout_ms".to_owned(),
                _ => {}
            }
        }
        fields.push(("statements_submitted".to_owned(), Json::Number(1)));
        fields.push(("partitions_fetched".to_owned(), Json::Number(0)));
    }
    budget
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::live::test_support::{completed, install};

    fn envelope(outcome: crate::Outcome) -> serde_json::Value {
        let Body::Envelope { envelope, .. } = outcome.body else {
            panic!("expected a submission envelope");
        };
        serde_json::from_str(&crate::render_json(&crate::envelope_json(&envelope)))
            .expect("valid envelope JSON")
    }

    #[test]
    fn scripted_submit_hands_off_once_and_preserves_known_request_facts() {
        let profile = "submit_handoff";
        let handle = "01b2c3d4-0000-0000-0000-00000000cc01";
        let script = install(profile, Some("ANALYTICS"), Some("PUBLIC"), Vec::new());
        script.set_submissions(vec![Ok(StatementSubmission::Running(
            StatementHandle::new(handle),
        ))]);
        let options = QueryRunOptions {
            role: Some("ANALYST".to_owned()),
            warehouse: Some("WH_OVERRIDE".to_owned()),
            statement_timeout: Some("120".to_owned()),
            query_tag: Some("fsnow.submit.test".to_owned()),
            bindings_json: Some(
                r#"{"1":{"type":"TEXT","value":"private submission binding"}}"#.to_owned(),
            ),
            ..QueryRunOptions::default()
        };
        let outcome = submit_query_outcome(
            OutputFormat::Json,
            "submit-handoff-test".to_owned(),
            profile.to_owned(),
            "SELECT ?",
            &options,
        );
        assert_eq!(outcome.status, CoreExitCode::Success);
        let env = envelope(outcome);
        assert_eq!(env["ok"], true, "{env}");
        assert_eq!(env["outcome_kind"], "success");
        assert_eq!(env["command_id"], "query.submit");
        assert_eq!(env["output_contract_id"], "fsnow.query.submit.v1");
        assert_eq!(env["data_source"], "live");
        assert_eq!(env["statement_handle"], handle);
        assert_eq!(env["data"]["statement_status"], "running");
        assert_eq!(env["data"]["accepted_by_snowflake"], true);
        assert_eq!(env["data"]["execution_handed_off"], true);
        assert_eq!(env["data"]["rows_included"], false);
        assert_eq!(env["data"]["statement_timeout_seconds"], 120);
        assert!(env["data"].get("rows").is_none());
        assert!(env["data"].get("row_count").is_none());
        assert_eq!(env["budget_consumed"]["polls"], 0);
        assert_eq!(env["budget_consumed"]["partitions_fetched"], 0);
        assert_eq!(env["budget_consumed"]["submission_ms"], 7);
        assert_eq!(env["budget_consumed"]["submission_timeout_ms"], 60_000);
        assert!(env["budget_consumed"].get("execution_ms").is_none());
        assert!(
            env["budget_consumed"]
                .get("estimated_microcredits")
                .is_none()
        );
        assert_eq!(
            env["safe_next_commands"][0],
            format!("franken-snowflake query fetch {handle} --profile {profile} --json")
        );
        let submitted = script.submitted();
        assert_eq!(submitted.len(), 1);
        let request = serde_json::to_value(&submitted[0]).expect("request JSON");
        assert_eq!(request["statement"], "SELECT ?");
        assert_eq!(request["role"], "ANALYST");
        assert_eq!(request["warehouse"], "WH_OVERRIDE");
        assert_eq!(request["database"], "ANALYTICS");
        assert_eq!(request["schema"], "PUBLIC");
        assert_eq!(request["timeout"], 120);
        assert_eq!(
            request["bindings"]["1"]["value"],
            "private submission binding"
        );
        assert_eq!(request["parameters"]["QUERY_TAG"], "fsnow.submit.test");
        assert_eq!(request["parameters"]["MULTI_STATEMENT_COUNT"], "1");
        let params = script.submission_params();
        assert_eq!(params.len(), 1);
        assert!(params[0].asynchronous);
        assert!(params[0].retry);
        assert_eq!(
            env["data"]["sql_api_request_id"].as_str(),
            params[0].request_id.as_deref()
        );
        assert_eq!(script.row_caps(), vec![None]);
        assert_eq!(script.remaining(), 0);

        let hash = env["receipt_hash"]
            .as_str()
            .expect("submission receipt hash");
        let store = local_store::open_store().expect("reopen submission store");
        let record = store
            .cache
            .query_receipt(hash)
            .unwrap()
            .expect("stored submission");
        assert_eq!(record.receipt_state, "running");
        assert_eq!(record.outcome_kind, "ok");
        assert_eq!(record.row_count, None);
        assert!(!record.is_successful_result_scan_candidate());
        let body: serde_json::Value = serde_json::from_str(&record.receipt.canonical).unwrap();
        assert_eq!(body["identity_basis"], "submitted_request.v1");
        assert_eq!(
            body["sql_api_request_id"],
            env["data"]["sql_api_request_id"]
        );
        assert_eq!(body["session"]["role"], "ANALYST");
        assert_eq!(body["session"]["warehouse"], "WH_OVERRIDE");
        assert_eq!(body["session"]["query_tag"], "fsnow.submit.test");
        assert!(body["row_count"].is_null());
        assert!(body.get("result_completeness").is_none());
        assert!(
            !record
                .receipt
                .canonical
                .contains("private submission binding")
        );
        let plan = store
            .cache
            .query_plan(&record.plan_id)
            .unwrap()
            .expect("stored plan");
        let shapes: serde_json::Value = serde_json::from_str(&plan.bindings_shape_json).unwrap();
        assert_eq!(
            shapes,
            serde_json::json!({"1":{"type":"TEXT","value_redacted":true}})
        );
        assert!(store.cache.partitions_for_receipt(hash).unwrap().is_empty());
    }

    #[test]
    fn immediate_submit_completion_returns_metadata_without_rows_or_fetch_claims() {
        let profile = "submit_complete";
        let script = install(profile, None, None, Vec::new());
        script.set_submissions(vec![Ok(StatementSubmission::Completed(
            completed(
                "immediate-handoff",
                &[("VALUE", "TEXT")],
                &[vec![Some("ROW_NOT_REQUESTED_BY_SUBMISSION")]],
            )
            .result_set,
        ))]);
        let outcome = submit_query_outcome(
            OutputFormat::Json,
            "immediate-handoff-test".to_owned(),
            profile.to_owned(),
            "SELECT VALUE FROM EVENTS",
            &QueryRunOptions::default(),
        );
        assert_eq!(outcome.status, CoreExitCode::Success);
        let env = envelope(outcome);
        assert_eq!(env["data"]["statement_status"], "completed");
        assert_eq!(env["data"]["result_metadata"]["numRows"], 1);
        assert_eq!(env["data"]["rows_included"], false);
        assert_eq!(env["budget_consumed"]["partitions_fetched"], 0);
        assert!(!env.to_string().contains("ROW_NOT_REQUESTED_BY_SUBMISSION"));
        let hash = env["receipt_hash"]
            .as_str()
            .expect("completed submission receipt");
        let store = local_store::open_store().expect("submission store");
        let record = store
            .cache
            .query_receipt(hash)
            .unwrap()
            .expect("completed submission");
        assert_eq!(record.receipt_state, "completed");
        assert_eq!(record.row_count, None);
        assert!(record.is_successful_result_scan_candidate());
        assert!(
            !record
                .receipt
                .canonical
                .contains("ROW_NOT_REQUESTED_BY_SUBMISSION")
        );
        assert_eq!(script.submitted().len(), 1);
        assert_eq!(script.remaining(), 0);
    }

    #[test]
    fn submit_admission_refuses_mutations_batches_and_result_options_before_any_request() {
        let script = install("submit_refused", None, None, Vec::new());
        for (sql, options) in [
            ("DELETE FROM EVENTS", QueryRunOptions::default()),
            ("SELECT SEQ.NEXTVAL", QueryRunOptions::default()),
            ("SELECT 1; SELECT 2", QueryRunOptions::default()),
            ("SELECT 1;;", QueryRunOptions::default()),
            (
                "SELECT 1",
                QueryRunOptions {
                    limit: Some("1".to_owned()),
                    ..Default::default()
                },
            ),
            (
                "SELECT 1",
                QueryRunOptions {
                    raw_cells: true,
                    ..Default::default()
                },
            ),
            (
                "SELECT 1",
                QueryRunOptions {
                    allow_multiple_statements: true,
                    ..Default::default()
                },
            ),
            (
                "SELECT 1",
                QueryRunOptions {
                    statement_timeout: Some("0".to_owned()),
                    ..Default::default()
                },
            ),
        ] {
            let env = envelope(submit_query_outcome(
                OutputFormat::Json,
                "submit-refused-test".to_owned(),
                "submit_refused".to_owned(),
                sql,
                &options,
            ));
            assert_eq!(env["ok"], false, "{env}");
            assert!(env["receipt_hash"].is_null(), "{env}");
        }
        assert!(script.submitted().is_empty());
    }

    #[test]
    fn submit_bounds_are_finite_and_a_credit_cap_does_not_probe_the_warehouse() {
        let script = install("submit_bounds", None, None, Vec::new());
        let mut conn = LiveConn::resolve("submit_bounds", &SessionOverrides::default())
            .expect("scripted connection");
        conn.max_microcredits = Some(1_000_000);
        let error = submission_plan(&conn).expect_err("cannot monitor detached credit usage");
        assert_eq!(error.code, SnowflakeErrorCode::SafetyLimitExceeded);
        assert!(conn.cost_quota.get().is_none());
        assert!(script.submitted().is_empty());
        conn.max_microcredits = None;
        conn.statement_timeout_seconds = 0;
        assert!(submission_plan(&conn).is_err());
        conn.statement_timeout_seconds = 1;
        assert_eq!(
            submission_plan(&conn).unwrap().execution_timeout,
            Some(Duration::from_secs(6))
        );
        conn.statement_timeout_seconds = 86_400;
        let plan = submission_plan(&conn).unwrap();
        assert_eq!(plan.execution_timeout, Some(Duration::from_secs(60)));
        assert_eq!(plan.max_polls, 0);
        assert_eq!(plan.row_cap, None);
        assert_eq!(plan.cost_quota, None);
    }

    #[test]
    fn unanswered_submit_keeps_request_identity_and_unknown_acceptance_in_its_receipt() {
        let script = install("submit_uncertain", Some("DB"), Some("PUBLIC"), Vec::new());
        script.set_submissions(vec![Err(SnowflakeError::new(
            SnowflakeErrorCode::NetworkError,
            "submission connection ended before acceptance was confirmed",
        ))]);
        let env = envelope(submit_query_outcome(
            OutputFormat::Json,
            "submit-uncertain-test".to_owned(),
            "submit_uncertain".to_owned(),
            "SELECT 'a  b'",
            &QueryRunOptions {
                query_tag: Some("uncertain-request-tag".to_owned()),
                ..QueryRunOptions::default()
            },
        ));
        assert_eq!(env["ok"], false, "{env}");
        assert_eq!(
            env["data"]["submission"]["submission_status"],
            "unconfirmed"
        );
        assert!(env["data"]["submission"]["accepted_by_snowflake"].is_null());
        assert!(env["statement_handle"].is_null());
        let expected_request_id = script.request_ids()[0].clone();
        assert_eq!(
            env["data"]["submission"]["sql_api_request_id"],
            expected_request_id
        );
        let hash = env["receipt_hash"]
            .as_str()
            .expect("terminal submission receipt");
        let store = local_store::open_store().expect("submission store");
        let record = store
            .cache
            .query_receipt(hash)
            .unwrap()
            .expect("terminal submission");
        assert_eq!(
            record.request_id.as_deref(),
            Some(expected_request_id.as_str())
        );
        assert_eq!(record.receipt_state, "failed");
        assert!(!record.is_successful_result_scan_candidate());
        let body: serde_json::Value = serde_json::from_str(&record.receipt.canonical).unwrap();
        assert_eq!(body["identity_basis"], "submitted_request.v1");
        assert_eq!(body["session"]["query_tag"], "uncertain-request-tag");
        assert_eq!(
            body["normalized_sql_hash"],
            local_store::blake3_hex("SELECT 'a  b'")
        );
        assert!(body["extra"]["accepted_by_snowflake"].is_null());
        assert_eq!(script.submitted().len(), 1);
    }

    #[test]
    fn submit_tls_preflight_keeps_prepared_identity_and_effective_tag_without_claiming_acceptance()
    {
        let profile = "submit_tls_preflight";
        let script = install(profile, Some("DB"), Some("PUBLIC"), Vec::new());
        let mut conn =
            LiveConn::resolve(profile, &SessionOverrides::default()).expect("scripted connection");
        // Exercise production runtime/TLS preflight. The disabled root policy
        // refuses before credential resolution or any provider request.
        conn.script = None;
        conn.tls_roots = TlsRootPolicy::TestOnlyInsecureDisabledByDefault;
        conn.query_tag = Some("profile-policy-tag".to_owned());
        let plan = submission_plan(&conn).expect("finite submission plan");
        let mut identities = Vec::new();
        for (index, (sql, value)) in [
            ("SELECT ?, 'a  b'", "private async binding alpha"),
            ("SELECT ?, 'a  b'", "private async binding beta"),
            ("SELECT ?, 'a b'", "private async binding alpha"),
        ]
        .into_iter()
        .enumerate()
        {
            let request = build_request(
                &conn,
                sql,
                QueryRequestOptions {
                    bindings: Some(BTreeMap::from([(
                        "1".to_owned(),
                        Binding::new("TEXT", value),
                    )])),
                    query_tag: Some("prepared-async-override".to_owned()),
                    ..QueryRequestOptions::default()
                },
            );
            let expected = request_identity(&conn, &request);
            // An earlier statement's accepted identity or cancel response must
            // not be attributed to this request that never entered the driver.
            LAST_RUN.with(|slot| {
                *slot.borrow_mut() = RunFacts {
                    sql_api_request_id: Some("unrelated-request-id".to_owned()),
                    statement_handle: Some("unrelated-statement-handle".to_owned()),
                    query_tag: Some("unrelated-request-tag".to_owned()),
                    remote_cancel: Some((true, "unrelated cancellation".to_owned())),
                    ..RunFacts::default()
                };
            });
            let error = submit_request(&conn, request, plan)
                .map(|_| ())
                .expect_err("TLS preflight must fail before submission");
            assert_eq!(error.code, SnowflakeErrorCode::ProfileInvalid);
            let trace = format!("submit-tls-preflight-{index}");
            let env = envelope(with_terminal_receipt(
                failure_outcome(
                    OutputFormat::Json,
                    "query.submit",
                    "fsnow.query.submit.v1",
                    trace.clone(),
                    profile.to_owned(),
                    &error,
                ),
                "query.submit",
                &conn,
                &trace,
                sql,
                &error,
            ));
            let submission = &env["data"]["submission"];
            assert_eq!(submission["submission_status"], "not_started");
            assert_eq!(submission["accepted_by_snowflake"], false);
            assert!(submission["sql_api_request_id"].is_null());
            assert!(submission.get("remote_cancel").is_none());
            assert!(env["statement_handle"].is_null());
            assert!(!env["warnings"].to_string().contains("may still be running"));
            let hash = env["receipt_hash"]
                .as_str()
                .expect("preflight failure receipt");
            let store = local_store::open_store().expect("submission store");
            let record = store
                .cache
                .query_receipt(hash)
                .unwrap()
                .expect("stored receipt");
            let receipt: serde_json::Value =
                serde_json::from_str(&record.receipt.canonical).unwrap();
            assert_eq!(receipt["identity_basis"], "prepared_request.v1");
            assert_eq!(receipt["request_fingerprint"], expected.request_fingerprint);
            assert_eq!(receipt["normalized_sql_hash"], expected.sql_hash);
            assert_eq!(receipt["session"]["query_tag"], "prepared-async-override");
            assert!(record.statement_handle.is_none());
            assert!(record.request_id.is_none());
            let stored_plan = store
                .cache
                .query_plan(&record.plan_id)
                .unwrap()
                .expect("stored plan");
            assert_eq!(
                stored_plan.bindings_shape_json,
                expected.bindings_shape_json
            );
            assert!(!record.receipt.canonical.contains("private async binding"));
            assert!(!record.receipt.canonical.contains("unrelated-"));
            assert!(!format!("{stored_plan:?}").contains("private async binding"));
            identities.push(record.plan_id);
        }
        assert_ne!(
            identities[0], identities[1],
            "binding values change identity"
        );
        assert_ne!(
            identities[0], identities[2],
            "literal whitespace changes identity"
        );
        assert!(script.submitted().is_empty());
    }
}
