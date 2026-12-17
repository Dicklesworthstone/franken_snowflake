//! Explicitly submit a bounded read and return its accepted handle. The caller
//! can then inspect, fetch, or cancel it independently of this invocation.

use super::*;
use franken_snowflake_sqlapi::driver::{
    StatementSubmission, submit_read_statement_with_transport_cx,
};

const MAX_SUBMISSION_WAIT: Duration = Duration::from_secs(60);

pub(super) struct SubmittedQuery {
    pub(super) submission: StatementSubmission,
    pub(super) stats: DriverStats,
    pub(super) sql_api_request_id: String,
    pub(super) identity: RequestIdentity,
    pub(super) query_tag: Option<String>,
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
    if options.limit.is_some() || options.raw_cells || options.catalog_profile_fingerprint.is_some()
    {
        return fail(&SnowflakeError::new(
            SnowflakeErrorCode::UsageError,
            "raw query submit accepts reads without row options; use --dataset for a planned row limit or query fetch for result options",
        ));
    }
    if let Some((code, message)) = crate::query_submit::raw_refusal(sql, options) {
        return fail(&SnowflakeError::new(code, message));
    }
    let request_options = match query_request_options(
        sql,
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
    submit_prepared_outcome(
        format,
        request_id,
        &conn,
        sql,
        request_options,
        options,
        None,
    )
}

/// Hand off a previously compiled semantic query without replanning or
/// changing its typed predicates, SQL LIMIT, session, or server timeout.
pub(crate) fn submit_dataset_query_outcome(
    format: OutputFormat,
    request_id: String,
    planned: crate::dataset_mode::PlannedDataset,
    options: &QueryRunOptions,
) -> crate::Outcome {
    let summary = crate::dataset_mode::submission_summary(&planned);
    let fail = |error: &SnowflakeError| {
        with_dataset_summary(
            failure_outcome(
                format,
                "query.submit",
                "fsnow.query.submit.v1",
                request_id.clone(),
                planned.profile.clone(),
                error,
            ),
            Some(&summary),
        )
    };
    if let Err(error) = crate::query_options::validate_dataset_options(options) {
        return fail(&error);
    }
    if options.raw_cells {
        return fail(&SnowflakeError::new(
            SnowflakeErrorCode::UsageError,
            "query submit returns an accepted handle without rows; use query fetch for --raw-cells",
        ));
    }
    let mut conn = match LiveConn::resolve(&planned.profile, &planned.settings.session) {
        Ok(conn) => conn.with_progress(options.progress),
        Err(error) => return fail(&error),
    };
    // Preserve the exact planner policy, including an explicit QUERY_TAG off.
    conn.query_tag = (!planned.plan.guardrails.query_tag.is_empty())
        .then(|| planned.plan.guardrails.query_tag.clone());
    if let Err(error) =
        conn.require_catalog_target(&planned.dataset.manifest.provenance.profile_fingerprint)
    {
        return fail(&error);
    }
    let request_options = QueryRequestOptions::for_dataset(&planned.plan);
    submit_prepared_outcome(
        format,
        request_id,
        &conn,
        &planned.plan.sql,
        request_options,
        options,
        Some(&summary),
    )
}

fn submit_prepared_outcome(
    format: OutputFormat,
    request_id: String,
    conn: &LiveConn,
    sql: &str,
    request_options: QueryRequestOptions,
    options: &QueryRunOptions,
    dataset: Option<&serde_json::Value>,
) -> crate::Outcome {
    let fail = |error: &SnowflakeError| {
        with_dataset_summary(
            failure_outcome(
                format,
                "query.submit",
                "fsnow.query.submit.v1",
                request_id.clone(),
                conn.profile.clone(),
                error,
            ),
            dataset,
        )
    };
    let mut poll_plan = match submission_plan(conn) {
        Ok(plan) => plan,
        Err(error) => return fail(&error),
    };
    poll_plan.result_byte_cap = match crate::query_options::planned_result_byte_cap(
        conn.result_byte_cap,
        request_options.result_byte_cap.or(options.result_byte_cap),
    ) {
        Ok(cap) => Some(cap),
        Err(error) => return fail(&error),
    };
    let mut request = build_request(conn, sql, request_options);
    if options.allow_multiple_statements {
        let count = franken_snowflake_core::sql_lexer::lex(sql).statement_count();
        set_statement_count(&mut request, count);
    }
    let submitted = match submit_request(conn, request, poll_plan) {
        Ok(submitted) => submitted,
        Err(error) => {
            return with_terminal_receipt_context(
                fail(&error),
                "query.submit",
                conn,
                &request_id,
                sql,
                &error,
                dataset,
            );
        }
    };
    if let Err(error) = enforce_require_live(options.require_live, DataSource::Live) {
        return fail(&error);
    }
    submission_success(format, request_id, conn, sql, submitted, dataset)
}

fn with_dataset_summary(
    mut outcome: crate::Outcome,
    dataset: Option<&serde_json::Value>,
) -> crate::Outcome {
    if let (Some(summary), Body::Envelope { envelope, .. }) = (dataset, &mut outcome.body)
        && let (Some(summary), Json::Object(fields)) = (summary.as_object(), &mut envelope.data)
    {
        fields.extend(
            summary
                .iter()
                .map(|(key, value)| (key.clone(), Json::from_value(value))),
        );
    }
    outcome
}

pub(super) fn submission_plan(conn: &LiveConn) -> Result<PollPlan, SnowflakeError> {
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
    submit_request_with_id(conn, request, poll_plan, unique_request_id())
}

/// Only receipt-verified read recovery supplies an existing request ID. Normal
/// submissions keep allocating their own ID through `submit_request` above.
pub(super) fn submit_request_with_id(
    conn: &LiveConn,
    request: SubmitStatementRequest,
    poll_plan: PollPlan,
    sql_api_request_id: String,
) -> Result<SubmittedQuery, SnowflakeError> {
    let identity = request_identity(conn, &request);
    let query_tag = prepared_query_tag(&request).map(str::to_owned);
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
        *slot.borrow_mut() = RunFacts { stats, ..facts };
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
    dataset: Option<&serde_json::Value>,
) -> crate::Outcome {
    let handle = submitted.submission.statement_handle().as_str();
    let running = submitted.submission.is_running();
    let status = if running { "running" } else { "completed" };
    let statement_count = franken_snowflake_core::sql_lexer::lex(sql).statement_count();
    let children = submitted.submission.child_handles();
    let (receipt_hash, warnings) =
        record_submission(conn, &request_id, sql, &submitted, dataset, statement_count);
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
            ("statement_count", Json::from_value(&statement_count)),
            ("statement_handles", Json::from_value(&children)),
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
    envelope.receipt_hash = receipt_hash.clone();
    envelope.warnings = warnings;
    envelope.budget_consumed = submission_budget(&submitted.stats, statement_count);
    let quoted_handle = crate::shell_argument(handle);
    let profile = crate::shell_argument(&conn.profile);
    let source_receipt = receipt_hash.as_deref().map_or_else(String::new, |hash| {
        format!(" --source-receipt {}", crate::shell_argument(hash))
    });
    envelope.safe_next_commands = vec![
        format!(
            "franken-snowflake query fetch {quoted_handle} --profile {profile}{source_receipt} --json"
        ),
        format!(
            "franken-snowflake query status {quoted_handle} --profile {profile}{source_receipt} --json"
        ),
        format!("franken-snowflake query cancel {quoted_handle} --profile {profile} --json"),
    ];
    if let Some(hash) = receipt_hash {
        envelope
            .safe_next_commands
            .push(receipt_show_command(Some(&hash)));
    }
    with_dataset_summary(
        crate::Outcome {
            status: CoreExitCode::Success,
            body: Body::Envelope { envelope, format },
        },
        dataset,
    )
}

fn record_submission(
    conn: &LiveConn,
    trace_id: &str,
    sql: &str,
    submitted: &SubmittedQuery,
    dataset: Option<&serde_json::Value>,
    statement_count: usize,
) -> (Option<String>, Vec<Json>) {
    let preview = crate::compact_sql(&redact(sql));
    let stats = &submitted.stats;
    let mut extra = serde_json::json!({
        "statement_count": statement_count,
        "statement_handles": submitted.submission.child_handles(),
        "submission_ms": stats.execution.map(duration_ms),
        "submission_timeout_ms": stats.execution_timeout.map(duration_ms),
        "result_bytes": stats.result_bytes,
        "result_byte_cap": stats.result_byte_cap,
        // Preserve flat fields for existing receipt consumers.
        "mode": if dataset.is_some() { "dataset" } else { "raw" },
        "dataset_id": dataset.map(|value| &value["dataset_id"]),
        "plan_id": dataset.map(|value| &value["plan_id"]),
        "result_row_cap": dataset.map(|value| &value["result_row_cap"]),
    });
    if let Some(dataset) = dataset {
        extra["dataset"] = dataset.clone();
    }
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
        extra,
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
                statement_count,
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

pub(super) fn submission_budget(stats: &DriverStats, statement_count: usize) -> Json {
    let mut budget = budget_consumed(stats.polls, stats, 0);
    if let Json::Object(fields) = &mut budget {
        for (key, _) in fields.iter_mut() {
            match key.as_str() {
                "execution_ms" => *key = "submission_ms".to_owned(),
                "execution_timeout_ms" => *key = "submission_timeout_ms".to_owned(),
                _ => {}
            }
        }
        fields.push((
            "statements_submitted".to_owned(),
            Json::from_value(&statement_count),
        ));
        fields.push(("partitions_fetched".to_owned(), Json::Number(0)));
    }
    budget
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::live::test_support::{completed, install};

    use crate::dataset_mode::{DatasetQuerySpec, plan_dataset_submission, submission_summary};

    /// Persist actual discovery output to exercise lookup, inference, and planning.
    fn seed_submission_dataset(profile: &str, options: &QueryRunOptions) -> DatasetQuerySpec {
        let overrides =
            session_overrides(options, Some("ANALYTICS"), Some("PUBLIC")).expect("fixture session");
        let conn = LiveConn::resolve(profile, &overrides).expect("scripted profile");
        let input = CatalogDiscoveryInput {
            profile_id: profile.to_owned(),
            profile_fingerprint: conn.catalog_profile_fingerprint(),
            database: Some("ANALYTICS".to_owned()),
            schema: Some("PUBLIC".to_owned()),
            object: None,
            snapshot_id: format!("submission-dataset-{profile}"),
            discovered_at: "2026-11-28T00:00:00Z".to_owned(),
            data_source: DataSourceClass::Live,
            command_id: "catalog.scan".to_owned(),
            trace_id: format!("submission-catalog-{profile}"),
            redactions_applied: Vec::new(),
        };
        let columns = [
            ("ENTITY_ID", "TEXT", "1"),
            ("EVENT_DATE", "DATE", "2"),
            ("VALUE", "NUMBER", "3"),
        ];
        let column_rows: Vec<_> = columns
            .iter()
            .map(|(name, data_type, ordinal)| {
                vec![
                    Some("ANALYTICS"),
                    Some("PUBLIC"),
                    Some("EVENTS"),
                    Some(*name),
                    Some(*ordinal),
                    Some(*data_type),
                    Some("NO"),
                ]
            })
            .collect();
        let tables = CatalogDiscoveryTables {
            databases: None,
            schemas: None,
            tables: completed(
                "submission-catalog-table",
                &[
                    ("TABLE_CATALOG", "TEXT"),
                    ("TABLE_SCHEMA", "TEXT"),
                    ("TABLE_NAME", "TEXT"),
                    ("TABLE_TYPE", "TEXT"),
                ],
                &[vec![
                    Some("ANALYTICS"),
                    Some("PUBLIC"),
                    Some("EVENTS"),
                    Some("BASE TABLE"),
                ]],
            ),
            columns: completed(
                "submission-catalog-columns",
                &[
                    ("TABLE_CATALOG", "TEXT"),
                    ("TABLE_SCHEMA", "TEXT"),
                    ("TABLE_NAME", "TEXT"),
                    ("COLUMN_NAME", "TEXT"),
                    ("ORDINAL_POSITION", "FIXED"),
                    ("DATA_TYPE", "TEXT"),
                    ("IS_NULLABLE", "TEXT"),
                ],
                &column_rows,
            ),
        };
        let snapshot = build_snapshot_from_information_schema(&input, &tables);
        let dataset_id = snapshot.datasets[0].id.clone();
        let store = local_store::open_store().expect("fixture store");
        persist_snapshot(&*store.cache, &input, &snapshot, 1).expect("persist dataset fixture");
        DatasetQuerySpec {
            dataset_id,
            entity: Some("PRIVATE_SUBMISSION_ENTITY".to_owned()),
            from: Some("2024-01-01".to_owned()),
            to: Some("2024-12-31".to_owned()),
            select: vec!["EVENT_DATE".to_owned(), "VALUE".to_owned()],
            limit: Some("7".to_owned()),
            ..DatasetQuerySpec::default()
        }
    }

    fn planned_submission(
        trace: &str,
        spec: &DatasetQuerySpec,
        options: &QueryRunOptions,
    ) -> crate::dataset_mode::PlannedDataset {
        plan_dataset_submission(OutputFormat::Json, trace, spec, options)
            .unwrap_or_else(|error| panic!("dataset plan failed: {}", envelope(error)))
    }

    #[test]
    fn dataset_submit_preserves_planned_bindings_session_and_policy_identity() {
        let profile = "submit_dataset_handoff";
        let script = install(profile, None, None, Vec::new());
        script.set_submissions(vec![Ok(StatementSubmission::Running(
            StatementHandle::new("dataset-handoff"),
        ))]);
        let options = QueryRunOptions {
            warehouse: Some("BOUNDED_WH".to_owned()),
            role: Some("ANALYST".to_owned()),
            statement_timeout: Some("5".to_owned()),
            result_byte_cap: Some(4096),
            limit: Some("7".to_owned()),
            require_live: true,
            ..QueryRunOptions::default()
        };
        let spec = seed_submission_dataset(profile, &options);
        let planned = planned_submission("dataset-handoff-trace", &spec, &options);
        let regular_plan = crate::dataset_mode::plan_dataset(
            OutputFormat::Json,
            "query.plan",
            "fsnow.query.plan.v1",
            "dataset-offline-plan",
            &spec,
            &options,
        )
        .unwrap_or_else(|error| panic!("offline plan failed: {}", envelope(error)));
        assert_eq!(planned.plan.plan_id, regular_plan.plan.plan_id);
        assert_ne!(
            planned.plan.guardrails.query_tag,
            regular_plan.plan.guardrails.query_tag
        );
        let compatible_plan = crate::dataset_mode::plan_dataset(
            OutputFormat::Json,
            "query.submit",
            "fsnow.query.submit.v1",
            "dataset-handoff-trace",
            &spec,
            &options,
        )
        .unwrap_or_else(|error| panic!("general submit plan failed: {}", envelope(error)));
        assert_eq!(compatible_plan.plan.plan_id, planned.plan.plan_id);
        assert_eq!(
            compatible_plan.plan.guardrails.query_tag,
            planned.plan.guardrails.query_tag
        );
        let expected_sql = planned.plan.sql.clone();
        let expected_plan_id = planned.plan.plan_id.clone();
        let expected_summary = submission_summary(&planned);
        let env = envelope(submit_dataset_query_outcome(
            OutputFormat::Json,
            "dataset-handoff-trace".to_owned(),
            planned,
            &options,
        ));
        assert_eq!(env["ok"], true, "{env}");
        assert_eq!(env["profile_id"], profile);
        assert_eq!(env["data"]["mode"], "dataset");
        assert_eq!(env["data"]["dataset_id"], spec.dataset_id);
        assert_eq!(env["data"]["plan_id"], expected_plan_id);
        assert_eq!(env["data"]["result_row_cap"], 7);
        assert_eq!(env["data"]["guardrails"]["result_row_cap"], 7);
        assert_eq!(env["data"]["guardrails"]["result_byte_cap"], 4096);
        assert_eq!(env["data"]["statement_timeout_seconds"], 5);
        assert_eq!(env["data"]["accepted_by_snowflake"], true);
        assert_eq!(env["data"]["execution_handed_off"], true);
        assert_eq!(env["data"]["rows_included"], false);
        assert_eq!(env["budget_consumed"]["submission_timeout_ms"], 10_000);
        assert!(env["data"].get("rows").is_none());
        assert!(env["data"].get("bindings").is_none());
        assert!(!env.to_string().contains("PRIVATE_SUBMISSION_ENTITY"));
        let requests = script.submitted();
        assert_eq!(requests.len(), 1);
        let request = serde_json::to_value(&requests[0]).expect("request JSON");
        assert_eq!(request["statement"], expected_sql);
        assert!(expected_sql.ends_with(" LIMIT ?"), "{expected_sql}");
        assert!(!expected_sql.contains("PRIVATE_SUBMISSION_ENTITY"));
        assert_eq!(request["warehouse"], "BOUNDED_WH");
        assert_eq!(request["role"], "ANALYST");
        assert_eq!(request["database"], "ANALYTICS");
        assert_eq!(request["schema"], "PUBLIC");
        assert_eq!(request["timeout"], 5);
        assert_eq!(
            request["parameters"]["QUERY_TAG"],
            "fsnow:query.submit:dataset-handoff-trace"
        );
        assert_eq!(request["bindings"].as_object().unwrap().len(), 4);
        assert_eq!(
            request["bindings"]["4"],
            serde_json::json!({"type": "FIXED", "value": "7"})
        );
        assert!(
            request["bindings"]
                .as_object()
                .unwrap()
                .values()
                .any(|binding| {
                    binding["type"] == "TEXT" && binding["value"] == "PRIVATE_SUBMISSION_ENTITY"
                })
        );
        assert_eq!(script.row_caps(), vec![None]);
        assert_eq!(script.remaining(), 0);
        assert!(script.submission_params()[0].asynchronous);

        let store = local_store::open_store().expect("submission store");
        let hash = env["receipt_hash"].as_str().expect("submission receipt");
        let receipt = store.cache.query_receipt(hash).unwrap().unwrap();
        let body: serde_json::Value = serde_json::from_str(&receipt.receipt.canonical).unwrap();
        assert_eq!(body["extra"]["dataset"], expected_summary);
        assert_eq!(body["extra"]["mode"], "dataset");
        assert_eq!(body["extra"]["dataset_id"], spec.dataset_id);
        assert_eq!(body["extra"]["plan_id"], expected_plan_id);
        assert_eq!(body["extra"]["result_row_cap"], 7);
        assert_eq!(body["identity_basis"], "submitted_request.v1");
        assert_eq!(receipt.receipt_state, "running");
        assert_eq!(receipt.row_count, None);
        assert!(
            !receipt
                .receipt
                .canonical
                .contains("PRIVATE_SUBMISSION_ENTITY")
        );
        assert!(store.cache.partitions_for_receipt(hash).unwrap().is_empty());
    }

    #[test]
    fn dataset_submit_refuses_profile_target_and_policy_mismatches_before_network() {
        let profile = "submit_dataset_refusal";
        let script = install(profile, None, None, Vec::new());
        let options = QueryRunOptions::default();
        let spec = seed_submission_dataset(profile, &options);
        let mut wrong_profile = spec.clone();
        wrong_profile.profile = Some("unrelated_default_profile".to_owned());
        let error = plan_dataset_submission(
            OutputFormat::Json,
            "dataset-profile-mismatch",
            &wrong_profile,
            &options,
        )
        .err()
        .expect("explicit profile mismatch");
        assert_eq!(envelope(error)["error"]["code"], "FSNOW-1002");
        let mut over_limit = spec.clone();
        over_limit.limit = Some("50001".to_owned());
        assert!(
            plan_dataset_submission(
                OutputFormat::Json,
                "dataset-limit-refusal",
                &over_limit,
                &options,
            )
            .is_err()
        );
        assert!(
            plan_dataset_submission(
                OutputFormat::Json,
                "dataset-timeout-refusal",
                &spec,
                &QueryRunOptions {
                    statement_timeout: Some("0".to_owned()),
                    ..QueryRunOptions::default()
                },
            )
            .is_err()
        );

        let planned = planned_submission("dataset-target-mismatch", &spec, &options);
        crate::live::test_support::set_catalog_target("different-account", "SVC_TEST", None);
        let env = envelope(submit_dataset_query_outcome(
            OutputFormat::Json,
            "dataset-target-mismatch".to_owned(),
            planned,
            &options,
        ));
        assert_eq!(env["ok"], false, "{env}");
        assert_eq!(env["error"]["code"], "FSNOW-7002");
        assert_eq!(env["data"]["dataset_id"], spec.dataset_id);
        assert!(env["receipt_hash"].is_null());
        assert!(script.submitted().is_empty());
    }

    #[test]
    fn unanswered_dataset_submit_keeps_safe_context_and_prepared_identity() {
        let profile = "submit_dataset_uncertain";
        let script = install(profile, None, None, Vec::new());
        script.set_submissions(vec![Err(SnowflakeError::new(
            SnowflakeErrorCode::NetworkError,
            "acceptance response was lost",
        ))]);
        let options = QueryRunOptions::default();
        let spec = seed_submission_dataset(profile, &options);
        let planned = planned_submission("dataset-uncertain", &spec, &options);
        let summary = submission_summary(&planned);
        let env = envelope(submit_dataset_query_outcome(
            OutputFormat::Json,
            "dataset-uncertain".to_owned(),
            planned,
            &options,
        ));
        assert_eq!(env["ok"], false, "{env}");
        assert_eq!(env["data"]["dataset_id"], spec.dataset_id);
        assert!(env["data"]["submission"]["accepted_by_snowflake"].is_null());
        let hash = env["receipt_hash"].as_str().expect("terminal receipt");
        let store = local_store::open_store().expect("submission store");
        let receipt = store.cache.query_receipt(hash).unwrap().unwrap();
        let body: serde_json::Value = serde_json::from_str(&receipt.receipt.canonical).unwrap();
        assert_eq!(body["identity_basis"], "submitted_request.v1");
        assert_eq!(body["extra"]["dataset"], summary);
        assert!(body["extra"]["accepted_by_snowflake"].is_null());
        assert_eq!(body["sql_api_request_id"], script.request_ids()[0]);
        assert!(
            !receipt
                .receipt
                .canonical
                .contains("PRIVATE_SUBMISSION_ENTITY")
        );
        assert!(!env.to_string().contains("PRIVATE_SUBMISSION_ENTITY"));
        assert_eq!(script.submitted().len(), 1);
    }

    #[test]
    fn detached_dataset_guardrails_refuse_credit_monitoring_and_unbounded_timeout() {
        let profile = "submit_dataset_bounds";
        let script = install(profile, None, None, Vec::new());
        let options = QueryRunOptions::default();
        let spec = seed_submission_dataset(profile, &options);
        let planned = planned_submission("dataset-bounds", &spec, &options);
        let summary = submission_summary(&planned);
        let mut conn = LiveConn::resolve(profile, &planned.settings.session)
            .expect("scripted dataset connection");
        for credit_cap in [Some(1_000_000), None] {
            conn.max_microcredits = credit_cap;
            conn.statement_timeout_seconds = if credit_cap.is_some() { 5 } else { 0 };
            let env = envelope(submit_prepared_outcome(
                OutputFormat::Json,
                "dataset-bounds".to_owned(),
                &conn,
                &planned.plan.sql,
                QueryRequestOptions::for_dataset(&planned.plan),
                &options,
                Some(&summary),
            ));
            assert_eq!(env["ok"], false, "{env}");
            assert_eq!(env["data"]["dataset_id"], spec.dataset_id);
            assert!(env["receipt_hash"].is_null());
            assert!(conn.cost_quota.get().is_none());
        }
        assert!(script.submitted().is_empty());
    }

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
            format!(
                "franken-snowflake query fetch {handle} --profile {profile} --source-receipt {} --json",
                env["receipt_hash"].as_str().unwrap()
            )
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
    fn detached_batch_submits_exact_count_and_records_parent_handoff() {
        let profile = "submit_read_batch";
        let handle = "01b2c3d4-0000-0000-0000-00000000cc42";
        let script = install(profile, None, None, Vec::new());
        script.set_submissions(vec![Ok(StatementSubmission::Running(
            StatementHandle::new(handle),
        ))]);
        let options = QueryRunOptions {
            allow_multiple_statements: true,
            ..Default::default()
        };
        let env = envelope(submit_query_outcome(
            OutputFormat::Json,
            "batch-accept".to_owned(),
            profile.to_owned(),
            "SELECT ';' AS MARK; SHOW TABLES",
            &options,
        ));
        assert_eq!(env["ok"], true, "{env}");
        assert_eq!(script.submitted().len(), 1);
        let wire = serde_json::to_value(&script.submitted()[0]).unwrap();
        assert_eq!(wire["parameters"]["MULTI_STATEMENT_COUNT"], "2");
        assert!(wire.get("bindings").is_none());
        assert!(script.submission_params()[0].asynchronous);
        assert_eq!(env["data"]["statement_handle"], handle);
        assert_eq!(env["data"]["statement_count"], 2);
        assert_eq!(env["budget_consumed"]["statements_submitted"], 2);
        assert_eq!(env["data"]["statement_handles"], serde_json::json!([]));
        let store = local_store::open_store().unwrap();
        let record = store
            .cache
            .query_receipt(env["receipt_hash"].as_str().unwrap())
            .unwrap()
            .unwrap();
        let body: serde_json::Value = serde_json::from_str(&record.receipt.canonical).unwrap();
        assert_eq!(body["statement_handle"], handle);
        assert_eq!(body["extra"]["statement_count"], 2);
        assert_eq!(body["budget_consumed"]["statements_submitted"], 2);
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
            ("SELECT ?", QueryRunOptions::default()),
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
                "SELECT 1; DELETE FROM EVENTS",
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
                    remote_cancel: Some(RemoteCancelEvidence {
                        statement_handle: "unrelated-statement-handle".to_owned(),
                        acknowledged: true,
                        detail: "unrelated cancellation".to_owned(),
                    }),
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
