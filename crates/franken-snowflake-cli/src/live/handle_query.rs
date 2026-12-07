//! GET-only recovery of an existing SQL API statement. Observing a handle never
//! adopts its remote cancellation obligation and never submits replacement SQL.

use super::*;
use franken_snowflake_sqlapi::driver::{
    MultiStatementResult, StatementStatus, check_statement_status_with_auth,
    fetch_statement_results_hooked,
};

use crate::QueryHandleOptions;
use crate::query_options::{parse_wait_timeout, validate_statement_handle};

enum Observation {
    Status(StatementStatus),
    Results(MultiStatementResult),
}

/// Inspect once, or wait for and retrieve an existing statement's result. The
/// profile authenticates the GETs; none of its execution/session settings are
/// sent to Snowflake. In particular, a credit cap must not trigger the usual
/// `SHOW WAREHOUSES` rate probe for this passive operation.
pub(crate) fn run_query_handle_outcome(
    format: OutputFormat,
    request_id: String,
    profile: String,
    statement_handle: String,
    status_only: bool,
    options: &QueryHandleOptions,
) -> crate::Outcome {
    let (command_id, contract_id) = crate::handle_command_ids(status_only);
    let fail = |error: &SnowflakeError| {
        failure_outcome(
            format,
            command_id,
            contract_id,
            request_id.clone(),
            profile.clone(),
            error,
        )
    };
    if let Err(error) = validate_statement_handle(&statement_handle) {
        return fail(&error);
    }
    let wait_seconds = match parse_wait_timeout(options.wait_timeout.as_deref()) {
        Ok(seconds) => seconds,
        Err(error) => return fail(&error),
    };
    let emit_cap = match parse_limit(options.limit.as_deref()) {
        Ok(cap) => cap,
        Err(error) => return fail(&error),
    };
    let conn = match LiveConn::resolve_for_handle(&profile) {
        Ok(conn) => conn,
        Err(error) => return fail(&error),
    };
    let poll_plan = PollPlan::with_max_polls(conn.max_polls)
        .with_partition_concurrency(conn.partition_concurrency)
        .with_row_cap(Some(emit_cap))
        .with_result_byte_cap(Some(conn.result_byte_cap))
        .with_execution_timeout(Some(Duration::from_secs(u64::from(wait_seconds))))
        .with_cost_quota(None);
    let handle = StatementHandle::new(statement_handle.clone());
    let progress = options.progress;
    // Keep submission facts from other commands out of observation receipts.
    LAST_RUN.with(RefCell::take);
    let run = with_runtime(
        &conn,
        Some(conn.result_byte_cap),
        move |cx, client, auth| {
            Box::pin(async move {
                if status_only {
                    let (outcome, stats) =
                        check_statement_status_with_auth(cx, client, auth, handle, poll_plan).await;
                    let result = outcome_into_result(outcome, "the status observation", false)
                        .map(Observation::Status);
                    Ok((result, stats, None))
                } else {
                    let mut observer = RunObserver::new(progress);
                    let (outcome, stats) = fetch_statement_results_hooked(
                        cx,
                        client,
                        auth,
                        handle,
                        poll_plan,
                        Some(&mut observer),
                    )
                    .await;
                    let result = outcome_into_result(outcome, "the result retrieval", false)
                        .map(Observation::Results);
                    Ok((result, stats, observer.facts.statement_handle))
                }
            })
        },
    );
    let (result, stats, current_handle) = match run {
        Ok(run) => run,
        Err(error) => (Err(error), DriverStats::default(), None),
    };
    let context = ObservationContext {
        conn: &conn,
        request_id: &request_id,
        command_id,
        statement_handle: &statement_handle,
        wait_seconds,
        stats,
    };
    match result {
        Err(error) => {
            let mut outcome = fail(&error);
            let extra = serde_json::json!({
                "current_lookup_handle": current_handle,
                "remote_cancel_attempted": false,
            });
            let (receipt, warnings) = context.record(None, None, false, Some(&error), extra);
            let status = context.failure_status(&error);
            context.stamp(&mut outcome, status, receipt, warnings, 0);
            if status == "unknown"
                && let Body::Envelope { envelope, .. } = &mut outcome.body
            {
                envelope.warnings.push(json_string(
                    "This observation ended without cancelling the remote statement. Its current state may differ; use query status or query fetch to inspect it again.",
                ));
            }
            outcome
        }
        Ok(Observation::Status(status)) => {
            let running = matches!(&status, StatementStatus::Running(_));
            let data = match status {
                StatementStatus::Running(status) => json_object(vec![
                    ("provider_code", json_string(status.code)),
                    ("rows_included", Json::Bool(false)),
                ]),
                StatementStatus::Completed(result) => json_object(vec![
                    ("provider_code", json_string(result.code)),
                    ("rows_included", Json::Bool(false)),
                    (
                        "result_metadata",
                        Json::from_value(&serde_json::json!(result.result_set_meta_data)),
                    ),
                    (
                        "statement_handles",
                        json_array(
                            result
                                .statement_handles
                                .unwrap_or_default()
                                .iter()
                                .map(|handle| json_string(handle.as_str()))
                                .collect(),
                        ),
                    ),
                ]),
            };
            let mut envelope = base_envelope(
                true,
                if running {
                    "partial_success"
                } else {
                    "success"
                },
                command_id,
                contract_id,
                request_id.clone(),
                data,
            );
            envelope.data_source = "live";
            let mut outcome = crate::Outcome {
                status: if running {
                    CoreExitCode::QueryStillRunning
                } else {
                    CoreExitCode::Success
                },
                body: Body::Envelope { envelope, format },
            };
            let (receipt, warnings) = context.record(
                None,
                None,
                running,
                None,
                serde_json::json!({"rows_included": false}),
            );
            context.stamp(
                &mut outcome,
                if running { "running" } else { "completed" },
                receipt,
                warnings,
                0,
            );
            outcome
        }
        Ok(Observation::Results(result)) => {
            // This is an authenticated live result, even though no SQL was
            // submitted by this invocation.
            if let Err(error) = enforce_require_live(options.require_live, DataSource::Live) {
                return fail(&error);
            }
            let mut parent = into_rows(result.parent, stats, String::new());
            let children: Vec<LiveRows> = result
                .statements
                .into_iter()
                .map(|done| into_rows(done, DriverStats::default(), String::new()))
                .collect();
            let is_batch = !children.is_empty();
            if is_batch {
                parent.total_rows = children
                    .iter()
                    .fold(0_i64, |sum, rows| sum.saturating_add(rows.total_rows));
            }
            let completeness = if is_batch {
                batch_completeness(&children, emit_cap)
            } else {
                parent.completeness(emit_cap)
            };
            let entries: Vec<serde_json::Value> = children
                .iter()
                .map(|rows| {
                    serde_json::json!({
                        "statement_handle": rows.statement_handle,
                        "row_count": rows.total_rows,
                        "result_completeness": rows.completeness(emit_cap),
                        "columns": rows.column_pairs(),
                    })
                })
                .collect();
            let (receipt, warnings) = context.record(
                Some(&parent),
                Some(completeness),
                false,
                None,
                serde_json::json!({"rows_included": true, "statements": entries}),
            );
            let encoding = RowEncoding::for_observation(options.raw_cells);
            let mut outcome = if is_batch {
                batch_success(
                    format,
                    request_id.clone(),
                    profile.clone(),
                    command_id,
                    contract_id,
                    &parent,
                    &children,
                    None,
                    emit_cap,
                    encoding,
                    receipt.clone(),
                    Vec::new(),
                    Vec::new(),
                )
            } else {
                rows_success(
                    format,
                    request_id.clone(),
                    profile.clone(),
                    command_id,
                    contract_id,
                    Vec::new(),
                    &parent,
                    emit_cap,
                    encoding,
                    receipt.clone(),
                    Vec::new(),
                    Vec::new(),
                )
            };
            context.stamp(
                &mut outcome,
                "completed",
                receipt,
                warnings,
                i64::try_from(completeness.returned_rows).unwrap_or(i64::MAX),
            );
            outcome
        }
    }
}

pub(super) struct ObservationContext<'a> {
    pub(super) conn: &'a LiveConn,
    pub(super) request_id: &'a str,
    pub(super) command_id: &'static str,
    pub(super) statement_handle: &'a str,
    pub(super) wait_seconds: u32,
    pub(super) stats: DriverStats,
}

impl ObservationContext<'_> {
    pub(super) fn failure_status(&self, error: &SnowflakeError) -> &'static str {
        error
            .provider_failure
            .as_ref()
            .and_then(|failure| failure.status_for_handle(self.statement_handle))
            .unwrap_or("unknown")
    }

    pub(super) fn record(
        &self,
        rows: Option<&LiveRows>,
        completeness: Option<ResultCompleteness>,
        running: bool,
        error: Option<&SnowflakeError>,
        extra: serde_json::Value,
    ) -> (Option<String>, Vec<Json>) {
        let columns = rows.map(LiveRows::column_pairs).unwrap_or_default();
        let message = error.map(|error| redact(&error.message));
        let cancel_kind = error.and_then(|error| error.cancel_kind.map(|kind| format!("{kind:?}")));
        let terminal_failure = error.map(|error| local_store::TerminalFailure {
            provider: error.provider_failure.as_deref(),
            outcome_kind: match error.cancel_kind.map(cancel_outcome_kind) {
                Some(OutcomeKind::Timeout) => "timeout",
                Some(_) => "cancelled",
                None => outcome_kind_for(error.code),
            },
            error_code: error.stable_code(),
            message: message.as_deref().unwrap_or_default(),
            cancel_kind: cancel_kind.as_deref(),
        });
        let facts = ExecutionFacts {
            command_id: self.command_id,
            profile: &self.conn.profile,
            trace_id: self.request_id,
            sql_preview_redacted: "",
            request_identity: None,
            statement_handle: Some(self.statement_handle),
            sql_api_request_id: None,
            query_tag: None,
            row_count: completeness.map_or(0, |result| result.returned_rows),
            partitions: rows.map_or(&[], |rows| rows.partitions.as_slice()),
            columns: &columns,
            warehouse: None,
            database: None,
            schema: None,
            role: None,
            statement_timeout_seconds: 0,
            polls: u64::from(self.stats.polls),
            event_kind: if self.command_id == "export.fetch" && error.is_none() {
                "export_written"
            } else {
                "statement_observed"
            },
            extra: serde_json::json!({
                "wait_timeout_seconds": self.wait_seconds,
                "observation_ms": self.stats.execution.map(|elapsed| {
                    u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX)
                }),
                "result_bytes": self.stats.result_bytes,
                "result_byte_cap": self.stats.result_byte_cap,
                "details": extra,
            }),
            result_completeness: completeness,
            terminal_failure,
        };
        let target = self.conn.catalog_profile_fingerprint();
        let recorded = local_store::open_store()
            .map_err(|error| error.message())
            .and_then(|store| {
                local_store::record_handle_observation(&store, &facts, &target, running)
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

    pub(super) fn stamp(
        &self,
        outcome: &mut crate::Outcome,
        status: &str,
        receipt: Option<String>,
        warnings: Vec<Json>,
        returned_rows: i64,
    ) {
        let Body::Envelope { envelope, .. } = &mut outcome.body else {
            return;
        };
        envelope.profile_id = Some(self.conn.profile.clone());
        envelope.statement_handle = Some(self.statement_handle.to_owned());
        envelope.query_id = Some(self.statement_handle.to_owned());
        envelope.receipt_hash = receipt.clone();
        envelope.warnings.extend(warnings);
        envelope.budget_consumed = observation_budget(&self.stats, returned_rows);
        if let Json::Object(data) = &mut envelope.data {
            data.retain(|(key, _)| key != "sql_api_request_id");
            data.extend([
                ("status".to_owned(), json_string(status)),
                (
                    "statement_handle".to_owned(),
                    json_string(self.statement_handle),
                ),
                ("passive".to_owned(), Json::Bool(true)),
                ("statements_submitted".to_owned(), Json::Number(0)),
                ("remote_cancel_attempted".to_owned(), Json::Bool(false)),
                (
                    "wait_timeout_seconds".to_owned(),
                    Json::Number(i64::from(self.wait_seconds)),
                ),
                ("sql_api_request_id".to_owned(), Json::Null),
                ("sql_preview_redacted".to_owned(), Json::Null),
                ("original_session".to_owned(), Json::Null),
            ]);
        }
        let profile = &self.conn.profile;
        let handle = self.statement_handle;
        let mut commands = vec![format!(
            "franken-snowflake query status {handle} --profile {profile} --json"
        )];
        if !matches!(status, "failed" | "timed_out") {
            commands.extend([
                format!("franken-snowflake query fetch {handle} --profile {profile} --json"),
                format!("franken-snowflake query cancel {handle} --profile {profile} --json"),
            ]);
        }
        if let Some(receipt) = receipt {
            commands.insert(0, receipt_show_command(Some(&receipt)));
        }
        envelope.safe_next_commands = commands;
    }
}

/// These timings cover this observation, not the original server execution.
/// No warehouse rate or cost is inferable from an existing statement handle.
fn observation_budget(stats: &DriverStats, returned_rows: i64) -> Json {
    let mut budget = budget_consumed(stats.polls, stats, returned_rows);
    if let Json::Object(fields) = &mut budget {
        fields.retain(|(key, _)| {
            !matches!(
                key.as_str(),
                "microcredits_per_hour" | "max_microcredits" | "estimated_microcredits"
            )
        });
        for (key, _) in fields.iter_mut() {
            match key.as_str() {
                "execution_ms" => *key = "observation_ms".to_owned(),
                "execution_timeout_ms" => *key = "wait_timeout_ms".to_owned(),
                _ => {}
            }
        }
        fields.push(("statements_submitted".to_owned(), Json::Number(0)));
    }
    budget
}
