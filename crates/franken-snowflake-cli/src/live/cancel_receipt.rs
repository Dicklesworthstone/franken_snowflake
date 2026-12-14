//! Durable evidence for an explicit cancel request, including failed exchanges.
//! This is an operation on an existing handle, never a new SQL submission.

use super::{Body, ExecutionFacts, Json, LiveConn, json_string, local_store, redact};
use franken_snowflake_core::error::SnowflakeError;

pub(super) fn attach(
    outcome: &mut crate::Outcome,
    conn: &LiveConn,
    handle: &str,
    cancel_status: &str,
    error: Option<&SnowflakeError>,
) {
    let Body::Envelope { envelope, .. } = &mut outcome.body else {
        return;
    };
    let acknowledged = envelope.ok;
    let message = envelope.error.as_ref().map(|error| redact(&error.message));
    let cancel_kind = error.and_then(|error| error.cancel_kind.map(|kind| format!("{kind:?}")));
    let failure = envelope
        .error
        .as_ref()
        .map(|error| local_store::TerminalFailure {
            // A cancel endpoint failure is not a terminal execution result.
            provider: None,
            outcome_kind: envelope.outcome_kind,
            error_code: error.code.stable_code(),
            message: message.as_deref().unwrap_or_default(),
            cancel_kind: cancel_kind.as_deref(),
        });
    let facts = ExecutionFacts {
        command_id: "query.cancel",
        profile: &conn.profile,
        trace_id: &envelope.request_id,
        sql_preview_redacted: "",
        request_identity: None,
        statement_handle: Some(handle),
        sql_api_request_id: None,
        query_tag: None,
        row_count: 0,
        partitions: &[],
        columns: &[],
        warehouse: None,
        database: None,
        schema: None,
        role: None,
        statement_timeout_seconds: 0,
        polls: 0,
        event_kind: "statement_cancel_requested",
        // Store typed evidence only. Response bodies can contain credentials or
        // unrelated account details and are not needed to identify this request.
        extra: serde_json::json!({"cancel_status": cancel_status}),
        result_completeness: None,
        terminal_failure: failure,
    };
    let recorded = local_store::open_store()
        .map_err(|error| error.message())
        .and_then(|store| {
            local_store::record_handle_cancellation(
                &store,
                &facts,
                &conn.catalog_profile_fingerprint(),
                acknowledged,
            )
            .map_err(|error| error.to_string())
        });
    let (receipt, audit) = match recorded {
        Ok((receipt, audit)) => (Some(receipt), Some(audit)),
        Err(message) => {
            envelope.warnings.push(json_string(format!(
                "cancellation receipt not recorded: {}",
                redact(&message),
            )));
            (None, None)
        }
    };
    envelope.receipt_hash = receipt.clone();
    if let Json::Object(data) = &mut envelope.data {
        data.retain(|(key, _)| {
            !matches!(
                key.as_str(),
                "audit_event_id" | "cancel_status" | "statement_status"
            )
        });
        data.extend([
            ("audit_event_id".to_owned(), super::option_json(audit)),
            ("cancel_status".to_owned(), json_string(cancel_status)),
            ("statement_status".to_owned(), json_string("unknown")),
            ("statements_submitted".to_owned(), Json::Number(0)),
        ]);
    }
    let status = format!(
        "franken-snowflake query status {} --profile {} --json",
        crate::shell_argument(handle),
        crate::shell_argument(&conn.profile),
    );
    envelope
        .safe_next_commands
        .retain(|command| command != &status);
    envelope.safe_next_commands.insert(0, status);
    if let Some(receipt) = receipt {
        envelope
            .safe_next_commands
            .insert(0, super::receipt_show_command(Some(&receipt)));
    }
}
