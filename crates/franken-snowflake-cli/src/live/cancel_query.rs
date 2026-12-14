//! Authenticated cancellation of one explicit statement handle. Refreshing a
//! credential repeats only this cancel POST, under one shared deadline.

use asupersync::Cx;
use franken_snowflake_core::cancel::CancelKind;
use franken_snowflake_core::error::SnowflakeError;
use franken_snowflake_core::ids::StatementHandle;
use franken_snowflake_http::{
    CancelHttpRequest, CancelHttpResponse, DEFAULT_CANCEL_ATTEMPT_TIMEOUT, SnowflakeHttpClient,
    StatusClass, TransportRouteKind,
};
use franken_snowflake_sqlapi::driver::AuthProvider;
use franken_snowflake_sqlapi::response::StatementCancelResponse;

/// Allow the same single authentication refresh as submit/poll/partition calls.
/// The caller's context stays authoritative: this explicit request does not use
/// a masked cleanup reserve or acquire ownership of the remote statement.
/// A final HTTP 401 remains a response so the caller can retain its cancel audit
/// evidence while classifying it as CredentialExpired without echoing its body.
pub(super) async fn cancel_with_auth<A: AuthProvider>(
    cx: &Cx,
    client: &SnowflakeHttpClient,
    auth: &mut A,
    handle: StatementHandle,
) -> Result<CancelHttpResponse, SnowflakeError> {
    let limit = client
        .config()
        .attempt_timeout_for(TransportRouteKind::Cancel)
        .unwrap_or(DEFAULT_CANCEL_ATTEMPT_TIMEOUT)
        .min(DEFAULT_CANCEL_ATTEMPT_TIMEOUT);
    // A refresh must not restart the cancellation deadline. This also bounds
    // HTTP retry/backoff across both authenticated exchanges.
    let deadline = asupersync::time::wall_now() + limit;
    let operation = async {
        let mut refreshed = false;
        loop {
            ensure_active(cx, deadline)?;
            let descriptor = auth.descriptor()?;
            ensure_active(cx, deadline)?;
            let outcome = client
                .cancel_statement(
                    cx,
                    CancelHttpRequest {
                        auth: descriptor,
                        statement_handle: handle.clone(),
                        reason_kind: CancelKind::User,
                    },
                )
                .await;
            // A response can become ready on the deadline/cancellation wake.
            // Never report acknowledgement after the invocation was interrupted.
            ensure_active(cx, deadline)?;
            let response = super::outcome_into_result(outcome, "the cancel request", false)?;
            if response.status != StatusClass::Unauthorized {
                if response.status == StatusClass::Completed {
                    StatementCancelResponse::parse_acknowledgement(&response.body, &handle)?;
                }
                return Ok(response);
            }
            if refreshed {
                return Ok(response);
            }
            refreshed = true;
            if !auth.on_unauthorized()? {
                return Ok(response);
            }
        }
    };
    match asupersync::time::timeout_at(deadline, operation).await {
        Ok(result) => {
            ensure_active(cx, deadline)?;
            result
        }
        Err(_elapsed) => {
            // The timer is a cancellation point too. Preserve the original
            // caller cancellation if it woke the timer before this deadline.
            let _ = cx.checkpoint();
            Err(interrupted(cx, CancelKind::Deadline))
        }
    }
}

fn ensure_active(cx: &Cx, deadline: asupersync::Time) -> Result<(), SnowflakeError> {
    if cx.checkpoint().is_err() {
        return Err(interrupted(cx, CancelKind::ParentCancelled));
    }
    if asupersync::time::wall_now() >= deadline {
        return Err(interrupted(cx, CancelKind::Deadline));
    }
    Ok(())
}

fn interrupted(cx: &Cx, fallback: CancelKind) -> SnowflakeError {
    let kind = cx.cancel_reason().map_or(fallback, |reason| reason.kind);
    SnowflakeError::cancelled(
        kind,
        format!(
            "the cancel request was interrupted before acknowledgement (cancel kind {kind:?}); remote termination is unconfirmed"
        ),
    )
}
