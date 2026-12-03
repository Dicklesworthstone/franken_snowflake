//! Read-only asynchronous submission preflight. The shared CLI flag registry
//! rejects dataset and result-consumption flags before this handler can run.

use crate::{Outcome, OutputFormat, QueryRunOptions};
use franken_snowflake_core::error::SnowflakeErrorCode;

const COMMAND_ID: &str = "query.submit";
const CONTRACT_ID: &str = "fsnow.query.submit.v1";
const EXAMPLE: &str = "franken-snowflake query submit --profile <profile> --sql <sql> --json";

pub(super) fn outcome(
    format: OutputFormat,
    request_id: String,
    profile: Option<String>,
    sql: Option<String>,
    options: QueryRunOptions,
) -> Outcome {
    let Some(profile) = profile else {
        return crate::usage_error(
            format,
            COMMAND_ID,
            CONTRACT_ID,
            "Missing --profile for `query submit`. Pass --profile <profile> or set FRANKEN_SNOWFLAKE_DEFAULT_PROFILE.",
            vec![EXAMPLE.to_owned()],
            vec![],
        );
    };
    let Some(sql) = sql else {
        return crate::usage_error(
            format,
            COMMAND_ID,
            CONTRACT_ID,
            "Missing --sql for `query submit`.",
            vec![EXAMPLE.to_owned()],
            vec![],
        );
    };

    // Reuse the same lexer and read guards as query plan/run. Keep this before
    // binding resolution, profile credentials, local writes, or provider I/O.
    let refusal = if let Some(reason) = crate::ambiguous_sql_reason(&sql) {
        Some((SnowflakeErrorCode::MultiStatementRefused, reason.to_owned()))
    } else if crate::has_multiple_statements(&sql)
        || franken_snowflake_core::sql_lexer::lex(&sql).has_empty_statement()
    {
        Some((
            SnowflakeErrorCode::MultiStatementRefused,
            "`query submit` accepts exactly one read; use `query run --allow-multiple-statements` for a read batch.".to_owned(),
        ))
    } else if let Some(function) = crate::read_side_effect(&sql) {
        Some((
            SnowflakeErrorCode::MutationRefused,
            crate::side_effect_refusal_message(&function).to_owned(),
        ))
    } else if !crate::is_select_like(&sql) {
        Some((
            SnowflakeErrorCode::MutationRefused,
            "`query submit` accepts one side-effect-free SELECT/WITH/SHOW/DESCRIBE/EXPLAIN. Mutations require `query write`.".to_owned(),
        ))
    } else {
        None
    };
    if let Some((code, message)) = refusal {
        return crate::refusal(
            format,
            COMMAND_ID,
            CONTRACT_ID,
            request_id,
            Some(profile.clone()),
            code,
            &message,
            vec![crate::plan_hint(Some(&profile), &sql)],
        );
    }
    dispatch(format, request_id, profile, &sql, options)
}

#[cfg(feature = "live")]
fn dispatch(
    format: OutputFormat,
    request_id: String,
    profile: String,
    sql: &str,
    options: QueryRunOptions,
) -> Outcome {
    crate::live::submit_query_outcome(format, request_id, profile, sql, &options)
}

#[cfg(not(feature = "live"))]
fn dispatch(
    format: OutputFormat,
    request_id: String,
    profile: String,
    _sql: &str,
    options: QueryRunOptions,
) -> Outcome {
    crate::live_transport_required_with_data(
        format,
        COMMAND_ID,
        CONTRACT_ID,
        request_id,
        Some(profile.clone()),
        crate::json_object(vec![
            (
                "sql_accepted_by_local_safety_check",
                crate::Json::Bool(true),
            ),
            ("accepted_by_snowflake", crate::Json::Bool(false)),
            ("require_live", crate::Json::Bool(options.require_live)),
            ("rows_included", crate::Json::Bool(false)),
        ]),
        vec![crate::plan_example(Some(&profile))],
    )
}
