//! Read-only asynchronous submission preflight for raw SQL and catalog datasets.
//! Dataset plans retain the same bindings, authority checks, and server guardrails
//! as synchronous execution; result-consumption flags remain unsupported.
//! Compile once before the live/feature boundary and keep binding values private.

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
    dataset: Option<crate::dataset_mode::DatasetQuerySpec>,
) -> Outcome {
    if options.raw_cells {
        return crate::usage_error(
            format,
            COMMAND_ID,
            CONTRACT_ID,
            "query submit returns no rows; use query fetch for row encoding.",
            vec![EXAMPLE.to_owned()],
            vec![],
        );
    }
    if let Some(spec) = dataset {
        if sql.is_some() {
            return crate::usage_error(
                format,
                COMMAND_ID,
                CONTRACT_ID,
                "Choose either --dataset or --sql for query submit, not both.",
                vec![EXAMPLE.to_owned()],
                vec![],
            );
        }
        let planned = match crate::dataset_mode::plan_dataset_submission(
            format,
            &request_id,
            &spec,
            &options,
        ) {
            Ok(planned) => planned,
            Err(outcome) => return outcome,
        };
        return dispatch_dataset(format, request_id, planned, &options);
    }
    if options.limit.is_some() {
        return crate::usage_error(
            format,
            COMMAND_ID,
            CONTRACT_ID,
            "query submit --limit requires --dataset, where it is enforced in SQL; use SQL LIMIT for a raw read or query fetch --limit to cap retrieved rows.",
            vec![EXAMPLE.to_owned()],
            vec![],
        );
    }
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
            "Missing --sql or --dataset for `query submit`.",
            vec![EXAMPLE.to_owned()],
            vec![],
        );
    };

    if let Some((code, message)) = raw_refusal(&sql, &options) {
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

pub(super) fn raw_refusal(
    sql: &str,
    options: &QueryRunOptions,
) -> Option<(SnowflakeErrorCode, String)> {
    // Reuse the same lexer and read guards as query plan/run. Keep this before
    // binding resolution, profile credentials, local writes, or provider I/O.
    if let Some(reason) = crate::ambiguous_sql_reason(sql) {
        Some((SnowflakeErrorCode::MultiStatementRefused, reason.to_owned()))
    } else if franken_snowflake_core::sql_lexer::lex(sql).has_empty_statement() {
        Some((
            SnowflakeErrorCode::MultiStatementRefused,
            "An empty statement cannot be submitted.".to_owned(),
        ))
    } else if crate::has_multiple_statements(sql) {
        if !options.allow_multiple_statements {
            return Some((
                SnowflakeErrorCode::MultiStatementRefused,
                "Pass --allow-multiple-statements to submit a read-only batch.".to_owned(),
            ));
        }
        crate::batch_refusal(
            sql,
            &franken_snowflake_core::sql_lexer::split_statements(sql),
            options,
        )
    } else if let Some(function) = crate::read_side_effect(sql) {
        Some((
            SnowflakeErrorCode::MutationRefused,
            crate::side_effect_refusal_message(&function).to_owned(),
        ))
    } else if !crate::is_select_like(sql) {
        Some((
            SnowflakeErrorCode::MutationRefused,
            "`query submit` accepts one side-effect-free SELECT/WITH/SHOW/DESCRIBE/EXPLAIN. Mutations require `query write`.".to_owned(),
        ))
    } else {
        None
    }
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

#[cfg(feature = "live")]
fn dispatch_dataset(
    format: OutputFormat,
    request_id: String,
    planned: crate::dataset_mode::PlannedDataset,
    options: &QueryRunOptions,
) -> Outcome {
    crate::live::submit_dataset_query_outcome(format, request_id, planned, options)
}

#[cfg(not(feature = "live"))]
fn dispatch_dataset(
    format: OutputFormat,
    request_id: String,
    planned: crate::dataset_mode::PlannedDataset,
    options: &QueryRunOptions,
) -> Outcome {
    let mut data = crate::dataset_mode::submission_summary(&planned);
    if let Some(data) = data.as_object_mut() {
        data.extend([
            (
                "sql_accepted_by_local_safety_check".to_owned(),
                serde_json::json!(true),
            ),
            ("accepted_by_snowflake".to_owned(), serde_json::json!(false)),
            (
                "require_live".to_owned(),
                serde_json::json!(options.require_live),
            ),
            ("rows_included".to_owned(), serde_json::json!(false)),
            ("execution_handed_off".to_owned(), serde_json::json!(false)),
        ]);
    }
    crate::live_transport_required_with_data(
        format,
        COMMAND_ID,
        CONTRACT_ID,
        request_id,
        Some(planned.profile.clone()),
        crate::Json::from_value(&data),
        vec![format!(
            "franken-snowflake dataset inspect {} --json",
            crate::shell_argument(&planned.dataset.manifest.id),
        )],
    )
}
