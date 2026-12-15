//! Preflight and dispatch for a GET-only export of an existing statement.
//! Validation here runs before credentials, provider requests, or local files.

use franken_snowflake_core::error::{SnowflakeError, SnowflakeErrorCode};

use crate::{Outcome, OutputFormat};

const COMMAND_ID: &str = "export.fetch";
const CONTRACT_ID: &str = "fsnow.export.fetch.v1";
const EXAMPLE: &str = "franken-snowflake export fetch <statement-handle> --profile <profile> --format csv --out <path> --json";

#[derive(Clone, Debug)]
pub(crate) struct ExportFetchSpec {
    pub profile: Option<String>,
    pub statement_handle: String,
    pub source_receipt: Option<String>,
    pub format: Option<String>,
    pub compression: Option<String>,
    pub out: Option<String>,
    pub overwrite: bool,
    pub sandbox_out: bool,
    pub max_rows: Option<String>,
    pub wait_timeout: Option<String>,
    pub require_live: bool,
    pub progress: bool,
}

pub(super) fn parse(args: &[String], format: OutputFormat) -> Result<ExportFetchSpec, Outcome> {
    let fail = |message: &str| {
        crate::usage_error(
            format,
            COMMAND_ID,
            CONTRACT_ID,
            message,
            vec![EXAMPLE.to_owned()],
            vec![],
        )
    };
    let Some(handle) = args.get(2).filter(|arg| !arg.starts_with('-')) else {
        return Err(fail("Missing statement handle for `export fetch`."));
    };
    let mut skip_next = false;
    let mut seen = std::collections::BTreeSet::new();
    for arg in &args[3..] {
        if skip_next {
            skip_next = false;
            continue;
        }
        if !arg.starts_with('-') {
            return Err(fail(
                "`export fetch` accepts exactly one positional statement handle.",
            ));
        }
        let flag = arg.split_once('=').map_or(arg.as_str(), |(flag, _)| flag);
        if !seen.insert(flag) {
            return Err(fail(&format!("Pass `{flag}` only once.")));
        }
        if arg.contains('=') && !crate::flag_requires_value(flag) {
            return Err(fail(&format!("`{flag}` takes no value; pass it bare.")));
        }
        skip_next = crate::flag_requires_value(flag) && !arg.contains('=');
    }
    Ok(ExportFetchSpec {
        profile: crate::resolve_profile(crate::value_after(args, "--profile")),
        statement_handle: handle.clone(),
        source_receipt: crate::value_after(args, "--source-receipt"),
        format: crate::value_after(args, "--format"),
        compression: crate::value_after(args, "--compression"),
        out: crate::value_after(args, "--out"),
        overwrite: crate::has_flag(args, "--overwrite"),
        sandbox_out: crate::has_flag(args, "--sandbox-out"),
        max_rows: crate::value_after(args, "--max-rows"),
        wait_timeout: crate::value_after(args, "--wait-timeout"),
        require_live: crate::has_flag(args, "--require-live"),
        progress: crate::has_flag(args, "--progress"),
    })
}

/// Shared with the live handler so embedded callers receive the same refusal
/// before acquiring credentials or touching the destination.
pub(crate) fn validate_spec(spec: &ExportFetchSpec) -> Result<(), SnowflakeError> {
    let usage = |message: &str| SnowflakeError::new(SnowflakeErrorCode::UsageError, message);
    crate::query_options::validate_statement_handle(&spec.statement_handle)?;
    if let Some(hash) = spec.source_receipt.as_deref() {
        crate::query_options::validate_source_receipt_hash(hash)?;
    }
    crate::query_options::parse_wait_timeout(spec.wait_timeout.as_deref())?;
    if let Some(rows) = spec.max_rows.as_deref()
        && rows.parse::<usize>().ok().is_none_or(|rows| rows == 0)
    {
        return Err(usage("--max-rows must be a positive integer."));
    }
    let export_format = spec.format.as_deref().unwrap_or("csv").to_ascii_lowercase();
    if !matches!(export_format.as_str(), "csv" | "jsonl" | "parquet") {
        return Err(usage(
            "`export fetch --format` must be csv, jsonl, or parquet.",
        ));
    }
    if let Some(compression) = spec.compression.as_deref() {
        let compression = compression.to_ascii_lowercase();
        let accepted = matches!(compression.as_str(), "none" | "uncompressed" | "gzip")
            || (export_format == "parquet" && compression == "snappy");
        if !accepted {
            return Err(usage(if export_format == "parquet" {
                "Parquet compression must be snappy (default), gzip, or none."
            } else {
                "CSV/JSONL compression must be none (default) or gzip."
            }));
        }
    }
    if spec.out.as_deref().is_none_or(str::is_empty) {
        return Err(usage("Missing --out <path> for `export fetch`."));
    }
    let Some(profile) = &spec.profile else {
        return Err(usage(
            "Missing --profile for `export fetch`. Pass --profile <profile> or set FRANKEN_SNOWFLAKE_DEFAULT_PROFILE.",
        ));
    };
    if !crate::is_valid_profile_id(profile) {
        return Err(SnowflakeError::new(
            SnowflakeErrorCode::ProfileInvalid,
            "profile id must be 1-128 ASCII letters, digits, dot, dash, or underscore",
        ));
    }
    Ok(())
}

pub(super) fn outcome(format: OutputFormat, request_id: String, spec: ExportFetchSpec) -> Outcome {
    if let Err(error) = validate_spec(&spec) {
        return crate::refusal(
            format,
            COMMAND_ID,
            CONTRACT_ID,
            request_id,
            spec.profile,
            error.code,
            &error.message,
            vec![EXAMPLE.to_owned()],
        );
    }
    dispatch(format, request_id, spec)
}

#[cfg(feature = "live")]
fn dispatch(format: OutputFormat, request_id: String, spec: ExportFetchSpec) -> Outcome {
    crate::live::export_fetch_outcome(format, request_id, spec)
}

#[cfg(not(feature = "live"))]
fn dispatch(format: OutputFormat, request_id: String, spec: ExportFetchSpec) -> Outcome {
    crate::live_transport_required_with_data(
        format,
        COMMAND_ID,
        CONTRACT_ID,
        request_id,
        spec.profile,
        crate::json_object(vec![
            (
                "statement_handle",
                crate::json_string(spec.statement_handle),
            ),
            ("passive", crate::Json::Bool(true)),
            ("source_receipt", crate::option_json(spec.source_receipt)),
            ("statements_submitted", crate::Json::Number(0)),
            ("artifact_published", crate::Json::Bool(false)),
            ("require_live", crate::Json::Bool(spec.require_live)),
            ("out", crate::option_json(spec.out)),
            ("format", crate::option_json(spec.format)),
            ("compression", crate::option_json(spec.compression)),
            ("max_rows", crate::option_json(spec.max_rows)),
            ("wait_timeout", crate::option_json(spec.wait_timeout)),
            ("overwrite", crate::Json::Bool(spec.overwrite)),
            ("sandbox_out", crate::Json::Bool(spec.sandbox_out)),
            ("progress", crate::Json::Bool(spec.progress)),
        ]),
        vec![EXAMPLE.to_owned()],
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn existing_result_export_retains_each_requested_option() -> Result<(), String> {
        let invocation = crate::parse_invocation(
            [
                "export",
                "fetch",
                "01bcaafe-0000",
                "--profile",
                "demo",
                "--out",
                "ready/result.parquet",
                "--format",
                "parquet",
                "--compression",
                "gzip",
                "--max-rows",
                "12345",
                "--wait-timeout",
                "27",
                "--source-receipt",
                "ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12",
                "--overwrite",
                "--sandbox-out",
                "--require-live",
                "--progress",
                "--json",
            ]
            .into_iter()
            .map(str::to_owned)
            .collect(),
        )
        .map_err(|error| format!("{error:?}"))?;
        let crate::Command::ExportFetch { spec } = invocation.command else {
            return Err("existing result did not select export.fetch".to_owned());
        };
        validate_spec(&spec).map_err(|error| error.to_string())?;
        assert_eq!(spec.profile.as_deref(), Some("demo"));
        assert_eq!(spec.statement_handle, "01bcaafe-0000");
        assert_eq!(spec.out.as_deref(), Some("ready/result.parquet"));
        assert_eq!(spec.format.as_deref(), Some("parquet"));
        assert_eq!(spec.compression.as_deref(), Some("gzip"));
        assert_eq!(spec.max_rows.as_deref(), Some("12345"));
        assert_eq!(spec.wait_timeout.as_deref(), Some("27"));
        assert_eq!(
            spec.source_receipt.as_deref(),
            Some("ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12")
        );
        assert!(spec.overwrite && spec.sandbox_out && spec.require_live && spec.progress);
        Ok(())
    }
}
