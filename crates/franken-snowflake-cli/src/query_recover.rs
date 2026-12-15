//! Public preflight for receipt-backed recovery of uncertain raw reads.
//! SQL safety and command contracts are shared across live and offline builds.

use crate::{Outcome, OutputFormat, QueryRunOptions};

const COMMAND: &str = "query.recover";
const CONTRACT: &str = "fsnow.query.recover.v1";
const EXAMPLE: &str = "franken-snowflake query recover <receipt-hash> --profile <profile> --sql <original-sql> --json";

pub(super) fn outcome(
    format: OutputFormat,
    request_id: String,
    receipt_hash: String,
    profile: Option<String>,
    sql: Option<String>,
    options: QueryRunOptions,
) -> Outcome {
    let usage = |message: &str| {
        crate::usage_error(
            format,
            COMMAND,
            CONTRACT,
            message,
            vec![EXAMPLE.to_owned()],
            vec![],
        )
    };
    let Some(profile) = profile.filter(|profile| crate::is_valid_profile_id(profile)) else {
        return usage(
            "query recover requires a valid --profile or FRANKEN_SNOWFLAKE_DEFAULT_PROFILE.",
        );
    };
    let Some(sql) = sql else {
        return usage(
            "query recover requires the exact original SQL in --sql; receipt previews cannot reconstruct it.",
        );
    };
    if let Some((code, message)) = crate::query_submit::raw_refusal(&sql, &options) {
        return crate::refusal(
            format,
            COMMAND,
            CONTRACT,
            request_id,
            Some(profile),
            code,
            &message.replace("query submit", "query recover"),
            vec![EXAMPLE.to_owned()],
        );
    }
    dispatch(format, request_id, profile, &receipt_hash, &sql, &options)
}

#[cfg(feature = "live")]
fn dispatch(
    format: OutputFormat,
    request_id: String,
    profile: String,
    receipt_hash: &str,
    sql: &str,
    options: &QueryRunOptions,
) -> Outcome {
    crate::live::recover_query_outcome(format, request_id, profile, receipt_hash, sql, options)
}

#[cfg(not(feature = "live"))]
fn dispatch(
    format: OutputFormat,
    request_id: String,
    profile: String,
    receipt_hash: &str,
    _sql: &str,
    options: &QueryRunOptions,
) -> Outcome {
    crate::live_transport_required_with_data(
        format,
        COMMAND,
        CONTRACT,
        request_id,
        Some(profile),
        crate::json_object(vec![
            ("source_receipt_id", crate::json_string(receipt_hash)),
            (
                "sql_accepted_by_local_safety_check",
                crate::Json::Bool(true),
            ),
            // An offline refusal cannot establish whether the original request
            // reached Snowflake. It must not describe it as rejected.
            ("accepted_by_snowflake", crate::Json::Null),
            ("recovery_attempted", crate::Json::Bool(false)),
            ("execution_handed_off", crate::Json::Bool(false)),
            ("require_live", crate::Json::Bool(options.require_live)),
        ]),
        vec![EXAMPLE.to_owned()],
    )
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    fn invoke(sql: &str, flags: &[&str]) -> crate::CliContractOutput {
        let mut args = vec![
            "query",
            "recover",
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "--profile",
            "recovery-test",
            "--sql",
            sql,
        ];
        args.extend_from_slice(flags);
        args.push("--json");
        crate::execute_cli_contract(args.into_iter().map(str::to_owned).collect())
    }

    #[test]
    fn recovery_rejects_mutations_and_unapproved_batches_before_receipts_or_bindings() {
        for (sql, extra) in [
            ("DELETE FROM events", vec![]),
            ("SELECT event_seq.NEXTVAL", vec![]),
            ("SELECT 1; SELECT 2", vec![]),
            (
                "SELECT 1; DELETE FROM events",
                vec!["--allow-multiple-statements"],
            ),
        ] {
            let mut flags = extra;
            flags.extend(["--bindings-env", "DO_NOT_RESOLVE_RECOVERY_BINDINGS"]);
            let output = invoke(sql, &flags);
            let body: serde_json::Value = serde_json::from_str(&output.stdout).expect("envelope");
            assert_ne!(output.exit_code, 0);
            assert_eq!(body["command_id"], "query.recover");
            assert_eq!(body["output_contract_id"], "fsnow.query.recover.v1");
            assert_eq!(body["ok"], false);
            assert!(!output.stdout.contains("DO_NOT_RESOLVE_RECOVERY_BINDINGS"));
            assert!(!output.stdout.contains("source receipt could not"));
        }
    }

    #[test]
    fn recovery_does_not_accept_new_dataset_row_or_query_tag_options() {
        for flags in [
            vec!["--dataset", "events"],
            vec!["--limit", "10"],
            vec!["--raw-cells"],
            vec!["--query-tag", "replacement-tag"],
        ] {
            let output = invoke("SELECT 1", &flags);
            let body: serde_json::Value = serde_json::from_str(&output.stdout).expect("envelope");
            assert_eq!(output.exit_code, 64, "{body}");
            assert_eq!(body["command_id"], "query.recover");
            assert_eq!(body["error"]["code"], "FSNOW-1002");
        }
    }

    #[cfg(not(feature = "live"))]
    #[test]
    fn offline_recovery_keeps_original_acceptance_unknown() {
        let output = invoke("SELECT 1", &[]);
        let body: serde_json::Value = serde_json::from_str(&output.stdout).expect("envelope");
        assert_ne!(output.exit_code, 0);
        assert_eq!(body["command_id"], "query.recover");
        assert!(body["data"]["accepted_by_snowflake"].is_null());
        assert_eq!(body["data"]["recovery_attempted"], false);
        assert_eq!(body["data"]["execution_handed_off"], false);
    }
}
