//! Verified submission evidence for passive handle retrieval.
//!
//! A handle alone says nothing about the original output formats or dataset.
//! An explicitly supplied, content-addressed submission receipt can establish
//! those facts without submitting SQL, applying its session, or taking ownership
//! of its remote cancellation obligation.

use std::collections::BTreeMap;

use franken_snowflake_cache::QueryReceiptRecord;
use franken_snowflake_core::error::{SnowflakeError, SnowflakeErrorCode};
use franken_snowflake_sqlapi::request::SubmitStatementRequest;
use serde_json::{Value, json};

use crate::local_store;

const CONTEXT_SCHEMA: &str = "fsnow.observation_context.v1";
const JSONV2_CONTRACT: &str = "fsnow.jsonv2.utc_hex.v1";
const AUTHORITY_PREFIX: &str = "handle-authority-v1:";

/// A GET authenticates as an account/user, without applying a new role or
/// session. Keep that authority separate from the request's full fingerprint.
/// Neither credentials nor raw account/user names are persisted.
pub(super) fn authority_fingerprint(profile: &str, account: &str, user: &str) -> String {
    format!(
        "{AUTHORITY_PREFIX}{}",
        local_store::blake3_hex(
            &json!(["fsnow.handle_authority.v1", profile, account, user]).to_string(),
        )
    )
}

/// Capture interpretation evidence from the actual prepared request. Never
/// infer it later from the current profile or from a receipt's build version.
pub(super) fn capture_context(
    profile: &str,
    account: &str,
    user: &str,
    request: &SubmitStatementRequest,
) -> Value {
    let mut parameters = BTreeMap::new();
    let mut unambiguous = true;
    for (name, value) in request.parameters.iter().flat_map(|map| map.iter()) {
        unambiguous &= parameters
            .insert(name.to_ascii_uppercase(), value.as_str())
            .is_none();
    }
    // Custom temporal formats replace the documented epoch-day/epoch-second
    // jsonv2 representations. Also refuse to infer the contract for a statement
    // which could change its session before producing results.
    let known = unambiguous
        && franken_snowflake_core::sql_lexer::is_side_effect_free_read(&request.statement)
        && parameters.get("TIMEZONE") == Some(&"UTC")
        && parameters.get("BINARY_OUTPUT_FORMAT") == Some(&"HEX")
        && !parameters.keys().any(|name| {
            name == "DATE_OUTPUT_FORMAT"
                || name == "TIME_OUTPUT_FORMAT"
                || name.starts_with("TIMESTAMP") && name.ends_with("OUTPUT_FORMAT")
                || name == "TIMESTAMP_TYPE_MAPPING"
        });
    json!({
        "schema_version": CONTEXT_SCHEMA,
        "authority_fingerprint": authority_fingerprint(profile, account, user),
        "output_format_contract": known.then_some(JSONV2_CONTRACT),
    })
}

/// Source facts are carried separately from the current GET-only observation.
/// In particular, its request id and execution session remain original facts,
/// never claims that this observation submitted another statement.
pub(super) struct ObservationSource {
    receipt_id: String,
    authority_fingerprint: String,
    known_jsonv2: bool,
    evidence: Value,
}

impl ObservationSource {
    pub(super) fn require_authority(
        &self,
        profile: &str,
        account: &str,
        user: &str,
    ) -> Result<(), SnowflakeError> {
        if self.authority_fingerprint == authority_fingerprint(profile, account, user) {
            Ok(())
        } else {
            Err(invalid(
                "the source receipt belongs to a different profile, account, or user; use its original authority or omit --source-receipt for an independent wire-format observation",
            ))
        }
    }

    pub(super) fn known_jsonv2(&self) -> bool {
        self.known_jsonv2
    }

    pub(super) fn evidence_json(&self) -> Value {
        self.evidence.clone()
    }

    pub(super) fn receipt_id(&self) -> &str {
        &self.receipt_id
    }
}

/// Load and validate source identity before the caller resolves credentials or
/// acquires a destination file. Authority is checked against the resolved
/// connection, still before any provider request.
pub(super) fn load(
    receipt_hash: &str,
    profile: &str,
    statement_handle: &str,
) -> Result<ObservationSource, SnowflakeError> {
    let receipt_id = normalize_hash(receipt_hash)?;
    let store = local_store::open_store()
        .map_err(|error| SnowflakeError::new(SnowflakeErrorCode::CacheError, error.message()))?;
    let record = store
        .cache
        .query_receipt(&receipt_id)
        .map_err(|_| cache_error("the source receipt could not be read or verified"))?
        .ok_or_else(|| invalid("the source receipt is not present in the local store"))?;
    decode(&record, &receipt_id, profile, statement_handle)
}

fn normalize_hash(hash: &str) -> Result<String, SnowflakeError> {
    crate::query_options::validate_source_receipt_hash(hash)?;
    let hash = hash.trim();
    let hash = hash
        .strip_prefix("blake3:")
        .unwrap_or(hash)
        .to_ascii_lowercase();
    Ok(hash)
}

fn is_digest(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn invalid(message: &str) -> SnowflakeError {
    SnowflakeError::new(SnowflakeErrorCode::MetadataError, message)
}

fn cache_error(message: &str) -> SnowflakeError {
    SnowflakeError::new(SnowflakeErrorCode::CacheError, message)
}

fn decode(
    record: &QueryReceiptRecord,
    receipt_id: &str,
    profile: &str,
    statement_handle: &str,
) -> Result<ObservationSource, SnowflakeError> {
    record
        .receipt
        .verify("observation_source")
        .map_err(|_| cache_error("the source receipt failed content verification"))?;
    let body: Value = serde_json::from_str(&record.receipt.canonical)
        .map_err(|_| invalid("the source receipt is not valid JSON"))?;
    let fingerprint = body["request_fingerprint"].as_str();
    let source_id = body["sql_api_request_id"].as_str();
    let expected_outcome = if record.outcome_kind == "ok" {
        "success"
    } else {
        record.outcome_kind.as_str()
    };
    if record.receipt_id != receipt_id
        || record.receipt.address.digest_hex != receipt_id
        || record.profile_id != profile
        || body["profile_id"] != profile
        || record.statement_handle.as_deref() != Some(statement_handle)
        || body["statement_handle"] != statement_handle
        || record.snowflake_query_id.as_deref() != Some(statement_handle)
        || body["snowflake_query_id"] != statement_handle
        || body["schema_version"] != "fsnow.query_receipt.v1"
        || body["identity_basis"] != "submitted_request.v1"
        || body["command_id"] != record.command_id
        || body["trace_id"] != record.trace_id
        || body["outcome_kind"] != expected_outcome
        || body["created_at_ms"].as_u64() != Some(record.created_at_ms)
        || body["plan_id"] != record.plan_id
        || fingerprint != Some(record.plan_id.as_str())
        || !fingerprint.is_some_and(is_digest)
        || !body["normalized_sql_hash"].as_str().is_some_and(is_digest)
        || !source_id.is_some_and(super::is_query_id)
        || source_id != record.request_id.as_deref()
        || body.get("passive").is_some_and(|passive| passive != false)
        || body
            .get("receipt_state")
            .is_some_and(|state| state != record.receipt_state.as_str())
    {
        return Err(invalid(
            "the source receipt is not an exact submitted-request receipt for this profile and statement handle, or its indexed metadata disagrees with its verified body",
        ));
    }
    let context = &body["observation_context"];
    let authority = context["authority_fingerprint"]
        .as_str()
        .filter(|value| value.strip_prefix(AUTHORITY_PREFIX).is_some_and(is_digest));
    if context["schema_version"] != CONTEXT_SCHEMA || authority.is_none() {
        return Err(invalid(
            "the source receipt predates verified observation authority; omit --source-receipt to retrieve its handle conservatively, or use a newer submission receipt",
        ));
    }
    if !context["output_format_contract"].is_null()
        && !context["output_format_contract"].is_string()
    {
        return Err(invalid(
            "the source receipt has malformed output-format evidence",
        ));
    }
    let session = &body["session"];
    if !session.is_object()
        || ["warehouse", "database", "schema", "role", "query_tag"]
            .iter()
            .any(|name| {
                session
                    .get(*name)
                    .is_none_or(|value| !value.is_null() && !value.is_string())
            })
        || !session["statement_timeout_seconds"].is_u64()
    {
        return Err(invalid(
            "the source receipt has malformed original-session evidence",
        ));
    }
    let extra = &body["extra"];
    let dataset = if extra["dataset"].is_object() {
        extra["dataset"].clone()
    } else if extra["mode"] == "dataset" && extra["dataset_id"].is_string() {
        json!({
            "mode": "dataset",
            "dataset_id": extra["dataset_id"],
            "plan_id": extra["plan_id"],
        })
    } else {
        Value::Null
    };
    let known_jsonv2 = context["output_format_contract"] == JSONV2_CONTRACT;
    let evidence = json!({
        "receipt_id": receipt_id,
        "command_id": record.command_id,
        "profile_id": profile,
        "statement_handle": statement_handle,
        "identity_basis": "submitted_request.v1",
        "request_fingerprint": fingerprint,
        "normalized_sql_hash": body["normalized_sql_hash"],
        "sql_api_request_id": source_id,
        "sql_preview_redacted": body["sql_preview_redacted"],
        "session": session,
        "dataset": dataset,
        "receipt_created_at_ms": record.created_at_ms,
        "authority_fingerprint": authority,
        "output_format_contract": context["output_format_contract"],
        "known_output_formats": known_jsonv2,
    });
    Ok(ObservationSource {
        receipt_id: receipt_id.to_owned(),
        authority_fingerprint: authority.unwrap_or_default().to_owned(),
        known_jsonv2,
        evidence,
    })
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;
    use franken_snowflake_cache::{ContentAddress, VerifiedPayload};

    const HANDLE: &str = "01b2c3d4-0000-0000-0000-000000000002";
    const REQUEST_ID: &str = "a1b2c3d4-0000-4000-8000-000000000003";

    fn request() -> SubmitStatementRequest {
        let mut request = SubmitStatementRequest::new("SELECT ?");
        request.parameters = Some(super::super::deterministic_session_parameters());
        request
    }

    fn record(mut body: Value) -> QueryReceiptRecord {
        let context = capture_context("demo", "account", "user", &request());
        body["observation_context"] = context;
        readdress(body)
    }

    fn readdress(body: Value) -> QueryReceiptRecord {
        let canonical = body.to_string();
        let address = ContentAddress::blake3(canonical.as_bytes());
        QueryReceiptRecord {
            receipt_id: address.digest_hex.clone(),
            plan_id: body["plan_id"].as_str().unwrap_or_default().to_owned(),
            profile_id: "demo".to_owned(),
            command_id: "query.submit".to_owned(),
            trace_id: "source-trace".to_owned(),
            outcome_kind: "ok".to_owned(),
            receipt_state: "running".to_owned(),
            statement_handle: Some(HANDLE.to_owned()),
            snowflake_query_id: Some(HANDLE.to_owned()),
            request_id: Some(REQUEST_ID.to_owned()),
            row_count: None,
            receipt: VerifiedPayload { canonical, address },
            created_at_ms: 123,
        }
    }

    fn body() -> Value {
        json!({
            "schema_version": "fsnow.query_receipt.v1",
            "identity_basis": "submitted_request.v1",
            "profile_id": "demo",
            "command_id": "query.submit",
            "trace_id": "source-trace",
            "outcome_kind": "success",
            "created_at_ms": 123,
            "plan_id": "a".repeat(64),
            "request_fingerprint": "a".repeat(64),
            "normalized_sql_hash": "b".repeat(64),
            "sql_preview_redacted": "SELECT ?",
            "statement_handle": HANDLE,
            "snowflake_query_id": HANDLE,
            "sql_api_request_id": REQUEST_ID,
            "session": {
                "database": "DB", "schema": "PUBLIC", "warehouse": "WH",
                "role": "SOURCE_ROLE", "query_tag": "original-trace", "statement_timeout_seconds": 60,
            },
            "extra": {
                "mode": "dataset", "dataset_id": "orders", "plan_id": "c".repeat(64),
                "dataset": {
                    "mode": "dataset", "dataset_id": "orders", "plan_id": "c".repeat(64),
                    "provenance": {"snapshot_id": "catalog-source"},
                },
            },
        })
    }

    #[test]
    fn submitted_context_preserves_typed_interpretation_and_dataset_identity() {
        let record = record(body());
        let source = decode(&record, &record.receipt_id, "demo", HANDLE).expect("valid source");
        source
            .require_authority("demo", "account", "user")
            .expect("same authority");
        assert!(source.known_jsonv2());
        let evidence = source.evidence_json();
        assert_eq!(evidence["sql_api_request_id"], REQUEST_ID);
        assert_eq!(
            evidence["dataset"]["provenance"]["snapshot_id"],
            "catalog-source"
        );
        assert_eq!(evidence["session"]["role"], "SOURCE_ROLE");
        assert!(!evidence.to_string().contains("\"account\""));
        assert!(!evidence.to_string().contains("\"user\""));
        for (profile, account, user) in [
            ("other", "account", "user"),
            ("demo", "other-account", "user"),
            ("demo", "account", "other-user"),
        ] {
            assert!(source.require_authority(profile, account, user).is_err());
        }
    }

    #[test]
    fn custom_or_ambiguous_output_formats_never_gain_the_typed_contract() {
        for (key, value) in [
            ("DATE_OUTPUT_FORMAT", "YYYYMMDD"),
            ("time_output_format", "HH24MISS"),
            ("TIMESTAMP_LTZ_OUTPUT_FORMAT", "AUTO"),
            ("TIMESTAMP_OUTPUT_FORMAT", "AUTO"),
            ("TIMESTAMP_TYPE_MAPPING", "TIMESTAMP_LTZ"),
            ("BINARY_OUTPUT_FORMAT", "BASE64"),
            ("TIMEZONE", "America/New_York"),
            ("timezone", "UTC"),
        ] {
            let mut request = request();
            request
                .parameters
                .as_mut()
                .expect("parameters")
                .insert(key.to_owned(), value.to_owned());
            let context = capture_context("demo", "account", "user", &request);
            assert!(
                context["output_format_contract"].is_null(),
                "{key}: {context}"
            );
            assert!(context["authority_fingerprint"].is_string());
        }
        for sql in ["ALTER SESSION SET TIMEZONE='UTC'", "CALL changes_output()"] {
            let mut request = request();
            request.statement = sql.to_owned();
            assert!(
                capture_context("demo", "account", "user", &request)["output_format_contract"]
                    .is_null()
            );
        }
    }

    #[test]
    fn explicit_source_rejects_corruption_foreign_handles_and_unbound_legacy_receipts() {
        let original = record(body());
        for (profile, handle) in [("other", HANDLE), ("demo", "other-handle")] {
            assert!(decode(&original, &original.receipt_id, profile, handle).is_err());
        }
        let mut corrupt = original.clone();
        corrupt.receipt.canonical.push(' ');
        assert_eq!(
            decode(&corrupt, &corrupt.receipt_id, "demo", HANDLE)
                .err()
                .expect("bad hash")
                .code,
            SnowflakeErrorCode::CacheError,
        );
        let mut mismatched = original.clone();
        mismatched.request_id = Some("different-index-id".to_owned());
        assert!(decode(&mismatched, &mismatched.receipt_id, "demo", HANDLE).is_err());
        for (field, replacement) in [
            ("observation_context", Value::Null),
            ("identity_basis", json!("existing_statement.v1")),
            ("statement_handle", json!("another-handle")),
            ("request_fingerprint", json!("d".repeat(64))),
            ("sql_api_request_id", Value::Null),
            ("passive", json!(true)),
        ] {
            let mut body: Value = serde_json::from_str(&original.receipt.canonical).expect("body");
            body[field] = replacement;
            let record = readdress(body);
            assert!(
                decode(&record, &record.receipt_id, "demo", HANDLE).is_err(),
                "{field}"
            );
        }
    }

    #[test]
    fn unknown_format_contract_retains_provenance_without_interpreting_temporal_values() {
        let original = record(body());
        for contract in [Value::Null, json!("future.output_contract.v9")] {
            let mut body: Value = serde_json::from_str(&original.receipt.canonical).expect("body");
            body["observation_context"]["output_format_contract"] = contract;
            let record = readdress(body);
            let source =
                decode(&record, &record.receipt_id, "demo", HANDLE).expect("authority known");
            assert!(!source.known_jsonv2());
            assert_eq!(source.evidence_json()["dataset"]["dataset_id"], "orders");
        }
    }
}
