//! The SQL API response bodies, one type per HTTP status class.
//!
//! Snowflake returns a *different JSON shape per status code*: a `200` carries a
//! [`ResultSet`], a `202` a [`QueryStatus`] (poll again), and a `408`/`422` a
//! [`QueryFailureStatus`]. See [`crate::status::ResponseClass`] for the routing.
//!
//! `data` cells stay `Option<String>` at the schema layer: every non-null cell
//! is a `jsonv2` JSON **string** decoded later by [`crate::wire`] per its
//! [`ColumnType`]; a SQL `NULL` is JSON `null` → `None`.

use franken_snowflake_core::error::{SnowflakeError, SnowflakeErrorCode};
use franken_snowflake_core::ids::{RequestId, StatementHandle};
use franken_snowflake_core::write_intent::WriteStatementKind;
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// A `200 OK` completed result. Partition 0 arrives inline in `data`; later
/// partitions are fetched separately (see [`PartitionInfo`]).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ResultSet {
    /// Column types, row count, and partition layout.
    pub result_set_meta_data: ResultSetMetaData,
    /// Inline partition-0 rows: a row is a vector of nullable `jsonv2` strings.
    pub data: Vec<Vec<Option<String>>>,
    /// Snowflake response code (e.g. a success code like `090001`).
    pub code: String,
    /// The statement handle (also the query id for re-fetch / cancel).
    pub statement_handle: StatementHandle,
    /// Relative URL to re-`GET` for status/partitions.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub statement_status_url: Option<String>,
    /// Per-sub-statement handles when `MULTI_STATEMENT_COUNT` fans out.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub statement_handles: Option<Vec<StatementHandle>>,
    /// SQLSTATE, when present.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub sql_state: Option<String>,
    /// Human-readable message, when present.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub message: Option<String>,
    /// Echoed idempotency request id.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub request_id: Option<RequestId>,
    /// Server creation time (epoch millis), when present.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub created_on: Option<i64>,
    /// Opaque execution statistics, preserved verbatim.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub stats: Option<Value>,
}

impl ResultSet {
    /// Total rows across **all** partitions (not just the inline `data`).
    #[must_use]
    pub const fn total_rows(&self) -> i64 {
        self.result_set_meta_data.num_rows
    }

    /// Rows actually changed by this DML statement. Use the SQL API's DML
    /// statistics when present. Older responses can carry the action counts
    /// only in a single named summary row. COPY file details and duplicate
    /// match counts are not additional affected rows.
    /// https://docs.snowflake.com/en/developer-guide/sql-api/reference (2026-12-06).
    #[must_use]
    pub fn affected_rows(
        &self,
        kind: WriteStatementKind,
        assembled_rows: &[Vec<Option<String>>],
    ) -> Option<i64> {
        const INSERTED: (&str, &str) = ("numRowsInserted", "number of rows inserted");
        const UPDATED: (&str, &str) = ("numRowsUpdated", "number of rows updated");
        const DELETED: (&str, &str) = ("numRowsDeleted", "number of rows deleted");
        let actions: &[(&str, &str)] = match kind {
            WriteStatementKind::Insert | WriteStatementKind::CopyIntoTable => &[INSERTED],
            WriteStatementKind::Update => &[UPDATED],
            WriteStatementKind::Delete => &[DELETED],
            WriteStatementKind::Merge => &[INSERTED, UPDATED, DELETED],
            _ => return None,
        };
        let headers = &self.result_set_meta_data.row_type;
        let summary = match assembled_rows {
            [row]
                if self.total_rows() == 1
                    && row.len() == headers.len()
                    && kind != WriteStatementKind::CopyIntoTable
                    && headers.iter().any(|column| {
                        actions
                            .iter()
                            .any(|(_, label)| column.name.eq_ignore_ascii_case(label))
                    }) =>
            {
                Some(row)
            }
            _ => None,
        };
        let mut total = 0_i64;
        for &(stat, label) in actions {
            let count = if let Some(value) = self.stats.as_ref().and_then(|stats| stats.get(stat)) {
                value.as_i64()?
            } else {
                let row = summary?;
                let mut columns = headers
                    .iter()
                    .enumerate()
                    .filter(|(_, column)| column.name.eq_ignore_ascii_case(label));
                let Some((index, _)) = columns.next() else {
                    // MERGE's summary has a column for each action in the statement.
                    continue;
                };
                if columns.next().is_some() {
                    return None;
                }
                row[index].as_deref()?.parse::<i64>().ok()?
            };
            if count < 0 {
                return None;
            }
            total = total.checked_add(count)?;
        }
        Some(total)
    }

    /// Number of result partitions (≥ 1; partition 0 is inline).
    #[must_use]
    pub fn partition_count(&self) -> usize {
        self.result_set_meta_data.partition_info.len().max(1)
    }

    /// True when the response fanned out into multiple sub-statements.
    #[must_use]
    pub fn is_multi_statement(&self) -> bool {
        self.statement_handles
            .as_ref()
            .is_some_and(|handles| !handles.is_empty())
    }
}

/// Metadata describing the columns, total row count, and partition layout of a
/// [`ResultSet`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ResultSetMetaData {
    /// Total rows across every partition.
    pub num_rows: i64,
    /// Result encoding; `jsonv2` for the JSON result format.
    pub format: String,
    /// One entry per column, in column order.
    pub row_type: Vec<ColumnType>,
    /// Partition sizes; index 0 corresponds to the inline `data`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub partition_info: Vec<PartitionInfo>,
}

/// A single column's authoritative type metadata — the source of truth for
/// decoding (`type` + `scale` + `precision`), never row inspection.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ColumnType {
    /// Column name.
    pub name: String,
    /// Snowflake logical type (`FIXED`, `REAL`, `TEXT`, `BOOLEAN`, `DATE`,
    /// `TIME`, `TIMESTAMP_*`, `VARIANT`, `OBJECT`, `ARRAY`, `BINARY`, ...).
    #[serde(rename = "type")]
    pub column_type: String,
    /// Decimal scale (digits after the point) for `FIXED`/`NUMBER`.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub scale: Option<i32>,
    /// Total precision for `FIXED`/`NUMBER`.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub precision: Option<i32>,
    /// Whether the column is nullable (distinct from the `nullable` query param).
    pub nullable: bool,
    /// Declared character length for `TEXT`-family columns.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub length: Option<i64>,
    /// Declared byte length.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub byte_length: Option<i64>,
    /// Source database, when reported.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub database: Option<String>,
    /// Source schema, when reported.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub schema: Option<String>,
    /// Source table, when reported.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub table: Option<String>,
    /// Collation specifier, when set.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub collation: Option<String>,
}

/// The size of one result partition. `numRows` on the parent
/// [`ResultSetMetaData`] is the total; these are per-partition.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PartitionInfo {
    /// Rows in this partition.
    pub row_count: i64,
    /// Compressed (gzip) byte size. **Optional**: the live SQL API omits
    /// `compressedSize` for inline/uncompressed partition 0 (observed against a
    /// real account, 2026-06-25 — a `SELECT` returns `{"rowCount":N,
    /// "uncompressedSize":B}` with no `compressedSize`). A required field here
    /// made every live response fail to decode (`missing field compressedSize`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compressed_size: Option<i64>,
    /// Uncompressed byte size. Optional for the same reason (Snowflake omits
    /// either size field depending on partition encoding).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uncompressed_size: Option<i64>,
}

/// A `202 Accepted` still-running status — the poll-again signal. Re-`GET` the
/// handle (or [`QueryStatus::statement_status_url`]) until it returns `200`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct QueryStatus {
    /// Snowflake status code.
    pub code: String,
    /// SQLSTATE, when present.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub sql_state: Option<String>,
    /// Human-readable message, when present.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub message: Option<String>,
    /// The statement handle to keep polling.
    pub statement_handle: StatementHandle,
    /// Relative URL to re-`GET`.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub statement_status_url: Option<String>,
}

/// A `408` (statement timeout) or `422` (statement failed) body. The HTTP status
/// distinguishes the two — `408` is a typed timeout, `422` a SQL
/// compile/execution failure — so the same shape carries both.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct QueryFailureStatus {
    /// Snowflake error code.
    pub code: String,
    /// SQLSTATE, when present.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub sql_state: Option<String>,
    /// Human-readable failure message.
    pub message: String,
    /// The statement handle, when one was assigned before failure.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub statement_handle: Option<StatementHandle>,
}

/// The body returned by `POST /api/v2/statements/{handle}/cancel`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StatementCancelResponse {
    /// Snowflake status code for the cancel.
    pub code: String,
    /// Human-readable message, when present.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub message: Option<String>,
    /// The cancelled statement's handle, when echoed.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub statement_handle: Option<StatementHandle>,
}

impl StatementCancelResponse {
    /// Validate a cancellation acknowledgement received with HTTP 200.
    ///
    /// Snowflake documents success codes `000604` and `0`. Other codes leave
    /// remote termination unconfirmed. An echoed handle must identify the
    /// requested statement; the echo itself is optional.
    /// Untrusted response fields are never included in validation errors.
    ///
    /// Source: <https://docs.snowflake.com/en/developer-guide/sql-api/reference>,
    /// "CancelStatus", consulted 2026-12-14.
    pub fn parse_acknowledgement(
        body: &[u8],
        expected_handle: &StatementHandle,
    ) -> Result<Self, SnowflakeError> {
        let response: Self = serde_json::from_slice(body).map_err(|_| {
            SnowflakeError::new(
                SnowflakeErrorCode::UpstreamError,
                "Snowflake returned an invalid cancellation acknowledgement; remote termination is unconfirmed",
            )
        })?;
        if !matches!(response.code.as_str(), "000604" | "0") {
            return Err(SnowflakeError::new(
                SnowflakeErrorCode::UpstreamError,
                "Snowflake's response did not acknowledge cancellation; remote termination is unconfirmed",
            ));
        }
        if expected_handle.as_str().is_empty()
            || response
                .statement_handle
                .as_ref()
                .is_some_and(|actual| actual != expected_handle)
        {
            return Err(SnowflakeError::new(
                SnowflakeErrorCode::UpstreamError,
                "Snowflake returned a cancellation acknowledgement with an invalid statement identity; remote termination is unconfirmed",
            ));
        }
        Ok(response)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn documented_cancel_codes_accept_matching_or_absent_handle_echoes() {
        const HANDLE: &str = "019c07bc-0000-df4f-0000-001000067c3e";
        let handle = StatementHandle::new(HANDLE);
        for code in ["000604", "0"] {
            for echoed_handle in [Some(HANDLE), None] {
                let body = serde_json::json!({
                    "code": code,
                    "message": "SQL execution canceled",
                    "statementHandle": echoed_handle,
                    "sqlState": if code == "000604" { "57014" } else { "" },
                    "additionalFutureField": true,
                })
                .to_string();
                assert!(
                    StatementCancelResponse::parse_acknowledgement(body.as_bytes(), &handle)
                        .is_ok(),
                    "documented cancellation code {code} must be accepted"
                );
            }
        }
        assert!(
            StatementCancelResponse::parse_acknowledgement(br#"{"code":"0"}"#, &handle).is_ok()
        );
    }

    #[test]
    fn incomplete_or_unrelated_cancel_responses_cannot_acknowledge_success() {
        const CANARY: &str = "sfpat_cancelAcknowledgementCanary0123456789";
        let handle = StatementHandle::new("019c07bc-0000-df4f-0000-001000067c3e");
        let mut bodies = vec![
            Vec::new(),
            CANARY.as_bytes().to_vec(),
            b"[]".to_vec(),
            b"{}".to_vec(),
            br#"{"code":0}"#.to_vec(),
            br#"{"code":"000604","statementHandle":7}"#.to_vec(),
            br#"{"code":"000604","code":"0"}"#.to_vec(),
            vec![0xff],
        ];
        for code in ["", "090001", "333334", "000709", "000000", CANARY] {
            bodies.push(
                serde_json::json!({"code": code, "message": CANARY})
                    .to_string()
                    .into_bytes(),
            );
        }
        for wrong_handle in ["", "a-different-statement", CANARY] {
            bodies.push(
                serde_json::json!({
                    "code": "000604",
                    "statementHandle": wrong_handle,
                    "message": CANARY,
                })
                .to_string()
                .into_bytes(),
            );
        }
        for body in bodies {
            let error = StatementCancelResponse::parse_acknowledgement(&body, &handle).err();
            assert!(
                error.as_ref().is_some_and(|error| {
                    error.code == SnowflakeErrorCode::UpstreamError
                        && error.message.contains("remote termination is unconfirmed")
                        && !error.message.contains(CANARY)
                        && !error.message.contains("a-different-statement")
                }),
                "untrusted cancellation bodies must produce a sanitized upstream error"
            );
        }
    }

    #[test]
    fn cancellation_cannot_be_acknowledged_without_a_target_handle() {
        assert!(
            StatementCancelResponse::parse_acknowledgement(
                br#"{"code":"000604"}"#,
                &StatementHandle::new(""),
            )
            .is_err()
        );
    }

    #[test]
    fn dml_counts_follow_the_statement_and_server_statistics() -> Result<(), serde_json::Error> {
        use WriteStatementKind::*;
        let mut result: ResultSet = serde_json::from_value(serde_json::json!({
            "resultSetMetaData": {
                "numRows": 1, "format": "jsonv2", "rowType": [
                    {"name": "number of rows updated", "type": "FIXED", "nullable": false},
                    {"name": "number of multi-joined rows updated", "type": "FIXED", "nullable": false}
                ]
            },
            "data": [["5", "2"]], "code": "090001", "statementHandle": "h1"
        }))?;
        assert_eq!(result.affected_rows(Update, &result.data), Some(5));
        // Partition zero may be empty while a fetched partition holds the summary.
        let assembled_rows = std::mem::take(&mut result.data);
        assert_eq!(result.affected_rows(Update, &assembled_rows), Some(5));
        result.data = assembled_rows;
        assert_eq!(result.affected_rows(Delete, &result.data), None);
        assert_eq!(result.affected_rows(Call, &result.data), None);
        result.stats = Some(serde_json::json!({
            "numRowsInserted": 3, "numRowsUpdated": 5, "numRowsDeleted": 1,
            "numDuplicateRowsUpdated": 2
        }));
        assert_eq!(result.affected_rows(Merge, &result.data), Some(9));
        assert_eq!(result.affected_rows(CopyIntoTable, &result.data), Some(3));
        assert_eq!(result.affected_rows(CopyIntoStage, &result.data), None);

        // A MERGE response can include only the actions its clauses executed.
        result.result_set_meta_data.row_type[1].name = "NUMBER OF ROWS DELETED".into();
        result.stats = Some(serde_json::json!({"numRowsInserted": 3}));
        assert_eq!(result.affected_rows(Merge, &result.data), Some(10));
        result.stats = None;
        assert_eq!(result.affected_rows(Merge, &result.data), Some(7));

        // Per-file COPY results contain numeric error and size fields and may
        // omit successful files. Never infer table-wide mutations from them.
        result.result_set_meta_data.row_type[0].name = "rows_loaded".into();
        assert_eq!(result.affected_rows(CopyIntoTable, &result.data), None);
        Ok(())
    }

    #[test]
    fn dml_counts_leave_invalid_or_ambiguous_evidence_unknown() -> Result<(), serde_json::Error> {
        use WriteStatementKind::*;
        let mut result: ResultSet = serde_json::from_value(serde_json::json!({
            "resultSetMetaData": {
                "numRows": 1, "format": "jsonv2", "rowType": [
                    {"name": "number of rows inserted", "type": "FIXED", "nullable": false}
                ]
            },
            "data": [["0"]], "code": "090001", "statementHandle": "h1"
        }))?;
        assert_eq!(result.affected_rows(Insert, &result.data), Some(0));
        let duplicate = result.result_set_meta_data.row_type[0].clone();
        result.result_set_meta_data.row_type.push(duplicate);
        result.data[0].push(Some("3".into()));
        assert_eq!(result.affected_rows(Insert, &result.data), None);
        for value in [serde_json::json!(-1), serde_json::json!("bad"), Value::Null] {
            result.stats = Some(serde_json::json!({"numRowsInserted": value}));
            assert_eq!(result.affected_rows(Insert, &result.data), None);
        }
        result.stats = Some(serde_json::json!({
            "numRowsInserted": i64::MAX, "numRowsUpdated": 1, "numRowsDeleted": 0
        }));
        assert_eq!(result.affected_rows(Merge, &result.data), None);
        Ok(())
    }

    #[test]
    fn partition_count_is_at_least_one() {
        let result_empty = ResultSet {
            result_set_meta_data: ResultSetMetaData {
                num_rows: 0,
                format: "jsonv2".to_owned(),
                row_type: vec![],
                partition_info: vec![],
            },
            data: vec![],
            code: "090001".to_owned(),
            statement_handle: StatementHandle::new("h1"),
            statement_status_url: None,
            statement_handles: None,
            sql_state: None,
            message: None,
            request_id: None,
            created_on: None,
            stats: None,
        };
        assert_eq!(result_empty.partition_count(), 1);

        let mut result_multi = result_empty;
        result_multi.result_set_meta_data.partition_info = vec![
            PartitionInfo {
                row_count: 5,
                uncompressed_size: Some(100),
                compressed_size: Some(50),
            },
            PartitionInfo {
                row_count: 5,
                uncompressed_size: Some(100),
                compressed_size: Some(50),
            },
        ];
        assert_eq!(result_multi.partition_count(), 2);
    }

    #[test]
    fn result_set_helpers_and_flags() {
        let mut rs = ResultSet {
            result_set_meta_data: ResultSetMetaData {
                num_rows: 42,
                format: "jsonv2".to_owned(),
                row_type: vec![ColumnType {
                    name: "ID".to_owned(),
                    column_type: "FIXED".to_owned(),
                    scale: Some(0),
                    precision: Some(38),
                    nullable: false,
                    length: None,
                    byte_length: None,
                    database: None,
                    schema: None,
                    table: None,
                    collation: None,
                }],
                partition_info: vec![],
            },
            data: vec![],
            code: "090001".to_owned(),
            statement_handle: StatementHandle::new("h1"),
            statement_status_url: None,
            statement_handles: None,
            sql_state: None,
            message: None,
            request_id: None,
            created_on: None,
            stats: None,
        };

        assert_eq!(rs.total_rows(), 42);
        assert!(!rs.is_multi_statement());

        rs.statement_handles = Some(vec![]);
        assert!(!rs.is_multi_statement());

        rs.statement_handles = Some(vec![
            StatementHandle::new("sub-1"),
            StatementHandle::new("sub-2"),
        ]);
        assert!(rs.is_multi_statement());
    }

    #[test]
    fn partition_info_serde_matrix() -> Result<(), serde_json::Error> {
        // Minimal: rowCount only
        let minimal_json = r#"{"rowCount":100}"#;
        let p1: PartitionInfo = serde_json::from_str(minimal_json)?;
        assert_eq!(p1.row_count, 100);
        assert_eq!(p1.compressed_size, None);
        assert_eq!(p1.uncompressed_size, None);

        // Partition 0 inline pattern: rowCount + uncompressedSize (missing compressedSize)
        let inline_json = r#"{"rowCount":50,"uncompressedSize":2048}"#;
        let p2: PartitionInfo = serde_json::from_str(inline_json)?;
        assert_eq!(p2.row_count, 50);
        assert_eq!(p2.uncompressed_size, Some(2048));
        assert_eq!(p2.compressed_size, None);

        // Both sizes present
        let full_json = r#"{"rowCount":50,"compressedSize":512,"uncompressedSize":2048}"#;
        let p3: PartitionInfo = serde_json::from_str(full_json)?;
        assert_eq!(p3.row_count, 50);
        assert_eq!(p3.compressed_size, Some(512));
        assert_eq!(p3.uncompressed_size, Some(2048));

        let reserialized = serde_json::to_string(&p3)?;
        let roundtrip: PartitionInfo = serde_json::from_str(&reserialized)?;
        assert_eq!(roundtrip, p3);
        Ok(())
    }

    #[test]
    fn query_status_serde_roundtrip() -> Result<(), serde_json::Error> {
        let json = r#"{
            "code": "333334",
            "message": "Asynchronous execution in progress.",
            "statementHandle": "01b5a2e4-0000-0123-0000-000000000001",
            "statementStatusUrl": "/api/v2/statements/01b5a2e4-0000-0123-0000-000000000001",
            "sqlState": "00000"
        }"#;
        let qs: QueryStatus = serde_json::from_str(json)?;
        assert_eq!(qs.code, "333334");
        assert_eq!(
            qs.statement_handle.as_str(),
            "01b5a2e4-0000-0123-0000-000000000001"
        );
        assert_eq!(
            qs.statement_status_url.as_deref(),
            Some("/api/v2/statements/01b5a2e4-0000-0123-0000-000000000001")
        );
        assert_eq!(qs.sql_state.as_deref(), Some("00000"));
        assert_eq!(
            qs.message.as_deref(),
            Some("Asynchronous execution in progress.")
        );

        let reserialized = serde_json::to_string(&qs)?;
        let roundtrip: QueryStatus = serde_json::from_str(&reserialized)?;
        assert_eq!(roundtrip, qs);
        Ok(())
    }

    #[test]
    fn query_failure_status_serde_roundtrip() -> Result<(), serde_json::Error> {
        let json = r#"{
            "code": "002003",
            "sqlState": "42S02",
            "message": "SQL compilation error: Table 'DOES_NOT_EXIST' does not exist",
            "statementHandle": "01b5a2e4-0000-0123-0000-000000000002"
        }"#;
        let failure: QueryFailureStatus = serde_json::from_str(json)?;
        assert_eq!(failure.code, "002003");
        assert_eq!(failure.sql_state.as_deref(), Some("42S02"));
        assert_eq!(
            failure.statement_handle.as_ref().map(|h| h.as_str()),
            Some("01b5a2e4-0000-0123-0000-000000000002")
        );

        let reserialized = serde_json::to_string(&failure)?;
        let roundtrip: QueryFailureStatus = serde_json::from_str(&reserialized)?;
        assert_eq!(roundtrip, failure);
        Ok(())
    }

    #[test]
    fn statement_cancel_response_serde_roundtrip() -> Result<(), serde_json::Error> {
        let json = r#"{
            "code": "000604",
            "message": "Statement cancelled successfully.",
            "statementHandle": "01b5a2e4-0000-0123-0000-000000000003"
        }"#;
        let cancel: StatementCancelResponse = serde_json::from_str(json)?;
        assert_eq!(cancel.code, "000604");
        assert_eq!(
            cancel.message.as_deref(),
            Some("Statement cancelled successfully.")
        );
        assert_eq!(
            cancel.statement_handle.as_ref().map(|h| h.as_str()),
            Some("01b5a2e4-0000-0123-0000-000000000003")
        );

        let reserialized = serde_json::to_string(&cancel)?;
        let roundtrip: StatementCancelResponse = serde_json::from_str(&reserialized)?;
        assert_eq!(roundtrip, cancel);
        Ok(())
    }

    #[test]
    fn full_result_set_serde_roundtrip() -> Result<(), serde_json::Error> {
        let json = r#"{
            "resultSetMetaData": {
                "numRows": 2,
                "format": "jsonv2",
                "rowType": [
                    {
                        "name": "ID",
                        "type": "FIXED",
                        "scale": 0,
                        "precision": 38,
                        "nullable": false,
                        "database": "TEST_DB",
                        "schema": "PUBLIC",
                        "table": "USERS"
                    },
                    {
                        "name": "NAME",
                        "type": "TEXT",
                        "nullable": true,
                        "length": 16777216,
                        "byteLength": 16777216,
                        "collation": "en-ci"
                    }
                ],
                "partitionInfo": [
                    {"rowCount": 2, "uncompressedSize": 128}
                ]
            },
            "data": [
                ["1", "Alice"],
                ["2", null]
            ],
            "code": "090001",
            "statementHandle": "stmt-abc",
            "statementStatusUrl": "/api/v2/statements/stmt-abc",
            "statementHandles": ["stmt-abc"],
            "sqlState": "00000",
            "message": "Statement executed successfully.",
            "requestId": "req-xyz",
            "createdOn": 1700000000000,
            "stats": {"scanBytes": 1024}
        }"#;

        let rs: ResultSet = serde_json::from_str(json)?;
        assert_eq!(rs.total_rows(), 2);
        assert_eq!(rs.partition_count(), 1);
        assert!(rs.is_multi_statement());
        assert_eq!(rs.data.len(), 2);
        assert_eq!(
            rs.data[0],
            vec![Some("1".to_owned()), Some("Alice".to_owned())]
        );
        assert_eq!(rs.data[1], vec![Some("2".to_owned()), None]);
        assert_eq!(rs.created_on, Some(1700000000000));
        assert!(rs.stats.is_some());

        let reserialized = serde_json::to_string(&rs)?;
        let roundtrip: ResultSet = serde_json::from_str(&reserialized)?;
        assert_eq!(roundtrip, rs);
        Ok(())
    }
}
