//! Pushed-down dataset profile projections and verified aggregate results.
//!
//! The same metric list generates SQL and validates its response: an incomplete
//! row or an unrelated result must never become a successful dataset profile.
//! Values retain the SQL API's nullable string representation; all statistics
//! are computed by Snowflake, not recomputed from locally fetched source rows.
//!
//! Snowflake references (consulted 2026-12-14):
//! https://docs.snowflake.com/en/sql-reference/identifiers-syntax
//! https://docs.snowflake.com/en/sql-reference/functions/count
//! https://docs.snowflake.com/en/sql-reference/functions/approx_count_distinct

use std::collections::BTreeSet;

use franken_snowflake_core::error::{SnowflakeError, SnowflakeErrorCode};
use franken_snowflake_sqlapi::lifecycle::CompletedStatement;

use crate::model::DtypeClass;
use crate::planner::quote_identifier;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum MetricKind {
    RowCount,
    ApproxDistinct,
    NullCount,
    Minimum,
    Maximum,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct ProfileMetric {
    alias: String,
    expression: String,
    kind: MetricKind,
}

/// One ordered projection shared by profile SQL generation and result parsing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProfileProjection {
    metrics: Vec<ProfileMetric>,
}

impl ProfileProjection {
    /// Profile the supplied exact catalog names and types. Callers choose and
    /// bound the columns before constructing the projection.
    #[must_use]
    pub fn new<'a>(columns: impl IntoIterator<Item = (&'a str, DtypeClass)>) -> Self {
        let mut metrics = vec![ProfileMetric {
            alias: "ROW_COUNT".to_owned(),
            expression: "COUNT(*)".to_owned(),
            kind: MetricKind::RowCount,
        }];
        for (column, dtype) in columns {
            let ident = quote_identifier(column);
            let mut metric = |suffix: &str, expression: String, kind| {
                metrics.push(ProfileMetric {
                    alias: format!("{column}__{suffix}"),
                    expression,
                    kind,
                });
            };
            metric(
                "approx_distinct",
                format!("APPROX_COUNT_DISTINCT({ident})"),
                MetricKind::ApproxDistinct,
            );
            metric(
                "null_count",
                format!("COUNT(*) - COUNT({ident})"),
                MetricKind::NullCount,
            );
            if matches!(
                dtype,
                DtypeClass::Number
                    | DtypeClass::Date
                    | DtypeClass::Time
                    | DtypeClass::Timestamp
                    | DtypeClass::String
                    | DtypeClass::Boolean
            ) {
                metric("min", format!("MIN({ident})"), MetricKind::Minimum);
                metric("max", format!("MAX({ident})"), MetricKind::Maximum);
            }
        }
        Self { metrics }
    }

    /// Quoted, ordered SELECT expressions for a single aggregate statement.
    #[must_use]
    pub fn select_list(&self) -> String {
        self.metrics
            .iter()
            .map(|metric| {
                format!(
                    "{} AS {}",
                    metric.expression,
                    quote_identifier(&metric.alias)
                )
            })
            .collect::<Vec<_>>()
            .join(", ")
    }

    /// Verify one complete aggregate result before exposing any statistics.
    ///
    /// Even an empty source table returns one aggregate row. Every generated
    /// alias and cell must be present in projection order. Normally quoted
    /// aliases retain exact case; a session with
    /// `QUOTED_IDENTIFIERS_IGNORE_CASE=TRUE` can uppercase them all. That form is
    /// accepted only if it cannot collapse distinct projected names. Returned
    /// labels and raw strings are preserved for the existing profile contract.
    /// Diagnostics deliberately contain no response labels or cell values.
    pub fn parse_result(
        &self,
        completed: &CompletedStatement,
    ) -> Result<Vec<(String, Option<String>)>, SnowflakeError> {
        if completed.result_set.is_multi_statement()
            || completed.is_partial()
            || completed.fetched_partitions != completed.total_partitions
            || usize::try_from(completed.total_partitions).ok()
                != Some(completed.result_set.partition_count())
        {
            return Err(metadata(
                "dataset profiling did not return one complete aggregate result",
            ));
        }
        let [row] = completed.rows.as_slice() else {
            return Err(metadata(
                "dataset profiling must return exactly one aggregate row, including for an empty table",
            ));
        };
        if completed.result_set.total_rows() != 1 {
            return Err(metadata(
                "dataset profiling reported an inconsistent aggregate row count",
            ));
        }
        let columns = &completed.result_set.result_set_meta_data.row_type;
        if columns.len() != self.metrics.len() || row.len() != self.metrics.len() {
            return Err(metadata(
                "dataset profiling is missing metrics or contains unexpected columns or cells",
            ));
        }
        let unique: BTreeSet<_> = columns.iter().map(|column| &column.name).collect();
        if unique.len() != columns.len() {
            return Err(metadata(
                "dataset profiling returned duplicate metric labels",
            ));
        }
        let exact = columns
            .iter()
            .zip(&self.metrics)
            .all(|(column, metric)| column.name == metric.alias);
        if !exact {
            let upper: Vec<_> = self
                .metrics
                .iter()
                .map(|metric| metric.alias.to_ascii_uppercase())
                .collect();
            if upper.iter().collect::<BTreeSet<_>>().len() != upper.len()
                || !columns
                    .iter()
                    .zip(&upper)
                    .all(|(column, alias)| &column.name == alias)
            {
                return Err(metadata(
                    "dataset profiling metric labels do not match the requested projection",
                ));
            }
        }

        let row_count = count(row[0].as_deref())?;
        for (metric, value) in self.metrics.iter().zip(row).skip(1) {
            if matches!(
                metric.kind,
                MetricKind::ApproxDistinct | MetricKind::NullCount
            ) {
                let count = count(value.as_deref())?;
                if metric.kind == MetricKind::NullCount && count > row_count {
                    return Err(metadata(
                        "dataset profiling returned a null count larger than its row count",
                    ));
                }
                // APPROX_COUNT_DISTINCT is an estimate and may exceed ROW_COUNT.
            }
        }
        Ok(columns
            .iter()
            .zip(row)
            .map(|(column, value)| (column.name.clone(), value.clone()))
            .collect())
    }
}

fn count(value: Option<&str>) -> Result<u128, SnowflakeError> {
    value
        .and_then(|value| value.parse::<u128>().ok())
        .ok_or_else(|| {
            metadata("dataset profiling count metrics must be non-null nonnegative integers")
        })
}

fn metadata(message: &str) -> SnowflakeError {
    SnowflakeError::new(SnowflakeErrorCode::MetadataError, message)
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;
    use franken_snowflake_core::ids::StatementHandle;
    use franken_snowflake_sqlapi::response::ResultSet;

    fn completed(labels: &[&str], values: &[Option<&str>]) -> CompletedStatement {
        let rows = vec![
            values
                .iter()
                .map(|value| value.map(str::to_owned))
                .collect::<Vec<_>>(),
        ];
        let result_set: ResultSet = serde_json::from_value(serde_json::json!({
            "resultSetMetaData": {
                "numRows": 1,
                "format": "jsonv2",
                "rowType": labels.iter().map(|label| serde_json::json!({
                    "name": label, "type": "FIXED", "nullable": true
                })).collect::<Vec<_>>(),
                "partitionInfo": [{"rowCount": 1, "uncompressedSize": 1}]
            },
            "data": rows,
            "code": "090001",
            "statementHandle": "profile-result"
        }))
        .expect("profile fixture");
        CompletedStatement {
            statement_handle: result_set.statement_handle.clone(),
            result_set,
            rows,
            raw_partitions: vec![],
            fetched_partitions: 1,
            total_partitions: 1,
        }
    }

    fn number_result() -> CompletedStatement {
        completed(
            &[
                "ROW_COUNT",
                "X__approx_distinct",
                "X__null_count",
                "X__min",
                "X__max",
            ],
            &[Some("3"), Some("2"), Some("1"), Some("1.25"), Some("2.50")],
        )
    }

    #[test]
    fn projection_quotes_identifiers_and_limits_min_max_to_supported_types() {
        let projection = ProfileProjection::new([
            (r#"Net, "USD""#, DtypeClass::Number),
            ("PAYLOAD", DtypeClass::Variant),
            ("BYTES", DtypeClass::Binary),
            ("UNKNOWN", DtypeClass::Unknown),
        ]);
        let sql = projection.select_list();
        assert!(sql.starts_with(r#"COUNT(*) AS "ROW_COUNT""#));
        assert!(sql.contains(r#"MIN("Net, ""USD""") AS "Net, ""USD""__min""#));
        for column in ["PAYLOAD", "BYTES", "UNKNOWN"] {
            assert!(sql.contains(&format!("APPROX_COUNT_DISTINCT(\"{column}\")")));
            assert!(!sql.contains(&format!("MIN(\"{column}\")")));
            assert!(!sql.contains(&format!("MAX(\"{column}\")")));
        }
    }

    #[test]
    fn complete_profile_preserves_exact_values_and_empty_table_statistics() {
        let projection = ProfileProjection::new([("X", DtypeClass::Number)]);
        let mut result = number_result();
        result.rows[0][0] = Some("99999999999999999999999999999999999999".to_owned());
        result.rows[0][3] = Some("12345678901234567890.123456789012345678".to_owned());
        let parsed = projection.parse_result(&result).expect("complete profile");
        assert_eq!(parsed[0].1, result.rows[0][0]);
        assert_eq!(parsed[3].1, result.rows[0][3]);

        result.rows[0] = vec![Some("0".to_owned()); 3];
        result.rows[0].extend([None, None]);
        let empty = projection
            .parse_result(&result)
            .expect("empty source table");
        assert_eq!(empty[0], ("ROW_COUNT".to_owned(), Some("0".to_owned())));
        assert_eq!(empty[3], ("X__min".to_owned(), None));
        assert_eq!(empty[4], ("X__max".to_owned(), None));
    }

    #[test]
    fn approximate_distinct_estimate_can_exceed_exact_row_count() {
        let projection = ProfileProjection::new([("X", DtypeClass::Number)]);
        let mut result = number_result();
        result.rows[0][1] = Some("4".to_owned());
        assert!(projection.parse_result(&result).is_ok());
        result.rows[0][2] = Some("4".to_owned());
        assert!(projection.parse_result(&result).is_err());
    }

    #[test]
    fn aliases_allow_consistent_uppercase_without_collapsing_quoted_columns() {
        let projection = ProfileProjection::new([("X", DtypeClass::Number)]);
        let mut result = number_result();
        for column in &mut result.result_set.result_set_meta_data.row_type {
            column.name.make_ascii_uppercase();
        }
        let parsed = projection
            .parse_result(&result)
            .expect("uppercase alias session");
        assert_eq!(parsed[3].0, "X__MIN");

        let distinct =
            ProfileProjection::new([("x", DtypeClass::Variant), ("X", DtypeClass::Variant)]);
        let mut result = completed(
            &[
                "ROW_COUNT",
                "x__approx_distinct",
                "x__null_count",
                "X__approx_distinct",
                "X__null_count",
            ],
            &[Some("3"), Some("2"), Some("1"), Some("3"), Some("0")],
        );
        let parsed = distinct
            .parse_result(&result)
            .expect("exact quoted aliases");
        assert_eq!(parsed[1].1.as_deref(), Some("2"));
        assert_eq!(parsed[3].1.as_deref(), Some("3"));
        for column in &mut result.result_set.result_set_meta_data.row_type {
            column.name.make_ascii_uppercase();
        }
        assert!(distinct.parse_result(&result).is_err());
    }

    #[test]
    fn rejects_incomplete_or_malformed_aggregate_results_without_echoing_values() {
        let projection = ProfileProjection::new([("X", DtypeClass::Number)]);
        let base = number_result();
        let mut cases = Vec::new();
        let mut add = |name: &str, mutate: fn(&mut CompletedStatement)| {
            let mut result = base.clone();
            mutate(&mut result);
            cases.push((name.to_owned(), result));
        };
        add("empty rows", |r| r.rows.clear());
        add("multiple rows", |r| r.rows.push(r.rows[0].clone()));
        add("reported zero rows", |r| {
            r.result_set.result_set_meta_data.num_rows = 0
        });
        add("reported extra row", |r| {
            r.result_set.result_set_meta_data.num_rows = 2
        });
        add("reported negative count", |r| {
            r.result_set.result_set_meta_data.num_rows = -1
        });
        add("partial fetch", |r| r.fetched_partitions = 0);
        add("missing partition", |r| r.total_partitions = 2);
        add("inconsistent partitions", |r| {
            r.fetched_partitions = 2;
            r.total_partitions = 2;
        });
        add("zero partitions", |r| {
            r.fetched_partitions = 0;
            r.total_partitions = 0;
        });
        add("multiple statements", |r| {
            r.result_set.statement_handles = Some(vec![StatementHandle::new("other-statement")])
        });
        add("missing metric", |r| {
            r.result_set.result_set_meta_data.row_type.pop();
            r.rows[0].pop();
        });
        add("extra metric", |r| {
            r.result_set
                .result_set_meta_data
                .row_type
                .push(r.result_set.result_set_meta_data.row_type[0].clone());
            r.rows[0].push(Some("private-profile-value".to_owned()));
        });
        add("missing cell", |r| {
            r.rows[0].pop();
        });
        add("extra cell", |r| {
            r.rows[0].push(Some("private-profile-value".to_owned()))
        });
        add("duplicate label", |r| {
            r.result_set.result_set_meta_data.row_type[1].name = "ROW_COUNT".to_owned()
        });
        add("unexpected label", |r| {
            r.result_set.result_set_meta_data.row_type[1].name = "private-profile-value".to_owned()
        });
        add("reordered labels", |r| {
            r.result_set.result_set_meta_data.row_type.swap(1, 2)
        });
        add("inconsistent case", |r| {
            r.result_set.result_set_meta_data.row_type[1]
                .name
                .make_ascii_uppercase()
        });
        add("null count cell", |r| r.rows[0][0] = None);
        add("negative count cell", |r| {
            r.rows[0][1] = Some("-1".to_owned())
        });
        add("fractional count cell", |r| {
            r.rows[0][2] = Some("0.5".to_owned())
        });
        add("text count cell", |r| {
            r.rows[0][0] = Some("private-profile-value".to_owned())
        });
        for (name, result) in cases {
            let error = projection.parse_result(&result).expect_err(&name);
            assert_eq!(error.code, SnowflakeErrorCode::MetadataError, "{name}");
            assert!(!error.message.contains("private-profile-value"), "{name}");
        }
    }
}
