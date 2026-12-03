//! Bounded, role-visible database/schema navigation through Snowflake SHOW.
//!
//! SHOW metadata does not need a running warehouse. A page asks for one extra
//! row so an exhausted page is distinguishable from one with a continuation.
//! Names and cursors retain their exact case; pagination never uses LIKE.
//!
//! Protocol references (consulted 2026-12-02):
//! https://docs.snowflake.com/en/sql-reference/sql/show-databases
//! https://docs.snowflake.com/en/sql-reference/sql/show-schemas
//! https://docs.snowflake.com/en/release-notes/2025/9_08
//! SHOW LIMIT supports bind variables. FROM is documented as a string literal,
//! so its value is quoted separately, including Snowflake backslash escapes.

use std::collections::BTreeMap;

use franken_snowflake_core::error::{SnowflakeError, SnowflakeErrorCode};
use franken_snowflake_sqlapi::lifecycle::CompletedStatement;
use franken_snowflake_sqlapi::request::{Binding, SubmitStatementRequest};
use serde::{Deserialize, Serialize};

use crate::planner::quote_identifier;

/// Names emitted per page when a caller does not choose a limit.
pub const DEFAULT_CATALOG_PAGE_SIZE: usize = 100;
/// Bound on emitted names, below SHOW's 10,000-row limit even with lookahead.
pub const MAX_CATALOG_PAGE_SIZE: usize = 1_000;

/// The namespace whose immediate children are being listed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CatalogListKind {
    /// Databases visible to the authenticated role.
    Databases,
    /// Schemas visible in one exact database.
    Schemas {
        /// Exact database name, without SQL identifier quotes.
        database: String,
    },
}

/// A validated SHOW request. Private fields keep its pagination bounds intact.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CatalogListRequest {
    kind: CatalogListKind,
    page_size: usize,
    from: Option<String>,
}

/// One positive, role-visible namespace identity.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CatalogListEntry {
    /// Exact object name, suitable for a subsequent request.
    pub name: String,
    /// Exact parent database for a schema entry.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub database: Option<String>,
    /// Object comment when SHOW provides it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub comment: Option<String>,
    /// Database kind when SHOW provides it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
}

/// One verified page, never an assertion about other roles' visibility.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CatalogListPage {
    /// At most the requested page size, in Snowflake's case-sensitive order.
    pub entries: Vec<CatalogListEntry>,
    /// True only when the response contained the extra lookahead row.
    pub has_more: bool,
    /// Last emitted name, present exactly when another page is known to exist.
    pub next_cursor: Option<String>,
}

impl CatalogListRequest {
    /// Validate the scope, page size and exact exclusive cursor before I/O.
    pub fn new(
        kind: CatalogListKind,
        page_size: usize,
        from: Option<String>,
    ) -> Result<Self, SnowflakeError> {
        if !(1..=MAX_CATALOG_PAGE_SIZE).contains(&page_size) {
            return Err(usage(format!(
                "--limit must be an integer from 1 to {MAX_CATALOG_PAGE_SIZE}"
            )));
        }
        if let CatalogListKind::Schemas { database } = &kind {
            validate_catalog_name("--database", database)?;
        }
        if let Some(cursor) = &from {
            validate_catalog_name("--from", cursor)?;
        }
        Ok(Self {
            kind,
            page_size,
            from,
        })
    }

    /// Requested namespace scope.
    #[must_use]
    pub fn kind(&self) -> &CatalogListKind {
        &self.kind
    }

    /// Maximum entries emitted to the caller.
    #[must_use]
    pub const fn page_size(&self) -> usize {
        self.page_size
    }

    /// Exact exclusive cursor supplied by the caller.
    #[must_use]
    pub fn from(&self) -> Option<&str> {
        self.from.as_deref()
    }

    /// Compile one finite, warehouse-independent SHOW statement.
    #[must_use]
    pub fn statement(&self) -> SubmitStatementRequest {
        let mut sql = match &self.kind {
            CatalogListKind::Databases => "SHOW DATABASES LIMIT ?".to_owned(),
            CatalogListKind::Schemas { database } => {
                format!(
                    "SHOW SCHEMAS IN DATABASE {} LIMIT ?",
                    quote_identifier(database)
                )
            }
        };
        if let Some(cursor) = &self.from {
            let literal = cursor.replace('\\', "\\\\").replace('\'', "''");
            sql.push_str(&format!(" FROM '{literal}'"));
        }
        let mut request = SubmitStatementRequest::new(sql);
        request.timeout = Some(60);
        request.bindings = Some(BTreeMap::from([(
            "1".to_owned(),
            Binding::new("FIXED", (self.page_size + 1).to_string()),
        )]));
        request
    }

    /// Decode a complete SHOW response. Missing metadata, incomplete results,
    /// scope mismatches and non-advancing cursors cannot masquerade as a final
    /// empty page or cause a caller to silently skip namespace identities.
    pub fn parse_page(
        &self,
        completed: &CompletedStatement,
    ) -> Result<CatalogListPage, SnowflakeError> {
        if completed.is_partial() || completed.result_set.is_multi_statement() {
            return Err(metadata(
                "catalog listing did not return one complete SHOW result",
            ));
        }
        let reported_rows = usize::try_from(completed.result_set.total_rows())
            .map_err(|_| metadata("catalog listing reported an invalid row count"))?;
        if reported_rows != completed.rows.len() {
            return Err(metadata(
                "catalog listing row count does not match its complete result",
            ));
        }
        if completed.rows.len() > self.page_size + 1 {
            return Err(metadata(
                "catalog listing exceeded its requested lookahead bound",
            ));
        }

        let columns = &completed.result_set.result_set_meta_data.row_type;
        let mut indices = BTreeMap::new();
        for (index, column) in columns.iter().enumerate() {
            let name = column.name.to_ascii_lowercase();
            if name.is_empty() || indices.insert(name, index).is_some() {
                return Err(metadata(
                    "catalog listing has empty or duplicate column labels",
                ));
            }
        }
        let name_index = indices
            .get("name")
            .copied()
            .ok_or_else(|| metadata("catalog listing is missing its name column"))?;
        let database_index = match &self.kind {
            CatalogListKind::Databases => None,
            CatalogListKind::Schemas { .. } => {
                Some(indices.get("database_name").copied().ok_or_else(|| {
                    metadata("schema listing is missing its database_name column")
                })?)
            }
        };
        let mut previous = self.from.as_deref();
        let mut entries = Vec::with_capacity(completed.rows.len());
        for row in &completed.rows {
            if row.len() != columns.len() {
                return Err(metadata(
                    "catalog listing row width does not match its metadata",
                ));
            }
            let name = row[name_index]
                .as_deref()
                .ok_or_else(|| metadata("catalog listing contains a null object name"))?;
            validate_catalog_name("catalog object name", name)
                .map_err(|_| metadata("catalog listing contains an invalid object name"))?;
            if previous.is_some_and(|previous| name <= previous) {
                return Err(metadata(
                    "catalog listing names are duplicated, unordered, or do not advance its cursor",
                ));
            }
            previous = Some(name);
            let database = match (&self.kind, database_index) {
                (CatalogListKind::Schemas { database }, Some(index)) => {
                    if row[index].as_deref() != Some(database.as_str()) {
                        return Err(metadata(
                            "schema listing contains a different database scope",
                        ));
                    }
                    Some(database.clone())
                }
                _ => None,
            };
            let optional = |label: &str| {
                indices
                    .get(label)
                    .and_then(|index| row[*index].as_ref())
                    .cloned()
            };
            entries.push(CatalogListEntry {
                name: name.to_owned(),
                database,
                comment: optional("comment"),
                kind: optional("kind"),
            });
        }
        let has_more = entries.len() > self.page_size;
        entries.truncate(self.page_size);
        let next_cursor = if has_more {
            entries.last().map(|entry| entry.name.clone())
        } else {
            None
        };
        Ok(CatalogListPage {
            entries,
            has_more,
            next_cursor,
        })
    }
}

/// Accept exact Snowflake object names, including quoted identifiers' spaces,
/// punctuation and Unicode. Callers pass the unquoted name, never SQL syntax.
pub fn validate_catalog_name(label: &str, value: &str) -> Result<(), SnowflakeError> {
    if value.is_empty() || value.chars().count() > 255 || value.chars().any(char::is_control) {
        return Err(usage(format!(
            "{label} must contain 1-255 characters without control characters"
        )));
    }
    Ok(())
}

fn usage(message: impl Into<String>) -> SnowflakeError {
    SnowflakeError::new(SnowflakeErrorCode::UsageError, message)
}

fn metadata(message: impl Into<String>) -> SnowflakeError {
    SnowflakeError::new(SnowflakeErrorCode::MetadataError, message)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use franken_snowflake_sqlapi::response::ResultSet;
    use serde_json::json;

    fn completed(
        columns: &[&str],
        rows: &[Vec<Option<&str>>],
    ) -> Result<CompletedStatement, serde_json::Error> {
        let row_type: Vec<_> = columns
            .iter()
            .map(|name| json!({"name": name, "type": "text", "nullable": true}))
            .collect();
        let result_set: ResultSet = serde_json::from_value(json!({
            "resultSetMetaData": {
                "numRows": rows.len(),
                "format": "jsonv2",
                "rowType": row_type,
                "partitionInfo": [{"rowCount": rows.len(), "uncompressedSize": 256}]
            },
            "data": rows,
            "code": "090001",
            "statementHandle": "catalog-navigation"
        }))?;
        Ok(CompletedStatement {
            statement_handle: result_set.statement_handle.clone(),
            rows: result_set.data.clone(),
            result_set,
            raw_partitions: Vec::new(),
            fetched_partitions: 1,
            total_partitions: 1,
        })
    }

    #[test]
    fn lookahead_cursor_is_the_last_emitted_name_without_skipping_the_extra_row()
    -> Result<(), Box<dyn std::error::Error>> {
        let request = CatalogListRequest::new(CatalogListKind::Databases, 2, None)?;
        let first = request.parse_page(&completed(
            &["name", "comment"],
            &[
                vec![Some("A"), None],
                vec![Some("B"), Some("second")],
                vec![Some("C"), None],
            ],
        )?)?;
        assert_eq!(first.entries.len(), 2);
        assert_eq!(first.entries[1].name, "B");
        assert!(first.has_more);
        assert_eq!(first.next_cursor.as_deref(), Some("B"));

        let next = CatalogListRequest::new(CatalogListKind::Databases, 2, first.next_cursor)?;
        let last = next.parse_page(&completed(&["NAME"], &[vec![Some("C")]])?)?;
        assert_eq!(last.entries[0].name, "C");
        assert!(!last.has_more);
        assert!(last.next_cursor.is_none());
        let empty = next.parse_page(&completed(&["name"], &[])?)?;
        assert!(empty.entries.is_empty());
        assert!(!empty.has_more);
        Ok(())
    }

    #[test]
    fn sql_keeps_quoted_names_and_cursors_inside_their_own_tokens()
    -> Result<(), Box<dyn std::error::Error>> {
        let request = CatalogListRequest::new(
            CatalogListKind::Schemas {
                database: "Data \"雪\"; DROP DATABASE X".to_owned(),
            },
            MAX_CATALOG_PAGE_SIZE,
            Some("O'Brien\\'; DROP SCHEMA X; --".to_owned()),
        )?;
        let statement = request.statement();
        assert_eq!(
            statement.statement,
            r#"SHOW SCHEMAS IN DATABASE "Data ""雪""; DROP DATABASE X" LIMIT ? FROM 'O''Brien\\''; DROP SCHEMA X; --'"#
        );
        assert_eq!(
            statement
                .bindings
                .as_ref()
                .and_then(|bindings| bindings.get("1")),
            Some(&Binding::new("FIXED", "1001"))
        );
        assert_eq!(statement.timeout, Some(60));
        assert!(statement.warehouse.is_none());
        assert!(statement.database.is_none());
        assert!(statement.schema.is_none());
        Ok(())
    }

    #[test]
    fn refuses_ambiguous_or_incomplete_pages_instead_of_claiming_exhaustion()
    -> Result<(), Box<dyn std::error::Error>> {
        let request = CatalogListRequest::new(CatalogListKind::Databases, 2, None)?;
        let mut partial = completed(&["name"], &[vec![Some("A")]])?;
        partial.total_partitions = 2;
        let mut wrong_count = completed(&["name"], &[vec![Some("A")]])?;
        wrong_count.result_set.result_set_meta_data.num_rows = 2;
        for result in [
            partial,
            wrong_count,
            completed(&["comment"], &[])?,
            completed(&["name", "NAME"], &[])?,
            completed(&["name"], &[vec![None]])?,
            completed(&["name"], &[vec![Some("A"), Some("extra")]])?,
            completed(&["name"], &[vec![Some("A")], vec![Some("A")]])?,
            completed(&["name"], &[vec![Some("B")], vec![Some("A")]])?,
            completed(
                &["name"],
                &[
                    vec![Some("A")],
                    vec![Some("B")],
                    vec![Some("C")],
                    vec![Some("D")],
                ],
            )?,
        ] {
            let error = request.parse_page(&result).expect_err("invalid page");
            assert_eq!(error.code, SnowflakeErrorCode::MetadataError);
        }
        let resumed = CatalogListRequest::new(CatalogListKind::Databases, 2, Some("B".to_owned()))?;
        assert!(
            resumed
                .parse_page(&completed(&["name"], &[vec![Some("B")]])?)
                .is_err()
        );
        Ok(())
    }

    #[test]
    fn schemas_keep_exact_database_scope_including_case_and_punctuation()
    -> Result<(), Box<dyn std::error::Error>> {
        let request = CatalogListRequest::new(
            CatalogListKind::Schemas {
                database: "Data \"雪\"".to_owned(),
            },
            2,
            None,
        )?;
        let page = request.parse_page(&completed(
            &["name", "database_name", "comment"],
            &[vec![Some("Mixed Schema"), Some("Data \"雪\""), None]],
        )?)?;
        assert_eq!(page.entries[0].database.as_deref(), Some("Data \"雪\""));
        assert!(
            request
                .parse_page(&completed(
                    &["name", "database_name"],
                    &[vec![Some("Mixed Schema"), Some("DATA \"雪\"")]],
                )?)
                .is_err()
        );
        assert!(request.parse_page(&completed(&["name"], &[])?).is_err());
        Ok(())
    }

    #[test]
    fn invalid_bounds_and_cursors_are_refused_before_submission() {
        for limit in [0, MAX_CATALOG_PAGE_SIZE + 1, usize::MAX] {
            assert!(CatalogListRequest::new(CatalogListKind::Databases, limit, None).is_err());
        }
        for name in ["".to_owned(), "A\nB".to_owned(), "x".repeat(256)] {
            assert!(
                CatalogListRequest::new(
                    CatalogListKind::Schemas {
                        database: name.clone()
                    },
                    10,
                    None,
                )
                .is_err()
            );
            assert!(CatalogListRequest::new(CatalogListKind::Databases, 10, Some(name)).is_err());
        }
        assert!(validate_catalog_name("--database", &"雪".repeat(255)).is_ok());
        assert!(validate_catalog_name("--database", "  exact name  ").is_ok());
    }
}
