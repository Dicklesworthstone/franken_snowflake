//! Bounded discovery of named file formats attached to stages.
//!
//! INFORMATION_SCHEMA.STAGES has no file-format column. Run DESCRIBE STAGE
//! only for the stages discovered by the inventory pass, then retain the
//! STAGE_FILE_FORMAT properties. Credentials, locations and other descriptor
//! values are never copied into the catalog or into diagnostics.
//!
//! Protocol references (consulted 2026-12-01):
//! https://docs.snowflake.com/en/sql-reference/sql/desc-stage
//! https://docs.snowflake.com/en/sql-reference/sql/create-stage
//! Snowflake's own provider also decodes FORMAT_NAME and its escaped quotes:
//! https://github.com/snowflakedb/terraform-provider-snowflake/blob/main/pkg/sdk/stages_ext.go

use std::collections::BTreeSet;

use franken_snowflake_sqlapi::lifecycle::CompletedStatement;
use franken_snowflake_sqlapi::request::SubmitStatementRequest;

use crate::discovery::{
    BuiltStatement, CatalogDiscoveryInput, rows_from_completed, statement_request,
};
use crate::model::{CatalogRelation, CatalogSnapshot, DiscoveryGap, DiscoveryGapKind, ObjectRef};
use crate::planner::quote_identifier;
use crate::relations::{RelationOutcome, parse_object_path};

/// Stage descriptions read by default, one statement per stage.
pub const DEFAULT_STAGE_FORMAT_LIMIT: usize = 25;
/// Maximum stage descriptions in one scan.
pub const MAX_STAGE_FORMAT_LIMIT: usize = 500;
/// Stable source label for discovery gaps.
pub const STAGE_FORMAT_SOURCE: &str = "stage_file_formats";
/// Documentation surfaced with discovery findings.
pub const STAGE_FORMAT_DOCUMENTATION: &str =
    "https://docs.snowflake.com/en/sql-reference/sql/desc-stage";

/// A descriptor request bound to one exact inventory identity.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StageFormatStatement {
    /// Exact stage identity, preserved independently of response properties.
    pub stage: ObjectRef,
    /// The safely quoted, time-bounded SQL API request.
    pub request: SubmitStatementRequest,
}

/// Follow-up statements and any known coverage limit.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StageFormatPlan {
    /// Statements in deterministic stage-name order.
    pub statements: Vec<StageFormatStatement>,
    /// Omitted descriptions, including an explicit zero limit.
    pub gaps: Vec<DiscoveryGap>,
}

/// Plan descriptions after the STAGES inventory has been folded into a snapshot.
/// Positive stage identities remain usable when some other inventory rows were
/// unavailable; they never establish coverage for omitted stages.
#[must_use]
pub fn plan_stage_format_discovery(
    input: &CatalogDiscoveryInput,
    snapshot: &CatalogSnapshot,
    limit: usize,
) -> StageFormatPlan {
    let stages: BTreeSet<_> = snapshot
        .stages
        .iter()
        .map(|entry| &entry.stage)
        .filter(|stage| {
            !stage.database.is_empty()
                && !stage.schema.is_empty()
                && !stage.name.is_empty()
                && input.database.as_deref() == Some(stage.database.as_str())
                && input
                    .schema
                    .as_deref()
                    .is_none_or(|schema| schema == stage.schema)
        })
        .cloned()
        .collect();
    let read = stages.len().min(limit.min(MAX_STAGE_FORMAT_LIMIT));
    let mut plan = StageFormatPlan {
        statements: Vec::with_capacity(read),
        gaps: Vec::new(),
    };
    for stage in stages.iter().take(read) {
        plan.statements.push(StageFormatStatement {
            stage: stage.clone(),
            request: statement_request(
                input,
                BuiltStatement {
                    sql: format!(
                        "DESCRIBE STAGE {}.{}.{}",
                        quote_identifier(&stage.database),
                        quote_identifier(&stage.schema),
                        quote_identifier(&stage.name)
                    ),
                    binding_values: Vec::new(),
                },
            ),
        });
    }
    if read < stages.len() {
        plan.gaps.push(DiscoveryGap {
            source: STAGE_FORMAT_SOURCE.to_owned(),
            kind: if read == 0 {
                DiscoveryGapKind::Skipped
            } else {
                DiscoveryGapKind::Truncated
            },
            detail: format!(
                "named file formats inspected for {read} of {} stages; raise --max-stage-refs (at most {MAX_STAGE_FORMAT_LIMIT}) to read more",
                stages.len()
            ),
        });
    }
    plan
}

fn gap(stage: &ObjectRef, kind: DiscoveryGapKind, detail: &str) -> DiscoveryGap {
    DiscoveryGap {
        source: STAGE_FORMAT_SOURCE.to_owned(),
        kind,
        detail: format!("{}: {detail}", stage.qualified()),
    }
}

/// Fold descriptions without retaining the raw property rows. A successful
/// inline format records checked absence of a named dependency. Incomplete,
/// malformed or refused descriptions leave that absence unproven.
pub fn apply_stage_format_results(
    snapshot: &mut CatalogSnapshot,
    plan_gaps: Vec<DiscoveryGap>,
    results: Vec<(StageFormatStatement, RelationOutcome)>,
) {
    snapshot.gaps.extend(plan_gaps);
    let mut checked: BTreeSet<_> = snapshot.stage_formats_checked.iter().cloned().collect();
    let mut seen = BTreeSet::new();
    for (statement, outcome) in results {
        let stage = statement.stage;
        // Reapplication replaces this stage's earlier description, including
        // clearing a stale positive edge when the new description is unknown.
        snapshot.relations.retain(|relation| {
            !matches!(relation, CatalogRelation::StageUsesFileFormat { stage: owner, .. } if owner == &stage)
        });
        checked.remove(&stage);
        if !seen.insert(stage.clone()) || !snapshot.stages.iter().any(|entry| entry.stage == stage)
        {
            snapshot.gaps.push(gap(
                &stage,
                DiscoveryGapKind::Unresolved,
                "the descriptor target is duplicated or absent from the stage inventory",
            ));
            continue;
        }
        let parsed = match outcome {
            RelationOutcome::Completed(completed) => stage_format_reference(&stage, &completed),
            RelationOutcome::Failed(message) => {
                Err(gap(&stage, DiscoveryGapKind::Failed, &message))
            }
        };
        match parsed {
            Ok(format) => {
                checked.insert(stage.clone());
                if let Some(file_format) = format {
                    snapshot
                        .relations
                        .push(CatalogRelation::StageUsesFileFormat { stage, file_format });
                }
            }
            Err(error) => snapshot.gaps.push(error),
        }
    }
    snapshot.stage_formats_checked = checked.into_iter().collect();
    snapshot.relations.sort();
    snapshot.relations.dedup();
}

fn stage_format_reference(
    stage: &ObjectRef,
    completed: &CompletedStatement,
) -> Result<Option<ObjectRef>, DiscoveryGap> {
    let unresolved = |detail| gap(stage, DiscoveryGapKind::Unresolved, detail);
    if completed.is_partial()
        || usize::try_from(completed.result_set.total_rows()).ok() != Some(completed.rows.len())
    {
        return Err(gap(
            stage,
            DiscoveryGapKind::Truncated,
            "the description did not deliver every reported partition and row",
        ));
    }
    let columns = &completed.result_set.result_set_meta_data.row_type;
    if !["PARENT_PROPERTY", "PROPERTY", "PROPERTY_VALUE"]
        .iter()
        .all(|required| {
            columns
                .iter()
                .filter(|column| column.name.eq_ignore_ascii_case(required))
                .count()
                == 1
        })
        || completed.rows.iter().any(|row| row.len() != columns.len())
    {
        return Err(unresolved(
            "descriptor columns are missing, duplicated or inconsistent",
        ));
    }
    let rows = rows_from_completed(completed);
    let mut named = None;
    let mut inline_type = None;
    for row in &rows {
        let (Some(parent), Some(property)) = (row.get("PARENT_PROPERTY"), row.get("PROPERTY"))
        else {
            return Err(unresolved("a descriptor property has no identity"));
        };
        if parent.is_empty() || property.is_empty() {
            return Err(unresolved("a descriptor property has an empty identity"));
        }
        if !parent.eq_ignore_ascii_case("STAGE_FILE_FORMAT") {
            continue;
        }
        if property.eq_ignore_ascii_case("FORMAT_NAME") {
            let Some(value) = row.get("PROPERTY_VALUE").filter(|value| !value.is_empty()) else {
                return Err(unresolved("the named file format has no usable value"));
            };
            if named.replace(value).is_some() {
                return Err(unresolved(
                    "more than one named file-format property was returned",
                ));
            }
        } else if property.eq_ignore_ascii_case("TYPE") {
            let Some(value) = row.get("PROPERTY_VALUE").filter(|value| !value.is_empty()) else {
                return Err(unresolved(
                    "the inline file-format type has no usable value",
                ));
            };
            if inline_type.replace(value).is_some() {
                return Err(unresolved(
                    "more than one inline file-format type was returned",
                ));
            }
        }
    }
    if let Some(value) = named {
        // Preserve an already-valid quoted name exactly, including literal
        // backslashes. DESCRIBE may instead escape every identifier quote;
        // decode that representation only when the original cannot be parsed.
        return parse_object_path(value, &stage.database, &stage.schema)
            .or_else(|| {
                let decoded = value.replace(r#"\""#, "\"");
                parse_object_path(&decoded, &stage.database, &stage.schema)
            })
            .map(Some)
            .ok_or_else(|| unresolved("the named file-format identifier is malformed"));
    }
    if inline_type.is_some_and(|value| {
        ["CSV", "JSON", "AVRO", "ORC", "PARQUET", "XML", "CUSTOM"]
            .iter()
            .any(|known| value.eq_ignore_ascii_case(known))
    }) {
        return Ok(None);
    }
    Err(unresolved(
        "the description contains neither a named format nor a recognized inline format",
    ))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use crate::model::{DataSourceClass, Provenance, ProvenanceSource, StageEntry};
    use franken_snowflake_sqlapi::lifecycle::{PollPlan, Progress, StatementMachine};
    use franken_snowflake_sqlapi::status::ResponseClass;

    fn input() -> CatalogDiscoveryInput {
        CatalogDiscoveryInput {
            profile_id: "fixture".into(),
            profile_fingerprint: "fixture-profile".into(),
            database: Some("DB".into()),
            schema: Some("PUBLIC".into()),
            object: None,
            snapshot_id: "stage-scan".into(),
            discovered_at: "2026-12-01T00:00:00Z".into(),
            data_source: DataSourceClass::Fixture,
            command_id: "catalog.scan".into(),
            trace_id: "stage-fixture".into(),
            redactions_applied: Vec::new(),
        }
    }

    fn snapshot() -> CatalogSnapshot {
        let mut snapshot = CatalogSnapshot::empty(Provenance {
            source: ProvenanceSource::Fixture,
            data_source: DataSourceClass::Fixture,
            snapshot_id: "stage-scan".into(),
            discovered_at: "2026-12-01T00:00:00Z".into(),
            profile_fingerprint: "fixture-profile".into(),
            object_fingerprint: "DB.PUBLIC".into(),
            command_id: "catalog.scan".into(),
            trace_id: "stage-fixture".into(),
            redactions_applied: Vec::new(),
        });
        for name in ["B", "A"] {
            snapshot.stages.push(StageEntry {
                stage: ObjectRef::new("DB", "PUBLIC", name),
                stage_type: None,
                url: None,
                region: None,
                comment: None,
            });
        }
        snapshot.relations_discovered = true;
        snapshot
    }

    fn description(rows: &[(&str, &str, &str)]) -> CompletedStatement {
        let rows: Vec<_> = rows
            .iter()
            .map(|(parent, property, value)| serde_json::json!([parent, property, value]))
            .collect();
        let row_type: Vec<_> = ["parent_property", "property", "property_value"]
            .iter()
            .map(|name| serde_json::json!({"name": name, "type": "TEXT", "nullable": true}))
            .collect();
        let body = serde_json::json!({
            "resultSetMetaData": {
                "numRows": rows.len(),
                "format": "jsonv2",
                "rowType": row_type,
                "partitionInfo": [{"rowCount": rows.len(), "uncompressedSize": 1}]
            },
            "data": rows,
            "code": "090001",
            "statementHandle": "01b2c3d4-0000-0000-0000-00000000ff01"
        });
        let mut machine = StatementMachine::new(PollPlan::default());
        let Progress::Complete(completed) = machine
            .on_submit(
                ResponseClass::Completed,
                &serde_json::to_vec(&body).expect("body"),
            )
            .expect("descriptor result")
        else {
            panic!("description must complete");
        };
        completed
    }

    #[test]
    fn stage_descriptions_are_bounded_sorted_and_quote_exact_identifiers() {
        let mut snapshot = snapshot();
        snapshot.stages.push(snapshot.stages[0].clone());
        snapshot.stages.push(snapshot.stages[0].clone());
        snapshot.stages[0].stage.name = "B\"; DROP STAGE X;--".into();
        let plan = plan_stage_format_discovery(&input(), &snapshot, 1);
        assert_eq!(plan.statements.len(), 1);
        assert_eq!(plan.statements[0].stage.name, "A");
        assert_eq!(plan.gaps[0].kind, DiscoveryGapKind::Truncated);
        let plan = plan_stage_format_discovery(&input(), &snapshot, usize::MAX);
        assert_eq!(plan.statements.len(), 3);
        assert_eq!(
            plan.statements[2].request.statement,
            "DESCRIBE STAGE \"DB\".\"PUBLIC\".\"B\"\"; DROP STAGE X;--\""
        );
        assert_eq!(plan.statements[2].request.timeout, Some(60));
        assert!(plan.statements[2].request.bindings.is_none());
        let skipped = plan_stage_format_discovery(&input(), &snapshot, 0);
        assert!(skipped.statements.is_empty());
        assert_eq!(skipped.gaps[0].kind, DiscoveryGapKind::Skipped);
    }

    #[test]
    fn named_and_inline_formats_preserve_identity_without_retaining_credentials() {
        let mut snapshot = snapshot();
        let plan = plan_stage_format_discovery(&input(), &snapshot, 25);
        let named = description(&[
            (
                "STAGE_FILE_FORMAT",
                "FORMAT_NAME",
                r#"\"Other.DB\".\"Case\".\"Format.Name\""#,
            ),
            (
                "STAGE_CREDENTIALS",
                "AWS_SECRET_KEY",
                "never-retain-this-value",
            ),
        ]);
        let inline = description(&[("STAGE_FILE_FORMAT", "TYPE", "CSV")]);
        let results = plan
            .statements
            .into_iter()
            .zip([named, inline])
            .map(|(statement, completed)| (statement, RelationOutcome::Completed(completed)))
            .collect();
        apply_stage_format_results(&mut snapshot, plan.gaps, results);
        assert_eq!(snapshot.stage_formats_checked.len(), 2);
        assert_eq!(
            snapshot.relations,
            vec![CatalogRelation::StageUsesFileFormat {
                stage: ObjectRef::new("DB", "PUBLIC", "A"),
                file_format: ObjectRef::new("Other.DB", "Case", "Format.Name"),
            }]
        );
        assert!(snapshot.gaps.is_empty());
        assert!(
            !serde_json::to_string(&snapshot)
                .expect("snapshot")
                .contains("never-retain")
        );
        let legacy: CatalogSnapshot = serde_json::from_value(serde_json::json!({
            "schema_version": snapshot.schema_version,
            "provenance": snapshot.provenance,
        }))
        .expect("legacy snapshot");
        assert!(legacy.stage_formats_checked.is_empty());
    }

    #[test]
    fn a_valid_quoted_format_name_preserves_literal_backslashes_before_quotes() {
        let stage = ObjectRef::new("DB", "PUBLIC", "A");
        let completed = description(&[("STAGE_FILE_FORMAT", "FORMAT_NAME", r#""slash\""quote""#)]);
        assert_eq!(
            stage_format_reference(&stage, &completed).expect("quoted identifier"),
            Some(ObjectRef::new("DB", "PUBLIC", "slash\\\"quote")),
        );
    }

    #[test]
    fn incomplete_conflicting_or_refused_descriptions_cannot_prove_absence() {
        let good = description(&[("STAGE_FILE_FORMAT", "FORMAT_NAME", "fmt")]);
        let mut truncated = good.clone();
        truncated.total_partitions += 1;
        let mut duplicate_header = good.clone();
        duplicate_header.result_set.result_set_meta_data.row_type[0].name = "PROPERTY".into();
        let mut null_property = good.clone();
        null_property.rows[0][1] = None;
        let conflict = description(&[
            ("STAGE_FILE_FORMAT", "FORMAT_NAME", "FMT_A"),
            ("STAGE_FILE_FORMAT", "FORMAT_NAME", "FMT_B"),
        ]);
        let absent = description(&[("DIRECTORY", "ENABLE", "false")]);
        for outcome in [
            RelationOutcome::Completed(truncated),
            RelationOutcome::Completed(duplicate_header),
            RelationOutcome::Completed(null_property),
            RelationOutcome::Completed(conflict),
            RelationOutcome::Completed(absent),
            RelationOutcome::Failed("insufficient privileges".into()),
        ] {
            let mut snapshot = snapshot();
            let mut plan = plan_stage_format_discovery(&input(), &snapshot, 1);
            let statement = plan.statements.remove(0);
            apply_stage_format_results(&mut snapshot, Vec::new(), vec![(statement, outcome)]);
            assert!(snapshot.relations.is_empty());
            assert!(snapshot.stage_formats_checked.is_empty());
            assert_eq!(snapshot.gaps.len(), 1);
            assert_eq!(snapshot.gaps[0].source, STAGE_FORMAT_SOURCE);
        }
    }

    #[test]
    fn duplicate_descriptor_targets_invalidate_an_earlier_positive_result() {
        let mut snapshot = snapshot();
        let statement = plan_stage_format_discovery(&input(), &snapshot, 1)
            .statements
            .remove(0);
        let completed = description(&[("STAGE_FILE_FORMAT", "FORMAT_NAME", "FMT")]);
        apply_stage_format_results(
            &mut snapshot,
            Vec::new(),
            vec![
                (
                    statement.clone(),
                    RelationOutcome::Completed(completed.clone()),
                ),
                (statement, RelationOutcome::Completed(completed)),
            ],
        );
        assert!(snapshot.relations.is_empty());
        assert!(snapshot.stage_formats_checked.is_empty());
        assert_eq!(snapshot.gaps[0].kind, DiscoveryGapKind::Unresolved);
    }
}
