//! The relation pass: primary and foreign keys, view dependencies, stages,
//! file formats, external-table sources and (opt-in) tags, layered onto a
//! TABLES/COLUMNS snapshot (reality-check bead G1).
//!
//! Like [`crate::discovery`], this module never touches the network: it plans
//! SQL API requests from a base snapshot and folds completed (or failed)
//! statements back into it. A source that fails becomes a typed
//! [`DiscoveryGap`], never a silent empty.
//!
//! Sources, per docs.snowflake.com (consulted 2026-09-24):
//!
//! - `SHOW PRIMARY KEYS IN SCHEMA <db>.<schema>` (sql-reference/sql/show-primary-keys):
//!   `database_name`, `schema_name`, `table_name`, `column_name`,
//!   `key_sequence`, `constraint_name`. SHOW takes no bind variables, so the
//!   scope is quoted identifiers.
//! - `INFORMATION_SCHEMA.TABLE_CONSTRAINTS` and `REFERENTIAL_CONSTRAINTS`
//!   (sql-reference/info-schema/table_constraints, .../referential_constraints):
//!   a foreign key's table and the table owning the key it references. Neither
//!   view maps key columns, so foreign keys are table level, and constraint
//!   names are not unique (the documented example shows one system-generated
//!   name on two tables), so an ambiguous name is reported, not guessed.
//! - `SHOW IMPORTED KEYS` supplies exact child/parent identities and ordered
//!   column pairs, including targets outside the scanned database. Command and
//!   10,000-row bound: https://docs.snowflake.com/en/developer-guide/sqlalchemy/sqlalchemy-reflection
//!   (consulted 2026-12-14). Output labels and `key_sequence` ordering verified
//!   read-only against Snowflake's official SQLAlchemy dialect, not copied:
//!   https://github.com/snowflakedb/snowflake-sqlalchemy/blob/main/src/snowflake/sqlalchemy/snowdialect.py
//!   (consulted 2026-12-14). The independent decoder below keeps exact names and
//!   groups by owner plus constraint; a constraint name alone is not an identity.
//! - `INFORMATION_SCHEMA.STAGES`, `FILE_FORMATS` and `EXTERNAL_TABLES`
//!   (sql-reference/info-schema/...): an external table's `LOCATION` and
//!   `FILE_FORMAT_NAME` name its stage and format.
//! - `GET_OBJECT_REFERENCES(DATABASE_NAME => .., SCHEMA_NAME => .., OBJECT_NAME => ..)`
//!   (sql-reference/functions/get_object_references): one call per view,
//!   returning the view's whole dependency closure; names are double-quoted
//!   inside the string arguments. The third output column is documented both
//!   as `OBJECT_NAME` and `VIEW_NAME`; either label identifies the queried view.
//! - `SNOWFLAKE.ACCOUNT_USAGE.TAG_REFERENCES` (sql-reference/account-usage/tag_references):
//!   opt-in; needs the GOVERNANCE_VIEWER database role (or equivalent) and
//!   lags up to two hours.

use std::collections::{BTreeMap, BTreeSet};

use franken_snowflake_sqlapi::lifecycle::CompletedStatement;
use franken_snowflake_sqlapi::request::SubmitStatementRequest;
use serde::{Deserialize, Serialize};

use crate::discovery::{
    BuiltStatement, CatalogDiscoveryInput, InformationSchemaRow, build_statement,
    rows_from_completed, statement_request,
};
use crate::model::{
    CatalogRelation, CatalogSnapshot, DatasetKind, DiscoveryGap, DiscoveryGapKind, FileFormatEntry,
    ForeignKey, ForeignKeyColumnPair, ObjectRef, PrimaryKey, StageEntry, TagAssignment,
};
use crate::planner::quote_identifier;

/// Views whose dependencies one scan reads by default (one statement each).
pub const DEFAULT_VIEW_REFERENCE_LIMIT: usize = 25;

/// The most views one scan may read dependencies for.
pub const MAX_VIEW_REFERENCE_LIMIT: usize = 500;

/// One metadata source of the relation pass.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RelationSource {
    /// `SHOW PRIMARY KEYS`.
    PrimaryKeys,
    /// `SHOW IMPORTED KEYS`, including ordered child/parent column pairs.
    ImportedKeys,
    /// `INFORMATION_SCHEMA.TABLE_CONSTRAINTS`.
    TableConstraints,
    /// `INFORMATION_SCHEMA.REFERENTIAL_CONSTRAINTS`.
    ReferentialConstraints,
    /// `INFORMATION_SCHEMA.STAGES`.
    Stages,
    /// `INFORMATION_SCHEMA.FILE_FORMATS`.
    FileFormats,
    /// `INFORMATION_SCHEMA.EXTERNAL_TABLES`.
    ExternalTables,
    /// `GET_OBJECT_REFERENCES`, one statement per view.
    ObjectReferences,
    /// `SNOWFLAKE.ACCOUNT_USAGE.TAG_REFERENCES`.
    TagReferences,
}

impl RelationSource {
    /// Stable label used in gaps and envelopes.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PrimaryKeys => "primary_keys",
            Self::ImportedKeys => "imported_keys",
            Self::TableConstraints => "table_constraints",
            Self::ReferentialConstraints => "referential_constraints",
            Self::Stages => "stages",
            Self::FileFormats => "file_formats",
            Self::ExternalTables => "external_tables",
            Self::ObjectReferences => "object_references",
            Self::TagReferences => "tag_references",
        }
    }

    /// Where the source's shape is documented.
    #[must_use]
    pub const fn documentation(self) -> &'static str {
        match self {
            Self::PrimaryKeys => {
                "https://docs.snowflake.com/en/sql-reference/sql/show-primary-keys"
            }
            Self::ImportedKeys => {
                "https://docs.snowflake.com/en/developer-guide/sqlalchemy/sqlalchemy-reflection"
            }
            Self::TableConstraints => {
                "https://docs.snowflake.com/en/sql-reference/info-schema/table_constraints"
            }
            Self::ReferentialConstraints => {
                "https://docs.snowflake.com/en/sql-reference/info-schema/referential_constraints"
            }
            Self::Stages => "https://docs.snowflake.com/en/sql-reference/info-schema/stages",
            Self::FileFormats => {
                "https://docs.snowflake.com/en/sql-reference/info-schema/file_formats"
            }
            Self::ExternalTables => {
                "https://docs.snowflake.com/en/sql-reference/info-schema/external_tables"
            }
            Self::ObjectReferences => {
                "https://docs.snowflake.com/en/sql-reference/functions/get_object_references"
            }
            Self::TagReferences => {
                "https://docs.snowflake.com/en/sql-reference/account-usage/tag_references"
            }
        }
    }
}

/// What the relation pass reads beyond its defaults.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RelationOptions {
    /// Views to read dependencies for, one statement each (0 skips them).
    pub view_reference_limit: usize,
    /// Bounded DESCRIBE STAGE requests for named file formats (0 skips them).
    pub stage_format_limit: usize,
    /// Read tag assignments from `SNOWFLAKE.ACCOUNT_USAGE.TAG_REFERENCES`.
    pub tags: bool,
}

impl Default for RelationOptions {
    fn default() -> Self {
        Self {
            view_reference_limit: DEFAULT_VIEW_REFERENCE_LIMIT,
            stage_format_limit: crate::stage_formats::DEFAULT_STAGE_FORMAT_LIMIT,
            tags: false,
        }
    }
}

/// One planned relation statement.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelationStatement {
    /// The metadata source it reads.
    pub source: RelationSource,
    /// The view an [`RelationSource::ObjectReferences`] statement reads.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub view: Option<ObjectRef>,
    /// The SQL API submit request.
    pub request: SubmitStatementRequest,
}

/// The planned statements, in execution order, and the gaps known before
/// any of them runs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RelationPlan {
    /// Statements to run.
    pub statements: Vec<RelationStatement>,
    /// Sources skipped or truncated by the options.
    pub gaps: Vec<DiscoveryGap>,
}

/// A planned statement's result: its rows, or the failure Snowflake reported
/// for it (a SQL error such as insufficient privileges). Transport, auth and
/// cancellation errors are not outcomes: they end the scan.
// One value per statement, built once and consumed by `apply_relation_results`;
// boxing the completed statement would buy nothing.
#[allow(clippy::large_enum_variant)]
#[derive(Clone, Debug, PartialEq)]
pub enum RelationOutcome {
    /// The statement completed.
    Completed(CompletedStatement),
    /// Snowflake rejected the statement with this message.
    Failed(String),
}

/// Plan the relation pass for the database/schema a base snapshot covers.
/// Views come from the snapshot (one dependency statement each, bounded by
/// the options); external tables are only listed when the snapshot has one.
#[must_use]
pub fn plan_relation_discovery(
    input: &CatalogDiscoveryInput,
    snapshot: &CatalogSnapshot,
    options: RelationOptions,
) -> RelationPlan {
    let mut plan = RelationPlan {
        statements: Vec::new(),
        gaps: Vec::new(),
    };
    let Some(database) = input.database.as_deref() else {
        plan.gaps.push(DiscoveryGap {
            source: "relations".to_owned(),
            kind: DiscoveryGapKind::Skipped,
            detail: "the relation pass needs a database scope".to_owned(),
        });
        return plan;
    };
    let schema = input.schema.as_deref();
    let push = |plan: &mut RelationPlan, source, built| {
        plan.statements.push(RelationStatement {
            source,
            view: None,
            request: statement_request(input, built),
        });
    };

    let scope = match schema {
        Some(schema) => format!(
            "SCHEMA {}.{}",
            quote_identifier(database),
            quote_identifier(schema)
        ),
        None => format!("DATABASE {}", quote_identifier(database)),
    };
    push(
        &mut plan,
        RelationSource::PrimaryKeys,
        BuiltStatement {
            sql: format!("SHOW PRIMARY KEYS IN {scope}"),
            binding_values: Vec::new(),
        },
    );
    let imported_scope = match (schema, input.object.as_deref()) {
        (Some(schema), Some(object)) => format!(
            "TABLE {}.{}.{}",
            quote_identifier(database),
            quote_identifier(schema),
            quote_identifier(object)
        ),
        _ => scope,
    };
    push(
        &mut plan,
        RelationSource::ImportedKeys,
        BuiltStatement {
            sql: format!("SHOW IMPORTED KEYS IN {imported_scope}"),
            binding_values: Vec::new(),
        },
    );
    // The referenced key may live in another schema of the database, so the
    // constraint listing spans the database; the foreign keys themselves are
    // the scanned schema's.
    push(
        &mut plan,
        RelationSource::TableConstraints,
        build_statement(
            "SELECT CONSTRAINT_CATALOG, CONSTRAINT_SCHEMA, CONSTRAINT_NAME, TABLE_CATALOG, TABLE_SCHEMA, TABLE_NAME, CONSTRAINT_TYPE FROM INFORMATION_SCHEMA.TABLE_CONSTRAINTS",
            &[("TABLE_CATALOG", Some(database))],
            "TABLE_SCHEMA, TABLE_NAME, CONSTRAINT_NAME",
        ),
    );
    push(
        &mut plan,
        RelationSource::ReferentialConstraints,
        build_statement(
            "SELECT CONSTRAINT_CATALOG, CONSTRAINT_SCHEMA, CONSTRAINT_NAME, UNIQUE_CONSTRAINT_CATALOG, UNIQUE_CONSTRAINT_SCHEMA, UNIQUE_CONSTRAINT_NAME FROM INFORMATION_SCHEMA.REFERENTIAL_CONSTRAINTS",
            &[
                ("CONSTRAINT_CATALOG", Some(database)),
                ("CONSTRAINT_SCHEMA", schema),
            ],
            "CONSTRAINT_SCHEMA, CONSTRAINT_NAME",
        ),
    );
    push(
        &mut plan,
        RelationSource::Stages,
        build_statement(
            "SELECT STAGE_CATALOG, STAGE_SCHEMA, STAGE_NAME, STAGE_URL, STAGE_REGION, STAGE_TYPE, COMMENT FROM INFORMATION_SCHEMA.STAGES",
            &[("STAGE_CATALOG", Some(database)), ("STAGE_SCHEMA", schema)],
            "STAGE_SCHEMA, STAGE_NAME",
        ),
    );
    push(
        &mut plan,
        RelationSource::FileFormats,
        build_statement(
            "SELECT FILE_FORMAT_CATALOG, FILE_FORMAT_SCHEMA, FILE_FORMAT_NAME, FILE_FORMAT_TYPE, COMMENT FROM INFORMATION_SCHEMA.FILE_FORMATS",
            &[
                ("FILE_FORMAT_CATALOG", Some(database)),
                ("FILE_FORMAT_SCHEMA", schema),
            ],
            "FILE_FORMAT_SCHEMA, FILE_FORMAT_NAME",
        ),
    );
    if snapshot
        .datasets
        .iter()
        .any(|dataset| dataset.kind == DatasetKind::ExternalTable)
    {
        push(
            &mut plan,
            RelationSource::ExternalTables,
            build_statement(
                "SELECT TABLE_CATALOG, TABLE_SCHEMA, TABLE_NAME, LOCATION, FILE_FORMAT_NAME, FILE_FORMAT_TYPE FROM INFORMATION_SCHEMA.EXTERNAL_TABLES",
                &[("TABLE_CATALOG", Some(database)), ("TABLE_SCHEMA", schema)],
                "TABLE_SCHEMA, TABLE_NAME",
            ),
        );
    }

    let views: Vec<ObjectRef> = snapshot
        .datasets
        .iter()
        .filter(|dataset| dataset.kind == DatasetKind::View)
        .map(|dataset| ObjectRef::new(&dataset.database, &dataset.schema, &dataset.object))
        .collect();
    let read = views.len().min(options.view_reference_limit);
    for view in views.iter().take(read) {
        plan.statements.push(RelationStatement {
            source: RelationSource::ObjectReferences,
            view: Some(view.clone()),
            request: statement_request(
                input,
                BuiltStatement {
                    sql: "SELECT * FROM TABLE(GET_OBJECT_REFERENCES(DATABASE_NAME => ?, SCHEMA_NAME => ?, OBJECT_NAME => ?))".to_owned(),
                    binding_values: vec![
                        quote_identifier(&view.database),
                        quote_identifier(&view.schema),
                        quote_identifier(&view.name),
                    ],
                },
            ),
        });
    }
    if read < views.len() {
        plan.gaps.push(DiscoveryGap {
            source: RelationSource::ObjectReferences.as_str().to_owned(),
            kind: if read == 0 {
                DiscoveryGapKind::Skipped
            } else {
                DiscoveryGapKind::Truncated
            },
            detail: format!(
                "view dependencies read for {read} of {} views (one statement per view); raise --max-view-refs (at most {MAX_VIEW_REFERENCE_LIMIT}) to read more",
                views.len()
            ),
        });
    }

    if options.tags {
        let mut sql = "SELECT TAG_DATABASE, TAG_SCHEMA, TAG_NAME, TAG_VALUE, OBJECT_DATABASE, OBJECT_SCHEMA, OBJECT_NAME, DOMAIN, COLUMN_NAME FROM SNOWFLAKE.ACCOUNT_USAGE.TAG_REFERENCES WHERE OBJECT_DELETED IS NULL AND OBJECT_DATABASE = ?".to_owned();
        let mut binding_values = vec![database.to_owned()];
        if let Some(schema) = schema {
            sql.push_str(" AND OBJECT_SCHEMA = ?");
            binding_values.push(schema.to_owned());
        }
        sql.push_str(
            " ORDER BY OBJECT_SCHEMA, OBJECT_NAME, COLUMN_NAME, TAG_DATABASE, TAG_SCHEMA, TAG_NAME",
        );
        push(
            &mut plan,
            RelationSource::TagReferences,
            BuiltStatement {
                sql,
                binding_values,
            },
        );
    } else {
        plan.gaps.push(DiscoveryGap {
            source: RelationSource::TagReferences.as_str().to_owned(),
            kind: DiscoveryGapKind::Skipped,
            detail: "tags are opt-in (--tags): they come from SNOWFLAKE.ACCOUNT_USAGE.TAG_REFERENCES, which needs the GOVERNANCE_VIEWER database role and lags up to two hours".to_owned(),
        });
    }
    plan
}

/// Fold the relation statements' outcomes into `snapshot`. `plan_gaps` are
/// the plan's own gaps; every failed statement adds a
/// [`DiscoveryGapKind::Failed`] gap naming its source, and foreign keys whose
/// constraint names do not resolve to exactly one table add an
/// [`DiscoveryGapKind::Unresolved`] gap instead of a guessed edge.
pub fn apply_relation_results(
    snapshot: &mut CatalogSnapshot,
    plan_gaps: Vec<DiscoveryGap>,
    results: Vec<(RelationStatement, RelationOutcome)>,
) {
    // A new relation pass cannot reuse descriptor coverage from an older
    // inventory. Omitted or failed follow-up descriptions must remain unknown.
    snapshot.stage_formats_checked.clear();
    snapshot.foreign_keys.clear();
    snapshot.foreign_key_inventory_complete = false;
    let mut gaps = plan_gaps;
    let mut rows: BTreeMap<RelationSource, Vec<InformationSchemaRow>> = BTreeMap::new();
    let mut complete = BTreeMap::<RelationSource, bool>::new();
    let mut relations = BTreeSet::new();
    let mut checked_views = BTreeMap::new();
    for (statement, outcome) in results {
        if statement.source == RelationSource::ObjectReferences {
            let Some(view) = statement.view else {
                gaps.push(DiscoveryGap {
                    source: statement.source.as_str().to_owned(),
                    kind: DiscoveryGapKind::Unresolved,
                    detail: "view reference request lacks a view identity".to_owned(),
                });
                continue;
            };
            let problem = match outcome {
                RelationOutcome::Completed(completed) => {
                    collect_view_references(&view, &completed, &mut relations)
                }
                RelationOutcome::Failed(message) => Some((DiscoveryGapKind::Failed, message)),
            };
            let verified = checked_views.entry(view.clone()).or_insert(true);
            if let Some((kind, detail)) = problem {
                *verified = false;
                gaps.push(DiscoveryGap {
                    source: statement.source.as_str().to_owned(),
                    kind,
                    detail: format!("{}: {detail}", view.qualified()),
                });
            }
            continue;
        }
        match outcome {
            RelationOutcome::Completed(completed) => {
                let completed_rows = rows_from_completed(&completed);
                let gap = relation_result_gap(
                    statement.source,
                    &completed,
                    &completed_rows,
                    snapshot.discovery_scope.as_ref(),
                );
                complete
                    .entry(statement.source)
                    .and_modify(|complete| *complete &= gap.is_none())
                    .or_insert(gap.is_none());
                if let Some(gap) = gap {
                    gaps.push(gap);
                }
                rows.entry(statement.source)
                    .or_default()
                    .extend(completed_rows);
            }
            RelationOutcome::Failed(message) => {
                complete.insert(statement.source, false);
                gaps.push(DiscoveryGap {
                    source: statement.source.as_str().to_owned(),
                    kind: DiscoveryGapKind::Failed,
                    detail: message,
                });
            }
        }
    }
    let source_rows = |source| rows.get(&source).map(Vec::as_slice).unwrap_or_default();

    // Row counts alone cannot prove a key or the uniqueness of a constraint
    // name: silently dropping a malformed row could change either conclusion.
    for source in [
        RelationSource::PrimaryKeys,
        RelationSource::TableConstraints,
        RelationSource::ReferentialConstraints,
    ] {
        if rows.contains_key(&source)
            && let Some(detail) = key_relation_rows_gap(
                source,
                source_rows(source),
                snapshot.discovery_scope.as_ref(),
            )
        {
            complete.insert(source, false);
            gaps.push(DiscoveryGap {
                source: source.as_str().to_owned(),
                kind: DiscoveryGapKind::Unresolved,
                detail: detail.to_owned(),
            });
        }
    }

    // An omitted row may be another column of any composite key.
    snapshot.primary_keys = if complete.get(&RelationSource::PrimaryKeys) == Some(&true) {
        primary_keys(source_rows(RelationSource::PrimaryKeys))
    } else {
        Vec::new()
    };
    snapshot.stages = source_rows(RelationSource::Stages)
        .iter()
        .filter_map(stage_entry)
        .collect();
    snapshot.file_formats = source_rows(RelationSource::FileFormats)
        .iter()
        .filter_map(file_format_entry)
        .collect();

    let imported_keys_complete = complete.get(&RelationSource::ImportedKeys) == Some(&true)
        && !gaps.iter().any(|gap| {
            gap.source
                .eq_ignore_ascii_case(RelationSource::ImportedKeys.as_str())
                || gap.source.eq_ignore_ascii_case("relations")
        });
    if imported_keys_complete {
        match imported_keys(
            source_rows(RelationSource::ImportedKeys),
            snapshot.discovery_scope.as_ref(),
        ) {
            Ok(keys) => {
                snapshot.foreign_keys = keys;
                snapshot.foreign_key_inventory_complete = true;
            }
            Err(detail) => gaps.push(DiscoveryGap {
                source: RelationSource::ImportedKeys.as_str().to_owned(),
                kind: DiscoveryGapKind::Unresolved,
                detail: detail.to_owned(),
            }),
        }
    }
    if snapshot.foreign_key_inventory_complete {
        // This source names both endpoints directly. Do not guess a different
        // target by joining non-unique names in a separately timed listing.
        relations.extend(
            snapshot
                .foreign_keys
                .iter()
                .map(|key| CatalogRelation::ForeignKey {
                    from: key.from.clone(),
                    to: key.to.clone(),
                    constraint: key.constraint.clone(),
                }),
        );
    // The older table-level path remains useful if precise mapping discovery
    // failed or an older caller did not request it. It never supplies columns.
    // Its uniqueness proof requires the *whole* table-constraint inventory.
    } else if complete.get(&RelationSource::TableConstraints) == Some(&true)
        && !gaps.iter().any(|gap| {
            gap.source == RelationSource::ReferentialConstraints.as_str()
                && gap.kind == DiscoveryGapKind::Unresolved
        })
    {
        let (foreign_keys, unresolved) = foreign_keys(
            source_rows(RelationSource::TableConstraints),
            source_rows(RelationSource::ReferentialConstraints),
        );
        relations.extend(foreign_keys);
        if let Some(first) = unresolved.first() {
            gaps.push(DiscoveryGap {
                source: "foreign_keys".to_owned(),
                kind: DiscoveryGapKind::Unresolved,
                detail: format!(
                    "{} foreign key(s) whose constraint name does not identify exactly one table on each side (e.g. {first}); constraint names are not unique in Snowflake",
                    unresolved.len()
                ),
            });
        }
    }
    for row in source_rows(RelationSource::Stages) {
        if let Some(rel) = stage_relation(row) {
            relations.insert(rel);
        }
    }
    // A missing stage may be a more specific URL match. Named @stage references
    // remain usable even when URL inference is unavailable.
    let stage_candidates = if complete.get(&RelationSource::Stages) == Some(&true) {
        snapshot.stages.as_slice()
    } else {
        &[]
    };
    for row in source_rows(RelationSource::ExternalTables) {
        relations.extend(external_table_relations(row, stage_candidates));
    }
    snapshot.view_references_checked = checked_views
        .into_iter()
        .filter_map(|(view, complete)| complete.then_some(view))
        .collect();
    snapshot.relations = relations.into_iter().collect();

    let mut tags: Vec<TagAssignment> = source_rows(RelationSource::TagReferences)
        .iter()
        .filter_map(tag_assignment)
        .collect();
    tags.sort();
    tags.dedup();
    for column in &mut snapshot.columns {
        for tag in &tags {
            if tag.column.as_deref() == Some(column.column.as_str())
                && tag.object.database == column.database
                && tag.object.schema == column.schema
                && tag.object.name == column.object
            {
                column.tags.push(tag.label());
            }
        }
        column.tags.sort();
        column.tags.dedup();
    }
    snapshot.tags = tags;
    let inventory_proved = |source: RelationSource| {
        complete.get(&source) == Some(&true)
            && !gaps.iter().any(|gap| {
                gap.source.eq_ignore_ascii_case(source.as_str())
                    || gap.source.eq_ignore_ascii_case("relations")
            })
    };
    snapshot.primary_key_inventory_complete = inventory_proved(RelationSource::PrimaryKeys);
    snapshot.stage_inventory_complete = inventory_proved(RelationSource::Stages);
    snapshot.file_format_inventory_complete = inventory_proved(RelationSource::FileFormats);
    snapshot.gaps = gaps;
    snapshot.relations_discovered = true;
}

/// Both owner-column names appear in Snowflake's return contract and example:
/// https://docs.snowflake.com/en/sql-reference/functions/get_object_references
/// (consulted 2026-12-06). A malformed row cannot erase good observations from
/// the same response, but the result can establish absence only if all rows agree.
fn collect_view_references(
    view: &ObjectRef,
    completed: &CompletedStatement,
    relations: &mut BTreeSet<CatalogRelation>,
) -> Option<(DiscoveryGapKind, String)> {
    let columns = &completed.result_set.result_set_meta_data.row_type;
    // Resolve positions once. This also rejects duplicate aliases, including a
    // result containing both OBJECT_NAME and VIEW_NAME.
    let position = |names: &[&str]| {
        let mut found = columns.iter().enumerate().filter(|(_, column)| {
            names
                .iter()
                .any(|name| column.name.eq_ignore_ascii_case(name))
        });
        let (index, _) = found.next()?;
        found.next().is_none().then_some(index)
    };
    let [
        Some(db),
        Some(schema),
        Some(owner),
        Some(ref_db),
        Some(ref_schema),
        Some(ref_name),
        Some(ref_type),
    ] = [
        position(&["DATABASE_NAME"]),
        position(&["SCHEMA_NAME"]),
        position(&["OBJECT_NAME", "VIEW_NAME"]),
        position(&["REFERENCED_DATABASE_NAME"]),
        position(&["REFERENCED_SCHEMA_NAME"]),
        position(&["REFERENCED_OBJECT_NAME"]),
        position(&["REFERENCED_OBJECT_TYPE"]),
    ]
    else {
        return Some((
            DiscoveryGapKind::Unresolved,
            "missing or ambiguous view reference headers".to_owned(),
        ));
    };
    let mut valid = true;
    let mut sources = BTreeMap::new();
    for row in &completed.rows {
        if row.len() != columns.len()
            || row[db].as_deref() != Some(view.database.as_str())
            || row[schema].as_deref() != Some(view.schema.as_str())
            || row[owner].as_deref() != Some(view.name.as_str())
        {
            valid = false;
            continue;
        }
        let (Some(database), Some(schema), Some(name), Some(kind)) = (
            non_empty(row[ref_db].as_deref()),
            non_empty(row[ref_schema].as_deref()),
            non_empty(row[ref_name].as_deref()),
            non_empty(row[ref_type].as_deref()),
        ) else {
            valid = false;
            continue;
        };
        let source = ObjectRef::new(database, schema, name);
        if &source != view {
            let observed = sources.entry(source).or_insert(Some(kind));
            if *observed != Some(kind) {
                *observed = None;
                valid = false;
            }
        }
    }
    for (source, source_type) in sources {
        if let Some(source_type) = source_type {
            relations.insert(CatalogRelation::ViewDependsOn {
                view: view.clone(),
                source,
                source_type: Some(source_type.to_owned()),
            });
        }
    }
    if !valid {
        return Some((DiscoveryGapKind::Unresolved, "view reference rows contain a mismatched owner, invalid layout, missing identity, or conflicting target type".to_owned()));
    }
    if completed.is_partial()
        || usize::try_from(completed.result_set.total_rows()).ok() != Some(completed.rows.len())
    {
        return Some((
            DiscoveryGapKind::Truncated,
            "the source did not deliver every reported partition and row".to_owned(),
        ));
    }
    None
}

fn relation_result_gap(
    source: RelationSource,
    completed: &CompletedStatement,
    rows: &[InformationSchemaRow],
    scope: Option<&crate::model::CatalogDiscoveryScope>,
) -> Option<DiscoveryGap> {
    let gap = |kind, detail: &str| DiscoveryGap {
        source: source.as_str().to_owned(),
        kind,
        detail: detail.to_owned(),
    };
    if let Some(detail) = key_relation_schema_gap(source, completed) {
        return Some(gap(DiscoveryGapKind::Unresolved, detail));
    }
    if completed.is_partial()
        || usize::try_from(completed.result_set.total_rows()).ok() != Some(rows.len())
    {
        return Some(gap(
            DiscoveryGapKind::Truncated,
            "the source did not deliver every reported partition and row",
        ));
    }
    // SHOW constraint commands do not paginate. At their documented ceiling
    // the last observed row may be only the start of a composite key; neither
    // numRows nor a successful SQL API response proves that no rows were cut.
    if source == RelationSource::ImportedKeys && rows.len() >= 10_000 {
        return Some(gap(
            DiscoveryGapKind::Truncated,
            "SHOW IMPORTED KEYS reached its 10000-row bound; rescan a narrower schema or object to establish complete mappings",
        ));
    }
    let required = match source {
        RelationSource::Stages => ["STAGE_CATALOG", "STAGE_SCHEMA", "STAGE_NAME"],
        RelationSource::FileFormats => [
            "FILE_FORMAT_CATALOG",
            "FILE_FORMAT_SCHEMA",
            "FILE_FORMAT_NAME",
        ],
        _ => return None,
    };
    if !required.iter().all(|name| {
        completed
            .result_set
            .result_set_meta_data
            .row_type
            .iter()
            .filter(|column| column.name.eq_ignore_ascii_case(name))
            .count()
            == 1
    }) {
        return Some(gap(
            DiscoveryGapKind::Unresolved,
            "inventory metadata is missing or duplicates required identity columns; absence is not authoritative",
        ));
    }
    let mut identities = BTreeSet::new();
    for row in rows {
        let Some(object) = object_at(row, required[0], required[1], required[2]) else {
            return Some(gap(
                DiscoveryGapKind::Unresolved,
                "an inventory row has a missing or empty object identity; absence is not authoritative",
            ));
        };
        if scope.is_some_and(|scope| {
            scope
                .database
                .as_deref()
                .is_some_and(|name| name != object.database)
                || scope
                    .schema
                    .as_deref()
                    .is_some_and(|name| name != object.schema)
        }) || !identities.insert(object)
        {
            return Some(gap(
                DiscoveryGapKind::Unresolved,
                "an inventory contains duplicate identities or objects outside its declared scope; absence is not authoritative",
            ));
        }
    }
    None
}

/// Identity columns are required even for empty results. A duplicate column
/// label must not let rows_from_completed choose which identity to retain.
fn key_relation_schema_gap(
    source: RelationSource,
    completed: &CompletedStatement,
) -> Option<&'static str> {
    let required: &[&str] = match source {
        RelationSource::PrimaryKeys => &[
            "DATABASE_NAME",
            "SCHEMA_NAME",
            "TABLE_NAME",
            "COLUMN_NAME",
            "KEY_SEQUENCE",
            "CONSTRAINT_NAME",
        ],
        RelationSource::ImportedKeys => &[
            "FK_DATABASE_NAME",
            "FK_SCHEMA_NAME",
            "FK_TABLE_NAME",
            "FK_COLUMN_NAME",
            "PK_DATABASE_NAME",
            "PK_SCHEMA_NAME",
            "PK_TABLE_NAME",
            "PK_COLUMN_NAME",
            "KEY_SEQUENCE",
            "FK_NAME",
        ],
        RelationSource::TableConstraints => &[
            "CONSTRAINT_CATALOG",
            "CONSTRAINT_SCHEMA",
            "CONSTRAINT_NAME",
            "TABLE_CATALOG",
            "TABLE_SCHEMA",
            "TABLE_NAME",
            "CONSTRAINT_TYPE",
        ],
        RelationSource::ReferentialConstraints => &[
            "CONSTRAINT_CATALOG",
            "CONSTRAINT_SCHEMA",
            "CONSTRAINT_NAME",
            "UNIQUE_CONSTRAINT_CATALOG",
            "UNIQUE_CONSTRAINT_SCHEMA",
            "UNIQUE_CONSTRAINT_NAME",
        ],
        _ => return None,
    };
    let columns = &completed.result_set.result_set_meta_data.row_type;
    if source == RelationSource::ImportedKeys {
        if completed.result_set.is_multi_statement() {
            return Some("imported-key discovery requires one SHOW result, not a statement batch");
        }
        let names: BTreeSet<_> = columns
            .iter()
            .map(|column| column.name.to_ascii_uppercase())
            .collect();
        if names.len() != columns.len() || names.contains("") {
            return Some("imported-key metadata contains duplicate or empty column labels");
        }
    }
    if !required.iter().all(|name| {
        columns
            .iter()
            .filter(|column| column.name.eq_ignore_ascii_case(name))
            .count()
            == 1
    }) {
        return Some(
            "key metadata is missing or duplicates required identity columns; key relationships are not authoritative",
        );
    }
    if completed.rows.iter().any(|row| row.len() != columns.len()) {
        return Some(
            "a key metadata row does not match its declared column layout; key relationships are not authoritative",
        );
    }
    None
}

/// Documented identity/sequence semantics consulted 2026-12-01:
/// https://docs.snowflake.com/en/sql-reference/sql/show-primary-keys
/// https://docs.snowflake.com/en/sql-reference/info-schema/table_constraints
/// https://docs.snowflake.com/en/sql-reference/info-schema/referential_constraints
/// Nullable descriptive fields are not identities; a primary key's optional
/// constraint name does not affect its column membership or ordering.
fn key_relation_rows_gap(
    source: RelationSource,
    rows: &[InformationSchemaRow],
    scope: Option<&crate::model::CatalogDiscoveryScope>,
) -> Option<&'static str> {
    let outside_scope = |database: &str, schema: &str, include_schema: bool| {
        scope.is_some_and(|scope| {
            scope
                .database
                .as_deref()
                .is_some_and(|name| name != database)
                || (include_schema && scope.schema.as_deref().is_some_and(|name| name != schema))
        })
    };
    match source {
        RelationSource::PrimaryKeys => {
            type KeyIdentity<'a> = (Option<&'a str>, BTreeSet<u32>, BTreeSet<&'a str>);
            let mut keys: BTreeMap<ObjectRef, KeyIdentity<'_>> = BTreeMap::new();
            for row in rows {
                let (Some(object), Some(column), Some(sequence)) = (
                    object_at(row, "DATABASE_NAME", "SCHEMA_NAME", "TABLE_NAME"),
                    non_empty(row.get("COLUMN_NAME")),
                    row.get("KEY_SEQUENCE")
                        .and_then(|value| value.parse::<u32>().ok())
                        .filter(|sequence| *sequence > 0),
                ) else {
                    return Some(
                        "a primary-key row is missing an object, column, or positive key sequence; composite keys cannot be proved",
                    );
                };
                if outside_scope(&object.database, &object.schema, true) {
                    return Some("a primary-key row is outside its declared discovery scope");
                }
                let (constraint, sequences, columns) = keys.entry(object).or_default();
                if let Some(name) = non_empty(row.get("CONSTRAINT_NAME")) {
                    if constraint.is_some_and(|previous| previous != name) {
                        return Some("one table has conflicting primary-key constraint names");
                    }
                    *constraint = Some(name);
                }
                if !sequences.insert(sequence) || !columns.insert(column) {
                    return Some("a primary key repeats a column or key sequence");
                }
            }
            if keys.values().any(|(_, sequences, _)| {
                sequences
                    .iter()
                    .enumerate()
                    .any(|(index, sequence)| usize::try_from(*sequence).ok() != Some(index + 1))
            }) {
                return Some(
                    "primary-key sequences are not contiguous from one; a composite key may be missing columns",
                );
            }
        }
        RelationSource::TableConstraints => {
            let mut identities = BTreeSet::new();
            for row in rows {
                let (Some(id), Some(table), Some(kind)) = (
                    constraint_id(
                        row,
                        "CONSTRAINT_CATALOG",
                        "CONSTRAINT_SCHEMA",
                        "CONSTRAINT_NAME",
                    ),
                    object_at(row, "TABLE_CATALOG", "TABLE_SCHEMA", "TABLE_NAME"),
                    non_empty(row.get("CONSTRAINT_TYPE")),
                ) else {
                    return Some(
                        "a table-constraint row is missing an identity or type; constraint-name uniqueness cannot be proved",
                    );
                };
                // The query intentionally spans every schema in the database:
                // a foreign key may reference a key in another schema.
                if outside_scope(&table.database, &table.schema, false)
                    || id.0 != table.database
                    || id.1 != table.schema
                {
                    return Some(
                        "a table-constraint identity is inconsistent or outside its database scope",
                    );
                }
                if !matches!(
                    kind.to_ascii_uppercase().as_str(),
                    "PRIMARY KEY" | "FOREIGN KEY" | "UNIQUE" | "UNIQUE KEY" | "CHECK" | "NOT NULL"
                ) {
                    return Some(
                        "a table-constraint row has an unknown type; constraint-name uniqueness cannot be proved",
                    );
                }
                // Names may repeat on different tables (including clones).
                // Repeating a constraint on the same table is not a new row.
                if !identities.insert((id, table)) {
                    return Some(
                        "the table-constraint inventory repeats a constraint on the same table",
                    );
                }
            }
        }
        RelationSource::ReferentialConstraints => {
            for row in rows {
                let (Some(id), Some(_referenced)) = (
                    constraint_id(
                        row,
                        "CONSTRAINT_CATALOG",
                        "CONSTRAINT_SCHEMA",
                        "CONSTRAINT_NAME",
                    ),
                    constraint_id(
                        row,
                        "UNIQUE_CONSTRAINT_CATALOG",
                        "UNIQUE_CONSTRAINT_SCHEMA",
                        "UNIQUE_CONSTRAINT_NAME",
                    ),
                ) else {
                    return Some(
                        "a referential-constraint row has a missing or empty constraint identity",
                    );
                };
                if outside_scope(&id.0, &id.1, true) {
                    return Some(
                        "a referential-constraint row is outside its declared discovery scope",
                    );
                }
            }
        }
        _ => {}
    }
    None
}

fn object_at(
    row: &InformationSchemaRow,
    database: &str,
    schema: &str,
    name: &str,
) -> Option<ObjectRef> {
    Some(ObjectRef::new(
        non_empty(row.get(database))?,
        non_empty(row.get(schema))?,
        non_empty(row.get(name))?,
    ))
}

fn non_empty(value: Option<&str>) -> Option<&str> {
    value.filter(|value| !value.is_empty())
}

/// A primary key while its SHOW rows are gathered: the constraint name and
/// `(key_sequence, column)` pairs.
#[derive(Default)]
struct KeyRows {
    constraint: Option<String>,
    columns: Vec<(u32, String)>,
}

/// Build precise mappings only from a complete source. A missing trailing row
/// could otherwise turn any composite foreign key into an incorrect short key.
/// Names are exact: the same constraint name on two tables is two keys, and a
/// quoted parent in another database is never rebound to the child's database.
fn imported_keys(
    rows: &[InformationSchemaRow],
    scope: Option<&crate::model::CatalogDiscoveryScope>,
) -> Result<Vec<ForeignKey>, &'static str> {
    struct MappingRows {
        to: ObjectRef,
        referenced_constraint: Option<String>,
        columns: BTreeMap<u32, ForeignKeyColumnPair>,
        from_columns: BTreeSet<String>,
        to_columns: BTreeSet<String>,
    }
    let mut keys = BTreeMap::<(ObjectRef, String), MappingRows>::new();
    for row in rows {
        let (
            Some(from),
            Some(to),
            Some(constraint),
            Some(from_column),
            Some(to_column),
            Some(sequence),
        ) = (
            object_at(row, "FK_DATABASE_NAME", "FK_SCHEMA_NAME", "FK_TABLE_NAME"),
            object_at(row, "PK_DATABASE_NAME", "PK_SCHEMA_NAME", "PK_TABLE_NAME"),
            non_empty(row.get("FK_NAME")),
            non_empty(row.get("FK_COLUMN_NAME")),
            non_empty(row.get("PK_COLUMN_NAME")),
            row.get("KEY_SEQUENCE")
                .and_then(|value| value.parse::<u32>().ok())
                .filter(|position| *position > 0),
        )
        else {
            return Err(
                "an imported-key row is missing an exact endpoint, constraint, column or positive key sequence",
            );
        };
        if scope.is_some_and(|scope| {
            scope.database.as_deref().is_some_and(|database| database != from.database)
                || scope.schema.as_deref().is_some_and(|schema| schema != from.schema)
                // Without a schema the planned SHOW covers the database, even
                // when TABLES was filtered to a repeated object name.
                || (scope.schema.is_some()
                    && scope.object.as_deref().is_some_and(|object| object != from.name))
        }) {
            return Err("an imported-key owner is outside its declared discovery scope");
        }
        let referenced_constraint = non_empty(row.get("PK_NAME"));
        let key = keys
            .entry((from, constraint.to_owned()))
            .or_insert_with(|| MappingRows {
                to: to.clone(),
                referenced_constraint: referenced_constraint.map(str::to_owned),
                columns: BTreeMap::new(),
                from_columns: BTreeSet::new(),
                to_columns: BTreeSet::new(),
            });
        if key.to != to
            || key
                .referenced_constraint
                .as_deref()
                .zip(referenced_constraint)
                .is_some_and(|(prior, current)| prior != current)
        {
            return Err(
                "rows for one imported key disagree about its referenced table or constraint",
            );
        }
        if key.referenced_constraint.is_none() {
            key.referenced_constraint = referenced_constraint.map(str::to_owned);
        }
        if key.columns.contains_key(&sequence)
            || !key.from_columns.insert(from_column.to_owned())
            || !key.to_columns.insert(to_column.to_owned())
        {
            return Err("an imported key repeats a key sequence, child column or parent column");
        }
        key.columns.insert(
            sequence,
            ForeignKeyColumnPair {
                from_column: from_column.to_owned(),
                to_column: to_column.to_owned(),
            },
        );
    }
    keys.into_iter()
        .map(|((from, constraint), key)| {
            if key
                .columns
                .keys()
                .enumerate()
                .any(|(index, sequence)| usize::try_from(*sequence).ok() != index.checked_add(1))
            {
                return Err("an imported key's column positions are not contiguous from one");
            }
            Ok(ForeignKey {
                from,
                to: key.to,
                constraint,
                columns: key.columns.into_values().collect(),
                referenced_constraint: key.referenced_constraint,
            })
        })
        .collect()
}

fn primary_keys(rows: &[InformationSchemaRow]) -> Vec<PrimaryKey> {
    let mut keys: BTreeMap<ObjectRef, KeyRows> = BTreeMap::new();
    for row in rows {
        let (Some(object), Some(column)) = (
            object_at(row, "DATABASE_NAME", "SCHEMA_NAME", "TABLE_NAME"),
            non_empty(row.get("COLUMN_NAME")),
        ) else {
            return Vec::new();
        };
        let Some(sequence) = row
            .get("KEY_SEQUENCE")
            .and_then(|value| value.parse::<u32>().ok())
            .filter(|sequence| *sequence > 0)
        else {
            return Vec::new();
        };
        let entry = keys.entry(object).or_default();
        if entry.constraint.is_none() {
            entry.constraint = non_empty(row.get("CONSTRAINT_NAME")).map(str::to_owned);
        }
        entry.columns.push((sequence, column.to_owned()));
    }
    keys.into_iter()
        .map(|(object, mut key)| {
            key.columns.sort();
            PrimaryKey {
                object,
                columns: key.columns.into_iter().map(|(_, column)| column).collect(),
                constraint: key.constraint,
            }
        })
        .collect()
}

fn stage_entry(row: &InformationSchemaRow) -> Option<StageEntry> {
    Some(StageEntry {
        stage: object_at(row, "STAGE_CATALOG", "STAGE_SCHEMA", "STAGE_NAME")?,
        stage_type: non_empty(row.get("STAGE_TYPE")).map(str::to_owned),
        url: non_empty(row.get("STAGE_URL")).map(str::to_owned),
        region: non_empty(row.get("STAGE_REGION")).map(str::to_owned),
        comment: non_empty(row.get("COMMENT")).map(str::to_owned),
    })
}

fn stage_relation(row: &InformationSchemaRow) -> Option<CatalogRelation> {
    let stage = object_at(row, "STAGE_CATALOG", "STAGE_SCHEMA", "STAGE_NAME")?;
    let format_name = non_empty(row.get("FILE_FORMAT_NAME"))
        .or_else(|| non_empty(row.get("STAGE_FILE_FORMAT")))?;
    let file_format = parse_object_path(format_name, &stage.database, &stage.schema)?;
    Some(CatalogRelation::StageUsesFileFormat { stage, file_format })
}

fn file_format_entry(row: &InformationSchemaRow) -> Option<FileFormatEntry> {
    Some(FileFormatEntry {
        file_format: object_at(
            row,
            "FILE_FORMAT_CATALOG",
            "FILE_FORMAT_SCHEMA",
            "FILE_FORMAT_NAME",
        )?,
        format_type: non_empty(row.get("FILE_FORMAT_TYPE")).map(str::to_owned),
        comment: non_empty(row.get("COMMENT")).map(str::to_owned),
    })
}

/// Join REFERENTIAL_CONSTRAINTS to TABLE_CONSTRAINTS on both constraint
/// identities. Returns the resolved foreign keys and the constraints that did
/// not resolve to exactly one table on each side.
fn foreign_keys(
    table_constraints: &[InformationSchemaRow],
    referential: &[InformationSchemaRow],
) -> (Vec<CatalogRelation>, Vec<String>) {
    type ConstraintId = (String, String, String);
    let mut foreign: BTreeMap<ConstraintId, BTreeSet<ObjectRef>> = BTreeMap::new();
    let mut unique: BTreeMap<ConstraintId, BTreeSet<ObjectRef>> = BTreeMap::new();
    for row in table_constraints {
        let (Some(id), Some(table)) = (
            constraint_id(
                row,
                "CONSTRAINT_CATALOG",
                "CONSTRAINT_SCHEMA",
                "CONSTRAINT_NAME",
            ),
            object_at(row, "TABLE_CATALOG", "TABLE_SCHEMA", "TABLE_NAME"),
        ) else {
            continue;
        };
        match row
            .get("CONSTRAINT_TYPE")
            .unwrap_or_default()
            .to_ascii_uppercase()
            .as_str()
        {
            "FOREIGN KEY" => {
                foreign.entry(id).or_default().insert(table);
            }
            "PRIMARY KEY" | "UNIQUE" | "UNIQUE KEY" => {
                unique.entry(id).or_default().insert(table);
            }
            _ => {}
        }
    }
    // Repeated names can belong to different constraints, including on
    // cloned tables. Resolve only when all rows agree on one referenced key.
    let mut targets: BTreeMap<ConstraintId, BTreeSet<ConstraintId>> = BTreeMap::new();
    for row in referential {
        let (Some(id), Some(referenced)) = (
            constraint_id(
                row,
                "CONSTRAINT_CATALOG",
                "CONSTRAINT_SCHEMA",
                "CONSTRAINT_NAME",
            ),
            constraint_id(
                row,
                "UNIQUE_CONSTRAINT_CATALOG",
                "UNIQUE_CONSTRAINT_SCHEMA",
                "UNIQUE_CONSTRAINT_NAME",
            ),
        ) else {
            continue;
        };
        targets.entry(id).or_default().insert(referenced);
    }
    let mut resolved = Vec::new();
    let mut unresolved = Vec::new();
    for (id, references) in targets {
        let Some(referenced) = references.iter().next().filter(|_| references.len() == 1) else {
            unresolved.push(format!("{}.{}.{}", id.0, id.1, id.2));
            continue;
        };
        let single = |tables: Option<&BTreeSet<ObjectRef>>| match tables {
            Some(tables) if tables.len() == 1 => tables.iter().next().cloned(),
            _ => None,
        };
        match (single(foreign.get(&id)), single(unique.get(referenced))) {
            (Some(from), Some(to)) => resolved.push(CatalogRelation::ForeignKey {
                from,
                to,
                constraint: id.2,
            }),
            _ => unresolved.push(format!("{}.{}.{}", id.0, id.1, id.2)),
        }
    }
    (resolved, unresolved)
}

fn constraint_id(
    row: &InformationSchemaRow,
    catalog: &str,
    schema: &str,
    name: &str,
) -> Option<(String, String, String)> {
    Some((
        non_empty(row.get(catalog))?.to_owned(),
        non_empty(row.get(schema))?.to_owned(),
        non_empty(row.get(name))?.to_owned(),
    ))
}

fn external_table_relations(
    row: &InformationSchemaRow,
    stages: &[StageEntry],
) -> Vec<CatalogRelation> {
    let Some(object) = object_at(row, "TABLE_CATALOG", "TABLE_SCHEMA", "TABLE_NAME") else {
        return Vec::new();
    };
    let mut relations = Vec::new();
    if let Some(stage) = non_empty(row.get("LOCATION"))
        .and_then(|location| stage_for_location(location, &object, stages))
    {
        relations.push(CatalogRelation::UsesStage {
            object: object.clone(),
            stage,
        });
    }
    if let Some(file_format) = non_empty(row.get("FILE_FORMAT_NAME"))
        .and_then(|name| parse_object_path(name, &object.database, &object.schema))
    {
        relations.push(CatalogRelation::UsesFileFormat {
            object,
            file_format,
        });
    }
    relations
}

/// The stage an external table's `LOCATION` names: an `@[db.][schema.]stage[/path]`
/// reference (resolved against the table's database and schema), or else
/// the discovered external stage whose URL the location falls under. User and
/// table stages (`@~`, `@%t`) are not named stages.
fn stage_for_location(
    location: &str,
    object: &ObjectRef,
    stages: &[StageEntry],
) -> Option<ObjectRef> {
    let location = location.trim();
    if let Some(reference) = location.strip_prefix('@') {
        let path = reference.split('/').next().unwrap_or(reference);
        if path.starts_with('~') || path.starts_with('%') {
            return None;
        }
        return parse_object_path(path, &object.database, &object.schema);
    }
    stages
        .iter()
        .filter_map(|stage| {
            let url = stage.url.as_deref()?.trim_end_matches('/');
            let under = !url.is_empty()
                && (location == url
                    || location
                        .strip_prefix(url)
                        .is_some_and(|rest| rest.starts_with('/')));
            under.then_some((url.len(), &stage.stage))
        })
        .max_by_key(|(length, _)| *length)
        .map(|(_, stage)| stage.clone())
}

/// Resolve `[db.][schema.]name` against a default database and schema.
pub(crate) fn parse_object_path(path: &str, database: &str, schema: &str) -> Option<ObjectRef> {
    let parts = split_identifier_path(path)?;
    match parts.as_slice() {
        [name] => Some(ObjectRef::new(database, schema, name.clone())),
        [in_schema, name] => Some(ObjectRef::new(database, in_schema.clone(), name.clone())),
        [in_database, in_schema, name] => Some(ObjectRef::new(
            in_database.clone(),
            in_schema.clone(),
            name.clone(),
        )),
        _ => None,
    }
}

/// Split `a."b.c".d` into identifiers the way Snowflake resolves them: a
/// double-quoted part keeps its exact text (`""` is one quote), an unquoted
/// part is upper-cased. Unquoted parts must follow Snowflake's ASCII grammar;
/// quoted parts preserve Unicode, punctuation and doubled quotes exactly.
/// https://docs.snowflake.com/en/sql-reference/identifiers-syntax
/// (consulted 2026-12-01).
fn split_identifier_path(path: &str) -> Option<Vec<String>> {
    let mut parts = Vec::new();
    let mut chars = path.trim().chars().peekable();
    loop {
        let mut part = String::new();
        if chars.peek() == Some(&'"') {
            chars.next();
            loop {
                match chars.next()? {
                    '"' if chars.peek() == Some(&'"') => {
                        chars.next();
                        part.push('"');
                    }
                    '"' => break,
                    other => part.push(other),
                }
            }
        } else {
            if !chars
                .peek()
                .is_some_and(|first| first.is_ascii_alphabetic() || *first == '_')
            {
                return None;
            }
            while let Some(&character) = chars.peek() {
                if character == '.' {
                    break;
                }
                if !(character.is_ascii_alphanumeric() || matches!(character, '_' | '$')) {
                    return None;
                }
                part.push(character.to_ascii_uppercase());
                chars.next();
            }
        }
        if part.is_empty() {
            return None;
        }
        parts.push(part);
        match chars.next() {
            None => return Some(parts),
            Some('.') => {}
            Some(_) => return None,
        }
    }
}

fn tag_assignment(row: &InformationSchemaRow) -> Option<TagAssignment> {
    let column = if row
        .get("DOMAIN")
        .is_some_and(|domain| domain.eq_ignore_ascii_case("COLUMN"))
    {
        Some(non_empty(row.get("COLUMN_NAME"))?.to_owned())
    } else {
        None
    };
    Some(TagAssignment {
        tag: object_at(row, "TAG_DATABASE", "TAG_SCHEMA", "TAG_NAME")?,
        value: row.get("TAG_VALUE").map(str::to_owned),
        object: object_at(row, "OBJECT_DATABASE", "OBJECT_SCHEMA", "OBJECT_NAME")?,
        column,
    })
}

#[cfg(test)]
mod tests {
    use franken_snowflake_core::ids::StatementHandle;
    use franken_snowflake_sqlapi::response::{
        ColumnType, PartitionInfo, ResultSet, ResultSetMetaData,
    };

    use super::*;
    use crate::discovery::{CatalogDiscoveryTables, build_snapshot_from_information_schema};
    use crate::model::DataSourceClass;

    fn input(database: &str, schema: &str) -> CatalogDiscoveryInput {
        CatalogDiscoveryInput {
            profile_id: "profile-fixture".to_owned(),
            profile_fingerprint: "profile:fixture".to_owned(),
            database: Some(database.to_owned()),
            schema: Some(schema.to_owned()),
            object: None,
            snapshot_id: "snap-rel".to_owned(),
            discovered_at: "2026-09-24T00:00:00Z".to_owned(),
            data_source: DataSourceClass::Fixture,
            command_id: "catalog.scan".to_owned(),
            trace_id: "trace-rel".to_owned(),
            redactions_applied: Vec::new(),
        }
    }

    fn completed(columns: &[&str], rows: Vec<Vec<Option<&str>>>) -> CompletedStatement {
        let handle = StatementHandle::new("01b2c3d4-0000-0000-0000-00000000d001");
        let rows: Vec<Vec<Option<String>>> = rows
            .into_iter()
            .map(|row| {
                row.into_iter()
                    .map(|value| value.map(str::to_owned))
                    .collect()
            })
            .collect();
        let row_type = columns
            .iter()
            .map(|name| ColumnType {
                name: (*name).to_owned(),
                column_type: "TEXT".to_owned(),
                scale: None,
                precision: None,
                nullable: true,
                length: None,
                byte_length: None,
                database: None,
                schema: None,
                table: None,
                collation: None,
            })
            .collect();
        CompletedStatement {
            statement_handle: handle.clone(),
            result_set: ResultSet {
                result_set_meta_data: ResultSetMetaData {
                    num_rows: rows.len() as i64,
                    format: "jsonv2".to_owned(),
                    row_type,
                    partition_info: vec![PartitionInfo {
                        row_count: rows.len() as i64,
                        compressed_size: None,
                        uncompressed_size: Some(1),
                    }],
                },
                data: rows.clone(),
                code: "090001".to_owned(),
                statement_handle: handle,
                statement_status_url: None,
                statement_handles: None,
                sql_state: None,
                message: None,
                request_id: None,
                created_on: None,
                stats: None,
            },
            rows,
            raw_partitions: Vec::new(),
            fetched_partitions: 1,
            total_partitions: 1,
        }
    }

    /// DB.PUBLIC: tables ORDERS (FK -> CUSTOMERS), CUSTOMERS, EVENTS_EXT
    /// (external), views V_ORDERS and V_TOP (V_TOP reads V_ORDERS).
    fn base_snapshot(input: &CatalogDiscoveryInput) -> CatalogSnapshot {
        let table = |name, kind| vec![Some("DB"), Some("PUBLIC"), Some(name), Some(kind), None];
        let column = |object, name, ordinal| {
            vec![
                Some("DB"),
                Some("PUBLIC"),
                Some(object),
                Some(name),
                Some(ordinal),
                Some("TEXT"),
                None,
                None,
                None,
                Some("YES"),
                None,
            ]
        };
        let tables = CatalogDiscoveryTables {
            databases: None,
            schemas: None,
            tables: completed(
                &[
                    "TABLE_CATALOG",
                    "TABLE_SCHEMA",
                    "TABLE_NAME",
                    "TABLE_TYPE",
                    "COMMENT",
                ],
                vec![
                    table("ORDERS", "BASE TABLE"),
                    table("CUSTOMERS", "BASE TABLE"),
                    table("EVENTS_EXT", "EXTERNAL TABLE"),
                    table("V_ORDERS", "VIEW"),
                    table("V_TOP", "VIEW"),
                ],
            ),
            columns: completed(
                &[
                    "TABLE_CATALOG",
                    "TABLE_SCHEMA",
                    "TABLE_NAME",
                    "COLUMN_NAME",
                    "ORDINAL_POSITION",
                    "DATA_TYPE",
                    "NUMERIC_PRECISION",
                    "NUMERIC_SCALE",
                    "CHARACTER_MAXIMUM_LENGTH",
                    "IS_NULLABLE",
                    "COMMENT",
                ],
                vec![
                    column("ORDERS", "ORDER_ID", "1"),
                    column("ORDERS", "CUSTOMER_ID", "2"),
                    column("CUSTOMERS", "CUSTOMER_ID", "1"),
                    column("CUSTOMERS", "EMAIL", "2"),
                ],
            ),
        };
        build_snapshot_from_information_schema(input, &tables)
    }

    fn statement(
        plan: &RelationPlan,
        source: RelationSource,
        view: Option<&str>,
    ) -> RelationStatement {
        plan.statements
            .iter()
            .find(|statement| {
                statement.source == source
                    && statement.view.as_ref().map(|view| view.name.as_str()) == view
            })
            .cloned()
            .unwrap_or_else(|| panic!("planned {source:?} {view:?}"))
    }

    mod imported_key_tests {
        use super::*;

        const HEADERS: &[&str] = &[
            "pk_database_name",
            "pk_schema_name",
            "pk_table_name",
            "pk_column_name",
            "fk_database_name",
            "fk_schema_name",
            "fk_table_name",
            "fk_column_name",
            "key_sequence",
            "fk_name",
            "pk_name",
        ];

        fn row<'a>(
            owner: &'a str,
            child: &'a str,
            parent: &'a str,
            sequence: &'a str,
        ) -> Vec<Option<&'a str>> {
            vec![
                Some("Other.DB"),
                Some("Parent.Schema"),
                Some("Customer"),
                Some(parent),
                Some("DB"),
                Some("PUBLIC"),
                Some(owner),
                Some(child),
                Some(sequence),
                Some("Shared constraint"),
                Some("Parent PK"),
            ]
        }

        fn apply(result: CompletedStatement) -> CatalogSnapshot {
            let input = input("DB", "PUBLIC");
            let mut snapshot = base_snapshot(&input);
            let plan = plan_relation_discovery(&input, &snapshot, RelationOptions::default());
            apply_relation_results(
                &mut snapshot,
                vec![],
                vec![(
                    statement(&plan, RelationSource::ImportedKeys, None),
                    RelationOutcome::Completed(result),
                )],
            );
            snapshot
        }

        #[test]
        fn imported_key_planning_preserves_exact_scope_and_bounds() {
            let mut input = input("DB", "PUBLIC");
            input.database = Some("Case.DB".into());
            input.schema = Some("Case.Schema".into());
            input.object = Some("Order\"Items".into());
            let snapshot = CatalogSnapshot::empty(input.provenance());
            let plan = plan_relation_discovery(&input, &snapshot, RelationOptions::default());
            let request = &plan.statements[1];
            assert_eq!(request.source, RelationSource::ImportedKeys);
            assert_eq!(
                request.request.statement,
                "SHOW IMPORTED KEYS IN TABLE \"Case.DB\".\"Case.Schema\".\"Order\"\"Items\""
            );
            assert_eq!(request.request.timeout, Some(60));
            assert!(request.request.bindings.is_none());
            input.object = None;
            let plan = plan_relation_discovery(&input, &snapshot, RelationOptions::default());
            assert_eq!(
                plan.statements[1].request.statement,
                "SHOW IMPORTED KEYS IN SCHEMA \"Case.DB\".\"Case.Schema\""
            );
            input.schema = None;
            let plan = plan_relation_discovery(&input, &snapshot, RelationOptions::default());
            assert_eq!(
                plan.statements[1].request.statement,
                "SHOW IMPORTED KEYS IN DATABASE \"Case.DB\""
            );
        }

        #[test]
        fn imported_keys_preserve_composite_pairs_cross_database_and_quoted_owners() {
            let result = completed(
                HEADERS,
                vec![
                    row("ORDERS", "Customer ID", "ID", "2"),
                    row("orders", "Other ID", "ID", "1"),
                    row("ORDERS", "Tenant", "Tenant ID", "1"),
                ],
            );
            let mut reversed = result.clone();
            reversed.rows.reverse();
            let snapshot = apply(result);
            assert_eq!(snapshot.foreign_keys, apply(reversed).foreign_keys);
            assert!(snapshot.foreign_key_inventory_complete);
            assert_eq!(snapshot.foreign_keys.len(), 2);
            let key = &snapshot.foreign_keys[0];
            assert_eq!(key.from, ObjectRef::new("DB", "PUBLIC", "ORDERS"));
            assert_eq!(
                key.to,
                ObjectRef::new("Other.DB", "Parent.Schema", "Customer")
            );
            assert_eq!(
                key.columns,
                vec![
                    ForeignKeyColumnPair {
                        from_column: "Tenant".into(),
                        to_column: "Tenant ID".into()
                    },
                    ForeignKeyColumnPair {
                        from_column: "Customer ID".into(),
                        to_column: "ID".into()
                    },
                ]
            );
            assert_eq!(key.referenced_constraint.as_deref(), Some("Parent PK"));
            assert!(snapshot.relations.contains(&CatalogRelation::ForeignKey {
                from: key.from.clone(),
                to: key.to.clone(),
                constraint: key.constraint.clone(),
            }));
            assert_eq!(snapshot.foreign_keys[1].from.name, "orders");
        }

        #[test]
        fn malformed_imported_key_rows_never_publish_a_short_or_guessed_mapping() {
            let good = vec![
                row("ORDERS", "Tenant", "Tenant ID", "1"),
                row("ORDERS", "Customer ID", "ID", "2"),
            ];
            for defect in 0..14 {
                let mut rows = good.clone();
                match defect {
                    0 => rows[1][0] = None,
                    1 => rows[1][3] = Some(""),
                    2 => rows[1][4] = Some("Wrong DB"),
                    3 => rows[1][5] = Some("public"),
                    4 => rows[1][9] = None,
                    5 => rows[1][8] = Some("0"),
                    6 => rows[1][8] = Some("not-a-position"),
                    7 => rows[1][8] = Some("3"),
                    8 => rows[1][8] = Some("1"),
                    9 => rows[1][7] = Some("Tenant"),
                    10 => rows[1][3] = Some("Tenant ID"),
                    11 => rows[1][2] = Some("Different parent"),
                    12 => rows[1][10] = Some("Different PK"),
                    13 => {
                        rows.push(rows[0].clone());
                    }
                    _ => unreachable!(),
                }
                let snapshot = apply(completed(HEADERS, rows));
                assert!(snapshot.foreign_keys.is_empty(), "defect {defect}");
                assert!(!snapshot.foreign_key_inventory_complete, "defect {defect}");
                assert!(
                    snapshot.gaps.iter().any(|gap| gap.source == "imported_keys"
                        && gap.kind == DiscoveryGapKind::Unresolved),
                    "defect {defect}"
                );
            }
        }

        #[test]
        fn imported_key_layout_and_result_ceiling_cannot_claim_complete_metadata() {
            for defect in 0..4 {
                let mut result = completed(HEADERS, vec![row("ORDERS", "ID", "ID", "1")]);
                match defect {
                    0 => result.result_set.result_set_meta_data.row_type[0].name = "fk_name".into(),
                    1 => {
                        result.result_set.result_set_meta_data.row_type.pop();
                    }
                    2 => {
                        result.rows.pop();
                    }
                    3 => result = completed(HEADERS, vec![row("ORDERS", "ID", "ID", "1"); 10_000]),
                    _ => unreachable!(),
                }
                let snapshot = apply(result);
                assert!(!snapshot.foreign_key_inventory_complete, "defect {defect}");
                assert!(snapshot.foreign_keys.is_empty());
                assert!(
                    snapshot
                        .gaps
                        .iter()
                        .any(|gap| gap.source == "imported_keys")
                );
            }
        }

        #[test]
        fn imported_keys_accept_missing_optional_names_and_empty_complete_results() {
            let mut pair = row("ORDERS", "ID", "ID", "1");
            pair.pop();
            let snapshot = apply(completed(&HEADERS[..10], vec![pair]));
            assert!(snapshot.foreign_key_inventory_complete);
            assert_eq!(snapshot.foreign_keys[0].referenced_constraint, None);
            let empty = apply(completed(HEADERS, vec![]));
            assert!(empty.foreign_key_inventory_complete);
            assert!(empty.foreign_keys.is_empty() && empty.relations.is_empty());
            let legacy =
                serde_json::to_value(CatalogSnapshot::empty(input("DB", "PUBLIC").provenance()))
                    .expect("serialize");
            assert!(legacy.get("foreign_keys").is_none());
            assert!(legacy.get("foreign_key_inventory_complete").is_none());
            let read: CatalogSnapshot =
                serde_json::from_value(legacy).expect("old snapshot remains readable");
            assert!(read.foreign_keys.is_empty() && !read.foreign_key_inventory_complete);
        }

        #[test]
        fn failed_imported_discovery_keeps_table_edges_without_stale_precise_mappings() {
            let input = input("DB", "PUBLIC");
            let mut snapshot = apply(completed(HEADERS, vec![row("ORDERS", "ID", "ID", "1")]));
            let plan = plan_relation_discovery(&input, &snapshot, RelationOptions::default());
            let mut outcomes = results(&plan);
            outcomes.push((
                statement(&plan, RelationSource::ImportedKeys, None),
                RelationOutcome::Failed("metadata source unavailable".into()),
            ));
            apply_relation_results(&mut snapshot, vec![], outcomes);
            assert!(!snapshot.foreign_key_inventory_complete);
            assert!(snapshot.foreign_keys.is_empty());
            assert!(
                snapshot
                    .relations
                    .iter()
                    .any(|relation| matches!(relation, CatalogRelation::ForeignKey { .. }))
            );
            assert!(
                snapshot.gaps.iter().any(
                    |gap| gap.source == "imported_keys" && gap.kind == DiscoveryGapKind::Failed
                )
            );
        }
    }

    /// Document-derived rows for the original table-level sources (column names per the docs
    /// cited in the module header; SHOW output columns are lower-case).
    fn results(plan: &RelationPlan) -> Vec<(RelationStatement, RelationOutcome)> {
        let pk_columns = [
            "created_on",
            "database_name",
            "schema_name",
            "table_name",
            "column_name",
            "key_sequence",
            "comment",
            "constraint_name",
        ];
        let pk = |table, column, sequence, name| {
            vec![
                Some("2026-09-01"),
                Some("DB"),
                Some("PUBLIC"),
                Some(table),
                Some(column),
                Some(sequence),
                None,
                Some(name),
            ]
        };
        let tc = |name, table, kind| {
            vec![
                Some("DB"),
                Some("PUBLIC"),
                Some(name),
                Some("DB"),
                Some("PUBLIC"),
                Some(table),
                Some(kind),
            ]
        };
        let references = |rows: Vec<[&'static str; 4]>| {
            completed(
                &[
                    "DATABASE_NAME",
                    "SCHEMA_NAME",
                    "VIEW_NAME",
                    "REFERENCED_DATABASE_NAME",
                    "REFERENCED_SCHEMA_NAME",
                    "REFERENCED_OBJECT_NAME",
                    "REFERENCED_OBJECT_TYPE",
                ],
                rows.into_iter()
                    .map(|[view, schema, name, kind]| {
                        vec![
                            Some("DB"),
                            Some("PUBLIC"),
                            Some(view),
                            Some("DB"),
                            Some(schema),
                            Some(name),
                            Some(kind),
                        ]
                    })
                    .collect(),
            )
        };
        vec![
            (
                statement(plan, RelationSource::PrimaryKeys, None),
                RelationOutcome::Completed(completed(
                    &pk_columns,
                    vec![
                        pk("ORDERS", "ORDER_ID", "1", "PK_ORDERS"),
                        pk("CUSTOMERS", "EMAIL", "2", "PK_CUSTOMERS"),
                        pk("CUSTOMERS", "CUSTOMER_ID", "1", "PK_CUSTOMERS"),
                    ],
                )),
            ),
            (
                statement(plan, RelationSource::TableConstraints, None),
                RelationOutcome::Completed(completed(
                    &[
                        "CONSTRAINT_CATALOG",
                        "CONSTRAINT_SCHEMA",
                        "CONSTRAINT_NAME",
                        "TABLE_CATALOG",
                        "TABLE_SCHEMA",
                        "TABLE_NAME",
                        "CONSTRAINT_TYPE",
                    ],
                    vec![
                        tc("PK_ORDERS", "ORDERS", "PRIMARY KEY"),
                        tc("PK_CUSTOMERS", "CUSTOMERS", "PRIMARY KEY"),
                        tc("FK_ORDERS_CUSTOMER", "ORDERS", "FOREIGN KEY"),
                        // One system-generated name on two tables (as in the
                        // TABLE_CONSTRAINTS docs example): ambiguous.
                        tc("SYS_CONSTRAINT_1", "ORDERS", "FOREIGN KEY"),
                        tc("SYS_CONSTRAINT_1", "CUSTOMERS", "FOREIGN KEY"),
                    ],
                )),
            ),
            (
                statement(plan, RelationSource::ReferentialConstraints, None),
                RelationOutcome::Completed(completed(
                    &[
                        "CONSTRAINT_CATALOG",
                        "CONSTRAINT_SCHEMA",
                        "CONSTRAINT_NAME",
                        "UNIQUE_CONSTRAINT_CATALOG",
                        "UNIQUE_CONSTRAINT_SCHEMA",
                        "UNIQUE_CONSTRAINT_NAME",
                    ],
                    vec![
                        vec![
                            Some("DB"),
                            Some("PUBLIC"),
                            Some("FK_ORDERS_CUSTOMER"),
                            Some("DB"),
                            Some("PUBLIC"),
                            Some("PK_CUSTOMERS"),
                        ],
                        vec![
                            Some("DB"),
                            Some("PUBLIC"),
                            Some("SYS_CONSTRAINT_1"),
                            Some("DB"),
                            Some("PUBLIC"),
                            Some("PK_ORDERS"),
                        ],
                    ],
                )),
            ),
            (
                statement(plan, RelationSource::Stages, None),
                RelationOutcome::Completed(completed(
                    &[
                        "STAGE_CATALOG",
                        "STAGE_SCHEMA",
                        "STAGE_NAME",
                        "STAGE_URL",
                        "STAGE_REGION",
                        "STAGE_TYPE",
                        "COMMENT",
                    ],
                    vec![
                        vec![
                            Some("DB"),
                            Some("PUBLIC"),
                            Some("RAW"),
                            Some("s3://bucket/raw/"),
                            Some("us-east-1"),
                            Some("External Named"),
                            None,
                        ],
                        vec![
                            Some("DB"),
                            Some("PUBLIC"),
                            Some("RAW_ARCHIVE"),
                            Some("s3://bucket/raw_archive"),
                            None,
                            Some("External Named"),
                            None,
                        ],
                    ],
                )),
            ),
            (
                statement(plan, RelationSource::FileFormats, None),
                RelationOutcome::Completed(completed(
                    &[
                        "FILE_FORMAT_CATALOG",
                        "FILE_FORMAT_SCHEMA",
                        "FILE_FORMAT_NAME",
                        "FILE_FORMAT_TYPE",
                        "COMMENT",
                    ],
                    vec![vec![
                        Some("DB"),
                        Some("PUBLIC"),
                        Some("PARQUET_FMT"),
                        Some("PARQUET"),
                        None,
                    ]],
                )),
            ),
            (
                statement(plan, RelationSource::ExternalTables, None),
                RelationOutcome::Completed(completed(
                    &[
                        "TABLE_CATALOG",
                        "TABLE_SCHEMA",
                        "TABLE_NAME",
                        "LOCATION",
                        "FILE_FORMAT_NAME",
                        "FILE_FORMAT_TYPE",
                    ],
                    vec![vec![
                        Some("DB"),
                        Some("PUBLIC"),
                        Some("EVENTS_EXT"),
                        // A URL under RAW's location, not RAW_ARCHIVE's.
                        Some("s3://bucket/raw/events/"),
                        Some("parquet_fmt"),
                        Some("PARQUET"),
                    ]],
                )),
            ),
            (
                statement(plan, RelationSource::ObjectReferences, Some("V_ORDERS")),
                RelationOutcome::Completed(references(vec![
                    ["V_ORDERS", "PUBLIC", "ORDERS", "TABLE"],
                    ["V_ORDERS", "PUBLIC", "CUSTOMERS", "TABLE"],
                ])),
            ),
            (
                statement(plan, RelationSource::ObjectReferences, Some("V_TOP")),
                // The closure: V_ORDERS and, through it, its tables.
                RelationOutcome::Completed(references(vec![
                    ["V_TOP", "PUBLIC", "V_ORDERS", "VIEW"],
                    ["V_TOP", "PUBLIC", "ORDERS", "TABLE"],
                    ["V_TOP", "PUBLIC", "CUSTOMERS", "TABLE"],
                ])),
            ),
        ]
    }

    #[test]
    fn the_plan_quotes_show_scopes_binds_filters_and_bounds_views() {
        let input = input("DB\"X", "PUBLIC");
        let snapshot = base_snapshot(&self::input("DB", "PUBLIC"));
        let plan = plan_relation_discovery(&input, &snapshot, RelationOptions::default());
        let sources: Vec<RelationSource> = plan.statements.iter().map(|s| s.source).collect();
        assert_eq!(
            sources,
            vec![
                RelationSource::PrimaryKeys,
                RelationSource::ImportedKeys,
                RelationSource::TableConstraints,
                RelationSource::ReferentialConstraints,
                RelationSource::Stages,
                RelationSource::FileFormats,
                RelationSource::ExternalTables,
                RelationSource::ObjectReferences,
                RelationSource::ObjectReferences,
            ]
        );
        // SHOW takes no binds: the scope is quoted, embedded quotes doubled.
        assert_eq!(
            plan.statements[0].request.statement,
            r#"SHOW PRIMARY KEYS IN SCHEMA "DB""X"."PUBLIC""#
        );
        assert!(plan.statements[0].request.bindings.is_none());
        // Information Schema statements bind their filters.
        let referential = &plan.statements[3].request;
        assert!(!referential.statement.contains("DB\"X"));
        let bindings = referential.bindings.as_ref().expect("bound filters");
        assert_eq!(bindings.get("1").map(|b| b.value.as_str()), Some("DB\"X"));
        assert_eq!(bindings.get("2").map(|b| b.value.as_str()), Some("PUBLIC"));
        // GET_OBJECT_REFERENCES names are double-quoted inside the bound string.
        let view = &plan.statements[7];
        assert_eq!(
            view.view.as_ref().map(ObjectRef::qualified).as_deref(),
            Some("DB.PUBLIC.V_ORDERS")
        );
        let bindings = view.request.bindings.as_ref().expect("bound names");
        assert_eq!(
            bindings.get("3").map(|b| b.value.as_str()),
            Some("\"V_ORDERS\"")
        );
        // Tags are opt-in: skipped, and said so.
        assert!(
            plan.gaps
                .iter()
                .any(|gap| gap.source == "tag_references" && gap.kind == DiscoveryGapKind::Skipped)
        );

        let bounded = plan_relation_discovery(
            &input,
            &snapshot,
            RelationOptions {
                view_reference_limit: 1,
                tags: true,
                ..RelationOptions::default()
            },
        );
        let views = bounded
            .statements
            .iter()
            .filter(|s| s.source == RelationSource::ObjectReferences)
            .count();
        assert_eq!(views, 1);
        assert!(
            bounded
                .gaps
                .iter()
                .any(|gap| gap.kind == DiscoveryGapKind::Truncated
                    && gap.detail.contains("1 of 2 views"))
        );
        let tags = bounded.statements.last().expect("tags planned");
        assert_eq!(tags.source, RelationSource::TagReferences);
        assert!(tags.request.statement.contains("OBJECT_DELETED IS NULL"));
        assert!(
            !bounded
                .gaps
                .iter()
                .any(|gap| gap.source == "tag_references")
        );

        // No external table, no EXTERNAL_TABLES statement.
        let mut plain = snapshot.clone();
        plain
            .datasets
            .retain(|d| d.kind != DatasetKind::ExternalTable);
        let plan = plan_relation_discovery(&input, &plain, RelationOptions::default());
        assert!(
            !plan
                .statements
                .iter()
                .any(|s| s.source == RelationSource::ExternalTables)
        );
    }

    #[test]
    fn view_coverage_requires_matching_identity_and_complete_unambiguous_metadata() {
        let input = input("DB", "PUBLIC");
        let view = ObjectRef::new("DB", "PUBLIC", "V_ORDERS");
        let other = ObjectRef::new("DB", "PUBLIC", "V_TOP");
        for problem in [
            "none",
            "owner",
            "duplicate header",
            "type conflict",
            "partial",
            "bad width",
            "empty name",
            "empty result",
            "failed",
        ] {
            let mut snapshot = base_snapshot(&input);
            let plan = plan_relation_discovery(&input, &snapshot, RelationOptions::default());
            let mut outcomes = results(&plan);
            let (_, outcome) = outcomes
                .iter_mut()
                .find(|(s, _)| s.view.as_ref() == Some(&view))
                .unwrap();
            let RelationOutcome::Completed(result) = outcome else {
                unreachable!()
            };
            // The documentation's column table calls this OBJECT_NAME. Its
            // example uses VIEW_NAME, which is exercised by the other view.
            result.result_set.result_set_meta_data.row_type[2].name = "object_name".into();
            match problem {
                "owner" => result.rows[0][2] = Some("v_orders".into()),
                "duplicate header" => {
                    result.result_set.result_set_meta_data.row_type[1].name = "VIEW_NAME".into()
                }
                "type conflict" => {
                    let mut conflicting = result.rows[0].clone();
                    conflicting[6] = Some("VIEW".into());
                    result.rows.push(conflicting);
                    synchronize_relation_rows(result);
                }
                "partial" => result.total_partitions += 1,
                "bad width" => {
                    result.rows[0].pop();
                }
                "empty name" => result.rows[0][5] = Some(String::new()),
                "empty result" => {
                    result.rows.clear();
                    synchronize_relation_rows(result);
                }
                "failed" => *outcome = RelationOutcome::Failed("not authorized".into()),
                _ => {}
            }
            snapshot.view_references_checked.insert(view.clone());
            apply_relation_results(&mut snapshot, plan.gaps, outcomes);
            assert!(
                snapshot.view_references_checked.contains(&other),
                "{problem}"
            );
            assert_eq!(
                snapshot.view_references_checked.contains(&view),
                matches!(problem, "none" | "empty result"),
                "{problem}"
            );
            let targets: Vec<_> = snapshot
                .relations
                .iter()
                .filter_map(|r| match r {
                    CatalogRelation::ViewDependsOn {
                        view: owner,
                        source,
                        ..
                    } if owner == &view => Some(source.name.as_str()),
                    _ => None,
                })
                .collect();
            let expected: &[&str] = match problem {
                "duplicate header" | "empty result" | "failed" => &[],
                "none" | "partial" => &["CUSTOMERS", "ORDERS"],
                _ => &["CUSTOMERS"],
            };
            assert_eq!(targets, expected, "{problem}");
            assert_eq!(
                snapshot
                    .gaps
                    .iter()
                    .any(|g| g.source == "object_references" && g.detail.contains("V_ORDERS")),
                !matches!(problem, "none" | "empty result"),
                "{problem}"
            );
        }
    }

    #[test]
    fn a_denied_view_cannot_hide_another_views_removed_dependencies() {
        let input = input("DB", "PUBLIC");
        let mut before = base_snapshot(&input);
        let plan = plan_relation_discovery(&input, &before, RelationOptions::default());
        apply_relation_results(&mut before, plan.gaps.clone(), results(&plan));
        let mut after = before.clone();
        let mut outcomes = results(&plan);
        for (statement, outcome) in &mut outcomes {
            match statement.view.as_ref().map(|v| v.name.as_str()) {
                Some("V_ORDERS") => {
                    *outcome = RelationOutcome::Failed("insufficient privileges".into())
                }
                Some("V_TOP") => {
                    let RelationOutcome::Completed(result) = outcome else {
                        unreachable!()
                    };
                    result.rows.clear();
                    synchronize_relation_rows(result);
                }
                _ => {}
            }
        }
        apply_relation_results(&mut after, plan.gaps, outcomes);
        let diff = after.diff_from(&before);
        assert_eq!(diff.relations_removed.len(), 3);
        assert!(diff.relations_removed.iter().all(|edge|
            matches!(edge, CatalogRelation::ViewDependsOn { view, .. } if view.name == "V_TOP")));
        assert_eq!(diff.summary.unverified_differences, 2);
    }

    #[test]
    fn partial_relation_results_cannot_prove_composite_keys_or_unique_joins() {
        let input = input("DB", "PUBLIC");
        let mut snapshot = base_snapshot(&input);
        let plan = plan_relation_discovery(&input, &snapshot, RelationOptions::default());
        let mut outcomes = results(&plan);
        for (statement, outcome) in &mut outcomes {
            let RelationOutcome::Completed(result) = outcome else {
                continue;
            };
            match statement.source {
                RelationSource::PrimaryKeys => {
                    // Missing the final row of a composite key.
                    result.rows.pop();
                }
                RelationSource::TableConstraints => {
                    // The omitted row makes SYS_CONSTRAINT_1 ambiguous.
                    result.rows.pop();
                    result.total_partitions += 1;
                }
                RelationSource::Stages => result.total_partitions += 1,
                RelationSource::ObjectReferences
                    if statement.view.as_ref().is_some_and(|v| v.name == "V_TOP") =>
                {
                    result.result_set.result_set_meta_data.num_rows += 1;
                }
                _ => {}
            }
        }
        apply_relation_results(&mut snapshot, plan.gaps, outcomes);
        assert!(snapshot.primary_keys.is_empty());
        assert!(!snapshot.primary_key_inventory_complete);
        assert!(!snapshot.relations.iter().any(|edge| matches!(
            edge,
            CatalogRelation::ForeignKey { .. } | CatalogRelation::UsesStage { .. }
        )));
        assert!(snapshot.relations.iter().any(|edge| matches!(
            edge, CatalogRelation::ViewDependsOn { view, source, .. }
                if view.name == "V_TOP" && source.name == "ORDERS"
        )));
        for source in [
            "primary_keys",
            "table_constraints",
            "stages",
            "object_references",
        ] {
            assert!(snapshot.gaps.iter().any(|gap| gap.source == source
                && gap.kind == DiscoveryGapKind::Truncated
                && (source != "object_references" || gap.detail.contains("DB.PUBLIC.V_TOP"))));
        }
        assert!(!snapshot.stages.is_empty());
        assert!(
            snapshot
                .relations
                .iter()
                .any(|edge| matches!(edge, CatalogRelation::UsesFileFormat { .. }))
        );
    }

    fn relation_result_mut(
        outcomes: &mut [(RelationStatement, RelationOutcome)],
        source: RelationSource,
    ) -> &mut CompletedStatement {
        let (_, outcome) = outcomes
            .iter_mut()
            .find(|(statement, _)| statement.source == source)
            .expect("scripted relation source");
        let RelationOutcome::Completed(result) = outcome else {
            panic!("scripted source completed");
        };
        result
    }

    fn synchronize_relation_rows(result: &mut CompletedStatement) {
        result.result_set.result_set_meta_data.num_rows = result.rows.len() as i64;
        result.result_set.result_set_meta_data.partition_info[0].row_count =
            result.rows.len() as i64;
        result.result_set.data = result.rows.clone();
    }

    fn has_foreign_key(snapshot: &CatalogSnapshot) -> bool {
        snapshot
            .relations
            .iter()
            .any(|edge| matches!(edge, CatalogRelation::ForeignKey { .. }))
    }

    fn has_key_identity_gap(snapshot: &CatalogSnapshot, source: RelationSource) -> bool {
        snapshot
            .gaps
            .iter()
            .any(|gap| gap.source == source.as_str() && gap.kind == DiscoveryGapKind::Unresolved)
    }

    #[test]
    fn key_sources_refuse_missing_duplicate_or_misaligned_identity_columns() {
        let input = input("DB", "PUBLIC");
        for source in [
            RelationSource::PrimaryKeys,
            RelationSource::TableConstraints,
            RelationSource::ReferentialConstraints,
        ] {
            for defect in [
                "missing header",
                "duplicate header",
                "short row",
                "extra cell",
            ] {
                let mut snapshot = base_snapshot(&input);
                let plan = plan_relation_discovery(&input, &snapshot, RelationOptions::default());
                let mut outcomes = results(&plan);
                let result = relation_result_mut(&mut outcomes, source);
                let identity_index = usize::from(source == RelationSource::PrimaryKeys);
                match defect {
                    "missing header" => {
                        result.result_set.result_set_meta_data.row_type[identity_index].name =
                            "UNRECOGNIZED_IDENTITY".to_owned();
                    }
                    "duplicate header" => {
                        let mut duplicate =
                            result.result_set.result_set_meta_data.row_type[identity_index].clone();
                        duplicate.name = duplicate.name.to_ascii_lowercase();
                        result
                            .result_set
                            .result_set_meta_data
                            .row_type
                            .push(duplicate);
                        for row in &mut result.rows {
                            row.push(row[identity_index].clone());
                        }
                    }
                    "short row" => {
                        result.rows[0].pop();
                    }
                    "extra cell" => result.rows[0].push(None),
                    _ => unreachable!(),
                }
                apply_relation_results(&mut snapshot, plan.gaps, outcomes);
                assert!(
                    has_key_identity_gap(&snapshot, source),
                    "{source:?}: {defect}"
                );
                if source == RelationSource::PrimaryKeys {
                    assert!(snapshot.primary_keys.is_empty(), "{defect}");
                    assert!(has_foreign_key(&snapshot), "{defect}");
                } else {
                    assert!(!has_foreign_key(&snapshot), "{source:?}: {defect}");
                    assert_eq!(snapshot.primary_keys.len(), 2);
                }
                assert_eq!(snapshot.stages.len(), 2);
            }
        }
    }

    #[test]
    fn empty_key_sources_still_require_identity_metadata() {
        let input = input("DB", "PUBLIC");
        for source in [
            RelationSource::PrimaryKeys,
            RelationSource::TableConstraints,
            RelationSource::ReferentialConstraints,
        ] {
            for headers in ["valid", "missing", "duplicate"] {
                let mut snapshot = base_snapshot(&input);
                let plan = plan_relation_discovery(&input, &snapshot, RelationOptions::default());
                let mut outcomes = results(&plan);
                let result = relation_result_mut(&mut outcomes, source);
                result.rows.clear();
                synchronize_relation_rows(result);
                match headers {
                    "missing" => result.result_set.result_set_meta_data.row_type.clear(),
                    "duplicate" => {
                        let identity_index = usize::from(source == RelationSource::PrimaryKeys);
                        let duplicate =
                            result.result_set.result_set_meta_data.row_type[identity_index].clone();
                        result
                            .result_set
                            .result_set_meta_data
                            .row_type
                            .push(duplicate);
                    }
                    _ => {}
                }
                apply_relation_results(&mut snapshot, plan.gaps, outcomes);
                assert_eq!(
                    has_key_identity_gap(&snapshot, source),
                    headers != "valid",
                    "{source:?}: {headers}"
                );
            }
        }
    }

    #[test]
    fn malformed_primary_key_components_are_not_published_and_recovery_is_clean() {
        let input = input("DB", "PUBLIC");
        for defect in [
            "missing database",
            "empty schema",
            "missing table",
            "missing column",
            "missing sequence",
            "zero sequence",
            "negative sequence",
            "fractional sequence",
            "overflow sequence",
            "gapped sequence",
            "duplicate sequence",
            "duplicate column",
            "conflicting name",
            "outside scope",
            "omitted leading component",
        ] {
            let mut snapshot = base_snapshot(&input);
            let plan = plan_relation_discovery(&input, &snapshot, RelationOptions::default());
            let mut outcomes = results(&plan);
            let result = relation_result_mut(&mut outcomes, RelationSource::PrimaryKeys);
            // The second and third rows are one composite key, deliberately
            // delivered in reverse sequence order.
            let row = &mut result.rows[1];
            match defect {
                "missing database" => row[1] = None,
                "empty schema" => row[2] = Some(String::new()),
                "missing table" => row[3] = None,
                "missing column" => row[4] = None,
                "missing sequence" => row[5] = None,
                "zero sequence" => row[5] = Some("0".to_owned()),
                "negative sequence" => row[5] = Some("-1".to_owned()),
                "fractional sequence" => row[5] = Some("1.5".to_owned()),
                "overflow sequence" => row[5] = Some("4294967296".to_owned()),
                "gapped sequence" => row[5] = Some("3".to_owned()),
                "duplicate sequence" => row[5] = Some("1".to_owned()),
                "duplicate column" => row[4] = Some("CUSTOMER_ID".to_owned()),
                "conflicting name" => row[7] = Some("A_DIFFERENT_KEY".to_owned()),
                "outside scope" => row[2] = Some("public".to_owned()),
                "omitted leading component" => {
                    result.rows.pop();
                    // Even a response that claims all rows arrived cannot
                    // prove a composite key with no first component.
                    synchronize_relation_rows(result);
                }
                _ => unreachable!(),
            }
            apply_relation_results(&mut snapshot, plan.gaps.clone(), outcomes);
            assert!(snapshot.primary_keys.is_empty(), "{defect}");
            assert!(
                has_key_identity_gap(&snapshot, RelationSource::PrimaryKeys),
                "{defect}"
            );
            assert!(has_foreign_key(&snapshot), "{defect}");
            assert_eq!(snapshot.stages.len(), 2);

            apply_relation_results(&mut snapshot, plan.gaps.clone(), results(&plan));
            let key = snapshot
                .primary_keys
                .iter()
                .find(|key| key.object.name == "CUSTOMERS")
                .expect("a corrected source restores the complete key");
            assert_eq!(key.columns, ["CUSTOMER_ID", "EMAIL"]);
            assert!(!has_key_identity_gap(
                &snapshot,
                RelationSource::PrimaryKeys
            ));
        }
    }

    #[test]
    fn malformed_table_constraint_rows_cannot_hide_name_ambiguity() {
        let input = input("DB", "PUBLIC");
        // The final row is the other table with SYS_CONSTRAINT_1. Dropping it
        // would turn an ambiguous name into a guessed ORDERS -> ORDERS edge.
        for column in 0..7 {
            for missing in [None, Some(String::new())] {
                let mut snapshot = base_snapshot(&input);
                let plan = plan_relation_discovery(&input, &snapshot, RelationOptions::default());
                let mut outcomes = results(&plan);
                relation_result_mut(&mut outcomes, RelationSource::TableConstraints).rows[4]
                    [column] = missing;
                apply_relation_results(&mut snapshot, plan.gaps, outcomes);
                assert!(!has_foreign_key(&snapshot), "malformed column {column}");
                assert!(has_key_identity_gap(
                    &snapshot,
                    RelationSource::TableConstraints
                ));
                assert_eq!(snapshot.primary_keys.len(), 2);
                assert_eq!(snapshot.stages.len(), 2);
            }
        }
        for defect in [
            "unknown type",
            "outside database",
            "inconsistent schema",
            "duplicate row",
        ] {
            let mut snapshot = base_snapshot(&input);
            let plan = plan_relation_discovery(&input, &snapshot, RelationOptions::default());
            let mut outcomes = results(&plan);
            let result = relation_result_mut(&mut outcomes, RelationSource::TableConstraints);
            match defect {
                "unknown type" => result.rows[4][6] = Some("UNRECOGNIZED".to_owned()),
                "outside database" => {
                    result.rows[4][0] = Some("OTHER_DB".to_owned());
                    result.rows[4][3] = Some("OTHER_DB".to_owned());
                }
                "inconsistent schema" => result.rows[4][1] = Some("PRIVATE".to_owned()),
                "duplicate row" => result.rows[4] = result.rows[3].clone(),
                _ => unreachable!(),
            }
            apply_relation_results(&mut snapshot, plan.gaps, outcomes);
            assert!(!has_foreign_key(&snapshot), "{defect}");
            assert!(has_key_identity_gap(
                &snapshot,
                RelationSource::TableConstraints
            ));
        }
    }

    #[test]
    fn referential_identity_conflicts_and_missing_targets_are_named_gaps() {
        let input = input("DB", "PUBLIC");
        for column in 0..6 {
            for missing in [None, Some(String::new())] {
                let mut snapshot = base_snapshot(&input);
                let plan = plan_relation_discovery(&input, &snapshot, RelationOptions::default());
                let mut outcomes = results(&plan);
                relation_result_mut(&mut outcomes, RelationSource::ReferentialConstraints).rows
                    [0][column] = missing;
                apply_relation_results(&mut snapshot, plan.gaps, outcomes);
                assert!(!has_foreign_key(&snapshot), "malformed column {column}");
                assert!(has_key_identity_gap(
                    &snapshot,
                    RelationSource::ReferentialConstraints
                ));
                assert_eq!(snapshot.primary_keys.len(), 2);
            }
        }
        for defect in ["conflicting target", "outside schema", "outside database"] {
            let mut snapshot = base_snapshot(&input);
            let plan = plan_relation_discovery(&input, &snapshot, RelationOptions::default());
            let mut outcomes = results(&plan);
            let result = relation_result_mut(&mut outcomes, RelationSource::ReferentialConstraints);
            match defect {
                "conflicting target" => {
                    let mut conflict = result.rows[0].clone();
                    conflict[5] = Some("PK_ORDERS".to_owned());
                    result.rows.push(conflict);
                    synchronize_relation_rows(result);
                }
                "outside schema" => result.rows[0][1] = Some("PRIVATE".to_owned()),
                "outside database" => result.rows[0][0] = Some("OTHER_DB".to_owned()),
                _ => unreachable!(),
            }
            apply_relation_results(&mut snapshot, plan.gaps, outcomes);
            assert!(!has_foreign_key(&snapshot), "{defect}");
            if defect == "conflicting target" {
                assert!(snapshot.gaps.iter().any(|gap| {
                    gap.source == "foreign_keys" && gap.kind == DiscoveryGapKind::Unresolved
                }));
                assert!(!has_key_identity_gap(
                    &snapshot,
                    RelationSource::ReferentialConstraints
                ));
            } else {
                assert!(has_key_identity_gap(
                    &snapshot,
                    RelationSource::ReferentialConstraints
                ));
            }
        }
    }

    #[test]
    fn ambiguous_referential_names_do_not_suppress_unrelated_foreign_keys() {
        let input = input("DB", "PUBLIC");
        let mut snapshot = base_snapshot(&input);
        let plan = plan_relation_discovery(&input, &snapshot, RelationOptions::default());
        let mut outcomes = results(&plan);
        let references = relation_result_mut(&mut outcomes, RelationSource::ReferentialConstraints);
        let mut conflict = references.rows[1].clone();
        conflict[5] = Some("PK_CUSTOMERS".to_owned());
        references.rows.push(conflict);
        synchronize_relation_rows(references);
        apply_relation_results(&mut snapshot, plan.gaps, outcomes);

        assert!(snapshot.relations.iter().any(|edge| matches!(
            edge,
            CatalogRelation::ForeignKey { constraint, .. }
                if constraint == "FK_ORDERS_CUSTOMER"
        )));
        assert!(!snapshot.relations.iter().any(|edge| matches!(
            edge,
            CatalogRelation::ForeignKey { constraint, .. }
                if constraint == "SYS_CONSTRAINT_1"
        )));
        assert!(!has_key_identity_gap(
            &snapshot,
            RelationSource::ReferentialConstraints
        ));
        assert!(snapshot.gaps.iter().any(|gap| {
            gap.source == "foreign_keys" && gap.kind == DiscoveryGapKind::Unresolved
        }));
    }

    #[test]
    fn truncated_referential_rows_preserve_only_structurally_valid_facts() {
        let input = input("DB", "PUBLIC");
        for valid_identity in [false, true] {
            let mut snapshot = base_snapshot(&input);
            let plan = plan_relation_discovery(&input, &snapshot, RelationOptions::default());
            let mut outcomes = results(&plan);
            let result = relation_result_mut(&mut outcomes, RelationSource::ReferentialConstraints);
            result.total_partitions += 1;
            if !valid_identity {
                result.rows[0][5] = None;
            }
            apply_relation_results(&mut snapshot, plan.gaps, outcomes);
            assert_eq!(has_foreign_key(&snapshot), valid_identity);
            assert!(snapshot.gaps.iter().any(|gap| {
                gap.source == RelationSource::ReferentialConstraints.as_str()
                    && gap.kind == DiscoveryGapKind::Truncated
            }));
            assert_eq!(
                has_key_identity_gap(&snapshot, RelationSource::ReferentialConstraints),
                !valid_identity
            );
        }
    }

    #[test]
    fn nullable_key_names_and_exact_cross_schema_constraint_identities_are_preserved() {
        let input = input("DB", "PUBLIC");
        let mut snapshot = base_snapshot(&input);
        let plan = plan_relation_discovery(&input, &snapshot, RelationOptions::default());
        let mut outcomes = results(&plan);
        let keys = relation_result_mut(&mut outcomes, RelationSource::PrimaryKeys);
        keys.rows[0][7] = None;
        keys.rows[1][7] = None;
        // Distinct quoted column names belong to the same key, including when
        // only one row supplies the optional descriptive constraint name.
        keys.rows[1][4] = Some("customer_id".to_owned());

        let tables = relation_result_mut(&mut outcomes, RelationSource::TableConstraints);
        tables.rows[1][1] = Some("ARCHIVE".to_owned());
        tables.rows[1][4] = Some("ARCHIVE".to_owned());
        tables.rows[1][6] = Some("UNIQUE KEY".to_owned());
        let mut sibling = tables.rows[1].clone();
        sibling[1] = Some("archive".to_owned());
        sibling[4] = Some("archive".to_owned());
        sibling[5] = Some("customers".to_owned());
        tables.rows.push(sibling);
        let mut descriptive = tables.rows[0].clone();
        descriptive[2] = Some("CHECK_ORDERS".to_owned());
        descriptive[6] = Some("CHECK".to_owned());
        tables.rows.push(descriptive);
        synchronize_relation_rows(tables);

        let references = relation_result_mut(&mut outcomes, RelationSource::ReferentialConstraints);
        references.rows[0][4] = Some("ARCHIVE".to_owned());
        // Identical reference rows can occur for cloned names. The complete
        // table inventory still decides whether the constraint is unambiguous.
        references.rows.push(references.rows[0].clone());
        synchronize_relation_rows(references);
        apply_relation_results(&mut snapshot, plan.gaps, outcomes);

        let customer_key = snapshot
            .primary_keys
            .iter()
            .find(|key| key.object.name == "CUSTOMERS")
            .expect("the complete composite key");
        assert_eq!(customer_key.columns, ["CUSTOMER_ID", "customer_id"]);
        assert_eq!(customer_key.constraint.as_deref(), Some("PK_CUSTOMERS"));
        let order_key = snapshot
            .primary_keys
            .iter()
            .find(|key| key.object.name == "ORDERS")
            .expect("a primary key without a descriptive name");
        assert_eq!(order_key.constraint, None);
        assert!(snapshot.relations.iter().any(|edge| matches!(
            edge,
            CatalogRelation::ForeignKey { from, to, constraint }
                if from == &ObjectRef::new("DB", "PUBLIC", "ORDERS")
                    && to == &ObjectRef::new("DB", "ARCHIVE", "CUSTOMERS")
                    && constraint == "FK_ORDERS_CUSTOMER"
        )));
        for source in [
            RelationSource::PrimaryKeys,
            RelationSource::TableConstraints,
            RelationSource::ReferentialConstraints,
        ] {
            assert!(!has_key_identity_gap(&snapshot, source), "{source:?}");
        }
        assert!(snapshot.gaps.iter().any(|gap| {
            gap.source == "foreign_keys" && gap.kind == DiscoveryGapKind::Unresolved
        }));
    }

    #[test]
    fn a_fresh_relation_pass_invalidates_prior_stage_descriptor_coverage() {
        let input = input("DB", "PUBLIC");
        for limit in [0, 1] {
            let mut snapshot = base_snapshot(&input);
            let plan = plan_relation_discovery(&input, &snapshot, RelationOptions::default());
            apply_relation_results(&mut snapshot, plan.gaps.clone(), results(&plan));
            snapshot.stage_formats_checked = snapshot
                .stages
                .iter()
                .map(|entry| entry.stage.clone())
                .collect();
            snapshot
                .relations
                .push(CatalogRelation::StageUsesFileFormat {
                    stage: ObjectRef::new("DB", "PUBLIC", "RAW_ARCHIVE"),
                    file_format: ObjectRef::new("DB", "PUBLIC", "OLD_FORMAT"),
                });

            apply_relation_results(&mut snapshot, plan.gaps.clone(), results(&plan));
            assert!(snapshot.stage_formats_checked.is_empty());
            assert_eq!(snapshot.stages.len(), 2);
            assert!(snapshot.stage_inventory_complete);
            let followup =
                crate::stage_formats::plan_stage_format_discovery(&input, &snapshot, limit);
            let descriptions = followup
                .statements
                .into_iter()
                .map(|statement| {
                    (
                        statement,
                        RelationOutcome::Completed(completed(
                            &["PARENT_PROPERTY", "PROPERTY", "PROPERTY_VALUE"],
                            vec![vec![Some("STAGE_FILE_FORMAT"), Some("TYPE"), Some("CSV")]],
                        )),
                    )
                })
                .collect();
            crate::stage_formats::apply_stage_format_results(
                &mut snapshot,
                followup.gaps,
                descriptions,
            );
            assert_eq!(snapshot.stage_formats_checked.len(), limit);
            assert!(!snapshot.stage_formats_checked.contains(&ObjectRef::new(
                "DB",
                "PUBLIC",
                "RAW_ARCHIVE"
            )));
            assert!(
                !snapshot.relations.iter().any(|relation| matches!(
                    relation,
                    CatalogRelation::StageUsesFileFormat { .. }
                ))
            );
            assert!(snapshot.gaps.iter().any(|gap| {
                gap.source == crate::stage_formats::STAGE_FORMAT_SOURCE
                    && gap.kind
                        == if limit == 0 {
                            DiscoveryGapKind::Skipped
                        } else {
                            DiscoveryGapKind::Truncated
                        }
            }));
        }
    }

    #[test]
    fn stage_and_format_completeness_requires_every_row_and_usable_identity() {
        for source in [RelationSource::Stages, RelationSource::FileFormats] {
            let columns = match source {
                RelationSource::Stages => ["STAGE_CATALOG", "STAGE_SCHEMA", "STAGE_NAME"],
                _ => [
                    "FILE_FORMAT_CATALOG",
                    "FILE_FORMAT_SCHEMA",
                    "FILE_FORMAT_NAME",
                ],
            };
            for case in 0..8 {
                let input = input("DB", "PUBLIC");
                let mut snapshot = base_snapshot(&input);
                let plan = plan_relation_discovery(&input, &snapshot, RelationOptions::default());
                let mut result = completed(
                    &columns,
                    vec![vec![Some("DB"), Some("PUBLIC"), Some("OBJECT")]],
                );
                match case {
                    0 => result.total_partitions += 1,
                    1 => result.result_set.result_set_meta_data.num_rows += 1,
                    2 => {
                        result.result_set.result_set_meta_data.row_type[2].name =
                            "WRONG_NAME".to_owned()
                    }
                    3 => {
                        let duplicate = result.result_set.result_set_meta_data.row_type[2].clone();
                        result
                            .result_set
                            .result_set_meta_data
                            .row_type
                            .push(duplicate);
                        result.rows[0].push(Some("DUPLICATE".to_owned()));
                    }
                    4 => result.rows[0][2] = None,
                    5 => result.rows[0][2] = Some(String::new()),
                    6 => {
                        result.rows.push(result.rows[0].clone());
                        result.result_set.result_set_meta_data.num_rows = 2;
                    }
                    _ => result.rows[0][0] = Some("UNRELATED_DB".to_owned()),
                }
                apply_relation_results(
                    &mut snapshot,
                    Vec::new(),
                    vec![(
                        statement(&plan, source, None),
                        RelationOutcome::Completed(result),
                    )],
                );
                let proved = match source {
                    RelationSource::Stages => snapshot.stage_inventory_complete,
                    _ => snapshot.file_format_inventory_complete,
                };
                assert!(!proved, "{source:?} case {case} incorrectly proved absence");
                assert!(
                    snapshot
                        .gaps
                        .iter()
                        .any(|gap| gap.source == source.as_str()),
                    "{source:?} case {case} did not report its incomplete inventory"
                );
                if case < 2 {
                    let count = match source {
                        RelationSource::Stages => snapshot.stages.len(),
                        _ => snapshot.file_formats.len(),
                    };
                    assert_eq!(
                        count, 1,
                        "positive rows remain useful even when the full inventory is unavailable"
                    );
                }
            }
        }
    }

    #[test]
    fn empty_inventory_is_complete_only_when_its_source_was_observed() {
        let input = input("DB", "PUBLIC");
        let mut snapshot = base_snapshot(&input);
        let plan = plan_relation_discovery(&input, &snapshot, RelationOptions::default());
        let stage = statement(&plan, RelationSource::Stages, None);
        let format = statement(&plan, RelationSource::FileFormats, None);
        let stage_rows = completed(&["STAGE_CATALOG", "STAGE_SCHEMA", "STAGE_NAME"], vec![]);
        let format_rows = completed(
            &[
                "FILE_FORMAT_CATALOG",
                "FILE_FORMAT_SCHEMA",
                "FILE_FORMAT_NAME",
            ],
            vec![],
        );
        apply_relation_results(
            &mut snapshot,
            Vec::new(),
            vec![
                (
                    stage.clone(),
                    RelationOutcome::Completed(stage_rows.clone()),
                ),
                (format.clone(), RelationOutcome::Completed(format_rows)),
            ],
        );
        assert!(snapshot.stage_inventory_complete);
        assert!(snapshot.file_format_inventory_complete);
        assert!(snapshot.stages.is_empty() && snapshot.file_formats.is_empty());

        apply_relation_results(
            &mut snapshot,
            Vec::new(),
            vec![
                (stage.clone(), RelationOutcome::Completed(stage_rows)),
                (
                    stage,
                    RelationOutcome::Failed("source unavailable".to_owned()),
                ),
            ],
        );
        assert!(
            !snapshot.stage_inventory_complete,
            "a failed result must override an earlier successful result for its source"
        );
        assert!(
            !snapshot.file_format_inventory_complete,
            "a missing source is unknown"
        );

        let legacy = serde_json::to_value(&snapshot).expect("snapshot serializes");
        let legacy: CatalogSnapshot =
            serde_json::from_value(legacy).expect("legacy snapshot deserializes");
        assert!(!legacy.stage_inventory_complete && !legacy.file_format_inventory_complete);
    }

    #[test]
    fn documented_rows_become_keys_dependencies_stages_and_formats() {
        let input = input("DB", "PUBLIC");
        let mut snapshot = base_snapshot(&input);
        let plan = plan_relation_discovery(&input, &snapshot, RelationOptions::default());
        let gaps = plan.gaps.clone();
        let results = results(&plan);
        apply_relation_results(&mut snapshot, gaps, results);

        assert!(snapshot.relations_discovered);
        assert!(snapshot.stage_inventory_complete);
        assert!(snapshot.file_format_inventory_complete);
        assert!(snapshot.primary_key_inventory_complete);
        let customers = ObjectRef::new("DB", "PUBLIC", "CUSTOMERS");
        let orders = ObjectRef::new("DB", "PUBLIC", "ORDERS");
        let v_orders = ObjectRef::new("DB", "PUBLIC", "V_ORDERS");
        let v_top = ObjectRef::new("DB", "PUBLIC", "V_TOP");
        let external = ObjectRef::new("DB", "PUBLIC", "EVENTS_EXT");
        // Key columns come back in key order, not row order.
        assert_eq!(
            snapshot
                .primary_key(&customers)
                .map(|key| key.columns.clone()),
            Some(vec!["CUSTOMER_ID".to_owned(), "EMAIL".to_owned()])
        );
        let expected = vec![
            CatalogRelation::ViewDependsOn {
                view: v_orders.clone(),
                source: customers.clone(),
                source_type: Some("TABLE".to_owned()),
            },
            CatalogRelation::ViewDependsOn {
                view: v_orders.clone(),
                source: orders.clone(),
                source_type: Some("TABLE".to_owned()),
            },
            CatalogRelation::ViewDependsOn {
                view: v_top.clone(),
                source: customers.clone(),
                source_type: Some("TABLE".to_owned()),
            },
            CatalogRelation::ViewDependsOn {
                view: v_top.clone(),
                source: orders.clone(),
                source_type: Some("TABLE".to_owned()),
            },
            CatalogRelation::ViewDependsOn {
                view: v_top,
                source: v_orders,
                source_type: Some("VIEW".to_owned()),
            },
            CatalogRelation::ForeignKey {
                from: orders,
                to: customers,
                constraint: "FK_ORDERS_CUSTOMER".to_owned(),
            },
            CatalogRelation::UsesStage {
                object: external.clone(),
                stage: ObjectRef::new("DB", "PUBLIC", "RAW"),
            },
            CatalogRelation::UsesFileFormat {
                object: external,
                file_format: ObjectRef::new("DB", "PUBLIC", "PARQUET_FMT"),
            },
        ];
        assert_eq!(snapshot.relations, expected);
        assert_eq!(snapshot.stages.len(), 2);
        assert_eq!(snapshot.file_formats.len(), 1);
        // The ambiguous constraint is reported, never guessed into an edge.
        let unresolved: Vec<&DiscoveryGap> = snapshot
            .gaps
            .iter()
            .filter(|gap| gap.kind == DiscoveryGapKind::Unresolved)
            .collect();
        assert_eq!(unresolved.len(), 1, "{:?}", snapshot.gaps);
        assert!(unresolved[0].detail.contains("SYS_CONSTRAINT_1"));
        assert!(!snapshot.relations.iter().any(|relation| matches!(
            relation,
            CatalogRelation::ForeignKey { constraint, .. } if constraint == "SYS_CONSTRAINT_1"
        )));
    }

    #[test]
    fn a_failed_source_is_a_named_gap_and_the_rest_still_lands() {
        let input = input("DB", "PUBLIC");
        let mut snapshot = base_snapshot(&input);
        let plan = plan_relation_discovery(
            &input,
            &snapshot,
            RelationOptions {
                view_reference_limit: DEFAULT_VIEW_REFERENCE_LIMIT,
                tags: true,
                ..RelationOptions::default()
            },
        );
        let mut results = results(&plan);
        // The role cannot read the constraints, one view's references fail
        // (a documented limitation: a referenced UDF), and tags are denied.
        for (statement, outcome) in &mut results {
            if statement.source == RelationSource::ReferentialConstraints
                || statement
                    .view
                    .as_ref()
                    .is_some_and(|view| view.name == "V_TOP")
            {
                *outcome = RelationOutcome::Failed("Insufficient privileges".to_owned());
            }
        }
        results.push((
            statement(&plan, RelationSource::TagReferences, None),
            RelationOutcome::Failed(
                "Object 'SNOWFLAKE.ACCOUNT_USAGE.TAG_REFERENCES' does not exist or not authorized."
                    .to_owned(),
            ),
        ));
        apply_relation_results(&mut snapshot, plan.gaps.clone(), results);

        let failed: Vec<(&str, &str)> = snapshot
            .gaps
            .iter()
            .filter(|gap| gap.kind == DiscoveryGapKind::Failed)
            .map(|gap| (gap.source.as_str(), gap.detail.as_str()))
            .collect();
        assert_eq!(failed.len(), 3, "{failed:?}");
        assert!(failed.contains(&("referential_constraints", "Insufficient privileges")));
        assert!(failed.contains(&(
            "object_references",
            "DB.PUBLIC.V_TOP: Insufficient privileges"
        )));
        assert!(failed.iter().any(|(source, _)| *source == "tag_references"));
        // No foreign keys without both constraint views, and no guess either.
        assert!(
            !snapshot
                .relations
                .iter()
                .any(|relation| matches!(relation, CatalogRelation::ForeignKey { .. }))
        );
        // The sources that answered still landed.
        assert!(snapshot.relations.iter().any(|relation| matches!(
            relation,
            CatalogRelation::ViewDependsOn { view, .. } if view.name == "V_ORDERS"
        )));
        assert!(!snapshot.primary_keys.is_empty());
        assert!(snapshot.tags.is_empty());
    }

    #[test]
    fn column_tags_attach_to_their_columns() {
        let input = input("DB", "PUBLIC");
        let mut snapshot = base_snapshot(&input);
        let plan = plan_relation_discovery(
            &input,
            &snapshot,
            RelationOptions {
                view_reference_limit: 0,
                tags: true,
                ..RelationOptions::default()
            },
        );
        let tag_columns = [
            "TAG_DATABASE",
            "TAG_SCHEMA",
            "TAG_NAME",
            "TAG_VALUE",
            "OBJECT_DATABASE",
            "OBJECT_SCHEMA",
            "OBJECT_NAME",
            "DOMAIN",
            "COLUMN_NAME",
        ];
        let results = vec![(
            statement(&plan, RelationSource::TagReferences, None),
            RelationOutcome::Completed(completed(
                &tag_columns,
                vec![
                    vec![
                        Some("GOV"),
                        Some("TAGS"),
                        Some("PII"),
                        Some("email"),
                        Some("DB"),
                        Some("PUBLIC"),
                        Some("CUSTOMERS"),
                        Some("COLUMN"),
                        Some("EMAIL"),
                    ],
                    vec![
                        Some("GOV"),
                        Some("TAGS"),
                        Some("TIER"),
                        Some("gold"),
                        Some("DB"),
                        Some("PUBLIC"),
                        Some("CUSTOMERS"),
                        Some("TABLE"),
                        None,
                    ],
                ],
            )),
        )];
        apply_relation_results(&mut snapshot, plan.gaps.clone(), results);
        let email = snapshot
            .columns
            .iter()
            .find(|column| column.object == "CUSTOMERS" && column.column == "EMAIL")
            .expect("email column");
        assert_eq!(email.tags, vec!["GOV.TAGS.PII=email".to_owned()]);
        assert_eq!(snapshot.tags.len(), 2);
        assert!(
            snapshot
                .tags
                .iter()
                .any(|tag| tag.column.is_none() && tag.tag.name == "TIER")
        );
        // The view pass was switched off, and said so.
        assert!(
            snapshot
                .gaps
                .iter()
                .any(|gap| gap.source == "object_references"
                    && gap.kind == DiscoveryGapKind::Skipped)
        );
    }

    #[test]
    fn unquoted_identifier_paths_reject_invalid_snowflake_names() {
        for invalid in [
            "",
            "9format",
            "$format",
            "schema.9format",
            "schema.$format",
            "schema.format name",
            "schema .format",
            "schema. format",
            "schema.\tformat",
            "schema.\nformat",
            "schema.format;DROP",
            "schema.format--comment",
            "schema.format/*comment*/",
            "schema.format/name",
            "schema.café",
            "数据库.schema.format",
            "schema..format",
            "schema.format.",
            "a.b.c.d",
        ] {
            assert_eq!(
                parse_object_path(invalid, "DB", "PUBLIC"),
                None,
                "{invalid:?}"
            );
        }
        assert_eq!(
            parse_object_path("_db.schema2.my$format_3", "DB", "PUBLIC"),
            Some(ObjectRef::new("_DB", "SCHEMA2", "MY$FORMAT_3"))
        );
        assert_eq!(
            parse_object_path("  schema.format  ", "DB", "PUBLIC"),
            Some(ObjectRef::new("DB", "SCHEMA", "FORMAT"))
        );
    }

    #[test]
    fn quoted_identifier_paths_keep_exact_unicode_punctuation_and_quotes() {
        assert_eq!(
            parse_object_path(r#""数据库"."MiX.ed"."a\b""c""#, "DB", "PUBLIC"),
            Some(ObjectRef::new("数据库", "MiX.ed", r#"a\b"c"#))
        );
        assert_eq!(
            parse_object_path(r#""format; with space""#, "DB", "PUBLIC"),
            Some(ObjectRef::new("DB", "PUBLIC", "format; with space"))
        );
        assert_eq!(
            parse_object_path(r#""fmt""#, "DB", "PUBLIC"),
            Some(ObjectRef::new("DB", "PUBLIC", "fmt"))
        );
        assert_eq!(
            parse_object_path("fmt", "DB", "PUBLIC"),
            Some(ObjectRef::new("DB", "PUBLIC", "FMT"))
        );
        for invalid in [r#""open"#, r#""closed"suffix"#, r#""""#, r#"schema."x" y"#] {
            assert_eq!(
                parse_object_path(invalid, "DB", "PUBLIC"),
                None,
                "{invalid:?}"
            );
        }
    }

    #[test]
    fn identifier_paths_resolve_like_snowflake() {
        assert_eq!(
            split_identifier_path(r#"db."My ""Odd"" Stage""#),
            Some(vec!["DB".to_owned(), "My \"Odd\" Stage".to_owned()])
        );
        assert_eq!(split_identifier_path("a..b"), None);
        assert_eq!(split_identifier_path("a\"b"), None);
        assert_eq!(split_identifier_path(r#""open"#), None);
        let table = ObjectRef::new("DB", "PUBLIC", "T");
        assert_eq!(
            stage_for_location("@other.stage_x/path/", &table, &[]),
            Some(ObjectRef::new("DB", "OTHER", "STAGE_X"))
        );
        assert_eq!(stage_for_location("@~/staged", &table, &[]), None);
        assert_eq!(stage_for_location("@%T", &table, &[]), None);
        assert_eq!(stage_for_location("s3://elsewhere/x", &table, &[]), None);
    }
}
