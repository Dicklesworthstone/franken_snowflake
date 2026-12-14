//! Schema diff and drift detection between catalog snapshots.

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

use crate::model::{
    CatalogRelation, CatalogSnapshot, ColumnCatalogEntry, DatasetKind, DatasetManifest, DtypeClass,
    ForeignKey, ObjectRef, PrimaryKey, RightsClass,
};

/// Contract version for catalog diff JSON outputs.
pub const DIFF_SCHEMA_VERSION: &str = "franken_snowflake.catalog_diff.v1";

/// The result of diffing two catalog snapshots.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CatalogDiff {
    /// Schema version for the diff envelope.
    pub schema_version: String,
    /// Base/previous snapshot ID (None if initial scan or unversioned).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_snapshot_id: Option<String>,
    /// Target/new snapshot ID.
    pub target_snapshot_id: String,
    /// High-level summary of changes.
    pub summary: CatalogDiffSummary,
    /// Datasets added in target.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub datasets_added: Vec<DatasetManifest>,
    /// Datasets removed from base.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub datasets_removed: Vec<DatasetManifest>,
    /// Datasets modified between base and target.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub datasets_modified: Vec<DatasetDiff>,
    /// Relations (keys, view dependencies, stage/format use) new in target.
    /// Compared only when both snapshots ran the relation pass.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub relations_added: Vec<CatalogRelation>,
    /// Relations in base that target no longer has.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub relations_removed: Vec<CatalogRelation>,
}

/// Summary counts of drift between two snapshots.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CatalogDiffSummary {
    pub datasets_added: usize,
    pub datasets_removed: usize,
    pub datasets_modified: usize,
    pub columns_added: usize,
    pub columns_removed: usize,
    pub columns_modified: usize,
    #[serde(default)]
    pub relations_added: usize,
    #[serde(default)]
    pub relations_removed: usize,
    /// One-sided observations whose absence the opposite scan could not establish.
    #[serde(default)]
    pub unverified_differences: usize,
    /// True if any change is potentially breaking (e.g. dropped dataset, dropped column,
    /// column made non-nullable, or incompatible dtype change).
    pub has_breaking_changes: bool,
    /// True if base and target represent identical catalog contents.
    pub is_identical: bool,
}

/// Changes detected within a single dataset.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DatasetDiff {
    pub dataset_id: String,
    pub database: String,
    pub schema: String,
    pub object: String,
    /// True if this dataset change contains breaking schema changes.
    pub is_breaking: bool,
    /// A replacement of the object at this name, such as a table becoming a view.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<ValueChange<DatasetKind>>,
    /// Changes to the declared key, including ordered columns and constraint name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub primary_key: Option<ValueChange<Option<PrimaryKey>>>,
    /// Changes to declared foreign keys, including exact targets and ordered
    /// column pairs. Compared only with complete imported-key evidence.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub foreign_keys: Option<ValueChange<Vec<ForeignKey>>>,
    /// Approximate row count change.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approx_row_count: Option<MetricChange<u64>>,
    /// Byte size change.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bytes: Option<MetricChange<u64>>,
    /// Description change.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<ValueChange<Option<String>>>,
    /// Rights class change.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rights_class: Option<ValueChange<RightsClass>>,
    /// Columns added to this dataset.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub columns_added: Vec<ColumnCatalogEntry>,
    /// Columns removed from this dataset.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub columns_removed: Vec<ColumnCatalogEntry>,
    /// Columns modified in this dataset.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub columns_modified: Vec<ColumnDiff>,
}

/// Generic change in a scalar value.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ValueChange<T> {
    pub old: T,
    pub new: T,
}

/// Metric change with old and new values.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MetricChange<T> {
    pub old: Option<T>,
    pub new: Option<T>,
}

/// Changes detected on a specific column.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ColumnDiff {
    pub column: String,
    pub is_breaking: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dtype_class: Option<ValueChange<DtypeClass>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snowflake_type: Option<ValueChange<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nullable: Option<ValueChange<bool>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub precision: Option<ValueChange<Option<u32>>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scale: Option<ValueChange<Option<u32>>>,
    /// Maximum character/binary length when discovery supplied it. The unit
    /// follows the column's Snowflake type (characters for text, bytes for binary).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub length: Option<ValueChange<Option<u64>>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub comment: Option<ValueChange<Option<String>>>,
}

impl CatalogDiff {
    /// Create a diff representing an initial scan where no prior snapshot exists.
    #[must_use]
    pub fn initial_scan(target: &CatalogSnapshot) -> Self {
        let datasets_count = target.datasets.len();
        let columns_count = target.columns.len();
        Self {
            schema_version: DIFF_SCHEMA_VERSION.to_owned(),
            base_snapshot_id: None,
            target_snapshot_id: target.provenance.snapshot_id.clone(),
            summary: CatalogDiffSummary {
                datasets_added: datasets_count,
                datasets_removed: 0,
                datasets_modified: 0,
                columns_added: columns_count,
                columns_removed: 0,
                columns_modified: 0,
                relations_added: target.relations.len(),
                relations_removed: 0,
                unverified_differences: 0,
                has_breaking_changes: false,
                is_identical: false,
            },
            datasets_added: target.datasets.clone(),
            datasets_removed: Vec::new(),
            datasets_modified: Vec::new(),
            relations_added: target.relations.clone(),
            relations_removed: Vec::new(),
        }
    }

    /// True if there are any schema or metric differences.
    #[must_use]
    pub fn has_changes(&self) -> bool {
        !self.summary.is_identical
            && (self.summary.unverified_differences == 0
                || !self.datasets_added.is_empty()
                || !self.datasets_removed.is_empty()
                || !self.datasets_modified.is_empty()
                || !self.relations_added.is_empty()
                || !self.relations_removed.is_empty())
    }

    /// True if any changes could break existing consumers.
    #[must_use]
    pub fn is_breaking(&self) -> bool {
        self.summary.has_breaking_changes
    }

    /// Render a concise, agent-friendly summary line.
    #[must_use]
    pub fn summary_text(&self) -> String {
        if self.summary.is_identical {
            return "No changes detected (identical catalog)".to_string();
        }
        let incomplete = if self.summary.unverified_differences > 0 {
            format!(
                " | Unverified differences: {}",
                self.summary.unverified_differences
            )
        } else {
            String::new()
        };
        let breaking_tag = if self.summary.has_breaking_changes {
            " [BREAKING]"
        } else {
            ""
        };
        let relations = if self.summary.relations_added + self.summary.relations_removed > 0 {
            format!(
                " | Relations: +{} -{}",
                self.summary.relations_added, self.summary.relations_removed
            )
        } else {
            String::new()
        };
        format!(
            "Datasets: +{} -{} ~{} | Columns: +{} -{} ~{}{relations}{}{incomplete}",
            self.summary.datasets_added,
            self.summary.datasets_removed,
            self.summary.datasets_modified,
            self.summary.columns_added,
            self.summary.columns_removed,
            self.summary.columns_modified,
            breaking_tag
        )
    }
}

// Historical snapshots predate recorded scope and retain the original diff
// semantics. For new scans, a session-default database is not account-wide.
fn covers(snapshot: &CatalogSnapshot, database: &str, schema: &str, object: &str) -> bool {
    snapshot.discovery_scope.as_ref().is_none_or(|scope| {
        scope.database.as_deref() == Some(database)
            && scope.schema.as_deref().is_none_or(|name| name == schema)
            && scope.object.as_deref().is_none_or(|name| name == object)
    })
}

fn covers_dataset(snapshot: &CatalogSnapshot, dataset: &DatasetManifest) -> bool {
    snapshot
        .discovery_scope
        .as_ref()
        .is_none_or(|scope| scope.tables_complete)
        && covers(
            snapshot,
            &dataset.database,
            &dataset.schema,
            &dataset.object,
        )
}

// When a view disappeared or became a table, a complete TABLES inventory
// establishes the loss of its dependencies without a GET_OBJECT_REFERENCES call.
fn possible_view_owners<'a>(
    snapshot: &'a CatalogSnapshot,
    opposite: &CatalogSnapshot,
) -> BTreeSet<(&'a str, &'a str, &'a str)> {
    if !snapshot
        .discovery_scope
        .as_ref()
        .is_some_and(|scope| scope.tables_complete)
        || !opposite
            .relations
            .iter()
            .any(|r| matches!(r, CatalogRelation::ViewDependsOn { .. }))
    {
        return BTreeSet::new();
    }
    snapshot
        .datasets
        .iter()
        .filter(|d| !snapshot.dataset_kinds_complete || d.kind == DatasetKind::View)
        .map(|d| (d.database.as_str(), d.schema.as_str(), d.object.as_str()))
        .collect()
}

fn covers_relation(
    snapshot: &CatalogSnapshot,
    relation: &CatalogRelation,
    possible_views: &BTreeSet<(&str, &str, &str)>,
) -> bool {
    if let CatalogRelation::ForeignKey { from, .. } = relation
        && covers_imported_keys(snapshot, from)
    {
        // SHOW names both endpoints directly, so its complete inventory can
        // establish absence even when the constraint-name join could not.
        return true;
    }
    if let CatalogRelation::StageUsesFileFormat { stage, .. } = relation {
        // An inventory listing alone says nothing about a stage's file format.
        // Only a complete descriptor or proved removal of the stage can establish
        // absence. Older snapshots did not collect these descriptions.
        let described = snapshot.stage_formats_checked.contains(stage);
        let removed = snapshot.stage_inventory_complete
            && !snapshot.stages.iter().any(|entry| &entry.stage == stage);
        if !described && !removed {
            return false;
        }
    }
    let (owner, sources): (_, &[&str]) = match relation {
        CatalogRelation::ForeignKey { from, .. } => (
            from,
            &[
                "table_constraints",
                "referential_constraints",
                "foreign_keys",
            ],
        ),
        CatalogRelation::ViewDependsOn { view, .. } => {
            let id = (
                view.database.as_str(),
                view.schema.as_str(),
                view.name.as_str(),
            );
            return covers(snapshot, id.0, id.1, id.2)
                && !snapshot.gaps.iter().any(|gap| gap.source == "relations")
                && (snapshot.view_references_checked.contains(view)
                    || (snapshot
                        .discovery_scope
                        .as_ref()
                        .is_some_and(|scope| scope.tables_complete)
                        && !possible_views.contains(&id)));
        }

        CatalogRelation::UsesStage { object, .. } => (object, &["external_tables", "stages"]),
        CatalogRelation::UsesFileFormat { object, .. } => (object, &["external_tables"]),
        CatalogRelation::StageUsesFileFormat { stage, .. } => (stage, &["stages"]),
    };
    // The external-table query is planned from TABLES.
    // A partial table list can omit that query entirely, with no source error.
    if matches!(
        relation,
        CatalogRelation::UsesStage { .. } | CatalogRelation::UsesFileFormat { .. }
    ) && snapshot
        .discovery_scope
        .as_ref()
        .is_some_and(|scope| !scope.tables_complete)
    {
        return false;
    }
    covers(snapshot, &owner.database, &owner.schema, &owner.name)
        && !snapshot
            .gaps
            .iter()
            .any(|gap| gap.source == "relations" || sources.contains(&gap.source.as_str()))
}

// DtypeClass is intentionally lossy: NUMBER/FLOAT and the three timestamp
// variants share classes, but changing between them can lose values or change
// their meaning. Compare documented Snowflake families before their bounds.
// Sources consulted 2026-12-03:
// https://docs.snowflake.com/en/sql-reference/data-types-numeric
// https://docs.snowflake.com/en/sql-reference/data-types-text
// https://docs.snowflake.com/en/sql-reference/data-types-datetime
// Precision counts all decimal digits; scale counts fractional digits, so both
// scale and (precision - scale) must be preserved by a numeric widening.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ColumnTypeFamily {
    Fixed,
    Float,
    DecimalFloat,
    Text,
    Binary,
    Boolean,
    Date,
    Time,
    TimestampNtz,
    TimestampLtz,
    TimestampTz,
}

struct ColumnTypeShape {
    family: ColumnTypeFamily,
    parameters: Vec<u32>,
}

fn column_type_shape(raw: &str) -> Option<ColumnTypeShape> {
    let normalized = raw
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .to_ascii_uppercase();
    let (name, parameters) = match normalized.split_once('(') {
        None => (normalized.as_str(), Vec::new()),
        Some((name, parameters)) => (
            name.trim_end(),
            parameters
                .strip_suffix(')')?
                .split(',')
                .map(|value| value.trim().parse::<u32>())
                .collect::<Result<Vec<_>, _>>()
                .ok()?,
        ),
    };
    let family = match name {
        "NUMBER" | "NUMERIC" | "DECIMAL" | "DEC" | "FIXED" | "INT" | "INTEGER" | "BIGINT"
        | "SMALLINT" | "TINYINT" | "BYTEINT" => ColumnTypeFamily::Fixed,
        "FLOAT" | "FLOAT4" | "FLOAT8" | "REAL" | "DOUBLE" | "DOUBLE PRECISION" => {
            ColumnTypeFamily::Float
        }
        "DECFLOAT" => ColumnTypeFamily::DecimalFloat,
        "VARCHAR" | "TEXT" | "STRING" | "VARCHAR2" | "NVARCHAR" | "NVARCHAR2" | "CHAR"
        | "CHARACTER" | "NCHAR" | "CHAR VARYING" | "NCHAR VARYING" => ColumnTypeFamily::Text,
        "BINARY" | "VARBINARY" => ColumnTypeFamily::Binary,
        "BOOLEAN" | "BOOL" => ColumnTypeFamily::Boolean,
        "DATE" => ColumnTypeFamily::Date,
        "TIME" => ColumnTypeFamily::Time,
        "TIMESTAMP_NTZ" | "TIMESTAMPNTZ" | "DATETIME" | "TIMESTAMP WITHOUT TIME ZONE" => {
            ColumnTypeFamily::TimestampNtz
        }
        "TIMESTAMP_LTZ" | "TIMESTAMPLTZ" | "TIMESTAMP WITH LOCAL TIME ZONE" => {
            ColumnTypeFamily::TimestampLtz
        }
        "TIMESTAMP_TZ" | "TIMESTAMPTZ" | "TIMESTAMP WITH TIME ZONE" => {
            ColumnTypeFamily::TimestampTz
        }
        // Bare TIMESTAMP is session-mapped. Structured and user-defined types
        // are not scalar synonyms; retain their full spelling for comparison.
        _ => return None,
    };
    let supported_parameters = match family {
        ColumnTypeFamily::Fixed => parameters.len() <= 2,
        ColumnTypeFamily::Text | ColumnTypeFamily::Binary => parameters.len() <= 1,
        ColumnTypeFamily::Time
        | ColumnTypeFamily::TimestampNtz
        | ColumnTypeFamily::TimestampLtz
        | ColumnTypeFamily::TimestampTz => {
            parameters.len() <= 1 && parameters.first().is_none_or(|value| *value <= 9)
        }
        _ => parameters.is_empty(),
    };
    supported_parameters.then_some(ColumnTypeShape { family, parameters })
}

fn smaller_or_unknown<T: Copy + Ord>(old: Option<T>, new: Option<T>) -> bool {
    match (old, new) {
        (Some(old), Some(new)) => new < old,
        (None, None) => false,
        // Missing evidence is not an unbounded capacity or a proved widening.
        _ => true,
    }
}

fn decimal_capacity(column: &ColumnCatalogEntry, shape: &ColumnTypeShape) -> Option<(u32, u32)> {
    let declared_precision = shape.parameters.first().copied();
    let declared_scale = match shape.parameters.as_slice() {
        [_] => Some(0),
        [_, scale] => Some(*scale),
        _ => None,
    };
    if column
        .precision
        .zip(declared_precision)
        .is_some_and(|(actual, declared)| actual != declared)
        || column
            .scale
            .zip(declared_scale)
            .is_some_and(|(actual, declared)| actual != declared)
    {
        return None;
    }
    let precision = column.precision.or(declared_precision)?;
    let scale = column.scale.or(declared_scale)?;
    if !(1..=38).contains(&precision) || scale > 37 {
        return None;
    }
    Some((precision.checked_sub(scale)?, scale))
}

fn column_type_change_is_breaking(old: &ColumnCatalogEntry, new: &ColumnCatalogEntry) -> bool {
    let (Some(old_shape), Some(new_shape)) = (
        column_type_shape(&old.snowflake_type),
        column_type_shape(&new.snowflake_type),
    ) else {
        // Unknown types can share DtypeClass::Unknown, and structured types can
        // share Variant. Neither class proves compatibility of changed types.
        return old.snowflake_type != new.snowflake_type;
    };
    if old_shape.family != new_shape.family {
        return true;
    }
    match old_shape.family {
        ColumnTypeFamily::Fixed => {
            match (
                decimal_capacity(old, &old_shape),
                decimal_capacity(new, &new_shape),
            ) {
                (Some((old_integer, old_scale)), Some((new_integer, new_scale))) => {
                    new_integer < old_integer || new_scale < old_scale
                }
                _ => {
                    old.precision != new.precision
                        || old.scale != new.scale
                        || old_shape.parameters != new_shape.parameters
                }
            }
        }
        ColumnTypeFamily::Text | ColumnTypeFamily::Binary => {
            let old_declared = old_shape.parameters.first().copied().map(u64::from);
            let new_declared = new_shape.parameters.first().copied().map(u64::from);
            let conflicting = old
                .length
                .zip(old_declared)
                .is_some_and(|(actual, declared)| actual != declared)
                || new
                    .length
                    .zip(new_declared)
                    .is_some_and(|(actual, declared)| actual != declared);
            if conflicting {
                // Contradictory metadata cannot establish a safe widening.
                // An unrelated comment edit does not create new capacity drift.
                old.length != new.length || old_declared != new_declared
            } else {
                let old_length = old.length.or(old_declared);
                let new_length = new.length.or(new_declared);
                if old_length.is_none() && new_length.is_none() {
                    // Bare type labels do not prove column widths. CHAR and
                    // VARCHAR even have different declared default lengths.
                    !old.snowflake_type
                        .split_whitespace()
                        .map(str::to_ascii_uppercase)
                        .eq(new
                            .snowflake_type
                            .split_whitespace()
                            .map(str::to_ascii_uppercase))
                } else {
                    smaller_or_unknown(old_length, new_length)
                }
            }
        }
        ColumnTypeFamily::Time
        | ColumnTypeFamily::TimestampNtz
        | ColumnTypeFamily::TimestampLtz
        | ColumnTypeFamily::TimestampTz => smaller_or_unknown(
            old_shape.parameters.first().copied(),
            new_shape.parameters.first().copied(),
        ),
        _ => false,
    }
}

fn primary_key_index(snapshot: &CatalogSnapshot) -> BTreeMap<&ObjectRef, &PrimaryKey> {
    snapshot
        .primary_keys
        .iter()
        .map(|key| (&key.object, key))
        .collect()
}

fn foreign_key_index(snapshot: &CatalogSnapshot) -> BTreeMap<&ObjectRef, Vec<&ForeignKey>> {
    let mut by_owner = BTreeMap::<_, Vec<_>>::new();
    for key in &snapshot.foreign_keys {
        by_owner.entry(&key.from).or_default().push(key);
    }
    for keys in by_owner.values_mut() {
        keys.sort();
    }
    by_owner
}

fn covers_imported_keys(snapshot: &CatalogSnapshot, owner: &ObjectRef) -> bool {
    snapshot.relations_discovered
        && snapshot.foreign_key_inventory_complete
        && snapshot.discovery_scope.is_some()
        && covers(snapshot, &owner.database, &owner.schema, &owner.name)
        && !snapshot.gaps.iter().any(|gap| {
            gap.source.eq_ignore_ascii_case("imported_keys")
                || gap.source.eq_ignore_ascii_case("relations")
        })
}

fn same_foreign_key_mapping(old: &ForeignKey, new: &ForeignKey) -> bool {
    old.from == new.from && old.to == new.to && old.columns == new.columns
}

fn columns_by_dataset<'a>(
    snapshot: &'a CatalogSnapshot,
    common_ids: impl Iterator<Item = &'a str>,
) -> BTreeMap<&'a str, Vec<&'a ColumnCatalogEntry>> {
    let mut groups: BTreeMap<_, Vec<_>> = common_ids.map(|id| (id, Vec::new())).collect();
    if groups.is_empty() {
        return groups;
    }
    // Scans typically store a dataset's columns together. Extend the same
    // group on later runs as well, so interleaved historical rows still work.
    for run in snapshot
        .columns
        .chunk_by(|a, b| a.dataset_id == b.dataset_id)
    {
        if let Some(group) = groups.get_mut(run[0].dataset_id.as_str()) {
            group.extend(run);
        }
    }
    for columns in groups.values_mut() {
        // Match columns_for_dataset, including input order for tied ordinals.
        columns.sort_by_key(|column| column.ordinal);
    }
    groups
}

/// Diff two catalog snapshots and produce a structured drift report.
#[must_use]
pub fn diff_snapshots(base: &CatalogSnapshot, target: &CatalogSnapshot) -> CatalogDiff {
    let base_datasets: BTreeMap<&str, &DatasetManifest> =
        base.datasets.iter().map(|d| (d.id.as_str(), d)).collect();
    let target_datasets: BTreeMap<&str, &DatasetManifest> =
        target.datasets.iter().map(|d| (d.id.as_str(), d)).collect();

    let base_keys = primary_key_index(base);
    let target_keys = primary_key_index(target);
    let base_foreign_keys = foreign_key_index(base);
    let target_foreign_keys = foreign_key_index(target);
    let mut datasets_added = Vec::new();
    let mut datasets_removed = Vec::new();
    let mut datasets_modified = Vec::new();

    let mut unverified_differences = 0;

    // Added datasets
    for (id, manifest) in &target_datasets {
        if !base_datasets.contains_key(*id) {
            if covers_dataset(base, manifest) {
                datasets_added.push((*manifest).clone());
            } else {
                unverified_differences += 1;
            }
        }
    }

    // Removed datasets (always breaking)
    for (id, manifest) in &base_datasets {
        if !target_datasets.contains_key(*id) {
            if covers_dataset(target, manifest) {
                datasets_removed.push((*manifest).clone());
            } else {
                unverified_differences += 1;
            }
        }
    }

    let mut total_columns_added = 0;
    let mut total_columns_removed = 0;
    let mut total_columns_modified = 0;

    let common_ids = base_datasets
        .keys()
        .copied()
        .filter(|id| target_datasets.contains_key(id));
    let base_columns = columns_by_dataset(base, common_ids.clone());
    let target_columns = columns_by_dataset(target, common_ids);

    // Common datasets
    for (id, base_manifest) in &base_datasets {
        if let Some(target_manifest) = target_datasets.get(*id) {
            let base_cols = base_columns.get(*id).map(Vec::as_slice).unwrap_or_default();
            let target_cols = target_columns
                .get(*id)
                .map(Vec::as_slice)
                .unwrap_or_default();
            let base_names: BTreeSet<_> = base_cols.iter().map(|col| col.column.as_str()).collect();
            let mut target_by_name = BTreeMap::new();
            for &col in target_cols {
                // Historical or partial inputs may repeat names. Compare to the
                // first target occurrence in ordinal order, as before.
                target_by_name.entry(col.column.as_str()).or_insert(col);
            }

            let mut cols_added = Vec::new();
            let mut cols_removed = Vec::new();
            let mut cols_modified = Vec::new();

            // Find added columns
            for t_col in target_cols {
                if !base_names.contains(t_col.column.as_str()) {
                    if base
                        .discovery_scope
                        .as_ref()
                        .is_some_and(|scope| scope.columns_complete == Some(false))
                    {
                        unverified_differences += 1;
                    } else {
                        cols_added.push((*t_col).clone());
                    }
                }
            }

            // Find removed columns
            for b_col in base_cols {
                if !target_by_name.contains_key(b_col.column.as_str()) {
                    if target
                        .discovery_scope
                        .as_ref()
                        .is_some_and(|scope| scope.columns_complete == Some(false))
                    {
                        unverified_differences += 1;
                    } else {
                        cols_removed.push((*b_col).clone());
                    }
                }
            }

            // Find modified columns
            for b_col in base_cols {
                if let Some(t_col) = target_by_name.get(b_col.column.as_str()) {
                    let mut is_breaking = column_type_change_is_breaking(b_col, t_col);
                    let dtype_class = if b_col.dtype_class != t_col.dtype_class {
                        is_breaking = true;
                        Some(ValueChange {
                            old: b_col.dtype_class,
                            new: t_col.dtype_class,
                        })
                    } else {
                        None
                    };

                    let snowflake_type = if b_col.snowflake_type != t_col.snowflake_type {
                        Some(ValueChange {
                            old: b_col.snowflake_type.clone(),
                            new: t_col.snowflake_type.clone(),
                        })
                    } else {
                        None
                    };

                    let nullable = if b_col.nullable != t_col.nullable {
                        // Changing from nullable (true) to non-nullable (false) is breaking
                        if b_col.nullable && !t_col.nullable {
                            is_breaking = true;
                        }
                        Some(ValueChange {
                            old: b_col.nullable,
                            new: t_col.nullable,
                        })
                    } else {
                        None
                    };

                    let precision = if b_col.precision != t_col.precision {
                        // Narrowing precision is breaking
                        if matches!((b_col.precision, t_col.precision), (Some(b), Some(t)) if t < b)
                        {
                            is_breaking = true;
                        }
                        Some(ValueChange {
                            old: b_col.precision,
                            new: t_col.precision,
                        })
                    } else {
                        None
                    };

                    let scale = if b_col.scale != t_col.scale {
                        if matches!((b_col.scale, t_col.scale), (Some(b), Some(t)) if t < b) {
                            is_breaking = true;
                        }
                        Some(ValueChange {
                            old: b_col.scale,
                            new: t_col.scale,
                        })
                    } else {
                        None
                    };

                    let length = if b_col.length != t_col.length {
                        Some(ValueChange {
                            old: b_col.length,
                            new: t_col.length,
                        })
                    } else {
                        None
                    };

                    let comment = if b_col.comment != t_col.comment {
                        Some(ValueChange {
                            old: b_col.comment.clone(),
                            new: t_col.comment.clone(),
                        })
                    } else {
                        None
                    };

                    if dtype_class.is_some()
                        || snowflake_type.is_some()
                        || nullable.is_some()
                        || precision.is_some()
                        || scale.is_some()
                        || length.is_some()
                        || comment.is_some()
                    {
                        cols_modified.push(ColumnDiff {
                            column: b_col.column.clone(),
                            is_breaking,
                            dtype_class,
                            snowflake_type,
                            nullable,
                            precision,
                            scale,
                            length,
                            comment,
                        });
                    }
                }
            }

            let approx_row_count =
                if base_manifest.approx_row_count != target_manifest.approx_row_count {
                    Some(MetricChange {
                        old: base_manifest.approx_row_count,
                        new: target_manifest.approx_row_count,
                    })
                } else {
                    None
                };

            let bytes = if base_manifest.bytes != target_manifest.bytes {
                Some(MetricChange {
                    old: base_manifest.bytes,
                    new: target_manifest.bytes,
                })
            } else {
                None
            };

            let description = if base_manifest.description != target_manifest.description {
                Some(ValueChange {
                    old: base_manifest.description.clone(),
                    new: target_manifest.description.clone(),
                })
            } else {
                None
            };

            let rights_class = if base_manifest.rights_class != target_manifest.rights_class {
                Some(ValueChange {
                    old: base_manifest.rights_class,
                    new: target_manifest.rights_class,
                })
            } else {
                None
            };

            let kind = if base_manifest.kind == target_manifest.kind {
                None
            } else if base.dataset_kinds_complete && target.dataset_kinds_complete {
                Some(ValueChange {
                    old: base_manifest.kind,
                    new: target_manifest.kind,
                })
            } else {
                unverified_differences += 1;
                None
            };
            let object = ObjectRef::new(
                &target_manifest.database,
                &target_manifest.schema,
                &target_manifest.object,
            );
            let old_key = base_keys.get(&object).copied();
            let new_key = target_keys.get(&object).copied();
            let mut primary_key = None;
            if old_key != new_key {
                // A missing or truncated SHOW response can hide a whole key
                // or a trailing part of a composite key. Only compare keys
                // once both scans established their coverage of this table.
                let verified = [base, target].iter().all(|snapshot| {
                    snapshot.primary_key_inventory_complete
                        && snapshot.discovery_scope.is_some()
                        && covers(snapshot, &object.database, &object.schema, &object.name)
                });
                let name_unobserved = old_key.zip(new_key).is_some_and(|(old, new)| {
                    old.columns == new.columns
                        && (old.constraint.is_none() || new.constraint.is_none())
                });
                if verified && !name_unobserved {
                    primary_key = Some(ValueChange {
                        old: old_key.cloned(),
                        new: new_key.cloned(),
                    });
                } else {
                    unverified_differences += 1;
                }
            }
            let old_foreign_keys = base_foreign_keys
                .get(&object)
                .map(Vec::as_slice)
                .unwrap_or_default();
            let new_foreign_keys = target_foreign_keys
                .get(&object)
                .map(Vec::as_slice)
                .unwrap_or_default();
            let mut foreign_keys = None;
            if old_foreign_keys != new_foreign_keys {
                let verified = [base, target]
                    .iter()
                    .all(|snapshot| covers_imported_keys(snapshot, &object));
                let only_missing_names = old_foreign_keys.len() == new_foreign_keys.len()
                    && old_foreign_keys
                        .iter()
                        .zip(new_foreign_keys)
                        .all(|(old, new)| {
                            same_foreign_key_mapping(old, new)
                                && old.constraint == new.constraint
                                && (old.referenced_constraint == new.referenced_constraint
                                    || old.referenced_constraint.is_none()
                                    || new.referenced_constraint.is_none())
                        });
                if verified && !only_missing_names {
                    foreign_keys = Some(ValueChange {
                        old: old_foreign_keys.iter().map(|key| (**key).clone()).collect(),
                        new: new_foreign_keys.iter().map(|key| (**key).clone()).collect(),
                    });
                } else {
                    unverified_differences += 1;
                }
            }

            let has_dataset_changes = kind.is_some()
                || primary_key.is_some()
                || foreign_keys.is_some()
                || !cols_added.is_empty()
                || !cols_removed.is_empty()
                || !cols_modified.is_empty()
                || approx_row_count.is_some()
                || bytes.is_some()
                || description.is_some()
                || rights_class.is_some();

            if has_dataset_changes {
                // A newly declared key or a rename retains the old column contract.
                // Dropping or changing the ordered key can invalidate joins and cursors.
                let key_breaks = primary_key.is_some()
                    && old_key
                        .is_some_and(|old| new_key.is_none_or(|new| new.columns != old.columns));
                let foreign_key_breaks = foreign_keys.is_some()
                    && old_foreign_keys.iter().any(|old| {
                        !new_foreign_keys
                            .iter()
                            .any(|new| same_foreign_key_mapping(old, new))
                    });
                let is_breaking = kind.is_some()
                    || key_breaks
                    || foreign_key_breaks
                    || !cols_removed.is_empty()
                    || cols_modified.iter().any(|c| c.is_breaking);
                total_columns_added += cols_added.len();
                total_columns_removed += cols_removed.len();
                total_columns_modified += cols_modified.len();

                datasets_modified.push(DatasetDiff {
                    dataset_id: (*id).to_owned(),
                    database: target_manifest.database.clone(),
                    schema: target_manifest.schema.clone(),
                    object: target_manifest.object.clone(),
                    is_breaking,
                    kind,
                    primary_key,
                    foreign_keys,
                    approx_row_count,
                    bytes,
                    description,
                    rights_class,
                    columns_added: cols_added,
                    columns_removed: cols_removed,
                    columns_modified: cols_modified,
                });
            }
        }
    }

    // A snapshot without the relation pass never looked for relations, so
    // only two snapshots that both ran it are compared.
    let (relations_added, relations_removed) =
        if base.relations_discovered && target.relations_discovered {
            let base_relations: BTreeSet<&CatalogRelation> = base.relations.iter().collect();
            let target_relations: BTreeSet<&CatalogRelation> = target.relations.iter().collect();
            let base_views = possible_view_owners(base, target);
            let target_views = possible_view_owners(target, base);
            (
                target_relations
                    .difference(&base_relations)
                    .filter(|relation| {
                        let covered = covers_relation(base, relation, &base_views);
                        unverified_differences += usize::from(!covered);
                        covered
                    })
                    .map(|relation| (*relation).clone())
                    .collect::<Vec<_>>(),
                base_relations
                    .difference(&target_relations)
                    .filter(|relation| {
                        let covered = covers_relation(target, relation, &target_views);
                        unverified_differences += usize::from(!covered);
                        covered
                    })
                    .map(|relation| (*relation).clone())
                    .collect::<Vec<_>>(),
            )
        } else {
            (Vec::new(), Vec::new())
        };

    let has_breaking_changes =
        !datasets_removed.is_empty() || datasets_modified.iter().any(|d| d.is_breaking);
    let is_identical = unverified_differences == 0
        && datasets_added.is_empty()
        && datasets_removed.is_empty()
        && datasets_modified.is_empty()
        && relations_added.is_empty()
        && relations_removed.is_empty();

    CatalogDiff {
        schema_version: DIFF_SCHEMA_VERSION.to_owned(),
        base_snapshot_id: Some(base.provenance.snapshot_id.clone()),
        target_snapshot_id: target.provenance.snapshot_id.clone(),
        summary: CatalogDiffSummary {
            datasets_added: datasets_added.len(),
            datasets_removed: datasets_removed.len(),
            datasets_modified: datasets_modified.len(),
            columns_added: total_columns_added,
            columns_removed: total_columns_removed,
            columns_modified: total_columns_modified,
            relations_added: relations_added.len(),
            relations_removed: relations_removed.len(),
            unverified_differences,
            has_breaking_changes,
            is_identical,
        },
        datasets_added,
        datasets_removed,
        datasets_modified,
        relations_added,
        relations_removed,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{DataSourceClass, DatasetKind, Provenance, ProvenanceSource};

    fn dummy_provenance(snapshot_id: &str) -> Provenance {
        Provenance {
            source: ProvenanceSource::InformationSchema,
            data_source: DataSourceClass::Live,
            snapshot_id: snapshot_id.to_string(),
            discovered_at: "2026-09-21T00:00:00Z".to_string(),
            profile_fingerprint: "profile:demo".to_string(),
            object_fingerprint: "object:demo".to_string(),
            command_id: "catalog.scan".to_string(),
            trace_id: "trace-1".to_string(),
            redactions_applied: vec![],
        }
    }

    fn dummy_dataset(id: &str, row_count: Option<u64>) -> DatasetManifest {
        DatasetManifest {
            id: id.to_string(),
            profile: "demo".to_string(),
            database: "ANALYTICS".to_string(),
            schema: "PUBLIC".to_string(),
            object: id.to_ascii_uppercase(),
            kind: DatasetKind::Table,
            rights_class: RightsClass::Internal,
            default_limit: 1000,
            max_rows_without_export: 10000,
            approx_row_count: row_count,
            bytes: Some(1024),
            description: None,
            provenance: dummy_provenance("snap-1"),
            fields: vec![],
        }
    }

    #[test]
    fn foreign_key_mapping_drift_preserves_composites_and_requires_coverage() {
        use crate::model::{
            CatalogDiscoveryScope, DiscoveryGap, DiscoveryGapKind, ForeignKeyColumnPair,
        };

        let mut base = CatalogSnapshot::empty(dummy_provenance("base"));
        base.datasets.push(dummy_dataset("orders", None));
        base.discovery_scope = Some(CatalogDiscoveryScope {
            database: Some("ANALYTICS".into()),
            schema: Some("PUBLIC".into()),
            object: None,
            tables_complete: true,
            columns_complete: Some(true),
        });
        base.relations_discovered = true;
        base.foreign_key_inventory_complete = true;
        let key = ForeignKey {
            from: ObjectRef::new("ANALYTICS", "PUBLIC", "ORDERS"),
            to: ObjectRef::new("Other.DB", "Public", "Customer"),
            constraint: "FK_CUSTOMER".into(),
            columns: vec![
                ForeignKeyColumnPair {
                    from_column: "tenant".into(),
                    to_column: "TENANT".into(),
                },
                ForeignKeyColumnPair {
                    from_column: "customer_id".into(),
                    to_column: "ID".into(),
                },
            ],
            referenced_constraint: Some("PK_CUSTOMER".into()),
        };
        let mut keyed = base.clone();
        keyed.foreign_keys.push(key.clone());
        let added = keyed.diff_from(&base);
        assert!(added.has_changes() && !added.is_breaking());
        assert_eq!(
            added.datasets_modified[0].foreign_keys,
            Some(ValueChange {
                old: vec![],
                new: vec![key.clone()],
            })
        );
        assert!(base.diff_from(&keyed).is_breaking());
        for change in ["column", "order", "database", "case"] {
            let mut changed = keyed.clone();
            match change {
                "column" => changed.foreign_keys[0].columns[1].to_column = "LEGACY_ID".into(),
                "order" => changed.foreign_keys[0].columns.reverse(),
                "database" => changed.foreign_keys[0].to.database = "ANALYTICS".into(),
                "case" => changed.foreign_keys[0].to.schema = "PUBLIC".into(),
                _ => unreachable!(),
            }
            let diff = changed.diff_from(&keyed);
            assert!(diff.is_breaking(), "{change}");
            assert!(diff.datasets_modified[0].foreign_keys.is_some());
        }
        let mut renamed = keyed.clone();
        renamed.foreign_keys[0].constraint = "Renamed FK".into();
        let rename = renamed.diff_from(&keyed);
        assert!(rename.has_changes() && !rename.is_breaking());

        let mut incomplete = base.clone();
        incomplete.foreign_key_inventory_complete = false;
        let mut other_scope = base.clone();
        other_scope.discovery_scope.as_mut().expect("scope").schema = Some("public".into());
        let mut gapped = base.clone();
        gapped.gaps.push(DiscoveryGap {
            source: "imported_keys".into(),
            kind: DiscoveryGapKind::Truncated,
            detail: "incomplete source".into(),
        });
        for unknown in [incomplete, other_scope, gapped] {
            for diff in [unknown.diff_from(&keyed), keyed.diff_from(&unknown)] {
                assert_eq!(diff.summary.unverified_differences, 1);
                assert!(diff.datasets_modified.is_empty());
                assert!(!diff.has_changes() && !diff.is_breaking());
            }
        }
        let mut unnamed = keyed.clone();
        unnamed.foreign_keys[0].referenced_constraint = None;
        let diff = unnamed.diff_from(&keyed);
        assert_eq!(diff.summary.unverified_differences, 1);
        assert!(!diff.has_changes());

        let mut legacy = serde_json::to_value(&added.datasets_modified[0]).expect("serialize");
        legacy
            .as_object_mut()
            .expect("object")
            .remove("foreign_keys");
        let legacy: DatasetDiff = serde_json::from_value(legacy).expect("legacy diff");
        assert!(legacy.foreign_keys.is_none());
    }

    #[test]
    fn complete_imported_key_inventory_proves_table_edge_removal_without_constraint_join() {
        use crate::model::{CatalogDiscoveryScope, DiscoveryGap, DiscoveryGapKind};

        let mut old = CatalogSnapshot::empty(dummy_provenance("old"));
        old.relations_discovered = true;
        old.discovery_scope = Some(CatalogDiscoveryScope {
            database: Some("DB".into()),
            schema: Some("PUBLIC".into()),
            object: None,
            tables_complete: true,
            columns_complete: Some(true),
        });
        old.foreign_key_inventory_complete = true;
        old.relations.push(CatalogRelation::ForeignKey {
            from: ObjectRef::new("DB", "PUBLIC", "ORDERS"),
            to: ObjectRef::new("Other.DB", "Public", "CUSTOMERS"),
            constraint: "FK".into(),
        });
        let mut target = old.clone();
        target.relations.clear();
        target.gaps.push(DiscoveryGap {
            source: "table_constraints".into(),
            kind: DiscoveryGapKind::Failed,
            detail: "optional fallback source unavailable".into(),
        });
        assert_eq!(target.diff_from(&old).relations_removed, old.relations);
        target.foreign_key_inventory_complete = false;
        let diff = target.diff_from(&old);
        assert!(diff.relations_removed.is_empty());
        assert_eq!(diff.summary.unverified_differences, 1);
    }

    fn dummy_column(
        dataset_id: &str,
        column: &str,
        snowflake_type: &str,
        dtype_class: DtypeClass,
        nullable: bool,
    ) -> ColumnCatalogEntry {
        ColumnCatalogEntry {
            dataset_id: dataset_id.to_string(),
            database: "ANALYTICS".to_string(),
            schema: "PUBLIC".to_string(),
            object: dataset_id.to_ascii_uppercase(),
            column: column.to_string(),
            ordinal: 1,
            snowflake_type: snowflake_type.to_string(),
            dtype_class,
            nullable,
            precision: Some(38),
            scale: Some(0),
            length: None,
            aliases: vec![],
            comment: None,
            tags: vec![],
            provenance: None,
        }
    }

    #[test]
    fn identical_snapshots_produce_identical_summary() {
        let mut snap1 = CatalogSnapshot::empty(dummy_provenance("snap-1"));
        snap1.datasets.push(dummy_dataset("orders", Some(500)));
        snap1.columns.push(dummy_column(
            "orders",
            "ORDER_ID",
            "NUMBER(38,0)",
            DtypeClass::Number,
            false,
        ));

        let snap2 = snap1.clone();
        let diff = diff_snapshots(&snap1, &snap2);

        assert!(diff.summary.is_identical);
        assert!(!diff.summary.has_breaking_changes);
        assert_eq!(diff.summary.datasets_added, 0);
        assert_eq!(diff.summary.datasets_removed, 0);
        assert_eq!(diff.summary.datasets_modified, 0);
        assert_eq!(
            diff.summary_text(),
            "No changes detected (identical catalog)"
        );
    }

    #[test]
    fn added_dataset_is_non_breaking() {
        let mut snap1 = CatalogSnapshot::empty(dummy_provenance("snap-1"));
        snap1.datasets.push(dummy_dataset("orders", Some(500)));

        let mut snap2 = snap1.clone();
        snap2.provenance = dummy_provenance("snap-2");
        snap2.datasets.push(dummy_dataset("customers", Some(200)));

        let diff = diff_snapshots(&snap1, &snap2);
        assert!(!diff.summary.is_identical);
        assert!(!diff.summary.has_breaking_changes);
        assert_eq!(diff.summary.datasets_added, 1);
        assert_eq!(diff.datasets_added[0].id, "customers");
    }

    #[test]
    fn removed_dataset_is_breaking() {
        let mut snap1 = CatalogSnapshot::empty(dummy_provenance("snap-1"));
        snap1.datasets.push(dummy_dataset("orders", Some(500)));

        let snap2 = CatalogSnapshot::empty(dummy_provenance("snap-2"));

        let diff = diff_snapshots(&snap1, &snap2);
        assert!(!diff.summary.is_identical);
        assert!(diff.summary.has_breaking_changes);
        assert_eq!(diff.summary.datasets_removed, 1);
        assert_eq!(diff.datasets_removed[0].id, "orders");
        assert!(diff.summary_text().contains("[BREAKING]"));
    }

    #[test]
    fn column_modifications_and_nullability_breaking_detection() {
        let mut snap1 = CatalogSnapshot::empty(dummy_provenance("snap-1"));
        snap1.datasets.push(dummy_dataset("orders", Some(500)));
        snap1.columns.push(dummy_column(
            "orders",
            "STATUS",
            "VARCHAR",
            DtypeClass::String,
            true, // was nullable
        ));

        let mut snap2 = snap1.clone();
        snap2.provenance = dummy_provenance("snap-2");
        snap2.columns.clear();
        snap2.columns.push(dummy_column(
            "orders",
            "STATUS",
            "VARCHAR",
            DtypeClass::String,
            false, // now NOT nullable -> breaking!
        ));

        let diff = diff_snapshots(&snap1, &snap2);
        assert!(!diff.summary.is_identical);
        assert!(diff.summary.has_breaking_changes);
        assert_eq!(diff.summary.columns_modified, 1);
        assert!(diff.datasets_modified[0].is_breaking);
        assert!(diff.datasets_modified[0].columns_modified[0].is_breaking);
        assert_eq!(
            diff.datasets_modified[0].columns_modified[0].nullable,
            Some(ValueChange {
                old: true,
                new: false
            })
        );
    }

    fn compare_column(old: ColumnCatalogEntry, new: ColumnCatalogEntry) -> CatalogDiff {
        let mut base = CatalogSnapshot::empty(dummy_provenance("base"));
        base.datasets.push(dummy_dataset("orders", None));
        base.columns.push(old);
        let mut target = base.clone();
        target.provenance = dummy_provenance("target");
        target.columns = vec![new];
        diff_snapshots(&base, &target)
    }

    #[test]
    fn length_only_drift_is_reported_and_narrowing_is_breaking() {
        for (snowflake_type, dtype) in
            [("TEXT", DtypeClass::String), ("BINARY", DtypeClass::Binary)]
        {
            let mut old = dummy_column("orders", "VALUE", snowflake_type, dtype, true);
            old.length = Some(1000);
            let mut new = old.clone();
            new.length = Some(10);

            let narrowed = compare_column(old.clone(), new.clone());
            assert!(!narrowed.summary.is_identical, "{snowflake_type}");
            assert!(narrowed.has_changes());
            assert!(narrowed.is_breaking());
            assert_eq!(narrowed.summary.datasets_modified, 1);
            assert_eq!(narrowed.summary.columns_modified, 1);
            assert!(narrowed.datasets_modified[0].is_breaking);
            let column = &narrowed.datasets_modified[0].columns_modified[0];
            assert!(column.is_breaking);
            assert_eq!(
                column.length,
                Some(ValueChange {
                    old: Some(1000),
                    new: Some(10)
                })
            );
            assert!(column.snowflake_type.is_none());
            assert!(narrowed.summary_text().contains("[BREAKING]"));

            let widened = compare_column(new, old);
            assert!(widened.has_changes());
            assert_eq!(widened.summary.columns_modified, 1);
            assert!(!widened.is_breaking(), "{snowflake_type} length widening");
        }
    }

    #[test]
    fn decimal_drift_preserves_both_integer_and_fractional_capacity() {
        // NUMBER(10,2) stores 12345678.12. NUMBER(10,6) and NUMBER(12,6)
        // cannot hold its eight integer digits, despite their larger scale.
        // NUMBER(14,6) can hold the original domain with more fractional digits.
        for (new_precision, new_scale, breaking) in [
            (10, 6, true),
            (12, 6, true),
            (14, 6, false),
            (12, 2, false),
            (10, 1, true),
            (9, 2, true),
        ] {
            let mut old = dummy_column("orders", "AMOUNT", "NUMBER", DtypeClass::Number, true);
            old.precision = Some(10);
            old.scale = Some(2);
            let mut new = old.clone();
            new.precision = Some(new_precision);
            new.scale = Some(new_scale);
            let diff = compare_column(old, new);
            assert_eq!(diff.summary.columns_modified, 1);
            assert_eq!(
                diff.is_breaking(),
                breaking,
                "NUMBER(10,2) -> NUMBER({new_precision},{new_scale})"
            );
            assert_eq!(
                diff.datasets_modified[0].columns_modified[0].is_breaking,
                breaking
            );
        }
    }

    #[test]
    fn shared_dtype_does_not_hide_changed_value_semantics() {
        for (old_type, new_type, dtype) in [
            ("NUMBER", "FLOAT", DtypeClass::Number),
            ("FLOAT", "NUMBER", DtypeClass::Number),
            ("DECFLOAT", "FLOAT", DtypeClass::Number),
            ("FLOAT", "DECFLOAT", DtypeClass::Number),
            ("NUMBER", "DECFLOAT", DtypeClass::Number),
            ("TIMESTAMP_TZ", "TIMESTAMP_NTZ", DtypeClass::Timestamp),
            ("TIMESTAMP_LTZ", "TIMESTAMP_NTZ", DtypeClass::Timestamp),
            ("TIMESTAMP_TZ", "TIMESTAMP_LTZ", DtypeClass::Timestamp),
            ("TIMESTAMP", "TIMESTAMP_NTZ", DtypeClass::Timestamp),
            ("OBJECT", "ARRAY", DtypeClass::Variant),
            ("ARRAY(NUMBER)", "ARRAY(VARCHAR)", DtypeClass::Variant),
            ("VECTOR(FLOAT,3)", "VECTOR(FLOAT,4)", DtypeClass::Unknown),
        ] {
            let old = dummy_column("orders", "VALUE", old_type, dtype, true);
            let mut new = old.clone();
            new.snowflake_type = new_type.to_owned();
            let diff = compare_column(old, new);
            assert!(diff.is_breaking(), "{old_type} -> {new_type}");
            let column = &diff.datasets_modified[0].columns_modified[0];
            assert!(column.dtype_class.is_none());
            assert_eq!(
                column.snowflake_type,
                Some(ValueChange {
                    old: old_type.to_owned(),
                    new: new_type.to_owned(),
                })
            );
        }
    }

    #[test]
    fn documented_scalar_synonyms_preserve_compatible_shapes() {
        for (old_type, new_type, dtype) in [
            ("NUMBER", "DECIMAL", DtypeClass::Number),
            ("NUMERIC", "INTEGER", DtypeClass::Number),
            ("FLOAT", "DOUBLE PRECISION", DtypeClass::Number),
            ("REAL", "FLOAT8", DtypeClass::Number),
            ("VARCHAR", "TEXT", DtypeClass::String),
            ("CHAR", "VARCHAR", DtypeClass::String),
            ("BINARY", "VARBINARY", DtypeClass::Binary),
            ("TIMESTAMP_NTZ", "DATETIME", DtypeClass::Timestamp),
            (
                "TIMESTAMP_TZ",
                "TIMESTAMP WITH TIME ZONE",
                DtypeClass::Timestamp,
            ),
        ] {
            let mut old = dummy_column("orders", "VALUE", old_type, dtype, true);
            old.length = Some(100);
            let mut new = old.clone();
            new.snowflake_type = new_type.to_owned();
            let diff = compare_column(old, new);
            assert!(diff.has_changes());
            assert!(!diff.is_breaking(), "{old_type} -> {new_type}");
        }
    }

    #[test]
    fn explicit_type_parameters_supply_missing_catalog_bounds() {
        for (old_type, new_type, dtype, breaking) in [
            ("NUMBER(10, 2)", "DECIMAL(12, 6)", DtypeClass::Number, true),
            ("NUMBER(10, 2)", "DECIMAL(14, 6)", DtypeClass::Number, false),
            ("NUMBER(10)", "NUMBER(12,2)", DtypeClass::Number, false),
            ("VARCHAR(1000)", "TEXT(10)", DtypeClass::String, true),
            ("BINARY(10)", "VARBINARY(1000)", DtypeClass::Binary, false),
            (
                "TIMESTAMP_NTZ(9)",
                "TIMESTAMP_NTZ(3)",
                DtypeClass::Timestamp,
                true,
            ),
            ("TIME(3)", "TIME(9)", DtypeClass::Time, false),
        ] {
            let mut old = dummy_column("orders", "VALUE", old_type, dtype, true);
            old.precision = None;
            old.scale = None;
            let mut new = old.clone();
            new.snowflake_type = new_type.to_owned();
            let diff = compare_column(old, new);
            assert!(diff.has_changes());
            assert_eq!(diff.is_breaking(), breaking, "{old_type} -> {new_type}");
        }
    }

    #[test]
    fn unknown_or_invalid_bounds_cannot_prove_safe_widening() {
        let mut numeric = dummy_column("orders", "VALUE", "NUMBER", DtypeClass::Number, true);
        numeric.precision = Some(10);
        numeric.scale = Some(2);
        for (precision, scale) in [
            (None, Some(2)),
            (Some(10), None),
            (Some(39), Some(2)),
            (Some(1), Some(2)),
        ] {
            let mut new = numeric.clone();
            new.precision = precision;
            new.scale = scale;
            assert!(compare_column(numeric.clone(), new).is_breaking());
        }
        let mut contradicted = numeric.clone();
        contradicted.snowflake_type = "NUMBER(5,2)".to_owned();
        assert!(compare_column(numeric, contradicted).is_breaking());
        let mut old = dummy_column("orders", "VALUE", "TEXT", DtypeClass::String, true);
        old.length = Some(100);
        let mut missing = old.clone();
        missing.length = None;
        assert!(compare_column(old.clone(), missing.clone()).is_breaking());
        assert!(compare_column(missing, old).is_breaking());
    }

    #[test]
    fn contradictory_declared_lengths_do_not_mask_narrowing() {
        for (snowflake_type, dtype) in [
            ("VARCHAR", DtypeClass::String),
            ("BINARY", DtypeClass::Binary),
        ] {
            let mut old = dummy_column(
                "orders",
                "VALUE",
                &format!("{snowflake_type}(256)"),
                dtype,
                true,
            );
            old.length = Some(256);
            let mut new = old.clone();
            new.snowflake_type = format!("{snowflake_type}(64)");
            let narrowed = compare_column(old, new.clone());
            assert!(narrowed.is_breaking(), "{snowflake_type}");
            assert_eq!(narrowed.summary.columns_modified, 1);
            assert!(
                narrowed.datasets_modified[0].columns_modified[0]
                    .length
                    .is_none(),
                "the declaration changed while separate length metadata stayed stale",
            );

            let mut comment_only = new.clone();
            comment_only.comment = Some("updated description".to_owned());
            let unchanged_capacity = compare_column(new, comment_only);
            assert!(unchanged_capacity.has_changes());
            assert!(!unchanged_capacity.is_breaking());
        }
    }

    #[test]
    fn missing_lengths_do_not_prove_compatible_text_or_binary_aliases() {
        for (old_type, new_type, dtype) in [
            ("VARCHAR", "CHAR", DtypeClass::String),
            ("TEXT", "NCHAR", DtypeClass::String),
            ("BINARY", "VARBINARY", DtypeClass::Binary),
        ] {
            let old = dummy_column("orders", "VALUE", old_type, dtype, true);
            let mut new = old.clone();
            new.snowflake_type = new_type.to_owned();
            let unknown = compare_column(old.clone(), new.clone());
            assert!(unknown.has_changes());
            assert!(unknown.is_breaking(), "{old_type} -> {new_type}");

            let mut same_spelling = old.clone();
            same_spelling.comment = Some("updated description".to_owned());
            assert!(!compare_column(old.clone(), same_spelling.clone()).is_breaking());
            same_spelling.snowflake_type = format!("  {}  ", old_type.to_ascii_lowercase());
            assert!(!compare_column(old.clone(), same_spelling).is_breaking());

            let mut known_old = old.clone();
            known_old.length = Some(64);
            let mut known_new = new.clone();
            known_new.length = Some(64);
            assert!(!compare_column(known_old, known_new).is_breaking());

            let mut declared_old = old;
            declared_old.snowflake_type = format!("{old_type}(64)");
            new.snowflake_type = format!("{new_type}(64)");
            assert!(!compare_column(declared_old, new).is_breaking());
        }

        let old = dummy_column("orders", "VALUE", "CHAR VARYING", DtypeClass::String, true);
        let mut normalized = old.clone();
        normalized.snowflake_type = " char   varying ".to_owned();
        assert!(!compare_column(old, normalized).is_breaking());
    }

    #[test]
    fn column_diff_length_is_additive_and_legacy_json_remains_readable()
    -> Result<(), serde_json::Error> {
        let mut old = dummy_column("orders", "VALUE", "TEXT", DtypeClass::String, true);
        old.length = Some(100);
        let mut new = old.clone();
        new.length = Some(10);
        let diff = compare_column(old, new);
        let column = &diff.datasets_modified[0].columns_modified[0];
        let mut serialized = serde_json::to_value(column)?;
        assert_eq!(
            serialized["length"],
            serde_json::json!({"old":100,"new":10})
        );
        assert!(serialized.is_object());
        if let Some(object) = serialized.as_object_mut() {
            object.remove("length");
        }
        let legacy: ColumnDiff = serde_json::from_value(serialized)?;
        assert!(legacy.length.is_none());
        assert!(serde_json::to_value(legacy)?.get("length").is_none());
        Ok(())
    }

    #[test]
    fn colliding_names_do_not_hide_added_or_removed_columns() {
        let mut base = CatalogSnapshot::empty(dummy_provenance("base"));
        base.datasets.push(dummy_dataset("orders", None));
        for name in ["ACCOUNT_ID", "ACCOUNTID", "VALUE", "Value"] {
            base.columns.push(dummy_column(
                "orders",
                name,
                "TEXT",
                DtypeClass::String,
                true,
            ));
        }
        let mut target = base.clone();
        target.provenance = dummy_provenance("target");
        target
            .columns
            .retain(|column| ["ACCOUNT_ID", "VALUE"].contains(&column.column.as_str()));

        let removed = diff_snapshots(&base, &target);
        assert_eq!(removed.summary.columns_removed, 2);
        assert_eq!(removed.summary.columns_added, 0);
        assert_eq!(removed.summary.columns_modified, 0);
        assert!(removed.is_breaking());
        assert_eq!(
            removed.datasets_modified[0]
                .columns_removed
                .iter()
                .map(|column| column.column.as_str())
                .collect::<Vec<_>>(),
            vec!["ACCOUNTID", "Value"]
        );

        let added = diff_snapshots(&target, &base);
        assert_eq!(added.summary.columns_added, 2);
        assert_eq!(added.summary.columns_removed, 0);
        assert_eq!(added.summary.columns_modified, 0);
        assert!(!added.is_breaking());
    }

    #[test]
    fn column_modifications_match_exact_identity_among_colliding_names() {
        let mut base = CatalogSnapshot::empty(dummy_provenance("base"));
        base.datasets.push(dummy_dataset("orders", None));
        for name in ["ACCOUNT_ID", "ACCOUNTID"] {
            base.columns.push(dummy_column(
                "orders",
                name,
                "NUMBER",
                DtypeClass::Number,
                true,
            ));
        }
        let mut target = base.clone();
        target.provenance = dummy_provenance("target");
        target.columns[1].snowflake_type = "TEXT".to_owned();
        target.columns[1].dtype_class = DtypeClass::String;

        let diff = diff_snapshots(&base, &target);
        assert_eq!(diff.summary.columns_modified, 1);
        assert_eq!(diff.summary.columns_added, 0);
        assert_eq!(diff.summary.columns_removed, 0);
        assert!(diff.is_breaking());
        assert_eq!(
            diff.datasets_modified[0].columns_modified[0].column,
            "ACCOUNTID"
        );
        assert_eq!(
            diff.datasets_modified[0].columns_modified[0].dtype_class,
            Some(ValueChange {
                old: DtypeClass::Number,
                new: DtypeClass::String,
            })
        );
    }

    #[test]
    fn a_case_or_separator_rename_is_a_breaking_column_replacement() {
        for (old_name, new_name) in [("ACCOUNT_ID", "ACCOUNTID"), ("VALUE", "Value")] {
            let mut base = CatalogSnapshot::empty(dummy_provenance("base"));
            base.datasets.push(dummy_dataset("orders", None));
            base.columns.push(dummy_column(
                "orders",
                old_name,
                "TEXT",
                DtypeClass::String,
                true,
            ));
            let mut target = base.clone();
            target.columns[0].column = new_name.to_owned();
            let diff = diff_snapshots(&base, &target);
            assert_eq!(diff.summary.columns_removed, 1);
            assert_eq!(diff.summary.columns_added, 1);
            assert_eq!(diff.summary.columns_modified, 0);
            assert!(diff.is_breaking());
        }
    }

    #[test]
    fn metric_changes_detected_without_breaking_schema() {
        let mut snap1 = CatalogSnapshot::empty(dummy_provenance("snap-1"));
        snap1.datasets.push(dummy_dataset("orders", Some(500)));

        let mut snap2 = snap1.clone();
        snap2.provenance = dummy_provenance("snap-2");
        snap2.datasets[0].approx_row_count = Some(1500);

        let diff = diff_snapshots(&snap1, &snap2);
        assert!(!diff.summary.is_identical);
        assert!(!diff.summary.has_breaking_changes);
        assert_eq!(diff.summary.datasets_modified, 1);
        assert_eq!(
            diff.datasets_modified[0].approx_row_count,
            Some(MetricChange {
                old: Some(500),
                new: Some(1500)
            })
        );
    }

    #[test]
    fn replacing_an_object_kind_is_breaking_even_when_its_columns_match() {
        let mut base = CatalogSnapshot::empty(dummy_provenance("base"));
        base.datasets.push(dummy_dataset("orders", None));
        base.dataset_kinds_complete = true;
        let mut target = base.clone();
        target.datasets[0].kind = DatasetKind::View;
        let diff = target.diff_from(&base);
        assert!(diff.is_breaking());
        assert_eq!(diff.summary.datasets_modified, 1);
        assert_eq!(
            diff.datasets_modified[0].kind,
            Some(ValueChange {
                old: DatasetKind::Table,
                new: DatasetKind::View,
            })
        );
    }

    #[test]
    fn composite_key_drift_preserves_order_and_requires_source_coverage() {
        use crate::model::CatalogDiscoveryScope;

        let mut base = CatalogSnapshot::empty(dummy_provenance("base"));
        base.datasets.push(dummy_dataset("orders", None));
        base.discovery_scope = Some(CatalogDiscoveryScope {
            database: Some("ANALYTICS".to_owned()),
            schema: Some("PUBLIC".to_owned()),
            object: None,
            tables_complete: true,
            columns_complete: Some(true),
        });
        base.relations_discovered = true;
        base.primary_key_inventory_complete = true;
        let key = PrimaryKey {
            object: ObjectRef::new("ANALYTICS", "PUBLIC", "ORDERS"),
            columns: vec!["tenant".into(), "ID".into()],
            constraint: Some("PK".into()),
        };
        let mut keyed = base.clone();
        keyed.primary_keys.push(key.clone());
        let added = keyed.diff_from(&base);
        assert!(added.has_changes() && !added.is_breaking());
        assert_eq!(
            added.datasets_modified[0].primary_key,
            Some(ValueChange {
                old: None,
                new: Some(key.clone()),
            })
        );
        assert!(base.diff_from(&keyed).is_breaking());

        let mut reordered = keyed.clone();
        reordered.primary_keys[0].columns.reverse();
        let changed = reordered.diff_from(&keyed);
        assert!(changed.is_breaking());
        assert_eq!(
            changed.datasets_modified[0].primary_key,
            Some(ValueChange {
                old: Some(key),
                new: Some(reordered.primary_keys[0].clone()),
            })
        );
        let mut renamed = keyed.clone();
        renamed.primary_keys[0].constraint = Some("pk_new".into());
        let diff = renamed.diff_from(&keyed);
        assert!(diff.has_changes() && !diff.is_breaking());

        let mut unnamed = keyed.clone();
        unnamed.primary_keys[0].constraint = None;
        let unknown_name = unnamed.diff_from(&keyed);
        assert_eq!(unknown_name.summary.unverified_differences, 1);
        assert!(!unknown_name.has_changes());
        let mut partial = base.clone();
        partial.primary_key_inventory_complete = false;
        let mut elsewhere = base.clone();
        elsewhere.discovery_scope.as_mut().expect("scope").schema = Some("other".into());
        for unknown in [partial, elsewhere] {
            for diff in [keyed.diff_from(&unknown), unknown.diff_from(&keyed)] {
                assert_eq!(diff.summary.unverified_differences, 1);
                assert!(diff.datasets_modified.is_empty());
                assert!(!diff.has_changes() && !diff.is_breaking() && !diff.summary.is_identical);
            }
        }
    }

    #[test]
    fn column_diff_preserves_ordinal_order_and_first_duplicate_match() {
        let mut base = CatalogSnapshot::empty(dummy_provenance("base"));
        base.datasets.push(dummy_dataset("orders", None));
        let column = |name: &str, ordinal, length| {
            let mut col = dummy_column("orders", name, "TEXT", DtypeClass::String, true);
            col.ordinal = ordinal;
            col.length = Some(length);
            col
        };
        base.columns = vec![column("A", 2, 1), column("a", 1, 5), column("absent", 4, 9)];
        let mut target = base.clone();
        target.columns = vec![
            column("A", 3, 99),
            column("Z", 4, 8),
            column("A", 1, 10),
            column("a", 1, 5),
            column("Y", 4, 8),
        ];
        // A historical payload can interleave datasets. Consecutive runs of
        // orders must accumulate across the unrelated column.
        let other = dummy_column("other", "A", "TEXT", DtypeClass::String, false);
        base.datasets.push(dummy_dataset("other", None));
        target.datasets.push(dummy_dataset("other", None));
        base.columns.insert(1, other.clone());
        target.columns.insert(1, other);
        let diff = target.diff_from(&base);
        let dataset = &diff.datasets_modified[0];
        assert_eq!(dataset.columns_modified.len(), 1);
        assert_eq!(dataset.columns_modified[0].column, "A");
        assert_eq!(
            dataset.columns_modified[0].length,
            Some(ValueChange {
                old: Some(1),
                new: Some(10),
            })
        );
        assert_eq!(
            dataset
                .columns_added
                .iter()
                .map(|c| c.column.as_str())
                .collect::<Vec<_>>(),
            ["Z", "Y"]
        );
        assert_eq!(dataset.columns_removed[0].column, "absent");
    }

    #[test]
    fn relation_changes_are_diffed_only_between_relation_passes() {
        use crate::model::ObjectRef;

        let view = ObjectRef::new("DB", "PUBLIC", "V");
        let depends = |source: &str| CatalogRelation::ViewDependsOn {
            view: view.clone(),
            source: ObjectRef::new("DB", "PUBLIC", source),
            source_type: Some("TABLE".to_owned()),
        };
        let mut base = CatalogSnapshot::empty(dummy_provenance("snap-a"));
        base.relations_discovered = true;
        base.view_references_checked.insert(view.clone());
        base.relations = vec![depends("A"), depends("B")];
        let mut target = CatalogSnapshot::empty(dummy_provenance("snap-b"));
        target.relations_discovered = true;
        target.view_references_checked.insert(view.clone());
        target.relations = vec![depends("B"), depends("C")];

        let diff = diff_snapshots(&base, &target);
        assert_eq!(diff.relations_added, vec![depends("C")]);
        assert_eq!(diff.relations_removed, vec![depends("A")]);
        assert!(!diff.summary.is_identical);
        assert!(!diff.summary.has_breaking_changes);
        assert!(diff.summary_text().contains("Relations: +1 -1"));

        // A base that never ran the pass says nothing about relations.
        base.relations_discovered = false;
        base.relations.clear();
        let diff = diff_snapshots(&base, &target);
        assert!(diff.relations_added.is_empty());
        assert!(diff.summary.is_identical);
    }

    #[test]
    fn bounded_or_failed_view_probes_cannot_mask_verified_changes_or_invent_removals() {
        use crate::model::{CatalogDiscoveryScope, DiscoveryGap, DiscoveryGapKind};
        let a = ObjectRef::new("ANALYTICS", "PUBLIC", "V_A");
        let b = ObjectRef::new("ANALYTICS", "PUBLIC", "V_B");
        let edge = |view: &ObjectRef| CatalogRelation::ViewDependsOn {
            view: view.clone(),
            source: ObjectRef::new("OTHER", "PUBLIC", "SOURCE"),
            source_type: Some("TABLE".into()),
        };
        let mut base = CatalogSnapshot::empty(dummy_provenance("before"));
        base.discovery_scope = Some(CatalogDiscoveryScope {
            database: Some("ANALYTICS".into()),
            schema: Some("PUBLIC".into()),
            object: None,
            tables_complete: true,
            columns_complete: Some(true),
        });
        base.relations_discovered = true;
        base.dataset_kinds_complete = true;
        for view in [&a, &b] {
            let mut dataset = dummy_dataset(&view.name, None);
            dataset.kind = DatasetKind::View;
            base.datasets.push(dataset);
            base.relations.push(edge(view));
        }
        let mut after = base.clone();
        after.relations.clear();
        after.view_references_checked.insert(a.clone());
        after.gaps.push(DiscoveryGap {
            source: "object_references".into(),
            kind: DiscoveryGapKind::Truncated,
            detail: "budget reached".into(),
        });
        // The checked view still establishes absence if the TABLES scan omitted
        // another object. The unprobed view does not, even with a complete TABLES scan.
        for complete in [false, true] {
            after.discovery_scope.as_mut().unwrap().tables_complete = complete;
            let diff = after.diff_from(&base);
            assert_eq!(diff.relations_removed, [edge(&a)]);
            assert_eq!(diff.summary.unverified_differences, 1);
            let reverse = base.diff_from(&after);
            assert_eq!(reverse.relations_added, [edge(&a)]);
        }
        // A legacy scan with no per-view evidence must not establish loss on a
        // surviving view just because it has no recorded source gap.
        after.view_references_checked.clear();
        after.gaps.clear();
        let legacy = after.diff_from(&base);
        assert!(legacy.relations_removed.is_empty());
        assert_eq!(legacy.summary.unverified_differences, 2);
        after.datasets.retain(|d| d.object != a.name);
        after.datasets[0].kind = DatasetKind::Table;
        assert_eq!(
            after.diff_from(&base).relations_removed,
            [edge(&a), edge(&b)]
        );
        after.dataset_kinds_complete = false;
        assert_eq!(after.diff_from(&base).relations_removed, [edge(&a)]);
    }

    #[test]
    fn missing_rows_are_drift_only_if_the_opposite_scan_covers_them() {
        use crate::model::{CatalogDiscoveryScope, DiscoveryGap, DiscoveryGapKind, ObjectRef};
        let mut full = CatalogSnapshot::empty(dummy_provenance("full"));
        full.discovery_scope = Some(CatalogDiscoveryScope {
            database: Some("ANALYTICS".into()),
            schema: None,
            object: None,
            tables_complete: true,
            columns_complete: Some(true),
        });
        full.relations_discovered = true;
        full.datasets = vec![
            dummy_dataset("orders", None),
            dummy_dataset("customers", None),
        ];
        full.columns.push(dummy_column(
            "orders",
            "ID",
            "NUMBER",
            DtypeClass::Number,
            false,
        ));
        full.relations.push(CatalogRelation::ForeignKey {
            from: ObjectRef::new("ANALYTICS", "PUBLIC", "ORDERS"),
            to: ObjectRef::new("ANALYTICS", "PUBLIC", "CUSTOMERS"),
            constraint: "FK".into(),
        });
        let mut partial = full.clone();
        partial.provenance = dummy_provenance("partial");
        let scope = partial.discovery_scope.as_mut().expect("scan scope");
        scope.object = Some("ORDERS".into());
        scope.columns_complete = Some(false);
        partial.datasets.truncate(1);
        partial.columns.clear();
        partial.relations.clear();
        partial.gaps.push(DiscoveryGap {
            source: "table_constraints".into(),
            kind: DiscoveryGapKind::Truncated,
            detail: "row cap".into(),
        });
        for diff in [partial.diff_from(&full), full.diff_from(&partial)] {
            assert_eq!(diff.summary.unverified_differences, 3);
            assert!(!diff.has_changes() && !diff.is_breaking() && !diff.summary.is_identical);
            assert!(diff.summary_text().contains("Unverified differences: 3"));
        }
        partial.discovery_scope = full.discovery_scope.clone();
        partial.gaps.clear();
        let diff = partial.diff_from(&full);
        assert_eq!(diff.summary.unverified_differences, 0);
        assert_eq!(diff.summary.datasets_removed, 1);
        assert_eq!(diff.summary.columns_removed, 1);
        assert_eq!(diff.summary.relations_removed, 1);
        assert!(diff.has_changes() && diff.is_breaking());
    }

    #[test]
    fn stage_format_drift_requires_the_opposite_stage_description_or_proved_removal() {
        use crate::model::{ObjectRef, StageEntry};
        let stage = ObjectRef::new("DB", "PUBLIC", "RAW");
        let edge = CatalogRelation::StageUsesFileFormat {
            stage: stage.clone(),
            file_format: ObjectRef::new("DB", "PUBLIC", "CSV_FORMAT"),
        };
        let mut named = CatalogSnapshot::empty(dummy_provenance("named"));
        named.relations_discovered = true;
        named.stage_inventory_complete = true;
        named.stages.push(StageEntry {
            stage: stage.clone(),
            stage_type: None,
            url: None,
            region: None,
            comment: None,
        });
        named.stage_formats_checked.push(stage.clone());
        named.relations.push(edge.clone());
        let mut unknown = named.clone();
        unknown.stage_formats_checked.clear();
        unknown.relations.clear();
        for diff in [
            diff_snapshots(&named, &unknown),
            diff_snapshots(&unknown, &named),
        ] {
            assert!(diff.relations_added.is_empty());
            assert!(diff.relations_removed.is_empty());
            assert_eq!(diff.summary.unverified_differences, 1);
        }
        // A fully described inline format proves that the named dependency ended.
        unknown.stage_formats_checked.push(stage);
        let diff = diff_snapshots(&named, &unknown);
        assert_eq!(diff.relations_removed, vec![edge.clone()]);
        assert_eq!(diff.summary.unverified_differences, 0);
        // A complete inventory also proves absence when the stage itself vanished.
        unknown.stage_formats_checked.clear();
        unknown.stages.clear();
        let diff = diff_snapshots(&named, &unknown);
        assert_eq!(diff.relations_removed, vec![edge]);
        assert_eq!(diff.summary.unverified_differences, 0);
    }

    #[test]
    fn initial_scan_produces_clean_report() {
        let mut snap = CatalogSnapshot::empty(dummy_provenance("snap-init"));
        snap.datasets.push(dummy_dataset("orders", Some(100)));
        snap.columns.push(dummy_column(
            "orders",
            "ID",
            "NUMBER",
            DtypeClass::Number,
            false,
        ));

        let diff = CatalogDiff::initial_scan(&snap);
        assert!(!diff.summary.is_identical);
        assert!(!diff.summary.has_breaking_changes);
        assert_eq!(diff.summary.datasets_added, 1);
        assert_eq!(diff.summary.columns_added, 1);
        assert_eq!(diff.base_snapshot_id, None);
    }
}
