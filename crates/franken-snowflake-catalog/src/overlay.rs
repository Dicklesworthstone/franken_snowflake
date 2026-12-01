//! Non-secret dataset manifest overlays (reality-check bead oj0.35): a
//! hand-edited TOML file that confirms or corrects what discovery inferred —
//! field roles, limits, rights class, description — and applies at read time,
//! without a rescan.
//!
//! ```toml
//! [[datasets]]
//! database = "ANALYTICS"      # or: id = "<dataset id>"
//! schema = "PUBLIC"
//! object = "EVENTS"
//! rights_class = "internal"   # an unknown label fails closed to restricted
//! default_limit = 500
//!
//! [[datasets.fields]]
//! column = "ACCOUNT_REF"
//! role = "entity_key"         # entity_key | time_index | known_at | feature | label | metadata
//! ```
//!
//! An overlay never carries a credential: a key that looks like one is
//! refused before anything else is read, and parse errors report a position,
//! never the offending text.

use std::collections::{BTreeMap, BTreeSet};

use serde::Deserialize;

use crate::model::{
    DatasetManifest, FieldRole, ObjectRef, RightsClass, RoleConfidence, normalize_identifier,
};

/// The overlay document.
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ManifestOverlay {
    /// Informational; any manifest schema version is accepted.
    #[serde(default)]
    pub schema_version: Option<String>,
    /// Per-dataset corrections.
    #[serde(default)]
    pub datasets: Vec<DatasetOverlay>,
}

/// Corrections for one dataset, matched by `id` or by
/// `database` + `schema` + `object`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DatasetOverlay {
    /// Dataset id, as `catalog scan` lists it.
    #[serde(default)]
    pub id: Option<String>,
    /// Database identifier. Exact catalog spelling wins; an ASCII
    /// case-insensitive shorthand must identify one current object.
    #[serde(default)]
    pub database: Option<String>,
    /// Schema identifier.
    #[serde(default)]
    pub schema: Option<String>,
    /// Object identifier.
    #[serde(default)]
    pub object: Option<String>,
    /// Rights class; an unknown label is the most restrictive class.
    #[serde(default)]
    pub rights_class: Option<RightsClass>,
    /// Default row limit.
    #[serde(default)]
    pub default_limit: Option<u64>,
    /// Ceiling before export.
    #[serde(default)]
    pub max_rows_without_export: Option<u64>,
    /// Description.
    #[serde(default)]
    pub description: Option<String>,
    /// Field role assignments.
    #[serde(default)]
    pub fields: Vec<FieldOverlay>,
}

/// One field's role.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FieldOverlay {
    /// The column, as the dataset names it (ASCII case-insensitive).
    pub column: String,
    /// Its role.
    pub role: FieldRole,
    /// Whether the dataset contract expects it (default: entity keys and
    /// time indexes are required).
    #[serde(default)]
    pub required: Option<bool>,
}

/// Why an overlay was refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OverlayError {
    /// Not TOML, or not the overlay schema (an unknown key, an unknown role,
    /// a wrong type). `line` is 1-based when known.
    Invalid {
        /// The parser's message (never the offending text).
        message: String,
        /// 1-based line.
        line: Option<usize>,
    },
    /// A key that looks like a credential; overlays are non-secret.
    SecretLikeKey {
        /// Dotted key path (e.g. `datasets.api_token`).
        key: String,
    },
    /// An entry that names neither an `id` nor all of `database`, `schema`
    /// and `object`.
    NoTarget {
        /// 0-based entry index.
        entry: usize,
    },
    /// Two document entries name the same id or exact object identity.
    DuplicateTarget {
        /// 0-based index of the first entry.
        first: usize,
        /// 0-based index of the repeated entry.
        entry: usize,
    },
    /// More than one equally specific overlay would apply to a dataset.
    ConflictingTargets {
        /// The dataset whose policy cannot be chosen safely.
        dataset_id: String,
        /// 0-based indices of the conflicting entries.
        entries: Vec<usize>,
    },
    /// An inexact selector names multiple case-distinct catalog objects.
    AmbiguousDataset {
        /// 0-based entry index.
        entry: usize,
        /// Profile whose current inventory is ambiguous.
        profile: String,
        /// Dataset ids that can select an exact target.
        did_you_mean: Vec<String>,
    },
    /// Case-insensitive matching needs the selected dataset's current inventory.
    CatalogRequired {
        /// Dataset missing from the supplied inventory.
        dataset_id: String,
    },
    /// A field names a column the dataset does not have.
    UnknownColumn {
        /// The dataset.
        dataset_id: String,
        /// The column as written.
        column: String,
        /// Close column names.
        did_you_mean: Vec<String>,
    },
    /// An inexact field name matches more than one exact catalog column, or
    /// the manifest contains duplicate entries for the exact name.
    AmbiguousColumn {
        /// The dataset.
        dataset_id: String,
        /// The column as written.
        column: String,
        /// Exact matching names.
        did_you_mean: Vec<String>,
    },
    /// The same manifest field is assigned more than once in one overlay.
    DuplicateColumn {
        /// The dataset.
        dataset_id: String,
        /// Exact catalog name.
        column: String,
    },
    /// An overlay would leave multiple fields with a role it explicitly assigns.
    AmbiguousRole {
        /// The dataset.
        dataset_id: String,
        /// The single-valued role.
        role: FieldRole,
        /// Exact columns sharing that role.
        columns: Vec<String>,
    },
}

impl OverlayError {
    /// One-line description for envelopes.
    #[must_use]
    pub fn message(&self) -> String {
        match self {
            Self::Invalid {
                message,
                line: Some(line),
            } => format!("line {line}: {message}"),
            Self::Invalid {
                message,
                line: None,
            } => message.clone(),
            Self::SecretLikeKey { key } => format!(
                "key `{key}` looks like a credential; dataset overlays are non-secret (credentials belong in profile env handles)"
            ),
            Self::NoTarget { entry } => format!(
                "datasets[{entry}] names neither `id` nor all of `database`, `schema` and `object`"
            ),
            Self::DuplicateTarget { first, entry } => format!(
                "datasets[{entry}] repeats the target of datasets[{first}]; combine their corrections into one entry"
            ),
            Self::ConflictingTargets {
                dataset_id,
                entries,
            } => format!(
                "overlay entries {entries:?} all select dataset `{dataset_id}` with equal specificity; keep one entry or use its exact dataset id"
            ),
            Self::AmbiguousDataset { entry, profile, .. } => format!(
                "datasets[{entry}] is ambiguous in profile `{profile}`; use a dataset id or exact catalog spelling for database, schema and object"
            ),
            Self::CatalogRequired { dataset_id } => format!(
                "the current catalog for dataset `{dataset_id}` is required to resolve an inexact overlay selector; load its inventory or use its exact id"
            ),
            Self::UnknownColumn {
                dataset_id, column, ..
            } => format!("dataset `{dataset_id}` has no column `{column}`"),
            Self::AmbiguousColumn {
                dataset_id, column, ..
            } => format!(
                "column `{column}` is ambiguous in dataset `{dataset_id}`; use an exact catalog column name or refresh inconsistent metadata"
            ),
            Self::DuplicateColumn { dataset_id, column } => format!(
                "column `{column}` is assigned more than once in the overlay for dataset `{dataset_id}`"
            ),
            Self::AmbiguousRole {
                dataset_id, role, ..
            } => format!(
                "overlay leaves multiple {} fields in dataset `{dataset_id}`; assign the role to exactly one column and demote the others explicitly",
                role_name(*role)
            ),
        }
    }

    /// Exact names or dataset ids that can resolve a refusal.
    #[must_use]
    pub fn did_you_mean(&self) -> Vec<String> {
        match self {
            Self::UnknownColumn { did_you_mean, .. }
            | Self::AmbiguousColumn { did_you_mean, .. }
            | Self::AmbiguousDataset { did_you_mean, .. } => did_you_mean.clone(),
            Self::AmbiguousRole { columns, .. } => columns.clone(),
            _ => Vec::new(),
        }
    }
}

fn role_name(role: FieldRole) -> &'static str {
    match role {
        FieldRole::EntityKey => "entity_key",
        FieldRole::TimeIndex => "time_index",
        FieldRole::KnownAt => "known_at",
        FieldRole::Feature => "feature",
        FieldRole::Label => "label",
        FieldRole::Metadata => "metadata",
    }
}

/// Parse and structurally validate an overlay document.
///
/// # Errors
/// [`OverlayError::SecretLikeKey`] before anything else, then
/// [`OverlayError::Invalid`], [`OverlayError::NoTarget`], or a duplicated target.
pub fn parse_overlay(text: &str) -> Result<ManifestOverlay, OverlayError> {
    let table: toml::Table = toml::from_str(text).map_err(|error| invalid(text, &error))?;
    if let Some(key) = secret_like_key(&table, "") {
        return Err(OverlayError::SecretLikeKey { key });
    }
    let overlay: ManifestOverlay = toml::from_str(text).map_err(|error| invalid(text, &error))?;
    let mut ids = BTreeMap::new();
    let mut locations = BTreeMap::new();
    for (entry, dataset) in overlay.datasets.iter().enumerate() {
        let first = if let Some(id) = dataset.id.as_deref().filter(|id| !id.is_empty()) {
            ids.insert(id, entry)
        } else if dataset.id.is_none()
            && let Some(location) = overlay_location(dataset)
        {
            locations.insert(location, entry)
        } else {
            return Err(OverlayError::NoTarget { entry });
        };
        if let Some(first) = first {
            return Err(OverlayError::DuplicateTarget { first, entry });
        }
    }
    Ok(overlay)
}

fn invalid(text: &str, error: &toml::de::Error) -> OverlayError {
    let line = error.span().map(|span| {
        text.get(..span.start)
            .map_or(1, |before| before.matches('\n').count() + 1)
    });
    OverlayError::Invalid {
        message: error.message().to_owned(),
        line,
    }
}

/// The first key (depth-first, dotted path) that names a credential.
fn secret_like_key(table: &toml::Table, prefix: &str) -> Option<String> {
    for (key, value) in table {
        let path = if prefix.is_empty() {
            key.clone()
        } else {
            format!("{prefix}.{key}")
        };
        let lowered = key.to_ascii_lowercase();
        if [
            "password",
            "passwd",
            "passphrase",
            "secret",
            "token",
            "private",
            "credential",
        ]
        .iter()
        .any(|marker| lowered.contains(marker))
            || lowered == "key"
            || lowered.ends_with("_key")
        {
            return Some(path);
        }
        let nested = match value {
            toml::Value::Table(inner) => secret_like_key(inner, &path),
            toml::Value::Array(items) => items.iter().find_map(|item| match item {
                toml::Value::Table(inner) => secret_like_key(inner, &path),
                _ => None,
            }),
            _ => None,
        };
        if nested.is_some() {
            return nested;
        }
    }
    None
}

/// Resolve dataset selectors against the current known inventory.
///
/// Id selectors take precedence over object selectors. Exact object spelling
/// takes precedence over ASCII case-insensitive shorthand. A shorthand is only
/// usable when it identifies one exact object in the selected profile, and an
/// entry naming an existing exact object never spills into its case siblings.
/// The inventory is indexed once for a batch such as `validate-manifest`.
pub struct OverlayResolver<'o> {
    overlay: &'o ManifestOverlay,
    ids: BTreeMap<&'o str, Vec<usize>>,
    locations: BTreeMap<ObjectRef, Vec<usize>>,
    normalized_locations: BTreeMap<ObjectRef, Vec<usize>>,
    targets: BTreeMap<(String, ObjectRef), BTreeMap<ObjectRef, BTreeSet<String>>>,
}

impl<'o> OverlayResolver<'o> {
    /// Index the overlay and current dataset identities. Catalog entries from
    /// another profile do not make a selector ambiguous in this profile.
    #[must_use]
    pub fn new(overlay: &'o ManifestOverlay, catalog: &[DatasetManifest]) -> Self {
        let mut resolver = Self {
            overlay,
            ids: BTreeMap::new(),
            locations: BTreeMap::new(),
            normalized_locations: BTreeMap::new(),
            targets: BTreeMap::new(),
        };
        for (index, entry) in overlay.datasets.iter().enumerate() {
            if let Some(id) = entry.id.as_deref() {
                resolver.ids.entry(id).or_default().push(index);
            } else if let Some(location) = overlay_location(entry) {
                resolver
                    .normalized_locations
                    .entry(normalized_location(&location))
                    .or_default()
                    .push(index);
                resolver.locations.entry(location).or_default().push(index);
            }
        }
        for manifest in catalog {
            let location = manifest_location(manifest);
            resolver
                .targets
                .entry((manifest.profile.clone(), normalized_location(&location)))
                .or_default()
                .entry(location)
                .or_default()
                .insert(manifest.id.clone());
        }
        resolver
    }

    /// Whether resolution needs the current inventory to judge shorthand.
    /// Exact selectors and absent selectors can be resolved without loading it.
    #[must_use]
    pub fn requires_catalog(&self, manifest: &DatasetManifest) -> bool {
        let location = manifest_location(manifest);
        !self.ids.contains_key(manifest.id.as_str())
            && !self.locations.contains_key(&location)
            && self
                .normalized_locations
                .contains_key(&normalized_location(&location))
    }

    /// Resolve a dataset without mutating it. Callers must surface refusals
    /// before applying any field, rights, or limit corrections.
    ///
    /// # Errors
    /// Equally specific entries conflict, or a shorthand matches more than
    /// one exact object identity in the current profile.
    pub fn resolve(
        &self,
        manifest: &DatasetManifest,
    ) -> Result<Option<&'o DatasetOverlay>, OverlayError> {
        if let Some(indices) = self.ids.get(manifest.id.as_str()) {
            return select_overlay(self.overlay, manifest, indices);
        }
        let location = manifest_location(manifest);
        if let Some(indices) = self.locations.get(&location) {
            return select_overlay(self.overlay, manifest, indices);
        }
        let normalized = normalized_location(&location);
        let Some(indices) = self.normalized_locations.get(&normalized) else {
            return Ok(None);
        };
        let targets = self
            .targets
            .get(&(manifest.profile.clone(), normalized))
            .filter(|targets| targets.contains_key(&location))
            .ok_or_else(|| OverlayError::CatalogRequired {
                dataset_id: manifest.id.clone(),
            })?;
        let mut matching = Vec::new();
        for index in indices {
            let entry = &self.overlay.datasets[*index];
            let Some(wanted) = overlay_location(entry) else {
                continue;
            };
            // An exact selector belongs to its exact object, even when there
            // is no overlay entry for the queried case-distinct sibling.
            if targets.contains_key(&wanted) {
                continue;
            }
            if targets.len() > 1 {
                let mut candidates = BTreeSet::from([manifest.id.clone()]);
                candidates.extend(targets.values().flatten().cloned());
                return Err(OverlayError::AmbiguousDataset {
                    entry: *index,
                    profile: manifest.profile.clone(),
                    did_you_mean: candidates.into_iter().collect(),
                });
            }
            matching.push(*index);
        }
        select_overlay(self.overlay, manifest, &matching)
    }
}

/// Resolve one dataset against a current catalog. Reuse [`OverlayResolver`]
/// when checking many datasets.
///
/// # Errors
/// Ambiguous dataset shorthand or conflicting overlay entries.
pub fn resolve_overlay<'o>(
    overlay: &'o ManifestOverlay,
    manifest: &DatasetManifest,
    catalog: &[DatasetManifest],
) -> Result<Option<&'o DatasetOverlay>, OverlayError> {
    OverlayResolver::new(overlay, catalog).resolve(manifest)
}

/// Compatibility lookup for an exact dataset id or exact object spelling.
/// Missing and conflicting entries return `None`. Without a catalog this
/// helper cannot prove an inexact selector safe; use [`resolve_overlay`] to
/// retain unambiguous case-insensitive shorthand and receive typed refusals.
#[must_use]
pub fn overlay_for<'o>(
    overlay: &'o ManifestOverlay,
    manifest: &DatasetManifest,
) -> Option<&'o DatasetOverlay> {
    let ids = overlay
        .datasets
        .iter()
        .enumerate()
        .filter(|(_, entry)| entry.id.as_deref() == Some(manifest.id.as_str()))
        .map(|(index, _)| index)
        .collect::<Vec<_>>();
    if !ids.is_empty() {
        return select_overlay(overlay, manifest, &ids).ok().flatten();
    }
    let location = manifest_location(manifest);
    let locations = overlay
        .datasets
        .iter()
        .enumerate()
        .filter(|(_, entry)| {
            entry.id.is_none() && overlay_location(entry).as_ref() == Some(&location)
        })
        .map(|(index, _)| index)
        .collect::<Vec<_>>();
    select_overlay(overlay, manifest, &locations).ok().flatten()
}

fn select_overlay<'o>(
    overlay: &'o ManifestOverlay,
    manifest: &DatasetManifest,
    indices: &[usize],
) -> Result<Option<&'o DatasetOverlay>, OverlayError> {
    match indices {
        [] => Ok(None),
        [index] => Ok(Some(&overlay.datasets[*index])),
        _ => Err(OverlayError::ConflictingTargets {
            dataset_id: manifest.id.clone(),
            entries: indices.to_vec(),
        }),
    }
}

fn overlay_location(entry: &DatasetOverlay) -> Option<ObjectRef> {
    Some(ObjectRef::new(
        entry.database.as_deref().filter(|part| !part.is_empty())?,
        entry.schema.as_deref().filter(|part| !part.is_empty())?,
        entry.object.as_deref().filter(|part| !part.is_empty())?,
    ))
}

fn manifest_location(manifest: &DatasetManifest) -> ObjectRef {
    ObjectRef::new(&manifest.database, &manifest.schema, &manifest.object)
}

fn normalized_location(location: &ObjectRef) -> ObjectRef {
    ObjectRef::new(
        location.database.to_ascii_lowercase(),
        location.schema.to_ascii_lowercase(),
        location.name.to_ascii_lowercase(),
    )
}

/// Apply one overlay entry. Assigned fields report
/// [`RoleConfidence::Overlay`]; an inferred field that held a single-valued
/// role the overlay now gives another column (entity key, time index,
/// known-at) becomes a feature, so the overlay's choice is the one planning
/// uses.
///
/// # Errors
/// [`OverlayError::UnknownColumn`] when a field names a column the dataset
/// does not have; ambiguous names, duplicate assignments, and conflicting
/// single-valued roles are refused. Every refusal leaves the manifest unchanged.
pub fn apply_dataset_overlay(
    manifest: &mut DatasetManifest,
    entry: &DatasetOverlay,
) -> Result<(), OverlayError> {
    let mut assignments = Vec::with_capacity(entry.fields.len());
    for field in &entry.fields {
        let exact = manifest
            .fields
            .iter()
            .enumerate()
            .filter(|(_, existing)| existing.column == field.column)
            .map(|(index, _)| index)
            .collect::<Vec<_>>();
        let matches = if exact.is_empty() {
            manifest
                .fields
                .iter()
                .enumerate()
                .filter(|(_, existing)| existing.column.eq_ignore_ascii_case(&field.column))
                .map(|(index, _)| index)
                .collect::<Vec<_>>()
        } else {
            exact
        };
        let index = if let [index] = matches.as_slice() {
            *index
        } else if matches.is_empty() {
            let wanted = normalize_identifier(&field.column);
            let mut did_you_mean: Vec<String> = manifest
                .fields
                .iter()
                .filter(|existing| {
                    let candidate = normalize_identifier(&existing.column);
                    candidate.contains(&wanted) || wanted.contains(&candidate)
                })
                .map(|existing| existing.column.clone())
                .collect();
            did_you_mean.sort();
            did_you_mean.dedup();
            did_you_mean.truncate(3);
            return Err(OverlayError::UnknownColumn {
                dataset_id: manifest.id.clone(),
                column: field.column.clone(),
                did_you_mean,
            });
        } else {
            let mut did_you_mean = matches
                .iter()
                .map(|index| manifest.fields[*index].column.clone())
                .collect::<Vec<_>>();
            did_you_mean.sort();
            did_you_mean.dedup();
            return Err(OverlayError::AmbiguousColumn {
                dataset_id: manifest.id.clone(),
                column: field.column.clone(),
                did_you_mean,
            });
        };
        if assignments.iter().any(|(existing, _)| *existing == index) {
            return Err(OverlayError::DuplicateColumn {
                dataset_id: manifest.id.clone(),
                column: manifest.fields[index].column.clone(),
            });
        }
        assignments.push((index, field));
    }
    let mut updated = manifest.clone();
    for (index, field) in assignments {
        if matches!(
            field.role,
            FieldRole::EntityKey | FieldRole::TimeIndex | FieldRole::KnownAt
        ) {
            for (other, existing) in updated.fields.iter_mut().enumerate() {
                if other != index
                    && existing.role == field.role
                    && existing.role_confidence == RoleConfidence::Inferred
                {
                    existing.role = FieldRole::Feature;
                    existing.required = false;
                }
            }
        }
        if let Some(target) = updated.fields.get_mut(index) {
            target.role = field.role;
            target.required = field.required.unwrap_or(matches!(
                field.role,
                FieldRole::EntityKey | FieldRole::TimeIndex
            ));
            target.role_confidence = RoleConfidence::Overlay;
        }
    }
    for role in [
        FieldRole::EntityKey,
        FieldRole::TimeIndex,
        FieldRole::KnownAt,
    ] {
        if !entry.fields.iter().any(|field| field.role == role) {
            continue;
        }
        let mut columns = updated
            .fields
            .iter()
            .filter(|field| field.role == role)
            .map(|field| field.column.clone())
            .collect::<Vec<_>>();
        if columns.len() > 1 {
            columns.sort();
            columns.dedup();
            return Err(OverlayError::AmbiguousRole {
                dataset_id: manifest.id.clone(),
                role,
                columns,
            });
        }
    }
    if let Some(rights_class) = entry.rights_class {
        updated.rights_class = rights_class;
    }
    if let Some(limit) = entry.default_limit {
        updated.default_limit = limit;
    }
    if let Some(ceiling) = entry.max_rows_without_export {
        updated.max_rows_without_export = ceiling;
    }
    if let Some(description) = &entry.description {
        updated.description = Some(description.clone());
    }
    *manifest = updated;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{
        DataSourceClass, DatasetField, DatasetKind, DtypeClass, Provenance, ProvenanceSource,
    };

    fn manifest() -> DatasetManifest {
        let field = |column: &str, role, dtype| DatasetField {
            column: column.to_owned(),
            role,
            dtype,
            required: matches!(role, FieldRole::EntityKey | FieldRole::TimeIndex),
            role_confidence: RoleConfidence::Inferred,
        };
        DatasetManifest {
            id: "analytics_public_events_b3_00".to_owned(),
            profile: "demo".to_owned(),
            database: "ANALYTICS".to_owned(),
            schema: "PUBLIC".to_owned(),
            object: "EVENTS".to_owned(),
            kind: DatasetKind::Table,
            rights_class: RightsClass::Restricted,
            default_limit: 1_000,
            max_rows_without_export: 50_000,
            approx_row_count: None,
            bytes: None,
            description: None,
            provenance: Provenance {
                source: ProvenanceSource::Fixture,
                data_source: DataSourceClass::Fixture,
                snapshot_id: "snap".to_owned(),
                discovered_at: "2026-09-24T00:00:00Z".to_owned(),
                profile_fingerprint: "profile:demo".to_owned(),
                object_fingerprint: "snowflake-object:ANALYTICS.PUBLIC.EVENTS".to_owned(),
                command_id: "catalog.scan".to_owned(),
                trace_id: "trace".to_owned(),
                redactions_applied: Vec::new(),
            },
            fields: vec![
                field("EVENT_DATE", FieldRole::TimeIndex, DtypeClass::Date),
                field("ENTITY_ID", FieldRole::EntityKey, DtypeClass::String),
                field("ACCOUNT_REF", FieldRole::Feature, DtypeClass::String),
                field("VALID_FROM", FieldRole::Feature, DtypeClass::Timestamp),
            ],
        }
    }

    const OVERLAY: &str = r#"
schema_version = "franken_snowflake.dataset_manifest.v2"

[[datasets]]
database = "analytics"
schema = "public"
object = "events"
rights_class = "internal"
default_limit = 250
description = "Events, one row per entity per day."

[[datasets.fields]]
column = "account_ref"
role = "entity_key"

[[datasets.fields]]
column = "VALID_FROM"
role = "known_at"
"#;

    #[test]
    fn an_overlay_reassigns_roles_and_limits_over_discovery() {
        let overlay = parse_overlay(OVERLAY).expect("valid overlay");
        let mut manifest = manifest();
        let entry = resolve_overlay(&overlay, &manifest, std::slice::from_ref(&manifest))
            .expect("unambiguous location")
            .expect("matched by location");
        apply_dataset_overlay(&mut manifest, entry).expect("applies");
        let entity = manifest
            .field_by_role(FieldRole::EntityKey)
            .expect("an entity key");
        assert_eq!(entity.column, "ACCOUNT_REF");
        assert_eq!(entity.role_confidence, RoleConfidence::Overlay);
        assert!(entity.required);
        assert_eq!(
            manifest
                .field_by_role(FieldRole::KnownAt)
                .map(|field| field.column.as_str()),
            Some("VALID_FROM")
        );
        // The inferred entity key gave way; the untouched time index stays.
        let demoted = manifest
            .fields
            .iter()
            .find(|field| field.column == "ENTITY_ID")
            .expect("still a field");
        assert_eq!(demoted.role, FieldRole::Feature);
        assert_eq!(
            manifest
                .field_by_role(FieldRole::TimeIndex)
                .map(|field| field.role_confidence),
            Some(RoleConfidence::Inferred)
        );
        assert_eq!(manifest.rights_class, RightsClass::Internal);
        assert_eq!(manifest.default_limit, 250);
        assert_eq!(manifest.max_rows_without_export, 50_000);
    }

    #[test]
    fn an_unknown_column_is_refused_with_suggestions_and_changes_nothing() {
        let overlay = parse_overlay(
            "[[datasets]]\nid = \"analytics_public_events_b3_00\"\n\n[[datasets.fields]]\ncolumn = \"ACCOUNT\"\nrole = \"entity_key\"\n",
        )
        .expect("valid overlay");
        let mut manifest = manifest();
        let before = manifest.clone();
        let entry = overlay_for(&overlay, &manifest).expect("matched by id");
        let error = apply_dataset_overlay(&mut manifest, entry).expect_err("unknown column");
        assert!(
            matches!(error, OverlayError::UnknownColumn { .. }),
            "{error:?}"
        );
        assert_eq!(error.did_you_mean(), vec!["ACCOUNT_REF".to_owned()]);
        assert_eq!(manifest, before);
    }

    #[test]
    fn exact_overlay_columns_win_and_ambiguous_shorthand_changes_nothing() {
        let mut base = manifest();
        let mut mixed_case = base.fields[2].clone();
        mixed_case.column = "Account_Ref".to_owned();
        base.fields.push(mixed_case);
        for reversed in [false, true] {
            let mut base = base.clone();
            if reversed {
                base.fields.reverse();
            }
            for exact in ["ACCOUNT_REF", "Account_Ref"] {
                let mut manifest = base.clone();
                let entry = DatasetOverlay {
                    fields: vec![FieldOverlay {
                        column: exact.to_owned(),
                        role: FieldRole::EntityKey,
                        required: None,
                    }],
                    ..DatasetOverlay::default()
                };
                apply_dataset_overlay(&mut manifest, &entry).expect("exact name applies");
                assert_eq!(
                    manifest
                        .field_by_role(FieldRole::EntityKey)
                        .map(|field| field.column.as_str()),
                    Some(exact)
                );
            }
            let mut manifest = base.clone();
            let entry = DatasetOverlay {
                rights_class: Some(RightsClass::Public),
                default_limit: Some(5),
                fields: vec![
                    FieldOverlay {
                        column: "VALID_FROM".to_owned(),
                        role: FieldRole::KnownAt,
                        required: None,
                    },
                    FieldOverlay {
                        column: "account_ref".to_owned(),
                        role: FieldRole::EntityKey,
                        required: None,
                    },
                ],
                ..DatasetOverlay::default()
            };
            let error = apply_dataset_overlay(&mut manifest, &entry)
                .expect_err("case-insensitive lookup must not select the first match");
            assert!(matches!(error, OverlayError::AmbiguousColumn { .. }));
            assert_eq!(error.did_you_mean(), vec!["ACCOUNT_REF", "Account_Ref"]);
            assert_eq!(
                manifest, base,
                "no earlier assignment or policy change applies"
            );
        }
    }

    #[test]
    fn duplicate_column_assignments_and_duplicate_metadata_are_refused_atomically() {
        let mut manifest = manifest();
        let before = manifest.clone();
        let entry = DatasetOverlay {
            fields: vec![
                FieldOverlay {
                    column: "ACCOUNT_REF".to_owned(),
                    role: FieldRole::EntityKey,
                    required: None,
                },
                FieldOverlay {
                    column: "account_ref".to_owned(),
                    role: FieldRole::Feature,
                    required: None,
                },
            ],
            ..DatasetOverlay::default()
        };
        let error = apply_dataset_overlay(&mut manifest, &entry).expect_err("duplicate target");
        assert!(matches!(error, OverlayError::DuplicateColumn { .. }));
        assert_eq!(manifest, before);

        manifest.fields.push(manifest.fields[2].clone());
        let before = manifest.clone();
        let mut single = entry;
        single.fields.truncate(1);
        let error = apply_dataset_overlay(&mut manifest, &single)
            .expect_err("duplicate exact catalog entries cannot choose a target");
        assert!(matches!(error, OverlayError::AmbiguousColumn { .. }));
        assert_eq!(manifest, before);
    }

    #[test]
    fn conflicting_explicit_axis_roles_are_refused_without_partial_changes() {
        for role in [
            FieldRole::EntityKey,
            FieldRole::TimeIndex,
            FieldRole::KnownAt,
        ] {
            let mut manifest = manifest();
            let before = manifest.clone();
            let entry = DatasetOverlay {
                description: Some("must not apply".to_owned()),
                fields: vec![
                    FieldOverlay {
                        column: "ACCOUNT_REF".to_owned(),
                        role,
                        required: None,
                    },
                    FieldOverlay {
                        column: "VALID_FROM".to_owned(),
                        role,
                        required: None,
                    },
                ],
                ..DatasetOverlay::default()
            };
            let error = apply_dataset_overlay(&mut manifest, &entry)
                .expect_err("two explicit fields cannot share an axis");
            assert!(
                matches!(error, OverlayError::AmbiguousRole { role: found, .. } if found == role)
            );
            assert_eq!(error.did_you_mean(), vec!["ACCOUNT_REF", "VALID_FROM"]);
            assert_eq!(manifest, before);
        }
    }

    #[test]
    fn replacing_a_confirmed_axis_requires_an_explicit_demotion() {
        let mut manifest = manifest();
        manifest.fields[1].role_confidence = RoleConfidence::Confirmed;
        let before = manifest.clone();
        let mut entry = DatasetOverlay {
            fields: vec![FieldOverlay {
                column: "ACCOUNT_REF".to_owned(),
                role: FieldRole::EntityKey,
                required: None,
            }],
            ..DatasetOverlay::default()
        };
        let error = apply_dataset_overlay(&mut manifest, &entry)
            .expect_err("a confirmed axis is not silently overridden");
        assert!(matches!(error, OverlayError::AmbiguousRole { .. }));
        assert_eq!(manifest, before);
        entry.fields.push(FieldOverlay {
            column: "ENTITY_ID".to_owned(),
            role: FieldRole::Feature,
            required: Some(false),
        });
        for reversed in [false, true] {
            let mut manifest = before.clone();
            let mut entry = entry.clone();
            if reversed {
                entry.fields.reverse();
            }
            apply_dataset_overlay(&mut manifest, &entry).expect("explicit role replacement");
            assert_eq!(
                manifest
                    .field_by_role(FieldRole::EntityKey)
                    .map(|field| field.column.as_str()),
                Some("ACCOUNT_REF")
            );
        }
    }

    #[test]
    fn rights_fail_closed_and_secrets_and_strays_are_refused() {
        let overlay =
            parse_overlay("[[datasets]]\nid = \"x\"\nrights_class = \"top-secret-ish\"\n")
                .expect("an unknown rights label still parses");
        assert_eq!(
            overlay.datasets[0].rights_class,
            Some(RightsClass::Restricted)
        );

        // A credential-looking key is refused before its value is read, and
        // the error never echoes the value.
        let error = parse_overlay("[[datasets]]\nid = \"x\"\napi_token = \"hunter2\"\n")
            .expect_err("secret-like key");
        assert_eq!(
            error,
            OverlayError::SecretLikeKey {
                key: "datasets.api_token".to_owned()
            }
        );
        assert!(!error.message().contains("hunter2"));

        let error = parse_overlay(
            "[[datasets]]\nid = \"x\"\n\n[[datasets.fields]]\ncolumn = \"A\"\nrole = \"primary\"\n",
        )
        .expect_err("unknown role");
        assert!(matches!(error, OverlayError::Invalid { .. }), "{error:?}");
        assert!(error.message().contains("primary"), "{}", error.message());

        let error = parse_overlay("[[datasets]]\nid = \"x\"\nlimit = 5\n").expect_err("stray key");
        assert!(error.message().contains("limit"), "{}", error.message());

        assert_eq!(
            parse_overlay("[[datasets]]\ndatabase = \"A\"\nschema = \"B\"\n"),
            Err(OverlayError::NoTarget { entry: 0 })
        );
        assert_eq!(
            parse_overlay("").map(|overlay| overlay.datasets.len()),
            Ok(0)
        );
    }

    fn case_distinct_catalog() -> Vec<DatasetManifest> {
        let upper = manifest();
        let mut lower = upper.clone();
        lower.id = "events-lower".to_owned();
        lower.object = "events".to_owned();
        vec![upper, lower]
    }

    #[test]
    fn exact_object_selectors_keep_case_distinct_policies_separate() {
        let mut overlay = parse_overlay(
            r#"
[[datasets]]
database = "ANALYTICS"
schema = "PUBLIC"
object = "events"
rights_class = "public"
default_limit = 25
max_rows_without_export = 250
[[datasets.fields]]
column = "ACCOUNT_REF"
role = "entity_key"

[[datasets]]
database = "ANALYTICS"
schema = "PUBLIC"
object = "EVENTS"
rights_class = "restricted"
default_limit = 50
max_rows_without_export = 500
"#,
        )
        .expect("case-distinct targets");
        let catalog = case_distinct_catalog();
        for _ in 0..2 {
            let resolver = OverlayResolver::new(&overlay, &catalog);
            for (index, original) in catalog.iter().enumerate() {
                let selected = resolver
                    .resolve(original)
                    .expect("exact selection")
                    .expect("matching overlay");
                let mut updated = original.clone();
                apply_dataset_overlay(&mut updated, selected).expect("valid policy");
                if index == 0 {
                    assert_eq!(updated.default_limit, 50);
                    assert_eq!(updated.max_rows_without_export, 500);
                    assert_eq!(updated.rights_class, RightsClass::Restricted);
                    assert_eq!(
                        updated
                            .field_by_role(FieldRole::EntityKey)
                            .map(|field| field.column.as_str()),
                        Some("ENTITY_ID")
                    );
                } else {
                    assert_eq!(updated.default_limit, 25);
                    assert_eq!(updated.max_rows_without_export, 250);
                    assert_eq!(updated.rights_class, RightsClass::Public);
                    assert_eq!(
                        updated
                            .field_by_role(FieldRole::EntityKey)
                            .map(|field| field.column.as_str()),
                        Some("ACCOUNT_REF")
                    );
                }
            }
            overlay.datasets.reverse();
        }
    }

    #[test]
    fn an_exact_selector_never_spills_into_an_unconfigured_case_sibling() {
        let overlay = parse_overlay(
            r#"[[datasets]]
database = "ANALYTICS"
schema = "PUBLIC"
object = "events"
default_limit = 3
"#,
        )
        .expect("one exact selector");
        let catalog = case_distinct_catalog();
        let resolver = OverlayResolver::new(&overlay, &catalog);
        assert!(
            resolver
                .resolve(&catalog[0])
                .expect("unselected sibling")
                .is_none()
        );
        assert_eq!(
            resolver
                .resolve(&catalog[1])
                .expect("exact target")
                .and_then(|entry| entry.default_limit),
            Some(3)
        );
        assert!(overlay_for(&overlay, &catalog[0]).is_none());
    }

    #[test]
    fn ambiguous_dataset_shorthand_refuses_before_policy_changes_and_can_be_repaired() {
        let mut overlay = parse_overlay(
            r#"[[datasets]]
database = "analytics"
schema = "public"
object = "EvEnTs"
rights_class = "public"
default_limit = 9
max_rows_without_export = 900
[[datasets.fields]]
column = "ACCOUNT_REF"
role = "entity_key"
"#,
        )
        .expect("well-formed shorthand");
        let catalog = case_distinct_catalog();
        let resolver = OverlayResolver::new(&overlay, &catalog);
        for original in &catalog {
            let mut updated = original.clone();
            let error = resolver
                .resolve(&updated)
                .and_then(|entry| match entry {
                    Some(entry) => apply_dataset_overlay(&mut updated, entry),
                    None => Ok(()),
                })
                .expect_err("case-distinct identities require an exact target");
            assert!(matches!(
                error,
                OverlayError::AmbiguousDataset { entry: 0, .. }
            ));
            assert_eq!(
                error.did_you_mean(),
                vec![
                    "analytics_public_events_b3_00".to_owned(),
                    "events-lower".to_owned()
                ]
            );
            assert_eq!(
                &updated, original,
                "no rights, limits or axes may be applied"
            );
        }
        // Correcting the selector must immediately recover without altering or
        // rescanning the stored dataset. An id is also safe across profiles.
        overlay.datasets[0].id = Some(catalog[1].id.clone());
        let resolver = OverlayResolver::new(&overlay, &catalog);
        assert!(
            resolver
                .resolve(&catalog[0])
                .expect("other dataset")
                .is_none()
        );
        let selected = resolver
            .resolve(&catalog[1])
            .expect("corrected selector")
            .expect("exact id");
        let mut repaired = catalog[1].clone();
        apply_dataset_overlay(&mut repaired, selected).expect("repaired policy");
        assert_eq!(repaired.default_limit, 9);
        assert_eq!(repaired.max_rows_without_export, 900);
        assert_eq!(repaired.rights_class, RightsClass::Public);
    }

    #[test]
    fn unambiguous_shorthand_uses_only_the_current_profile_inventory() {
        let overlay = parse_overlay(OVERLAY).expect("valid shorthand");
        let mut catalog = case_distinct_catalog();
        catalog[1].profile = "another-account".to_owned();
        let selected = resolve_overlay(&overlay, &catalog[0], &catalog)
            .expect("one object in this profile")
            .expect("case-insensitive convenience remains available");
        assert_eq!(selected.default_limit, Some(250));
        // A catalog-free helper cannot establish that convenience safely.
        assert!(overlay_for(&overlay, &catalog[0]).is_none());
        let without_inventory = OverlayResolver::new(&overlay, &[]);
        assert!(without_inventory.requires_catalog(&catalog[0]));
        assert_eq!(
            without_inventory.resolve(&catalog[0]),
            Err(OverlayError::CatalogRequired {
                dataset_id: catalog[0].id.clone()
            })
        );
    }

    #[test]
    fn duplicate_targets_and_empty_target_components_are_refused_when_parsed() {
        for document in [
            "[[datasets]]\nid = \"same\"\n[[datasets]]\nid = \"same\"\n",
            "[[datasets]]\ndatabase = \"A\"\nschema = \"B\"\nobject = \"C\"\n[[datasets]]\ndatabase = \"A\"\nschema = \"B\"\nobject = \"C\"\n",
        ] {
            assert_eq!(
                parse_overlay(document),
                Err(OverlayError::DuplicateTarget { first: 0, entry: 1 })
            );
        }
        for document in [
            "[[datasets]]\nid = \"\"\n",
            "[[datasets]]\ndatabase = \"A\"\nschema = \"\"\nobject = \"C\"\n",
        ] {
            assert_eq!(
                parse_overlay(document),
                Err(OverlayError::NoTarget { entry: 0 })
            );
        }
    }

    #[test]
    fn equally_specific_shorthand_refuses_while_exact_spelling_and_id_take_precedence() {
        let mut overlay = parse_overlay(
            r#"[[datasets]]
database = "analytics"
schema = "public"
object = "events"
default_limit = 1

[[datasets]]
database = "Analytics"
schema = "Public"
object = "Events"
default_limit = 2
"#,
        )
        .expect("distinct shorthand selectors");
        let original = manifest();
        let catalog = vec![original.clone()];
        assert_eq!(
            resolve_overlay(&overlay, &original, &catalog),
            Err(OverlayError::ConflictingTargets {
                dataset_id: original.id.clone(),
                entries: vec![0, 1],
            })
        );
        overlay.datasets.push(DatasetOverlay {
            database: Some(original.database.clone()),
            schema: Some(original.schema.clone()),
            object: Some(original.object.clone()),
            default_limit: Some(3),
            ..DatasetOverlay::default()
        });
        assert_eq!(
            resolve_overlay(&overlay, &original, &catalog)
                .expect("exact spelling wins")
                .and_then(|entry| entry.default_limit),
            Some(3)
        );
        overlay.datasets.push(DatasetOverlay {
            id: Some(original.id.clone()),
            default_limit: Some(4),
            ..DatasetOverlay::default()
        });
        assert_eq!(
            resolve_overlay(&overlay, &original, &catalog)
                .expect("id wins")
                .and_then(|entry| entry.default_limit),
            Some(4)
        );
        // Programmatic callers can bypass parse_overlay, so the resolver also
        // refuses duplicate ids instead of selecting by document order.
        overlay.datasets.push(overlay.datasets[3].clone());
        assert!(matches!(
            resolve_overlay(&overlay, &original, &catalog),
            Err(OverlayError::ConflictingTargets { entries, .. }) if entries == vec![3, 4]
        ));
        assert!(overlay_for(&overlay, &original).is_none());
    }

    #[test]
    fn matching_prefers_the_id_and_ignores_other_datasets() {
        let overlay = parse_overlay(
            "[[datasets]]\ndatabase = \"ANALYTICS\"\nschema = \"PUBLIC\"\nobject = \"EVENTS\"\ndefault_limit = 1\n\n[[datasets]]\nid = \"analytics_public_events_b3_00\"\ndefault_limit = 2\n\n[[datasets]]\nid = \"other\"\ndefault_limit = 3\n",
        )
        .expect("valid overlay");
        let manifest = manifest();
        assert_eq!(
            overlay_for(&overlay, &manifest).and_then(|entry| entry.default_limit),
            Some(2)
        );
        let mut elsewhere = manifest;
        elsewhere.id = "elsewhere".to_owned();
        elsewhere.object = "OTHER".to_owned();
        assert!(overlay_for(&overlay, &elsewhere).is_none());
    }
}
