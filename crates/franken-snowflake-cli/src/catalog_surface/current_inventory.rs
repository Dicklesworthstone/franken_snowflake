//! Compose the currently known catalog across independently scanned scopes.
//! Historical scans remain immutable. This view is not a new Snowflake scan.

use std::collections::{BTreeMap, BTreeSet};

use franken_snowflake_cache::{ContentAddress, VerifiedPayload};
use franken_snowflake_catalog::model::{
    CatalogDiscoveryScope, DiscoveryGap, DiscoveryGapKind, FileFormatEntry, ForeignKey, PrimaryKey,
    ProvenanceSource, StageEntry, TagAssignment,
};

use super::{
    CachedCatalogSnapshot, CatalogRelation, CatalogSnapshot, CatalogSnapshotRecord,
    DatasetLookupError, DatasetManifest, ObjectRef, Store, current_authority_epoch_len,
};

#[derive(Clone, Copy)]
enum InventoryKind {
    Tables,
    Stages,
    FileFormats,
}

struct Coverage {
    scope: CatalogDiscoveryScope,
    source: usize,
}

#[derive(Default)]
struct CurrentObjects {
    datasets: BTreeMap<ObjectRef, (usize, DatasetManifest)>,
    stages: BTreeMap<ObjectRef, (usize, StageEntry)>,
    formats: BTreeMap<ObjectRef, (usize, FileFormatEntry)>,
    tables_coverage: Vec<Coverage>,
    stages_coverage: Vec<Coverage>,
    formats_coverage: Vec<Coverage>,
}

fn object_matches(object: &ObjectRef, database: Option<&str>, schema: Option<&str>) -> bool {
    database.is_none_or(|database| database == object.database)
        && schema.is_none_or(|schema| schema == object.schema)
}

fn scope_covers(scope: &CatalogDiscoveryScope, object: &ObjectRef) -> bool {
    // No database means the connection's session database, not every database.
    scope.database.as_deref() == Some(object.database.as_str())
        && scope
            .schema
            .as_deref()
            .is_none_or(|schema| schema == object.schema)
        && scope
            .object
            .as_deref()
            .is_none_or(|name| name == object.name)
}

fn scope_contains(outer: &CatalogDiscoveryScope, inner: &CatalogDiscoveryScope) -> bool {
    outer.database.is_some()
        && outer.database == inner.database
        && outer
            .schema
            .as_ref()
            .is_none_or(|schema| inner.schema.as_ref() == Some(schema))
        && outer
            .object
            .as_ref()
            .is_none_or(|object| inner.object.as_ref() == Some(object))
}

fn scope_overlaps(
    scope: &CatalogDiscoveryScope,
    database: Option<&str>,
    schema: Option<&str>,
) -> bool {
    database.is_none_or(|database| {
        scope
            .database
            .as_deref()
            .is_none_or(|name| name == database)
    }) && schema.is_none_or(|schema| scope.schema.as_deref().is_none_or(|name| name == schema))
}

fn covered(scopes: &[Coverage], object: &ObjectRef) -> bool {
    scopes
        .iter()
        .any(|coverage| scope_covers(&coverage.scope, object))
}

fn register_coverage(scopes: &mut Vec<Coverage>, scope: &CatalogDiscoveryScope, source: usize) {
    if scope.database.is_some()
        && !scopes
            .iter()
            .any(|newer| scope_contains(&newer.scope, scope))
    {
        scopes.push(Coverage {
            scope: scope.clone(),
            source,
        });
    }
}

fn source_complete(snapshot: &CatalogSnapshot, source: &str) -> bool {
    let proved = match source {
        "stages" => snapshot.stage_inventory_complete,
        "file_formats" => snapshot.file_format_inventory_complete,
        _ => false,
    };
    proved
        && snapshot.relations_discovered
        && !snapshot.gaps.iter().any(|gap| {
            gap.source.eq_ignore_ascii_case(source) || gap.source.eq_ignore_ascii_case("relations")
        })
}

fn record_is_disjoint(
    record: &CatalogSnapshotRecord,
    database: Option<&str>,
    schema: Option<&str>,
) -> bool {
    database.is_some_and(|wanted| {
        record
            .database_name
            .as_deref()
            .is_some_and(|actual| actual != wanted)
    }) || schema.is_some_and(|wanted| {
        record
            .schema_name
            .as_deref()
            .is_some_and(|actual| actual != wanted)
    })
}

fn source_applies(
    source: &CachedCatalogSnapshot,
    snapshot: &CatalogSnapshot,
    database: Option<&str>,
    schema: Option<&str>,
) -> bool {
    if record_is_disjoint(&source.record, database, schema) {
        return false;
    }
    // An unscoped session database proves only the objects actually observed.
    database.is_none()
        || source.record.database_name.as_deref() == database
        || snapshot.datasets.iter().any(|dataset| {
            object_matches(
                &ObjectRef::new(&dataset.database, &dataset.schema, &dataset.object),
                database,
                schema,
            )
        })
        || snapshot
            .stages
            .iter()
            .any(|stage| object_matches(&stage.stage, database, schema))
        || snapshot
            .file_formats
            .iter()
            .any(|format| object_matches(&format.file_format, database, schema))
}

fn validate_source(
    source: &CachedCatalogSnapshot,
    snapshot: &CatalogSnapshot,
    profile: &str,
) -> Result<(), DatasetLookupError> {
    if source.record.profile_id != profile
        || snapshot.provenance.snapshot_id != source.record.snapshot_id
        || snapshot.discovery_scope.as_ref().is_some_and(|scope| {
            scope.database != source.record.database_name
                || scope.schema != source.record.schema_name
        })
    {
        return Err(DatasetLookupError::Corrupt(format!(
            "snapshot `{}` has inconsistent profile or discovery scope; rescan the intended profile",
            source.record.snapshot_id
        )));
    }
    for dataset in &snapshot.datasets {
        if dataset.profile != profile
            || dataset.provenance.snapshot_id != source.record.snapshot_id
            || dataset.provenance.profile_fingerprint != snapshot.provenance.profile_fingerprint
        {
            return Err(DatasetLookupError::Corrupt(format!(
                "dataset `{}` does not match its catalog snapshot profile and provenance",
                dataset.id
            )));
        }
    }
    Ok(())
}

fn collect_objects(
    sources: &[CachedCatalogSnapshot],
    profile: &str,
) -> Result<CurrentObjects, DatasetLookupError> {
    let mut current = CurrentObjects::default();
    let mut identities = BTreeMap::<String, ObjectRef>::new();
    for (index, source) in sources.iter().enumerate() {
        let snapshot = source.snapshot()?;
        validate_source(source, snapshot, profile)?;
        for dataset in &snapshot.datasets {
            let object = ObjectRef::new(&dataset.database, &dataset.schema, &dataset.object);
            if identities
                .get(&dataset.id)
                .is_some_and(|prior| prior != &object)
            {
                return Err(DatasetLookupError::Corrupt(format!(
                    "dataset `{}` names different objects across catalog snapshots",
                    dataset.id
                )));
            }
            identities
                .entry(dataset.id.clone())
                .or_insert_with(|| object.clone());
            if current.datasets.contains_key(&object) || covered(&current.tables_coverage, &object)
            {
                continue;
            }
            // Old profile-independent ids cannot be queried safely. Do not
            // advertise them as available through discovery either.
            if franken_snowflake_catalog::discovery::is_legacy_dataset_id(
                &dataset.id,
                &dataset.database,
                &dataset.schema,
                &dataset.object,
            ) {
                continue;
            }
            current.datasets.insert(object, (index, dataset.clone()));
        }
        for stage in &snapshot.stages {
            if !current.stages.contains_key(&stage.stage)
                && !covered(&current.stages_coverage, &stage.stage)
            {
                current
                    .stages
                    .insert(stage.stage.clone(), (index, stage.clone()));
            }
        }
        for format in &snapshot.file_formats {
            if !current.formats.contains_key(&format.file_format)
                && !covered(&current.formats_coverage, &format.file_format)
            {
                current
                    .formats
                    .insert(format.file_format.clone(), (index, format.clone()));
            }
        }
        if let Some(scope) = &snapshot.discovery_scope {
            if scope.tables_complete {
                register_coverage(&mut current.tables_coverage, scope, index);
            }
            // Object-limited scans do not establish an inventory of all stages
            // or formats. Failed/skipped relation sources cannot erase them.
            if scope.object.is_none() && source_complete(snapshot, "stages") {
                register_coverage(&mut current.stages_coverage, scope, index);
            }
            if scope.object.is_none() && source_complete(snapshot, "file_formats") {
                register_coverage(&mut current.formats_coverage, scope, index);
            }
        }
    }
    Ok(current)
}

fn retired_reference(
    current: &CurrentObjects,
    object: &ObjectRef,
    kind: InventoryKind,
    owner_source: usize,
) -> Option<usize> {
    let (present, coverage) = match kind {
        InventoryKind::Tables => (
            current.datasets.contains_key(object),
            &current.tables_coverage,
        ),
        InventoryKind::Stages => (
            current.stages.contains_key(object),
            &current.stages_coverage,
        ),
        InventoryKind::FileFormats => (
            current.formats.contains_key(object),
            &current.formats_coverage,
        ),
    };
    if present {
        return None;
    }
    coverage
        .iter()
        .find(|entry| entry.source < owner_source && scope_covers(&entry.scope, object))
        .map(|entry| entry.source)
}

fn relation_owner(relation: &CatalogRelation) -> (&ObjectRef, bool) {
    match relation {
        CatalogRelation::ViewDependsOn { view, .. } => (view, false),
        CatalogRelation::ForeignKey { from, .. } => (from, false),
        CatalogRelation::UsesStage { object, .. }
        | CatalogRelation::UsesFileFormat { object, .. } => (object, false),
        CatalogRelation::StageUsesFileFormat { stage, .. } => (stage, true),
    }
}

fn relation_target(relation: &CatalogRelation) -> (&ObjectRef, InventoryKind) {
    match relation {
        CatalogRelation::ViewDependsOn { source, .. } => (source, InventoryKind::Tables),
        CatalogRelation::ForeignKey { to, .. } => (to, InventoryKind::Tables),
        CatalogRelation::UsesStage { stage, .. } => (stage, InventoryKind::Stages),
        CatalogRelation::UsesFileFormat { file_format, .. }
        | CatalogRelation::StageUsesFileFormat { file_format, .. } => {
            (file_format, InventoryKind::FileFormats)
        }
    }
}

/// Resolve the currently known catalog across independently scanned scopes.
///
/// The returned record is a deterministic, composed cache view, not a newly
/// executed scan and not a persisted historical snapshot. Each dataset retains
/// its original provenance; `source_snapshot_ids` identifies its source scans.
/// Only the latest consecutive scans with the same source authority participate.
/// A profile's account/user/role change starts a new inventory, even for an empty
/// or partial scan and even when a caller requests a different database/schema.
/// `None` means that no stored scan applies to the requested database/schema.
pub fn current_catalog_snapshot(
    store: &Store,
    profile: &str,
    database: Option<&str>,
    schema: Option<&str>,
) -> Result<Option<(CatalogSnapshot, CatalogSnapshotRecord)>, DatasetLookupError> {
    let mut records = store
        .cache
        .catalog_snapshots(profile, None, None)
        .map_err(DatasetLookupError::Cache)?;
    records.retain(|record| record.source_kind != "catalog_inventory");
    records.sort_by(|left, right| {
        right
            .captured_at_ms
            .cmp(&left.captured_at_ms)
            .then_with(|| right.snapshot_id.cmp(&left.snapshot_id))
    });
    let mut sources: Vec<_> = records
        .into_iter()
        .map(|record| CachedCatalogSnapshot {
            record,
            parsed: std::cell::OnceCell::new(),
            dataset_indices: std::cell::OnceCell::new(),
        })
        .collect();
    // Resolve authority before any scope filter. An unreadable disjoint scan
    // can conceal a source change; a later A -> B -> A change must not revive
    // the first A inventory. Dataset lookup uses this same boundary.
    let epoch_len = current_authority_epoch_len(&sources, profile)?;
    sources.truncate(epoch_len);
    if sources.is_empty() {
        return Ok(None);
    }
    let mut applicable = Vec::new();
    for (index, source) in sources.iter().enumerate() {
        if source_applies(source, source.snapshot()?, database, schema) {
            applicable.push(index);
        }
    }
    let Some(&newest_applicable) = applicable.first() else {
        return Ok(None);
    };
    let current = collect_objects(&sources, profile)?;
    let newest = sources[newest_applicable].snapshot()?;
    let mut view = CatalogSnapshot::empty(newest.provenance.clone());
    view.provenance.source = ProvenanceSource::OfflineCache;
    view.provenance.command_id = "catalog.current".to_owned();
    view.provenance.trace_id = "catalog.current".to_owned();
    let mut contributors = BTreeSet::from([newest_applicable]);
    let mut included_objects = BTreeSet::new();
    let mut selected_dataset_sources = BTreeMap::new();
    for (object, (source_index, dataset)) in &current.datasets {
        if !object_matches(object, database, schema) {
            continue;
        }
        contributors.insert(*source_index);
        included_objects.insert(object.clone());
        selected_dataset_sources.insert(dataset.id.as_str(), *source_index);
        view.datasets.push(dataset.clone());
    }
    // A database may have thousands of datasets and hundreds of thousands of
    // columns. Scan each contributing column catalog once, never once per table.
    let dataset_sources: BTreeSet<_> = selected_dataset_sources.values().copied().collect();
    for index in dataset_sources {
        view.columns.extend(
            sources[index]
                .snapshot()?
                .columns
                .iter()
                .filter(|column| {
                    selected_dataset_sources.get(column.dataset_id.as_str()) == Some(&index)
                })
                .cloned(),
        );
    }
    let mut selected_stages = BTreeSet::new();
    for (object, (source_index, stage)) in &current.stages {
        if object_matches(object, database, schema) {
            contributors.insert(*source_index);
            selected_stages.insert(object.clone());
            view.stages.push(stage.clone());
        }
    }
    let mut selected_formats = BTreeSet::new();
    for (object, (source_index, format)) in &current.formats {
        if object_matches(object, database, schema) {
            contributors.insert(*source_index);
            selected_formats.insert(object.clone());
            view.file_formats.push(format.clone());
        }
    }
    let mut relations = BTreeSet::new();
    let mut contradicted_stage_formats = BTreeSet::new();
    let mut contradicted_views = BTreeSet::new();
    let mut keys = BTreeSet::<PrimaryKey>::new();
    let mut foreign_keys = BTreeSet::<ForeignKey>::new();
    let mut foreign_keys_contradicted = false;
    let mut tags = BTreeSet::<TagAssignment>::new();
    for (source_index, source) in sources.iter().enumerate() {
        let snapshot = source.snapshot()?;
        for relation in &snapshot.relations {
            let (owner, stage_owned) = relation_owner(relation);
            let owned_here = if stage_owned {
                selected_stages.contains(owner)
                    && current
                        .stages
                        .get(owner)
                        .is_some_and(|(winner, _)| *winner == source_index)
            } else {
                included_objects.contains(owner)
                    && current
                        .datasets
                        .get(owner)
                        .is_some_and(|(winner, _)| *winner == source_index)
            };
            if !owned_here {
                continue;
            }
            let (target, kind) = relation_target(relation);
            if let Some(removal_source) = retired_reference(&current, target, kind, source_index) {
                if stage_owned {
                    // The old descriptor still names this format. Suppressing a
                    // contradicted edge does not prove the stage changed format.
                    contradicted_stage_formats.insert(owner.clone());
                } else if matches!(relation, CatalogRelation::ViewDependsOn { .. }) {
                    contradicted_views.insert(owner.clone());
                } else if matches!(relation, CatalogRelation::ForeignKey { .. }) {
                    foreign_keys_contradicted = true;
                }
                contributors.insert(removal_source);
                view.gaps.push(DiscoveryGap {
                    source: "catalog_inventory".to_owned(),
                    kind: DiscoveryGapKind::Unresolved,
                    detail: format!(
                        "omitted an older relation from {} to {} because a newer complete scan no longer contains the target",
                        owner.qualified(), target.qualified()
                    ),
                });
                continue;
            }
            contributors.insert(source_index);
            relations.insert(relation.clone());
        }
        for owner in &snapshot.view_references_checked {
            if included_objects.contains(owner)
                && !contradicted_views.contains(owner)
                && current
                    .datasets
                    .get(owner)
                    .is_some_and(|(winner, _)| *winner == source_index)
            {
                view.view_references_checked.insert(owner.clone());
            }
        }
        for stage in &snapshot.stage_formats_checked {
            if selected_stages.contains(stage)
                && !contradicted_stage_formats.contains(stage)
                && current
                    .stages
                    .get(stage)
                    .is_some_and(|(winner, _)| *winner == source_index)
            {
                view.stage_formats_checked.push(stage.clone());
            }
        }
        for key in &snapshot.primary_keys {
            if included_objects.contains(&key.object)
                && current
                    .datasets
                    .get(&key.object)
                    .is_some_and(|(winner, _)| *winner == source_index)
            {
                keys.insert(key.clone());
            }
        }
        // Column mappings belong to the scan of the declaring table. A newer
        // scan of that owner, including an incomplete one, must not inherit an
        // older mapping. Cross-database targets may be outside the local view.
        for key in &snapshot.foreign_keys {
            if included_objects.contains(&key.from)
                && current
                    .datasets
                    .get(&key.from)
                    .is_some_and(|(winner, _)| *winner == source_index)
            {
                if retired_reference(&current, &key.to, InventoryKind::Tables, source_index)
                    .is_some()
                {
                    foreign_keys_contradicted = true;
                    continue;
                }
                foreign_keys.insert(key.clone());
            }
        }
        for tag in &snapshot.tags {
            let dataset_owner = included_objects.contains(&tag.object)
                && current
                    .datasets
                    .get(&tag.object)
                    .is_some_and(|(winner, _)| *winner == source_index);
            let stage_owner = selected_stages.contains(&tag.object)
                && current
                    .stages
                    .get(&tag.object)
                    .is_some_and(|(winner, _)| *winner == source_index);
            let format_owner = selected_formats.contains(&tag.object)
                && current
                    .formats
                    .get(&tag.object)
                    .is_some_and(|(winner, _)| *winner == source_index);
            if dataset_owner || stage_owner || format_owner {
                tags.insert(tag.clone());
            }
        }
    }
    // Retained complete coverage contributes negative knowledge too: otherwise
    // an empty scan retiring a dataset could disappear from the view identity.
    for coverage in current
        .tables_coverage
        .iter()
        .chain(&current.stages_coverage)
        .chain(&current.formats_coverage)
    {
        if scope_overlaps(&coverage.scope, database, schema) {
            contributors.insert(coverage.source);
        }
    }
    view.relations = relations.into_iter().collect();
    view.stage_formats_checked.sort();
    view.stage_formats_checked.dedup();
    view.primary_keys = keys.into_iter().collect();
    view.foreign_keys = foreign_keys.into_iter().collect();
    view.tags = tags.into_iter().collect();
    view.datasets.sort_by(|left, right| left.id.cmp(&right.id));
    view.columns.sort_by(|left, right| {
        left.dataset_id
            .cmp(&right.dataset_id)
            .then_with(|| left.ordinal.cmp(&right.ordinal))
            .then_with(|| left.column.cmp(&right.column))
    });
    let mut operators = BTreeMap::new();
    let mut redactions = BTreeSet::new();
    let mut all_relations_discovered = true;
    let mut all_foreign_keys_complete = true;
    for &index in &contributors {
        let source = &sources[index];
        let snapshot = source.snapshot()?;
        all_relations_discovered &= snapshot.relations_discovered;
        all_foreign_keys_complete &= snapshot.foreign_key_inventory_complete;
        for operator in &snapshot.operators {
            operators
                .entry(operator.id.clone())
                .or_insert_with(|| operator.clone());
        }
        view.gaps.extend(snapshot.gaps.iter().cloned());
        if snapshot
            .discovery_scope
            .as_ref()
            .is_some_and(|scope| !scope.tables_complete)
        {
            view.gaps.push(DiscoveryGap {
                source: "tables".to_owned(),
                kind: DiscoveryGapKind::Unresolved,
                detail: format!(
                    "snapshot {} has an incomplete table inventory; older uncontradicted datasets retain their original provenance",
                    source.record.snapshot_id
                ),
            });
        }
        if snapshot
            .discovery_scope
            .as_ref()
            .is_some_and(|scope| scope.columns_complete == Some(false))
        {
            view.gaps.push(DiscoveryGap {
                source: "columns".to_owned(),
                kind: DiscoveryGapKind::Unresolved,
                detail: format!(
                    "snapshot {} has an incomplete column listing; its datasets remain visible but cannot authorize planning or execution until rescanned",
                    source.record.snapshot_id
                ),
            });
        }
        redactions.extend(snapshot.provenance.redactions_applied.iter().cloned());
        view.source_snapshot_ids
            .push(source.record.snapshot_id.clone());
    }
    view.relations_discovered = all_relations_discovered;
    view.foreign_key_inventory_complete =
        all_relations_discovered && all_foreign_keys_complete && !foreign_keys_contradicted;
    view.operators = operators.into_values().collect();
    view.provenance.redactions_applied = redactions.into_iter().collect();
    view.gaps.sort_by(|left, right| {
        left.source
            .cmp(&right.source)
            .then_with(|| left.detail.cmp(&right.detail))
    });
    view.gaps.dedup();
    let fingerprint_parts: Vec<_> = contributors
        .iter()
        .map(|&index| {
            (
                &sources[index].record.snapshot_id,
                &sources[index].record.payload.address,
            )
        })
        .collect();
    let identity = serde_json::to_string(&(profile, database, schema, &fingerprint_parts))
        .map_err(|error| {
            DatasetLookupError::Corrupt(format!("catalog inventory identity: {error}"))
        })?;
    let snapshot_id = format!(
        "inventory-{}",
        ContentAddress::blake3(identity.as_bytes()).digest_hex
    );
    view.provenance.snapshot_id = snapshot_id.clone();
    view.provenance.object_fingerprint = format!("catalog-inventory:{snapshot_id}");
    let canonical = serde_json::to_string(&view).map_err(|error| {
        DatasetLookupError::Corrupt(format!("catalog inventory payload: {error}"))
    })?;
    let record = CatalogSnapshotRecord {
        snapshot_id,
        profile_id: profile.to_owned(),
        source_kind: "catalog_inventory".to_owned(),
        database_name: database.map(str::to_owned),
        schema_name: schema.map(str::to_owned),
        captured_at_ms: contributors
            .iter()
            .map(|&index| sources[index].record.captured_at_ms)
            .max()
            .unwrap_or(0),
        payload: VerifiedPayload {
            address: ContentAddress::blake3(canonical.as_bytes()),
            canonical,
        },
    };
    Ok(Some((view, record)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::local_store::{self, StoreBackend};
    use franken_snowflake_cache::InMemoryCache;
    use franken_snowflake_catalog::discovery::{CatalogDiscoveryInput, persist_snapshot};
    use franken_snowflake_catalog::model::{
        ColumnCatalogEntry, DataSourceClass, DatasetField, DatasetKind, DtypeClass, FieldRole,
        ForeignKeyColumnPair, RightsClass, RoleConfidence,
    };
    use franken_snowflake_catalog::operator::built_in_operator_catalog;
    use franken_snowflake_catalog::search::search_snapshot;
    use franken_snowflake_core::adapter::SnowflakeDataLakeAdapter;
    use franken_snowflake_core::ids::ProfileName;
    use franken_snowflake_graph::{graph_from_snapshot, object_key};

    fn memory_store() -> Store {
        Store {
            cache: Box::new(InMemoryCache::new()),
            backend: StoreBackend::File,
            skipped_lines: 0,
            dir: std::path::PathBuf::new(),
        }
    }

    fn scan(
        profile: &str,
        id: &str,
        database: &str,
        schema: Option<&str>,
        objects: &[(&str, &str)],
    ) -> (CatalogDiscoveryInput, CatalogSnapshot) {
        let input = CatalogDiscoveryInput {
            profile_id: profile.to_owned(),
            profile_fingerprint: format!("profile:{profile}"),
            database: Some(database.to_owned()),
            schema: schema.map(str::to_owned),
            object: None,
            snapshot_id: id.to_owned(),
            discovered_at: "2026-11-30T00:00:00Z".to_owned(),
            data_source: DataSourceClass::Fixture,
            command_id: "catalog.scan".to_owned(),
            trace_id: id.to_owned(),
            redactions_applied: Vec::new(),
        };
        let mut snapshot = CatalogSnapshot::empty(input.provenance());
        snapshot.discovery_scope = Some(CatalogDiscoveryScope {
            database: input.database.clone(),
            schema: input.schema.clone(),
            object: None,
            tables_complete: true,
            columns_complete: Some(true),
        });
        snapshot.relations_discovered = true;
        snapshot.stage_inventory_complete = true;
        snapshot.file_format_inventory_complete = true;
        snapshot.operators = built_in_operator_catalog();
        for &(schema, object) in objects {
            let id = format!("{profile}:{database}:{schema}:{object}");
            snapshot.datasets.push(DatasetManifest {
                id: id.clone(),
                profile: profile.to_owned(),
                database: database.to_owned(),
                schema: schema.to_owned(),
                object: object.to_owned(),
                kind: DatasetKind::Table,
                rights_class: RightsClass::Restricted,
                default_limit: 100,
                max_rows_without_export: 1_000,
                approx_row_count: None,
                bytes: None,
                description: Some(format!("{object} records")),
                provenance: input.provenance(),
                fields: vec![DatasetField {
                    column: "ID".to_owned(),
                    role: FieldRole::Feature,
                    dtype: DtypeClass::String,
                    required: false,
                    role_confidence: RoleConfidence::Confirmed,
                }],
            });
            snapshot.columns.push(ColumnCatalogEntry {
                dataset_id: id,
                database: database.to_owned(),
                schema: schema.to_owned(),
                object: object.to_owned(),
                column: "ID".to_owned(),
                ordinal: 1,
                snowflake_type: "TEXT".to_owned(),
                dtype_class: DtypeClass::String,
                nullable: true,
                precision: None,
                scale: None,
                length: None,
                aliases: Vec::new(),
                comment: None,
                tags: Vec::new(),
                provenance: Some(input.provenance()),
            });
        }
        (input, snapshot)
    }

    fn persist(
        store: &Store,
        scan: &(CatalogDiscoveryInput, CatalogSnapshot),
        time: u64,
    ) -> Result<(), String> {
        persist_snapshot(&*store.cache, &scan.0, &scan.1, time).map_err(|error| error.to_string())
    }

    fn with_authority(
        mut scan: (CatalogDiscoveryInput, CatalogSnapshot),
        fingerprint: &str,
    ) -> (CatalogDiscoveryInput, CatalogSnapshot) {
        scan.0.profile_fingerprint = fingerprint.to_owned();
        scan.1.provenance.profile_fingerprint = fingerprint.to_owned();
        for dataset in &mut scan.1.datasets {
            dataset.provenance.profile_fingerprint = fingerprint.to_owned();
        }
        for column in &mut scan.1.columns {
            if let Some(provenance) = &mut column.provenance {
                provenance.profile_fingerprint = fingerprint.to_owned();
            }
        }
        scan
    }

    fn view(
        store: &Store,
        profile: &str,
        database: Option<&str>,
        schema: Option<&str>,
    ) -> Result<(CatalogSnapshot, CatalogSnapshotRecord), String> {
        current_catalog_snapshot(store, profile, database, schema)
            .map_err(|error| match error {
                DatasetLookupError::Corrupt(detail) => detail,
                DatasetLookupError::Cache(error) => error.to_string(),
                _ => "unexpected current catalog error".to_owned(),
            })?
            .ok_or_else(|| "expected a current catalog".to_owned())
    }

    fn objects(snapshot: &CatalogSnapshot) -> BTreeSet<String> {
        snapshot
            .datasets
            .iter()
            .map(|dataset| format!("{}.{}.{}", dataset.database, dataset.schema, dataset.object))
            .collect()
    }

    fn foreign_key_scan(id: &str) -> (CatalogDiscoveryInput, CatalogSnapshot) {
        let mut scanned = scan("demo", id, "DB", Some("PUBLIC"), &[("PUBLIC", "EVENTS")]);
        let from = ObjectRef::new("DB", "PUBLIC", "EVENTS");
        let to = ObjectRef::new("REFERENCE_DB", "PUBLIC", "ENTITIES");
        scanned.1.foreign_key_inventory_complete = true;
        scanned.1.foreign_keys.push(ForeignKey {
            from: from.clone(),
            to: to.clone(),
            constraint: "FK_EVENTS_ENTITY".to_owned(),
            columns: vec![ForeignKeyColumnPair {
                from_column: "ID".to_owned(),
                to_column: "ENTITY_ID".to_owned(),
            }],
            referenced_constraint: Some("PK_ENTITIES".to_owned()),
        });
        scanned.1.relations.push(CatalogRelation::ForeignKey {
            from,
            to,
            constraint: "FK_EVENTS_ENTITY".to_owned(),
        });
        scanned
    }

    #[test]
    fn current_foreign_keys_keep_exact_cross_database_mappings_until_owner_rescan()
    -> Result<(), String> {
        let store = memory_store();
        let old = foreign_key_scan("old-keys");
        persist(&store, &old, 1)?;
        let (current, _) = view(&store, "demo", Some("DB"), Some("PUBLIC"))?;
        assert_eq!(current.foreign_keys, old.1.foreign_keys);
        assert!(current.foreign_key_inventory_complete);

        // The latest owner scan has no verified imported-key evidence. The
        // prior mapping cannot survive merely because it was more complete.
        let incomplete = scan(
            "demo",
            "unverified-keys",
            "DB",
            Some("PUBLIC"),
            &[("PUBLIC", "EVENTS")],
        );
        persist(&store, &incomplete, 2)?;
        let (current, _) = view(&store, "demo", None, None)?;
        assert!(current.foreign_keys.is_empty());
        assert!(!current.foreign_key_inventory_complete);

        let mut replacement = foreign_key_scan("new-keys");
        replacement.1.foreign_keys[0].columns[0].to_column = "NEW_ENTITY_ID".to_owned();
        persist(&store, &replacement, 3)?;
        let (current, _) = view(&store, "demo", None, None)?;
        assert_eq!(current.foreign_keys, replacement.1.foreign_keys);
        assert!(current.foreign_key_inventory_complete);
        Ok(())
    }

    #[test]
    fn a_retired_foreign_key_target_removes_mapping_and_completeness() -> Result<(), String> {
        let store = memory_store();
        persist(&store, &foreign_key_scan("old-keys"), 1)?;
        let mut removal = scan(
            "demo",
            "target-removed",
            "REFERENCE_DB",
            Some("PUBLIC"),
            &[],
        );
        removal.1.foreign_key_inventory_complete = true;
        persist(&store, &removal, 2)?;
        let (current, _) = view(&store, "demo", None, None)?;
        assert!(current.foreign_keys.is_empty());
        assert!(!current.foreign_key_inventory_complete);
        assert!(
            !current
                .relations
                .iter()
                .any(|relation| matches!(relation, CatalogRelation::ForeignKey { .. }))
        );
        assert!(
            current
                .gaps
                .iter()
                .any(|gap| gap.source == "catalog_inventory")
        );
        assert!(
            current
                .source_snapshot_ids
                .iter()
                .any(|id| id == "target-removed")
        );
        Ok(())
    }

    #[test]
    fn separate_schema_and_database_scans_form_one_current_inventory() -> Result<(), String> {
        let store = memory_store();
        persist(
            &store,
            &scan("demo", "a", "DB", Some("PUBLIC"), &[("PUBLIC", "EVENTS")]),
            1,
        )?;
        persist(
            &store,
            &scan("demo", "b", "DB", Some("OTHER"), &[("OTHER", "SALES")]),
            2,
        )?;
        persist(
            &store,
            &scan("demo", "c", "WAREHOUSE", Some("RAW"), &[("RAW", "DEVICES")]),
            3,
        )?;
        let (current, record) = view(&store, "demo", None, None)?;
        assert_eq!(
            objects(&current),
            BTreeSet::from([
                "DB.PUBLIC.EVENTS".to_owned(),
                "DB.OTHER.SALES".to_owned(),
                "WAREHOUSE.RAW.DEVICES".to_owned(),
            ])
        );
        assert_eq!(current.columns.len(), 3);
        assert_eq!(current.source_snapshot_ids, vec!["c", "b", "a"]);
        assert_eq!(current.provenance.source, ProvenanceSource::OfflineCache);
        assert_eq!(record.source_kind, "catalog_inventory");
        assert!(record.snapshot_id.starts_with("inventory-"));
        assert!(record.payload.verify("catalog_inventory").is_ok());
        let hits = search_snapshot(&current, "events", 10);
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].qualified_name, "DB.PUBLIC.EVENTS");
        assert_eq!(
            current
                .dataset(&hits[0].dataset_id)
                .map(|dataset| dataset.provenance.snapshot_id.as_str()),
            Some("a")
        );
        Ok(())
    }

    #[test]
    fn an_authority_change_excludes_old_objects_and_relation_evidence() -> Result<(), String> {
        let store = memory_store();
        let mut old = with_authority(
            scan(
                "demo",
                "old-source",
                "OLD_DB",
                Some("PUBLIC"),
                &[("PUBLIC", "EVENTS")],
            ),
            "catalog-target-v1:old",
        );
        let object = ObjectRef::new("OLD_DB", "PUBLIC", "EVENTS");
        let stage = ObjectRef::new("OLD_DB", "PUBLIC", "RAW");
        let file_format = ObjectRef::new("OLD_DB", "PUBLIC", "CSV");
        old.1.stages.push(StageEntry {
            stage: stage.clone(),
            stage_type: Some("External Named".to_owned()),
            url: Some("s3://old-source/".to_owned()),
            region: None,
            comment: None,
        });
        old.1.file_formats.push(FileFormatEntry {
            file_format: file_format.clone(),
            format_type: Some("CSV".to_owned()),
            comment: None,
        });
        old.1.stage_formats_checked.push(stage.clone());
        old.1
            .relations
            .push(CatalogRelation::StageUsesFileFormat { stage, file_format });
        old.1.primary_keys.push(PrimaryKey {
            object: object.clone(),
            columns: vec!["ID".to_owned()],
            constraint: None,
        });
        old.1.tags.push(TagAssignment {
            tag: ObjectRef::new("OLD_DB", "PUBLIC", "CLASSIFICATION"),
            value: Some("old-source".to_owned()),
            object,
            column: None,
        });
        persist(&store, &old, 1)?;
        persist(
            &store,
            &with_authority(
                scan(
                    "demo",
                    "new-source",
                    "NEW_DB",
                    Some("PUBLIC"),
                    &[("PUBLIC", "SALES")],
                ),
                "catalog-target-v1:new",
            ),
            2,
        )?;

        let (current, _) = view(&store, "demo", None, None)?;
        assert_eq!(
            objects(&current),
            BTreeSet::from(["NEW_DB.PUBLIC.SALES".to_owned()])
        );
        assert_eq!(current.source_snapshot_ids, vec!["new-source"]);
        assert_eq!(
            current.provenance.profile_fingerprint,
            "catalog-target-v1:new"
        );
        assert_eq!(current.columns.len(), 1);
        assert_eq!(current.columns[0].database, "NEW_DB");
        assert!(current.stages.is_empty());
        assert!(current.file_formats.is_empty());
        assert!(current.stage_formats_checked.is_empty());
        assert!(current.relations.is_empty());
        assert!(current.primary_keys.is_empty());
        assert!(current.tags.is_empty());
        assert!(search_snapshot(&current, "events", 10).is_empty());
        assert!(
            !graph_from_snapshot(&current)
                .nodes
                .contains_key(&object_key("demo", "OLD_DB", "PUBLIC", "EVENTS"))
        );
        assert!(
            matches!(
                current_catalog_snapshot(&store, "demo", Some("OLD_DB"), Some("PUBLIC")),
                Ok(None)
            ),
            "scoping to an old database must not select an earlier authority"
        );
        let historical = store
            .cache
            .catalog_snapshots("demo", Some("OLD_DB"), None)
            .map_err(|error| error.to_string())?;
        assert!(
            historical
                .iter()
                .any(|record| record.snapshot_id == "old-source")
        );
        Ok(())
    }

    #[test]
    fn empty_and_partial_scans_still_start_a_new_authority_epoch() -> Result<(), String> {
        for complete in [true, false] {
            let store = memory_store();
            persist(
                &store,
                &with_authority(
                    scan(
                        "demo",
                        "old-source",
                        "DB",
                        Some("PUBLIC"),
                        &[("PUBLIC", "EVENTS")],
                    ),
                    "catalog-target-v1:old",
                ),
                1,
            )?;
            let mut new = with_authority(
                scan("demo", "new-source", "DB", Some("PUBLIC"), &[]),
                "catalog-target-v1:new",
            );
            if let Some(scope) = &mut new.1.discovery_scope {
                scope.tables_complete = complete;
                scope.columns_complete = Some(complete);
            }
            persist(&store, &new, 2)?;
            let (current, _) = view(&store, "demo", Some("DB"), Some("PUBLIC"))?;
            assert!(current.datasets.is_empty());
            assert!(current.columns.is_empty());
            assert_eq!(current.source_snapshot_ids, vec!["new-source"]);
            assert_eq!(
                current.provenance.profile_fingerprint,
                "catalog-target-v1:new"
            );
            assert_eq!(current.gaps.is_empty(), complete);
        }
        Ok(())
    }

    #[test]
    fn returning_to_an_authority_does_not_revive_its_previous_inventory() -> Result<(), String> {
        let store = memory_store();
        for (time, id, authority, schema, object) in [
            (1, "first-a", "catalog-target-v1:a", "ORIGINAL", "EVENTS"),
            (2, "middle-b", "catalog-target-v1:b", "OTHER", "SALES"),
            (3, "return-a", "catalog-target-v1:a", "CURRENT", "DEVICES"),
            (4, "latest-a", "catalog-target-v1:a", "ADDITIONAL", "USERS"),
        ] {
            persist(
                &store,
                &with_authority(
                    scan("demo", id, "DB", Some(schema), &[(schema, object)]),
                    authority,
                ),
                time,
            )?;
        }
        let (current, _) = view(&store, "demo", None, None)?;
        assert_eq!(
            objects(&current),
            BTreeSet::from([
                "DB.CURRENT.DEVICES".to_owned(),
                "DB.ADDITIONAL.USERS".to_owned(),
            ])
        );
        assert_eq!(current.source_snapshot_ids, vec!["latest-a", "return-a"]);
        for retired_schema in ["ORIGINAL", "OTHER"] {
            assert!(matches!(
                current_catalog_snapshot(&store, "demo", Some("DB"), Some(retired_schema)),
                Ok(None)
            ));
        }
        let (current_schema, _) = view(&store, "demo", Some("DB"), Some("CURRENT"))?;
        assert_eq!(
            current_schema.datasets[0].provenance.snapshot_id,
            "return-a"
        );
        Ok(())
    }

    #[test]
    fn broad_rescan_retires_old_schema_results_and_answers_narrow_reads() -> Result<(), String> {
        let store = memory_store();
        let old = scan(
            "demo",
            "old-public",
            "DB",
            Some("PUBLIC"),
            &[("PUBLIC", "EVENTS")],
        );
        let retired_id = old.1.datasets[0].id.clone();
        persist(&store, &old, 1)?;
        persist(
            &store,
            &scan(
                "demo",
                "old-other",
                "DB",
                Some("OTHER"),
                &[("OTHER", "SALES")],
            ),
            2,
        )?;
        persist(
            &store,
            &scan("demo", "new-broad", "DB", None, &[("OTHER", "SALES")]),
            3,
        )?;
        let (current, _) = view(&store, "demo", None, None)?;
        assert_eq!(
            objects(&current),
            BTreeSet::from(["DB.OTHER.SALES".to_owned()])
        );
        assert_eq!(current.source_snapshot_ids, vec!["new-broad"]);
        let (public, _) = view(&store, "demo", Some("DB"), Some("PUBLIC"))?;
        assert!(public.datasets.is_empty());
        assert!(search_snapshot(&public, "events", 10).is_empty());
        assert!(matches!(
            super::super::load_dataset(&store, &retired_id),
            Err(DatasetLookupError::NotFound { .. })
        ));
        let (other, _) = view(&store, "demo", Some("DB"), Some("OTHER"))?;
        assert_eq!(other.datasets[0].provenance.snapshot_id, "new-broad");
        assert!(matches!(
            current_catalog_snapshot(&store, "demo", Some("UNSCANNED"), None),
            Ok(None)
        ));
        Ok(())
    }

    #[test]
    fn a_schema_rescan_keeps_other_parts_of_an_older_database_inventory() -> Result<(), String> {
        let store = memory_store();
        persist(
            &store,
            &scan(
                "demo",
                "broad",
                "DB",
                None,
                &[("PUBLIC", "EVENTS"), ("OTHER", "SALES")],
            ),
            1,
        )?;
        persist(
            &store,
            &scan("demo", "public-empty", "DB", Some("PUBLIC"), &[]),
            2,
        )?;
        let (current, _) = view(&store, "demo", None, None)?;
        assert_eq!(
            objects(&current),
            BTreeSet::from(["DB.OTHER.SALES".to_owned()])
        );
        assert_eq!(current.datasets[0].provenance.snapshot_id, "broad");
        assert_eq!(current.source_snapshot_ids, vec!["public-empty", "broad"]);
        Ok(())
    }

    #[test]
    fn partial_and_legacy_scans_preserve_uncontradicted_older_objects() -> Result<(), String> {
        let store = memory_store();
        persist(
            &store,
            &scan(
                "demo",
                "complete",
                "DB",
                Some("PUBLIC"),
                &[("PUBLIC", "EVENTS"), ("PUBLIC", "SALES")],
            ),
            1,
        )?;
        let mut partial = scan(
            "demo",
            "partial",
            "DB",
            Some("PUBLIC"),
            &[("PUBLIC", "EVENTS")],
        );
        if let Some(scope) = &mut partial.1.discovery_scope {
            scope.tables_complete = false;
        }
        partial.1.datasets[0].description = Some("updated event description".to_owned());
        persist(&store, &partial, 2)?;
        let mut legacy = scan("demo", "legacy", "DB", Some("PUBLIC"), &[]);
        legacy.1.discovery_scope = None;
        persist(&store, &legacy, 3)?;
        let (current, _) = view(&store, "demo", None, None)?;
        assert_eq!(current.datasets.len(), 2);
        assert!(current.datasets.iter().any(
            |dataset| dataset.object == "SALES" && dataset.provenance.snapshot_id == "complete"
        ));
        assert!(
            current
                .datasets
                .iter()
                .any(|dataset| dataset.description.as_deref() == Some("updated event description"))
        );
        assert!(current.gaps.iter().any(|gap| gap.source == "tables"));
        Ok(())
    }

    #[test]
    fn inventory_identity_depends_on_current_sources_and_requested_scope() -> Result<(), String> {
        let store = memory_store();
        let current = scan(
            "demo",
            "current",
            "DB",
            Some("PUBLIC"),
            &[("PUBLIC", "EVENTS")],
        );
        persist(&store, &current, 30)?;
        let (_, before) = view(&store, "demo", None, None)?;
        // A late persistence of an older scan changes the manifest upsert index,
        // but cannot change the current view or its content identity.
        persist(
            &store,
            &scan(
                "demo",
                "superseded",
                "DB",
                Some("PUBLIC"),
                &[("PUBLIC", "OLD")],
            ),
            10,
        )?;
        let (snapshot, after) = view(&store, "demo", None, None)?;
        assert_eq!(before, after);
        assert_eq!(
            objects(&snapshot),
            BTreeSet::from(["DB.PUBLIC.EVENTS".to_owned()])
        );
        let (_, scoped) = view(&store, "demo", Some("DB"), Some("PUBLIC"))?;
        assert_ne!(after.snapshot_id, scoped.snapshot_id);
        let (_, repeated) = view(&store, "demo", Some("DB"), Some("PUBLIC"))?;
        assert_eq!(scoped, repeated);
        Ok(())
    }

    #[test]
    fn exact_profile_schema_case_and_literal_star_scopes_stay_distinct() -> Result<(), String> {
        let store = memory_store();
        persist(
            &store,
            &scan(
                "demo",
                "upper",
                "DB",
                Some("PUBLIC"),
                &[("PUBLIC", "EVENTS")],
            ),
            1,
        )?;
        persist(
            &store,
            &scan(
                "demo",
                "lower",
                "DB",
                Some("public"),
                &[("public", "LOWER")],
            ),
            2,
        )?;
        persist(
            &store,
            &scan("demo", "star", "DB", Some("*"), &[("*", "LITERAL")]),
            3,
        )?;
        persist(
            &store,
            &scan("other-profile", "other-profile", "DB", None, &[]),
            4,
        )?;
        let (upper, _) = view(&store, "demo", Some("DB"), Some("PUBLIC"))?;
        assert_eq!(
            objects(&upper),
            BTreeSet::from(["DB.PUBLIC.EVENTS".to_owned()])
        );
        let (literal, _) = view(&store, "demo", Some("DB"), Some("*"))?;
        assert_eq!(
            objects(&literal),
            BTreeSet::from(["DB.*.LITERAL".to_owned()])
        );
        assert!(matches!(
            current_catalog_snapshot(&store, "demo", Some("DB"), Some("MISSING")),
            Ok(None)
        ));
        Ok(())
    }

    #[test]
    fn cross_scope_lineage_uses_each_current_owners_relations() -> Result<(), String> {
        let store = memory_store();
        let first = ObjectRef::new("DB", "PUBLIC", "VIEW_ONE");
        let second = ObjectRef::new("DB", "OTHER", "VIEW_TWO");
        let table = ObjectRef::new("WAREHOUSE", "RAW", "EVENTS");
        let mut a = scan(
            "demo",
            "view-one",
            "DB",
            Some("PUBLIC"),
            &[("PUBLIC", "VIEW_ONE")],
        );
        a.1.view_references_checked.insert(first.clone());
        a.1.relations.push(CatalogRelation::ViewDependsOn {
            view: first.clone(),
            source: table.clone(),
            source_type: Some("TABLE".to_owned()),
        });
        persist(&store, &a, 1)?;
        let mut b = scan(
            "demo",
            "view-two",
            "DB",
            Some("OTHER"),
            &[("OTHER", "VIEW_TWO")],
        );
        b.1.view_references_checked.insert(second.clone());
        b.1.relations.push(CatalogRelation::ViewDependsOn {
            view: second.clone(),
            source: first.clone(),
            source_type: Some("VIEW".to_owned()),
        });
        persist(&store, &b, 2)?;
        let mut c = scan(
            "demo",
            "events",
            "WAREHOUSE",
            Some("RAW"),
            &[("RAW", "EVENTS")],
        );
        c.1.primary_keys.push(PrimaryKey {
            object: table.clone(),
            columns: vec!["ID".to_owned()],
            constraint: Some("EVENTS_PK".to_owned()),
        });
        persist(&store, &c, 3)?;
        let (current, _) = view(&store, "demo", None, None)?;
        assert_eq!(
            current.view_references_checked,
            BTreeSet::from([first, second.clone()])
        );
        assert_eq!(current.relations.len(), 2);
        assert_eq!(current.primary_keys.len(), 1);
        let graph = graph_from_snapshot(&current);
        assert!(graph.reachable(
            &object_key("demo", "DB", "OTHER", "VIEW_TWO"),
            &object_key("demo", "WAREHOUSE", "RAW", "EVENTS"),
        ));
        let replacement = scan(
            "demo",
            "view-one-replaced",
            "DB",
            Some("PUBLIC"),
            &[("PUBLIC", "VIEW_ONE")],
        );
        persist(&store, &replacement, 4)?;
        let (current, _) = view(&store, "demo", None, None)?;
        assert_eq!(current.view_references_checked, BTreeSet::from([second]));
        assert_eq!(
            current.relations.len(),
            1,
            "a fresh owner without the old dependency replaces it"
        );
        Ok(())
    }

    #[test]
    fn a_newer_complete_target_removal_does_not_resurrect_an_old_graph_node() -> Result<(), String>
    {
        let store = memory_store();
        let mut owner = scan(
            "demo",
            "owner",
            "DB",
            Some("PUBLIC"),
            &[("PUBLIC", "VIEW_ONE")],
        );
        owner
            .1
            .view_references_checked
            .insert(ObjectRef::new("DB", "PUBLIC", "VIEW_ONE"));
        owner.1.relations.push(CatalogRelation::ViewDependsOn {
            view: ObjectRef::new("DB", "PUBLIC", "VIEW_ONE"),
            source: ObjectRef::new("DB", "OTHER", "EVENTS"),
            source_type: Some("TABLE".to_owned()),
        });
        persist(&store, &owner, 1)?;
        persist(
            &store,
            &scan("demo", "target-removed", "DB", Some("OTHER"), &[]),
            2,
        )?;
        let (current, _) = view(&store, "demo", None, None)?;
        assert_eq!(current.datasets.len(), 1);
        assert!(current.relations.is_empty());
        assert!(current.view_references_checked.is_empty());
        assert!(
            current
                .gaps
                .iter()
                .any(|gap| gap.source == "catalog_inventory")
        );
        assert!(
            !graph_from_snapshot(&current)
                .nodes
                .contains_key(&object_key("demo", "DB", "OTHER", "EVENTS"))
        );
        Ok(())
    }

    #[test]
    fn failed_relation_inventories_preserve_stages_until_a_successful_rescan() -> Result<(), String>
    {
        let store = memory_store();
        let mut first = scan("demo", "first", "DB", Some("PUBLIC"), &[]);
        let stage = ObjectRef::new("DB", "PUBLIC", "RAW_STAGE");
        let format = ObjectRef::new("DB", "PUBLIC", "CSV_FORMAT");
        first.1.stages.push(StageEntry {
            stage: stage.clone(),
            stage_type: None,
            url: None,
            region: None,
            comment: None,
        });
        first.1.file_formats.push(FileFormatEntry {
            file_format: format.clone(),
            format_type: Some("CSV".to_owned()),
            comment: None,
        });
        first
            .1
            .relations
            .push(CatalogRelation::StageUsesFileFormat {
                stage,
                file_format: format,
            });
        persist(&store, &first, 1)?;
        let mut failed = scan("demo", "failed", "DB", Some("PUBLIC"), &[]);
        for source in ["stages", "file_formats"] {
            failed.1.gaps.push(DiscoveryGap {
                source: source.to_owned(),
                kind: DiscoveryGapKind::Failed,
                detail: "insufficient privilege".to_owned(),
            });
        }
        persist(&store, &failed, 2)?;
        let (current, _) = view(&store, "demo", None, None)?;
        assert_eq!(current.stages.len(), 1);
        assert_eq!(current.file_formats.len(), 1);
        assert_eq!(current.relations.len(), 1);
        assert!(current.gaps.iter().any(|gap| gap.source == "stages"));
        persist(
            &store,
            &scan("demo", "succeeded", "DB", Some("PUBLIC"), &[]),
            3,
        )?;
        let (current, _) = view(&store, "demo", None, None)?;
        assert!(current.stages.is_empty());
        assert!(current.file_formats.is_empty());
        assert!(current.relations.is_empty());
        assert!(
            current.gaps.is_empty(),
            "repaired older gaps must not survive a superseding scan"
        );
        Ok(())
    }

    #[test]
    fn a_retired_format_target_does_not_turn_an_old_stage_description_into_absence_proof()
    -> Result<(), String> {
        let store = memory_store();
        let stage = ObjectRef::new("DB", "STAGING", "RAW");
        let file_format = ObjectRef::new("DB", "FORMATS", "CSV_FORMAT");
        let edge = CatalogRelation::StageUsesFileFormat {
            stage: stage.clone(),
            file_format: file_format.clone(),
        };
        let mut formats = scan("demo", "formats-initial", "DB", Some("FORMATS"), &[]);
        formats.1.file_formats.push(FileFormatEntry {
            file_format,
            format_type: Some("CSV".into()),
            comment: None,
        });
        persist(&store, &formats, 1)?;
        let mut stages = scan("demo", "stage-described", "DB", Some("STAGING"), &[]);
        stages.1.stages.push(StageEntry {
            stage: stage.clone(),
            stage_type: None,
            url: None,
            region: None,
            comment: None,
        });
        stages.1.stage_formats_checked.push(stage.clone());
        stages.1.relations.push(edge.clone());
        persist(&store, &stages, 2)?;
        let (before, _) = view(&store, "demo", None, None)?;
        assert_eq!(before.relations, vec![edge.clone()]);
        assert_eq!(before.stage_formats_checked, vec![stage.clone()]);

        persist(
            &store,
            &scan("demo", "formats-removed", "DB", Some("FORMATS"), &[]),
            3,
        )?;
        let (unknown, _) = view(&store, "demo", None, None)?;
        assert_eq!(unknown.stages.len(), 1);
        assert!(unknown.relations.is_empty());
        assert!(unknown.stage_formats_checked.is_empty());
        assert!(
            unknown
                .gaps
                .iter()
                .any(|gap| gap.source == "catalog_inventory")
        );
        let diff = unknown.diff_from(&before);
        assert!(diff.relations_removed.is_empty());
        assert_eq!(diff.summary.unverified_differences, 1);

        // A later complete inline description can establish the edge's removal.
        let mut inline = scan("demo", "stage-inline", "DB", Some("STAGING"), &[]);
        inline.1.stages = stages.1.stages.clone();
        inline.1.stage_formats_checked.push(stage);
        persist(&store, &inline, 4)?;
        let (after, _) = view(&store, "demo", None, None)?;
        let diff = after.diff_from(&before);
        assert_eq!(diff.relations_removed, vec![edge]);
        assert_eq!(diff.summary.unverified_differences, 0);
        Ok(())
    }

    #[test]
    fn incomplete_columns_stay_visible_but_cannot_authorize_queries() -> Result<(), String> {
        let store = memory_store();
        let mut partial = scan(
            "demo",
            "partial",
            "DB",
            Some("PUBLIC"),
            &[("PUBLIC", "EVENTS")],
        );
        partial
            .1
            .discovery_scope
            .as_mut()
            .ok_or_else(|| "scope missing".to_owned())?
            .columns_complete = Some(false);
        persist(&store, &partial, 1)?;
        let (current, _) = view(&store, "demo", None, None)?;
        assert_eq!(search_snapshot(&current, "events", 10).len(), 1);
        assert!(
            current
                .gaps
                .iter()
                .any(|gap| gap.source == "columns" && gap.detail.contains("partial"))
        );
        assert!(
            matches!(super::super::load_dataset(&store, "demo:DB:PUBLIC:EVENTS"), Err(DatasetLookupError::Corrupt(detail)) if detail.contains("incomplete column listing"))
        );
        persist(
            &store,
            &scan(
                "demo",
                "repaired",
                "DB",
                Some("PUBLIC"),
                &[("PUBLIC", "EVENTS")],
            ),
            2,
        )?;
        let (current, _) = view(&store, "demo", None, None)?;
        assert!(!current.gaps.iter().any(|gap| gap.source == "columns"));
        assert!(super::super::load_dataset(&store, "demo:DB:PUBLIC:EVENTS").is_ok());
        Ok(())
    }

    #[test]
    fn corrupt_disjoint_history_cannot_hide_an_authority_transition() -> Result<(), String> {
        let store = memory_store();
        persist(
            &store,
            &scan(
                "demo",
                "valid",
                "DB",
                Some("PUBLIC"),
                &[("PUBLIC", "EVENTS")],
            ),
            1,
        )?;
        let canonical = "{malformed snapshot".to_owned();
        store
            .cache
            .insert_catalog_snapshot(CatalogSnapshotRecord {
                snapshot_id: "corrupt-other-database".to_owned(),
                profile_id: "demo".to_owned(),
                source_kind: "information_schema".to_owned(),
                database_name: Some("OTHER_DB".to_owned()),
                schema_name: Some("PUBLIC".to_owned()),
                captured_at_ms: 2,
                payload: VerifiedPayload {
                    address: ContentAddress::blake3(canonical.as_bytes()),
                    canonical,
                },
            })
            .map_err(|error| error.to_string())?;
        assert!(
            matches!(
                current_catalog_snapshot(&store, "demo", Some("DB"), Some("PUBLIC")),
                Err(DatasetLookupError::Corrupt(_))
            ),
            "the newer scan's authority is unknown even when its scope is disjoint"
        );
        assert!(
            matches!(
                current_catalog_snapshot(&store, "demo", None, None),
                Err(DatasetLookupError::Corrupt(_))
            ),
            "a profile-wide inventory must report corruption in any included scope"
        );
        Ok(())
    }

    #[test]
    fn corruption_before_a_known_authority_boundary_does_not_poison_current_metadata()
    -> Result<(), String> {
        let store = memory_store();
        let canonical = "{malformed old snapshot".to_owned();
        store
            .cache
            .insert_catalog_snapshot(CatalogSnapshotRecord {
                snapshot_id: "corrupt-old-source".to_owned(),
                profile_id: "demo".to_owned(),
                source_kind: "information_schema".to_owned(),
                database_name: Some("OLD_DB".to_owned()),
                schema_name: Some("PUBLIC".to_owned()),
                captured_at_ms: 1,
                payload: VerifiedPayload {
                    address: ContentAddress::blake3(canonical.as_bytes()),
                    canonical,
                },
            })
            .map_err(|error| error.to_string())?;
        persist(
            &store,
            &with_authority(
                scan("demo", "known-old-source", "OLD_DB", Some("PUBLIC"), &[]),
                "catalog-target-v1:old",
            ),
            2,
        )?;
        persist(
            &store,
            &with_authority(
                scan(
                    "demo",
                    "current",
                    "NEW_DB",
                    Some("PUBLIC"),
                    &[("PUBLIC", "EVENTS")],
                ),
                "catalog-target-v1:current",
            ),
            3,
        )?;
        let (current, _) = view(&store, "demo", None, None)?;
        assert_eq!(
            objects(&current),
            BTreeSet::from(["NEW_DB.PUBLIC.EVENTS".to_owned()])
        );
        assert_eq!(current.source_snapshot_ids, vec!["current"]);
        assert!(super::super::load_dataset(&store, "demo:NEW_DB:PUBLIC:EVENTS").is_ok());
        assert!(matches!(
            current_catalog_snapshot(&store, "demo", Some("OLD_DB"), None),
            Ok(None)
        ));
        Ok(())
    }

    #[test]
    fn legacy_relation_pass_without_inventory_proofs_cannot_retire_objects() -> Result<(), String> {
        let store = memory_store();
        let mut first = scan("demo", "first", "DB", Some("PUBLIC"), &[]);
        first.1.stages.push(StageEntry {
            stage: ObjectRef::new("DB", "PUBLIC", "RAW"),
            stage_type: None,
            url: None,
            region: None,
            comment: None,
        });
        first.1.file_formats.push(FileFormatEntry {
            file_format: ObjectRef::new("DB", "PUBLIC", "CSV"),
            format_type: None,
            comment: None,
        });
        persist(&store, &first, 1)?;
        let mut legacy = scan("demo", "legacy", "DB", Some("PUBLIC"), &[]);
        legacy.1.stage_inventory_complete = false;
        legacy.1.file_format_inventory_complete = false;
        persist(&store, &legacy, 2)?;
        let (current, _) = view(&store, "demo", None, None)?;
        assert_eq!(current.stages.len(), 1);
        assert_eq!(current.file_formats.len(), 1);
        assert_eq!(
            current.source_snapshot_ids,
            vec!["legacy".to_owned(), "first".to_owned()]
        );
        Ok(())
    }

    fn outcome_data(outcome: crate::Outcome) -> Result<serde_json::Value, String> {
        if outcome.status.code() != 0 {
            return Err(format!("unexpected outcome exit {}", outcome.status.code()));
        }
        let crate::Body::Envelope { envelope, .. } = outcome.body else {
            return Err("expected envelope".to_owned());
        };
        serde_json::from_str(&crate::render_json(&envelope.data)).map_err(|error| error.to_string())
    }

    #[test]
    fn search_graph_and_adapter_surfaces_share_the_current_inventory() -> Result<(), String> {
        let store = local_store::open_store().map_err(|error| error.message())?;
        let profile = "current-inventory-surface-test";
        persist(
            &store,
            &scan(
                profile,
                "inventory-surface-a",
                "DB",
                Some("PUBLIC"),
                &[("PUBLIC", "EVENTS")],
            ),
            1,
        )?;
        persist(
            &store,
            &scan(
                profile,
                "inventory-surface-b",
                "DB",
                Some("OTHER"),
                &[("OTHER", "SALES")],
            ),
            2,
        )?;
        let found = outcome_data(super::super::catalog_search_outcome(
            crate::OutputFormat::Json,
            "inventory-search".to_owned(),
            profile.to_owned(),
            "events".to_owned(),
            None,
            None,
            None,
        ))?;
        assert_eq!(found["count"], 1);
        assert_eq!(found["hits"][0]["qualified_name"], "DB.PUBLIC.EVENTS");
        assert_eq!(
            found["source_snapshot_ids"].as_array().map(Vec::len),
            Some(2)
        );
        let related = outcome_data(super::super::catalog_graph_query_outcome(
            crate::OutputFormat::Json,
            "inventory-relates".to_owned(),
            super::super::GraphQuery::Relates {
                object: "DB.PUBLIC.EVENTS".to_owned(),
                depth: None,
            },
            profile.to_owned(),
            None,
            None,
        ))?;
        assert!(related.to_string().contains("DB.PUBLIC.EVENTS"));
        #[cfg(not(feature = "live"))]
        {
            let graph = outcome_data(super::super::catalog_graph_from_store_outcome(
                crate::OutputFormat::Json,
                "inventory-graph".to_owned(),
                profile.to_owned(),
                None,
                None,
                crate::GraphOutput::Json,
            ))?;
            assert!(graph.to_string().contains("DB.PUBLIC.EVENTS"));
            assert!(graph.to_string().contains("DB.OTHER.SALES"));
        }
        let adapter = crate::adapter::LocalStoreAdapter::open_at(&store.dir, Box::new(|_| None))
            .map_err(|error| error.to_string())?;
        let discovered = adapter
            .catalog_discovery(&ProfileName::new(profile))
            .map_err(|error| error.to_string())?;
        assert_eq!(discovered.data.dataset_count, 2);
        assert_eq!(discovered.data.column_count, 2);
        persist(
            &store,
            &scan(
                profile,
                "inventory-surface-c",
                "DB",
                None,
                &[("OTHER", "SALES")],
            ),
            3,
        )?;
        let removed = outcome_data(super::super::catalog_search_outcome(
            crate::OutputFormat::Json,
            "inventory-search-removed".to_owned(),
            profile.to_owned(),
            "events".to_owned(),
            None,
            Some("DB".to_owned()),
            Some("PUBLIC".to_owned()),
        ))?;
        assert_eq!(removed["count"], 0);
        Ok(())
    }
}
