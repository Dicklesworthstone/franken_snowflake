//! Historical comparisons must share source authority and scan scope.
//! A role/account change is not evidence that a table was dropped.

use std::collections::{BTreeMap, BTreeSet};

use franken_snowflake_cache::{CacheBackend, CacheError, CatalogSnapshotRecord};
use franken_snowflake_catalog::diff::CatalogDiff;
use franken_snowflake_catalog::model::{CatalogSnapshot, Provenance};

pub(super) enum DiffError {
    Cache(CacheError),
    Metadata(String),
}

impl From<CacheError> for DiffError {
    fn from(error: CacheError) -> Self {
        Self::Cache(error)
    }
}

pub(super) struct HistoricalDiff {
    pub target_record: CatalogSnapshotRecord,
    pub target: CatalogSnapshot,
    pub diff: CatalogDiff,
}

struct ValidatedSnapshot {
    record: CatalogSnapshotRecord,
    snapshot: CatalogSnapshot,
}

impl ValidatedSnapshot {
    fn load(
        record: CatalogSnapshotRecord,
        profile: &str,
        database: Option<&str>,
        schema: Option<&str>,
    ) -> Result<Self, DiffError> {
        let invalid = |detail: &str| {
            DiffError::Metadata(format!(
                "catalog snapshot {:?} {detail}; select matching snapshots or rescan the intended profile and scope",
                record.snapshot_id
            ))
        };
        if record.profile_id != profile {
            return Err(invalid("belongs to a different profile"));
        }
        if database.is_some_and(|name| record.database_name.as_deref() != Some(name))
            || schema.is_some_and(|name| record.schema_name.as_deref() != Some(name))
        {
            return Err(invalid(
                "does not match the requested database/schema scope",
            ));
        }
        record.payload.verify("catalog_snapshot")?;
        let snapshot: CatalogSnapshot = serde_json::from_str(&record.payload.canonical)
            .map_err(|_| invalid("has an unreadable payload"))?;
        if record.source_kind == "catalog_inventory" || !snapshot.source_snapshot_ids.is_empty() {
            return Err(invalid(
                "is a composed inventory, not one historical discovery scan",
            ));
        }
        let provenance = &snapshot.provenance;
        if provenance.snapshot_id != record.snapshot_id
            || provenance.profile_fingerprint.trim().is_empty()
        {
            return Err(invalid(
                "has inconsistent snapshot identity or missing authority",
            ));
        }
        if snapshot.discovery_scope.as_ref().is_some_and(|scope| {
            scope.database != record.database_name || scope.schema != record.schema_name
        }) {
            return Err(invalid(
                "has discovery scope that contradicts its stored record",
            ));
        }

        Ok(Self { record, snapshot })
    }

    fn validate_rows(&self) -> Result<(), DiffError> {
        let record = &self.record;
        let snapshot = &self.snapshot;
        let provenance = &snapshot.provenance;
        let profile = record.profile_id.as_str();
        let invalid = |detail: &str| {
            DiffError::Metadata(format!(
                "catalog snapshot {:?} {detail}; rescan before deriving schema changes",
                record.snapshot_id
            ))
        };
        // A valid outer provenance cannot authorize rows imported from another
        // profile or scan. Diff keys otherwise silently merge those rows.
        let mut datasets = BTreeMap::new();
        let mut objects = BTreeSet::new();
        for dataset in &snapshot.datasets {
            if dataset.profile != profile
                || !same_provenance(&dataset.provenance, provenance)
                || record
                    .database_name
                    .as_deref()
                    .is_some_and(|name| name != dataset.database)
                || record
                    .schema_name
                    .as_deref()
                    .is_some_and(|name| name != dataset.schema)
                || snapshot.discovery_scope.as_ref().is_some_and(|scope| {
                    scope
                        .object
                        .as_deref()
                        .is_some_and(|name| name != dataset.object)
                })
                || datasets.insert(dataset.id.as_str(), dataset).is_some()
                || !objects.insert((
                    dataset.database.as_str(),
                    dataset.schema.as_str(),
                    dataset.object.as_str(),
                ))
            {
                return Err(invalid(
                    "contains inconsistent dataset identities or provenance",
                ));
            }
        }
        let mut columns = BTreeSet::new();
        for column in &snapshot.columns {
            let Some(dataset) = datasets.get(column.dataset_id.as_str()) else {
                return Err(invalid("contains a column without its owning dataset"));
            };
            if column.database != dataset.database
                || column.schema != dataset.schema
                || column.object != dataset.object
                || column
                    .provenance
                    .as_ref()
                    .is_some_and(|source| !same_provenance(source, provenance))
                || !columns.insert((column.dataset_id.as_str(), column.column.as_str()))
            {
                return Err(invalid(
                    "contains inconsistent column identities or provenance",
                ));
            }
        }
        Ok(())
    }

    fn same_scope(&self, other: &Self) -> bool {
        self.record.database_name == other.record.database_name
            && self.record.schema_name == other.record.schema_name
            // None is unknown legacy coverage; Some(None) is a known scan of
            // the whole database/schema. Do not infer one from the other.
            && self.snapshot.discovery_scope.as_ref().map(|scope| &scope.object)
                == other.snapshot.discovery_scope.as_ref().map(|scope| &scope.object)
    }

    fn validate_shared_identities(&self, other: &Self) -> Result<(), DiffError> {
        let previous: BTreeMap<_, _> = other
            .snapshot
            .datasets
            .iter()
            .map(|dataset| (dataset.id.as_str(), dataset))
            .collect();
        for dataset in &self.snapshot.datasets {
            if previous.get(dataset.id.as_str()).is_some_and(|prior| {
                prior.database != dataset.database
                    || prior.schema != dataset.schema
                    || prior.object != dataset.object
            }) {
                return Err(DiffError::Metadata(format!(
                    "dataset {:?} names different objects across the selected catalog snapshots; rescan before deriving schema changes",
                    dataset.id
                )));
            }
        }
        Ok(())
    }

    fn authority(&self) -> &str {
        &self.snapshot.provenance.profile_fingerprint
    }
}

fn same_provenance(left: &Provenance, right: &Provenance) -> bool {
    left.snapshot_id == right.snapshot_id
        && left.profile_fingerprint == right.profile_fingerprint
        && left.source == right.source
        && left.data_source == right.data_source
}

/// Explicit selections may reach any time period. An implicit baseline stays
/// in the target's contiguous authority epoch, even across disjoint scopes.
pub(super) fn compare(
    cache: &dyn CacheBackend,
    profile: &str,
    database: Option<&str>,
    schema: Option<&str>,
    base_id: Option<&str>,
    target_id: Option<&str>,
) -> Result<HistoricalDiff, DiffError> {
    let mut history = if base_id.is_none() || target_id.is_none() {
        cache.catalog_snapshots(profile, None, None)?
    } else {
        Vec::new()
    };
    history.retain(|record| record.source_kind != "catalog_inventory");
    history.sort_by(|left, right| {
        right
            .captured_at_ms
            .cmp(&left.captured_at_ms)
            .then_with(|| right.snapshot_id.cmp(&left.snapshot_id))
    });
    let target_record = match target_id {
        Some(id) => cache.catalog_snapshot(id)?.ok_or_else(|| {
            DiffError::Metadata(format!(
                "Target catalog snapshot `{id}` was not found in the local store."
            ))
        })?,
        None => history
            .iter()
            .find(|record| {
                database.is_none_or(|name| record.database_name.as_deref() == Some(name))
                    && schema.is_none_or(|name| record.schema_name.as_deref() == Some(name))
            })
            .cloned()
            .ok_or_else(|| {
                DiffError::Metadata(format!(
                    "no catalog snapshot for profile `{profile}` (database={}, schema={}) in the local store; run a catalog scan first",
                    database.unwrap_or("*"),
                    schema.unwrap_or("*")
                ))
            })?,
    };
    let target = ValidatedSnapshot::load(target_record, profile, database, schema)?;
    target.validate_rows()?;
    let base = match base_id {
        Some(id) => {
            let record = cache.catalog_snapshot(id)?.ok_or_else(|| {
                DiffError::Metadata(format!(
                    "Base catalog snapshot `{id}` was not found in the local store."
                ))
            })?;
            let base = ValidatedSnapshot::load(record, profile, database, schema)?;
            if base.authority() != target.authority() {
                return Err(DiffError::Metadata(
                    "catalog diff requires the same source authority: the account, user or role differs between these snapshots; select scans captured under the same authority".to_owned(),
                ));
            }
            if !base.same_scope(&target) {
                return Err(DiffError::Metadata(
                    "catalog diff requires matching discovery scope (database, schema and object, including known versus legacy coverage); select two scans of the same scope".to_owned(),
                ));
            }
            base.validate_rows()?;
            Some(base)
        }
        None => {
            let mut previous = None;
            for record in history {
                if record.captured_at_ms > target.record.captured_at_ms
                    || (record.captured_at_ms == target.record.captured_at_ms
                        && record.snapshot_id >= target.record.snapshot_id)
                {
                    continue;
                }
                let candidate = ValidatedSnapshot::load(record, profile, None, None)?;
                if candidate.authority() != target.authority() {
                    break;
                }
                if candidate.same_scope(&target) {
                    candidate.validate_rows()?;
                    previous = Some(candidate);
                    break;
                }
            }
            previous
        }
    };
    let diff = match base {
        Some(base) => {
            target.validate_shared_identities(&base)?;
            target.snapshot.diff_from(&base.snapshot)
        }
        None => CatalogDiff::initial_scan(&target.snapshot),
    };
    Ok(HistoricalDiff {
        target_record: target.record,
        target: target.snapshot,
        diff,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use franken_snowflake_cache::{ContentAddress, InMemoryCache, VerifiedPayload};
    use franken_snowflake_catalog::model::{
        CatalogDiscoveryScope, ColumnCatalogEntry, DataSourceClass, DatasetKind, DatasetManifest,
        DtypeClass, ProvenanceSource, RightsClass,
    };

    fn record(
        id: &str,
        captured_at_ms: u64,
        authority: &str,
        database: &str,
        schema: Option<&str>,
        object: Option<&str>,
    ) -> Result<CatalogSnapshotRecord, String> {
        let provenance = Provenance {
            source: ProvenanceSource::Fixture,
            data_source: DataSourceClass::Fixture,
            snapshot_id: id.to_owned(),
            discovered_at: "2026-12-14T00:00:00Z".to_owned(),
            profile_fingerprint: authority.to_owned(),
            object_fingerprint: "diff-fixture".to_owned(),
            command_id: "catalog.scan".to_owned(),
            trace_id: id.to_owned(),
            redactions_applied: Vec::new(),
        };
        let mut snapshot = CatalogSnapshot::empty(provenance.clone());
        snapshot.discovery_scope = Some(CatalogDiscoveryScope {
            database: Some(database.to_owned()),
            schema: schema.map(str::to_owned),
            object: object.map(str::to_owned),
            tables_complete: true,
            columns_complete: Some(true),
        });
        snapshot.datasets.push(DatasetManifest {
            id: "events".to_owned(),
            profile: "diff-demo".to_owned(),
            database: database.to_owned(),
            schema: schema.unwrap_or("PUBLIC").to_owned(),
            object: object.unwrap_or("EVENTS").to_owned(),
            kind: DatasetKind::Table,
            rights_class: RightsClass::Restricted,
            default_limit: 100,
            max_rows_without_export: 1000,
            approx_row_count: None,
            bytes: None,
            description: None,
            provenance: provenance.clone(),
            fields: Vec::new(),
        });
        snapshot.columns.push(ColumnCatalogEntry {
            dataset_id: "events".to_owned(),
            database: database.to_owned(),
            schema: schema.unwrap_or("PUBLIC").to_owned(),
            object: object.unwrap_or("EVENTS").to_owned(),
            column: "ID".to_owned(),
            ordinal: 1,
            snowflake_type: "NUMBER".to_owned(),
            dtype_class: DtypeClass::Number,
            nullable: false,
            precision: Some(38),
            scale: Some(0),
            length: None,
            aliases: Vec::new(),
            comment: None,
            tags: Vec::new(),
            provenance: Some(provenance),
        });
        let canonical = serde_json::to_string(&snapshot).map_err(|error| error.to_string())?;
        Ok(CatalogSnapshotRecord {
            snapshot_id: id.to_owned(),
            profile_id: "diff-demo".to_owned(),
            source_kind: "information_schema".to_owned(),
            database_name: Some(database.to_owned()),
            schema_name: schema.map(str::to_owned),
            captured_at_ms,
            payload: VerifiedPayload {
                address: ContentAddress::blake3(canonical.as_bytes()),
                canonical,
            },
        })
    }

    fn rewrite(
        mut record: CatalogSnapshotRecord,
        change: impl FnOnce(&mut CatalogSnapshot),
    ) -> Result<CatalogSnapshotRecord, String> {
        let mut snapshot: CatalogSnapshot =
            serde_json::from_str(&record.payload.canonical).map_err(|error| error.to_string())?;
        change(&mut snapshot);
        record.payload.canonical =
            serde_json::to_string(&snapshot).map_err(|error| error.to_string())?;
        record.payload.address = ContentAddress::blake3(record.payload.canonical.as_bytes());
        Ok(record)
    }

    fn metadata_error(
        result: Result<HistoricalDiff, DiffError>,
        needle: &str,
    ) -> Result<(), String> {
        match result {
            Err(DiffError::Metadata(message)) if message.contains(needle) => Ok(()),
            Err(DiffError::Metadata(message)) => Err(message),
            Err(DiffError::Cache(error)) => Err(error.to_string()),
            Ok(_) => Err(format!(
                "incompatible snapshots produced a diff instead of {needle}"
            )),
        }
    }

    fn resolved(result: Result<HistoricalDiff, DiffError>) -> Result<HistoricalDiff, String> {
        result.map_err(|error| match error {
            DiffError::Metadata(message) => message,
            DiffError::Cache(error) => error.to_string(),
        })
    }

    #[test]
    fn explicit_catalog_diff_refuses_profile_authority_and_scope_mismatches() -> Result<(), String>
    {
        for (candidate, reason) in [
            (
                record("other-role", 2, "authority-b", "DB", Some("PUBLIC"), None)?,
                "same source authority",
            ),
            (
                record("other-db", 2, "authority-a", "OTHER", Some("PUBLIC"), None)?,
                "matching discovery scope",
            ),
            (
                record("other-schema", 2, "authority-a", "DB", Some("public"), None)?,
                "matching discovery scope",
            ),
            (
                record("whole-db", 2, "authority-a", "DB", None, None)?,
                "matching discovery scope",
            ),
            (
                record(
                    "one-object",
                    2,
                    "authority-a",
                    "DB",
                    Some("PUBLIC"),
                    Some("EVENTS"),
                )?,
                "matching discovery scope",
            ),
        ] {
            let cache = InMemoryCache::new();
            cache
                .insert_catalog_snapshot(record(
                    "base",
                    1,
                    "authority-a",
                    "DB",
                    Some("PUBLIC"),
                    None,
                )?)
                .map_err(|error| error.to_string())?;
            let id = candidate.snapshot_id.clone();
            cache
                .insert_catalog_snapshot(candidate)
                .map_err(|error| error.to_string())?;
            metadata_error(
                compare(&cache, "diff-demo", None, None, Some("base"), Some(&id)),
                reason,
            )?;
        }
        let cache = InMemoryCache::new();
        let mut other = rewrite(
            record(
                "other-profile",
                1,
                "authority-a",
                "DB",
                Some("PUBLIC"),
                None,
            )?,
            |snapshot| {
                snapshot.datasets[0].profile = "other".to_owned();
            },
        )?;
        other.profile_id = "other".to_owned();
        cache
            .insert_catalog_snapshot(other)
            .map_err(|error| error.to_string())?;
        cache
            .insert_catalog_snapshot(record(
                "target",
                2,
                "authority-a",
                "DB",
                Some("PUBLIC"),
                None,
            )?)
            .map_err(|error| error.to_string())?;
        metadata_error(
            compare(&cache, "diff-demo", None, None, None, Some("other-profile")),
            "different profile",
        )?;
        metadata_error(
            compare(
                &cache,
                "diff-demo",
                None,
                None,
                Some("other-profile"),
                Some("target"),
            ),
            "different profile",
        )?;
        metadata_error(
            compare(
                &cache,
                "diff-demo",
                Some("WRONG"),
                None,
                None,
                Some("target"),
            ),
            "requested database/schema",
        )?;
        metadata_error(
            compare(
                &cache,
                "diff-demo",
                None,
                Some("public"),
                None,
                Some("target"),
            ),
            "requested database/schema",
        )?;
        Ok(())
    }

    #[test]
    fn catalog_diff_validates_record_and_nested_provenance() -> Result<(), String> {
        for corruption in 0..7 {
            let cache = InMemoryCache::new();
            let row = rewrite(
                record("target", 1, "authority-a", "DB", Some("PUBLIC"), None)?,
                |snapshot| match corruption {
                    0 => snapshot.provenance.snapshot_id = "wrong-snapshot".to_owned(),
                    1 => snapshot.provenance.profile_fingerprint.clear(),
                    2 => {
                        if let Some(scope) = &mut snapshot.discovery_scope {
                            scope.schema = Some("OTHER".to_owned());
                        }
                    }
                    3 => {
                        snapshot.datasets[0].provenance.profile_fingerprint =
                            "other-authority".to_owned()
                    }
                    4 => snapshot.datasets[0].profile = "other-profile".to_owned(),
                    5 => snapshot.columns[0].dataset_id = "missing-owner".to_owned(),
                    _ => {
                        if let Some(provenance) = &mut snapshot.columns[0].provenance {
                            provenance.snapshot_id = "other-scan".to_owned();
                        }
                    }
                },
            )?;
            cache
                .insert_catalog_snapshot(row)
                .map_err(|error| error.to_string())?;
            metadata_error(
                compare(&cache, "diff-demo", None, None, None, Some("target")),
                "catalog snapshot",
            )?;
        }
        Ok(())
    }

    #[test]
    fn catalog_diff_refuses_reassigned_ids_with_explicit_and_implicit_baselines()
    -> Result<(), String> {
        let cache = InMemoryCache::new();
        cache
            .insert_catalog_snapshot(record(
                "base",
                1,
                "authority-a",
                "DB",
                Some("PUBLIC"),
                None,
            )?)
            .map_err(|error| error.to_string())?;
        let reassigned = rewrite(
            record("target", 2, "authority-a", "DB", Some("PUBLIC"), None)?,
            |snapshot| {
                snapshot.datasets[0].object = "ORDERS".to_owned();
                snapshot.columns[0].object = "ORDERS".to_owned();
            },
        )?;
        cache
            .insert_catalog_snapshot(reassigned)
            .map_err(|error| error.to_string())?;
        for base in [Some("base"), None] {
            metadata_error(
                compare(&cache, "diff-demo", None, None, base, Some("target")),
                "names different objects",
            )?;
        }

        // A new object with its own identity is ordinary added/removed drift.
        let replacement = rewrite(
            record("replacement", 3, "authority-a", "DB", Some("PUBLIC"), None)?,
            |snapshot| {
                snapshot.datasets[0].id = "orders".to_owned();
                snapshot.datasets[0].object = "ORDERS".to_owned();
                snapshot.columns[0].dataset_id = "orders".to_owned();
                snapshot.columns[0].object = "ORDERS".to_owned();
            },
        )?;
        cache
            .insert_catalog_snapshot(replacement)
            .map_err(|error| error.to_string())?;
        let diff = resolved(compare(
            &cache,
            "diff-demo",
            None,
            None,
            Some("base"),
            Some("replacement"),
        ))?;
        assert_eq!(diff.diff.summary.datasets_added, 1);
        assert_eq!(diff.diff.summary.datasets_removed, 1);
        assert!(diff.diff.is_breaking());
        Ok(())
    }

    #[test]
    fn implicit_catalog_diff_uses_exact_scope_and_stops_at_authority_changes() -> Result<(), String>
    {
        let cache = InMemoryCache::new();
        for row in [
            record("old-public", 1, "authority-a", "DB", Some("PUBLIC"), None)?,
            record("other-scope", 2, "authority-a", "DB", Some("OTHER"), None)?,
            record("target", 3, "authority-a", "DB", Some("PUBLIC"), None)?,
            record(
                "changed-authority",
                4,
                "authority-b",
                "OTHER_DB",
                Some("PUBLIC"),
                None,
            )?,
            record(
                "returned-authority",
                5,
                "authority-a",
                "DB",
                Some("PUBLIC"),
                None,
            )?,
        ] {
            cache
                .insert_catalog_snapshot(row)
                .map_err(|error| error.to_string())?;
        }
        let historical = resolved(compare(
            &cache,
            "diff-demo",
            None,
            None,
            None,
            Some("target"),
        ))?;
        assert_eq!(
            historical.diff.base_snapshot_id.as_deref(),
            Some("old-public")
        );
        let current = resolved(compare(&cache, "diff-demo", None, None, None, None))?;
        assert_eq!(current.diff.target_snapshot_id, "returned-authority");
        assert!(
            current.diff.base_snapshot_id.is_none(),
            "the first authority epoch must not be revived"
        );
        assert!(!current.diff.is_breaking());
        Ok(())
    }

    #[test]
    fn explicit_catalog_diff_preserves_historical_and_reverse_comparisons() -> Result<(), String> {
        let cache = InMemoryCache::new();
        cache
            .insert_catalog_snapshot(record("old", 1, "authority-a", "DB", Some("PUBLIC"), None)?)
            .map_err(|error| error.to_string())?;
        let modified = rewrite(
            record("new", 2, "authority-a", "DB", Some("PUBLIC"), None)?,
            |snapshot| {
                snapshot.columns[0].nullable = true;
            },
        )?;
        cache
            .insert_catalog_snapshot(modified)
            .map_err(|error| error.to_string())?;
        cache
            .insert_catalog_snapshot(record(
                "latest",
                3,
                "authority-b",
                "DB",
                Some("PUBLIC"),
                None,
            )?)
            .map_err(|error| error.to_string())?;
        let forward = resolved(compare(
            &cache,
            "diff-demo",
            None,
            None,
            Some("old"),
            Some("new"),
        ))?;
        assert_eq!(forward.diff.summary.columns_modified, 1);
        assert!(!forward.diff.is_breaking());
        let reverse = resolved(compare(
            &cache,
            "diff-demo",
            None,
            None,
            Some("new"),
            Some("old"),
        ))?;
        assert_eq!(reverse.diff.summary.columns_modified, 1);
        assert!(reverse.diff.is_breaking());
        Ok(())
    }

    #[test]
    fn catalog_diff_keeps_partial_and_legacy_scan_semantics_without_guessing_scope()
    -> Result<(), String> {
        let cache = InMemoryCache::new();
        cache
            .insert_catalog_snapshot(record(
                "complete",
                1,
                "authority-a",
                "DB",
                Some("PUBLIC"),
                None,
            )?)
            .map_err(|error| error.to_string())?;
        let partial = rewrite(
            record("partial", 2, "authority-a", "DB", Some("PUBLIC"), None)?,
            |snapshot| {
                snapshot.columns.clear();
                if let Some(scope) = &mut snapshot.discovery_scope {
                    scope.columns_complete = Some(false);
                }
            },
        )?;
        cache
            .insert_catalog_snapshot(partial)
            .map_err(|error| error.to_string())?;
        let diff = resolved(compare(
            &cache,
            "diff-demo",
            None,
            None,
            Some("complete"),
            Some("partial"),
        ))?;
        assert_eq!(diff.diff.summary.columns_removed, 0);
        assert!(!diff.diff.is_breaking());

        for (id, time) in [("legacy-one", 3), ("legacy-two", 4)] {
            let legacy = rewrite(
                record(id, time, "authority-a", "DB", Some("PUBLIC"), None)?,
                |snapshot| {
                    snapshot.discovery_scope = None;
                },
            )?;
            cache
                .insert_catalog_snapshot(legacy)
                .map_err(|error| error.to_string())?;
        }
        let legacy = resolved(compare(
            &cache,
            "diff-demo",
            None,
            None,
            None,
            Some("legacy-two"),
        ))?;
        assert_eq!(legacy.diff.base_snapshot_id.as_deref(), Some("legacy-one"));
        metadata_error(
            compare(
                &cache,
                "diff-demo",
                None,
                None,
                Some("legacy-one"),
                Some("complete"),
            ),
            "matching discovery scope",
        )?;
        Ok(())
    }

    #[test]
    fn catalog_diff_cli_refuses_foreign_snapshots_and_accepts_valid_history() -> Result<(), String>
    {
        let store = crate::local_store::open_store().map_err(|error| error.message())?;
        let profile = "historical-diff-cli";
        for (id, authority) in [
            ("historical-diff-cli-old", "authority-a"),
            ("historical-diff-cli-new", "authority-a"),
            ("historical-diff-cli-other", "authority-b"),
        ] {
            let mut row = rewrite(
                record(id, 1, authority, "DB", Some("PUBLIC"), None)?,
                |snapshot| {
                    snapshot.datasets[0].profile = profile.to_owned();
                },
            )?;
            row.profile_id = profile.to_owned();
            store
                .cache
                .insert_catalog_snapshot(row)
                .map_err(|error| error.to_string())?;
        }
        for (target, expected) in [
            ("historical-diff-cli-new", 0),
            ("historical-diff-cli-other", 7),
        ] {
            let output = crate::execute_cli_contract(
                [
                    "catalog",
                    "diff",
                    profile,
                    "--base",
                    "historical-diff-cli-old",
                    "--target",
                    target,
                    "--json",
                ]
                .into_iter()
                .map(str::to_owned)
                .collect(),
            );
            let envelope: serde_json::Value =
                serde_json::from_str(&output.stdout).map_err(|error| error.to_string())?;
            assert_eq!(output.exit_code, expected, "{envelope}");
            assert_eq!(envelope["command_id"], "catalog.diff");
            if expected != 0 {
                assert_eq!(envelope["error"]["code"], "FSNOW-7002");
                assert_eq!(envelope["data"].get("is_breaking"), None);
            } else {
                assert_eq!(
                    envelope["data"]["base_snapshot_id"],
                    "historical-diff-cli-old"
                );
                assert_eq!(envelope["data"]["target_snapshot_id"], target);
            }
        }
        Ok(())
    }
}
