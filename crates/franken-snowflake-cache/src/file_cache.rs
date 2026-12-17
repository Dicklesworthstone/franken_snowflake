//! `FileCache`: a durable, cross-platform, append-only JSONL backend.
//!
//! Every repository table is one `<table>.jsonl` file under a data directory.
//! A write appends exactly one JSON line; a read folds the log through the
//! same [`InMemoryCache`] semantics used by the no-account tests (first-write-
//! wins on append tables, upsert on profiles/manifests/plans, newest-first
//! orderings). Compaction and retention may rewrite the other tables, but the
//! audit log is append-only by construction, not by lint.
//!
//! This is the default local store for the CLI on every platform. The
//! FrankenSQLite backend stays available behind the `frankensqlite` feature for
//! integrations that want a real database; the two backends share the
//! [`CacheBackend`] contract and the record types, so callers do not care which
//! one is underneath.
//!
//! Each operation holds an OS file lock across cache refresh, reads, appends,
//! compaction, and retention. A never-replaced lock file also records a monotonic
//! generation as its length: one byte is appended and synced before each
//! mutation. Other handles invalidate stale tables when that length changes;
//! a handle retains its own cache after successful writes. The lock file must
//! not be deleted or replaced while any process uses the store. All concurrent
//! writers must use this protocol; older binaries and direct file edits do not.

use std::cell::Cell;
use std::fs::{self, File, OpenOptions};
use std::io::{BufReader, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

use crate::{
    AuditEventRecord, CacheBackend, CacheError, CacheResult, CatalogSnapshotRecord,
    CompactionReport, CostHistoryRecord, DatasetManifestRecord, ExportRecord, InMemoryCache,
    OfflineReplayBundleRecord, PartitionMetadataRecord, ProfileRecord, QueryPlanRecord,
    QueryReceiptRecord, ReceiptHistory, ReceiptSummary, RetentionPolicy, SchemaVersion,
    StatementReceiptHistory,
};

/// Log-line format version. Bump only with a migration path.
const LINE_VERSION: u32 = 1;

/// Stable lock identity and append-only generation. Never compact or rename it.
const STORE_LOCK_FILE: &str = "store.lock";

/// Automatic lazy compaction triggers when an upsert table accumulates at least
/// this many superseded lines and its on-disk line count is at least `2x` canonical entries.
const LAZY_COMPACT_MIN_SUPERSEDED_LINES: u64 = 64;

/// The on-disk table files, one per repository.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Table {
    Profiles,
    CatalogSnapshots,
    DatasetManifests,
    QueryPlans,
    QueryReceipts,
    PartitionMetadata,
    Exports,
    CostHistory,
    ReplayBundles,
    AuditLog,
}

impl Table {
    const ALL: [Self; 10] = [
        Self::Profiles,
        Self::CatalogSnapshots,
        Self::DatasetManifests,
        Self::QueryPlans,
        Self::QueryReceipts,
        Self::PartitionMetadata,
        Self::Exports,
        Self::CostHistory,
        Self::ReplayBundles,
        Self::AuditLog,
    ];

    const fn file_name(self) -> &'static str {
        match self {
            Self::Profiles => "profiles.jsonl",
            Self::CatalogSnapshots => "catalog_snapshots.jsonl",
            Self::DatasetManifests => "dataset_manifests.jsonl",
            Self::QueryPlans => "query_plans.jsonl",
            Self::QueryReceipts => "query_receipts.jsonl",
            Self::PartitionMetadata => "partition_metadata.jsonl",
            Self::Exports => "exports.jsonl",
            Self::CostHistory => "cost_history.jsonl",
            Self::ReplayBundles => "replay_bundles.jsonl",
            Self::AuditLog => "query_audit_log.jsonl",
        }
    }

    const fn index(self) -> usize {
        match self {
            Self::Profiles => 0,
            Self::CatalogSnapshots => 1,
            Self::DatasetManifests => 2,
            Self::QueryPlans => 3,
            Self::QueryReceipts => 4,
            Self::PartitionMetadata => 5,
            Self::Exports => 6,
            Self::CostHistory => 7,
            Self::ReplayBundles => 8,
            Self::AuditLog => 9,
        }
    }

    const fn bit(self) -> u16 {
        1_u16 << self.index()
    }
}

/// One appended log line.
#[derive(Serialize, Deserialize)]
struct Line<T> {
    v: u32,
    r: T,
}

/// Append-only JSONL-per-table cache backend with per-table lazy loading and
/// atomic upsert compaction. See the module docs.
#[derive(Debug)]
pub struct FileCache {
    dir: PathBuf,
    inner: InMemoryCache,
    skipped_lines: Cell<u64>,
    loaded_tables: Cell<u16>,
    table_line_counts: [Cell<u64>; 10],
    generation: Cell<Option<u64>>,
}

struct MutationGuard<'a> {
    cache: &'a FileCache,
    succeeded: bool,
}

impl Drop for MutationGuard<'_> {
    fn drop(&mut self) {
        if !self.succeeded {
            self.cache.invalidate();
        }
    }
}

impl FileCache {
    /// Open (creating if needed) the store under `dir`. Individual table logs
    /// are loaded lazily on first access so single-table CLI invocations start
    /// in $O(1)$ without parsing unrelated tables.
    pub fn open(dir: impl AsRef<Path>) -> CacheResult<Self> {
        let dir = dir.as_ref().to_path_buf();
        fs::create_dir_all(&dir).map_err(|error| io_error("create data dir", &dir, &error))?;
        Ok(Self {
            dir,
            inner: InMemoryCache::new(),
            skipped_lines: Cell::new(0),
            loaded_tables: Cell::new(0),
            table_line_counts: std::array::from_fn(|_| Cell::new(0)),
            generation: Cell::new(None),
        })
    }

    fn invalidate(&self) {
        self.generation.set(None);
        self.loaded_tables.set(0);
        self.skipped_lines.set(0);
        for count in &self.table_line_counts {
            count.set(0);
        }
        self.inner.profiles.borrow_mut().clear();
        self.inner.catalog_snapshots.borrow_mut().clear();
        self.inner.dataset_manifests.borrow_mut().clear();
        self.inner.query_plans.borrow_mut().clear();
        self.inner.query_receipts.borrow_mut().clear();
        self.inner.partition_metadata.borrow_mut().clear();
        self.inner.exports.borrow_mut().clear();
        self.inner.cost_history.borrow_mut().clear();
        self.inner.replay_bundles.borrow_mut().clear();
        self.inner.audit_events.borrow_mut().clear();
    }

    /// A fresh descriptor per operation avoids recursive/duplicated-handle
    /// locking. Dropping it releases the OS lock, including on unwinding.
    fn lock_and_refresh(&self) -> CacheResult<File> {
        let path = self.dir.join(STORE_LOCK_FILE);
        // read + append is required for File::lock on Windows. See
        // https://doc.rust-lang.org/std/fs/struct.File.html#method.lock
        // (consulted 2026-11-29).
        let lock = OpenOptions::new()
            .create(true)
            .read(true)
            .append(true)
            .open(&path)
            .map_err(|error| io_error("open store lock", &path, &error))?;
        lock.lock()
            .map_err(|error| io_error("lock store", &path, &error))?;
        let generation = lock
            .metadata()
            .map_err(|error| io_error("read store generation", &path, &error))?
            .len();
        if self.generation.get() != Some(generation) {
            self.invalidate();
            self.generation.set(Some(generation));
        }
        Ok(lock)
    }

    fn with_read<T>(&self, read: impl FnOnce() -> CacheResult<T>) -> CacheResult<T> {
        let _lock = self.lock_and_refresh()?;
        read()
    }

    fn with_mutation<T>(&self, mutate: impl FnOnce() -> CacheResult<T>) -> CacheResult<T> {
        let mut lock = self.lock_and_refresh()?;
        // Declared after the file so invalidation also happens under the lock
        // on any error or unwind, before the OS releases the descriptor.
        let mut cache_guard = MutationGuard {
            cache: self,
            succeeded: false,
        };
        let path = self.dir.join(STORE_LOCK_FILE);
        let result = (|| {
            let next = self
                .generation
                .get()
                .and_then(|generation| generation.checked_add(1))
                .ok_or_else(|| CacheError::InvalidRow {
                    field: STORE_LOCK_FILE,
                    message: "store generation exhausted".to_owned(),
                })?;
            // Publish invalidation before touching data. A failed or interrupted
            // mutation must also invalidate other handles, including when the
            // table append or compaction only partly reached the filesystem.
            lock.write_all(&[0])
                .map_err(|error| io_error("advance store generation", &path, &error))?;
            lock.sync_all()
                .map_err(|error| io_error("sync store generation", &path, &error))?;
            self.generation.set(Some(next));
            mutate()
        })();
        // Repository methods validate/update memory before appending. Never
        // let a failed append, rewrite, or retention leave phantom records.
        cache_guard.succeeded = result.is_ok();
        result
    }

    /// The data directory backing this store.
    #[must_use]
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// Number of table logs folded into memory so far on this handle.
    #[must_use]
    pub fn loaded_table_count(&self) -> u32 {
        self.loaded_tables.get().count_ones()
    }

    /// Number of log lines that could not be parsed or failed validation while
    /// loading. Ensures all table logs are scanned so health checks observe the
    /// complete store status.
    #[must_use]
    pub fn skipped_lines(&self) -> u64 {
        let _ = self.with_read(|| self.ensure_all_loaded());
        self.skipped_lines.get()
    }

    /// Replay every table log, in file order, into `target`: the one-shot
    /// import of this store into another backend (the FrankenSQLite store,
    /// reality-check bead oj0.40). Appends replay first-write-wins and upserts
    /// replay in order, so the target then answers every lookup as this store
    /// does, and a replay repeated after an interruption changes nothing.
    /// Returns how many lines were not replayed (malformed, or refused by the
    /// target).
    ///
    /// # Errors
    /// An unreadable table log.
    pub fn replay_into(&self, target: &dyn CacheBackend) -> CacheResult<u64> {
        // Snapshot every log under one lock, then release it before invoking
        // target. It may be another FileCache for this same directory.
        let logs = self.with_read(|| {
            Table::ALL
                .into_iter()
                .map(|table| self.read_table(table).map(|content| (table, content)))
                .collect::<CacheResult<Vec<_>>>()
        })?;
        Ok(logs
            .into_iter()
            .map(|(table, content)| Self::apply_table(table, &content, target).1)
            .sum())
    }

    /// Atomically compact upsert tables (`profiles.jsonl`, `dataset_manifests.jsonl`,
    /// `query_plans.jsonl`) by writing canonical deduplicated lines to a temporary
    /// file and renaming over the table log. Never touches `query_audit_log.jsonl`.
    pub fn compact_upsert_tables(&self) -> CacheResult<CompactionReport> {
        self.with_mutation(|| {
            self.ensure_table_loaded(Table::Profiles)?;
            self.ensure_table_loaded(Table::DatasetManifests)?;
            self.ensure_table_loaded(Table::QueryPlans)?;

            let mut report = CompactionReport::default();

            let profiles = self.inner.profiles()?;
            self.compact_single_table(Table::Profiles, &profiles, &mut report)?;

            let manifests = self.inner.all_dataset_manifests();
            self.compact_single_table(Table::DatasetManifests, &manifests, &mut report)?;

            let plans = self.inner.all_query_plans();
            self.compact_single_table(Table::QueryPlans, &plans, &mut report)?;

            Ok(report)
        })
    }

    fn compact_single_table<T: Serialize>(
        &self,
        table: Table,
        canonical_records: &[T],
        report: &mut CompactionReport,
    ) -> CacheResult<()> {
        let idx = table.index();
        let before = self.table_line_counts[idx].get();
        let after = u64::try_from(canonical_records.len()).unwrap_or(u64::MAX);
        report.lines_before = report.lines_before.saturating_add(before);
        report.lines_after = report.lines_after.saturating_add(after);
        if before <= after {
            return Ok(());
        }
        self.rewrite_table_atomic(table, canonical_records)?;
        self.table_line_counts[idx].set(after);
        report.tables_rewritten += 1;
        Ok(())
    }

    fn maybe_lazy_compact_upsert<T: Serialize>(
        &self,
        table: Table,
        canonical_fn: impl FnOnce(&InMemoryCache) -> Vec<T>,
    ) -> CacheResult<()> {
        let idx = table.index();
        let lines = self.table_line_counts[idx].get();
        if lines < LAZY_COMPACT_MIN_SUPERSEDED_LINES {
            return Ok(());
        }
        let canonical = canonical_fn(&self.inner);
        let canonical_len = u64::try_from(canonical.len()).unwrap_or(u64::MAX);
        if lines.saturating_sub(canonical_len) >= LAZY_COMPACT_MIN_SUPERSEDED_LINES
            && lines >= canonical_len.saturating_mul(2)
        {
            self.rewrite_table_atomic(table, &canonical)?;
            self.table_line_counts[idx].set(canonical_len);
        }
        Ok(())
    }

    fn rewrite_table_atomic<T: Serialize>(&self, table: Table, records: &[T]) -> CacheResult<()> {
        debug_assert_ne!(
            table,
            Table::AuditLog,
            "query_audit_log.jsonl must never be rewritten"
        );
        let path = self.dir.join(table.file_name());
        let tmp_path = self.dir.join(format!("{}.tmp", table.file_name()));
        let mut buf = String::new();
        for record in records {
            let line = serde_json::to_string(&Line {
                v: LINE_VERSION,
                r: record,
            })
            .map_err(|error| CacheError::InvalidRow {
                field: table.file_name(),
                message: format!("could not serialize record: {error}"),
            })?;
            buf.push_str(&line);
            buf.push('\n');
        }
        fs::write(&tmp_path, buf.as_bytes())
            .map_err(|error| io_error("write compacted table temp file", &tmp_path, &error))?;
        fs::rename(&tmp_path, &path)
            .map_err(|error| io_error("rename compacted table file", &path, &error))
    }

    fn ensure_all_loaded(&self) -> CacheResult<()> {
        for table in Table::ALL {
            self.ensure_table_loaded(table)?;
        }
        Ok(())
    }

    fn ensure_table_loaded(&self, table: Table) -> CacheResult<()> {
        let bit = table.bit();
        if (self.loaded_tables.get() & bit) != 0 {
            return Ok(());
        }
        let content = self.read_table(table)?;
        let (lines, skipped) = Self::apply_table(table, &content, &self.inner);
        self.skipped_lines.set(self.skipped_lines.get() + skipped);
        self.table_line_counts[table.index()].set(lines);
        self.loaded_tables.set(self.loaded_tables.get() | bit);
        Ok(())
    }

    fn apply_table(table: Table, content: &[u8], target: &dyn CacheBackend) -> (u64, u64) {
        match table {
            Table::Profiles => Self::fold_lines(content, |record: ProfileRecord| {
                target.upsert_profile(record)
            }),
            Table::CatalogSnapshots => {
                Self::fold_lines(content, |record: CatalogSnapshotRecord| {
                    target.insert_catalog_snapshot(record)
                })
            }
            Table::DatasetManifests => {
                Self::fold_lines(content, |record: DatasetManifestRecord| {
                    target.upsert_dataset_manifest(record)
                })
            }
            Table::QueryPlans => Self::fold_lines(content, |record: QueryPlanRecord| {
                target.upsert_query_plan(record)
            }),
            Table::QueryReceipts => Self::fold_lines(content, |record: QueryReceiptRecord| {
                target.append_query_receipt(record)
            }),
            Table::PartitionMetadata => {
                Self::fold_lines(content, |record: PartitionMetadataRecord| {
                    target.append_partition_metadata(record)
                })
            }
            Table::Exports => {
                Self::fold_lines(content, |record: ExportRecord| target.append_export(record))
            }
            Table::CostHistory => Self::fold_lines(content, |record: CostHistoryRecord| {
                target.append_cost_history(record)
            }),
            Table::ReplayBundles => {
                Self::fold_lines(content, |record: OfflineReplayBundleRecord| {
                    target.append_replay_bundle(record)
                })
            }
            Table::AuditLog => Self::fold_lines(content, |record: AuditEventRecord| {
                target.append_audit_event(record)
            }),
        }
    }

    fn read_table(&self, table: Table) -> CacheResult<Vec<u8>> {
        let path = self.dir.join(table.file_name());
        let file = match File::open(&path) {
            Ok(file) => file,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(error) => return Err(io_error("open table log", &path, &error)),
        };
        // A torn append can end inside a UTF-8 code point. Keep raw bytes so
        // that one malformed record never prevents earlier records loading.
        let mut content = Vec::new();
        BufReader::new(file)
            .read_to_end(&mut content)
            .map_err(|error| io_error("read table log", &path, &error))?;
        Ok(content)
    }

    fn fold_lines<T: DeserializeOwned>(
        content: &[u8],
        mut apply: impl FnMut(T) -> CacheResult<()>,
    ) -> (u64, u64) {
        // Ignore an unterminated tail left by an interrupted append. A later
        // append isolates that tail with a newline before its own record.
        let complete = match content.iter().rposition(|byte| *byte == b'\n') {
            Some(last_newline) => &content[..=last_newline],
            None => &[],
        };
        let mut valid_lines = 0_u64;
        let mut skipped_lines = 0_u64;
        for line in complete.split(|byte| *byte == b'\n') {
            // Validate the entire record, including any ignored JSON fields.
            let Ok(line) = std::str::from_utf8(line) else {
                skipped_lines += 1;
                continue;
            };
            if line.trim().is_empty() {
                continue;
            }
            match serde_json::from_str::<Line<T>>(line) {
                Ok(parsed) if parsed.v == LINE_VERSION => {
                    if apply(parsed.r).is_err() {
                        skipped_lines += 1;
                    } else {
                        valid_lines += 1;
                    }
                }
                _ => skipped_lines += 1,
            }
        }
        (valid_lines, skipped_lines)
    }

    fn append_line<T: Serialize>(&self, table: Table, record: &T) -> CacheResult<()> {
        let path = self.dir.join(table.file_name());
        let mut encoded = serde_json::to_string(&Line {
            v: LINE_VERSION,
            r: record,
        })
        .map_err(|error| CacheError::InvalidRow {
            field: table.file_name(),
            message: format!("could not serialize record: {error}"),
        })?;
        encoded.push('\n');
        let mut file = OpenOptions::new()
            .create(true)
            .read(true)
            .append(true)
            .open(&path)
            .map_err(|error| io_error("open table log for append", &path, &error))?;
        let mut incomplete_tail = false;
        if file
            .metadata()
            .map_err(|error| io_error("read table log size", &path, &error))?
            .len()
            > 0
        {
            file.seek(SeekFrom::End(-1))
                .map_err(|error| io_error("seek table log tail", &path, &error))?;
            let mut last = [0];
            file.read_exact(&mut last)
                .map_err(|error| io_error("read table log tail", &path, &error))?;
            if last != *b"\n" {
                incomplete_tail = true;
                // Preserve an interrupted record as evidence, but never join
                // the next acknowledged record to its malformed tail.
                file.write_all(b"\n")
                    .map_err(|error| io_error("terminate incomplete log line", &path, &error))?;
            }
        }
        file.write_all(encoded.as_bytes())
            .map_err(|error| io_error("append table log", &path, &error))?;
        if table == Table::AuditLog {
            // An authorized write relies on this record before its remote SQL
            // submission. Surface delayed write errors before reporting success.
            file.sync_all()
                .map_err(|error| io_error("sync audit log", &path, &error))?;
        }
        let idx = table.index();
        self.table_line_counts[idx].set(self.table_line_counts[idx].get().saturating_add(1));
        if incomplete_tail {
            // The preceding tail may itself become a valid record after its
            // terminating newline. Reload it rather than keeping an old fold.
            self.invalidate();
        }
        Ok(())
    }
}

fn io_error(action: &str, path: &Path, error: &std::io::Error) -> CacheError {
    CacheError::Io {
        message: format!("{action} {}: {error}", path.display()),
    }
}

impl ReceiptHistory for FileCache {
    fn recent_receipts(
        &self,
        profile_id: &str,
        command_id: Option<&str>,
        limit: u8,
    ) -> CacheResult<Vec<ReceiptSummary>> {
        self.matching_receipts(profile_id, command_id, None, limit)
    }
}

impl StatementReceiptHistory for FileCache {
    fn matching_receipts(
        &self,
        profile_id: &str,
        command_id: Option<&str>,
        statement_handle: Option<&str>,
        limit: u8,
    ) -> CacheResult<Vec<ReceiptSummary>> {
        self.with_read(|| {
            self.ensure_table_loaded(Table::QueryReceipts)?;
            self.inner
                .matching_receipts(profile_id, command_id, statement_handle, limit)
        })
    }
}

impl crate::ReceiptTraceLookup for FileCache {
    fn receipt_ids_for_trace(&self, trace_id: &str) -> CacheResult<Vec<String>> {
        self.with_read(|| {
            self.ensure_table_loaded(Table::QueryReceipts)?;
            self.inner.receipt_ids_for_trace(trace_id)
        })
    }
}

impl CacheBackend for FileCache {
    fn schema_version(&self) -> SchemaVersion {
        self.inner.schema_version()
    }

    fn skipped_lines(&self) -> u64 {
        FileCache::skipped_lines(self)
    }

    fn compact(&self) -> CacheResult<CompactionReport> {
        self.compact_upsert_tables()
    }

    fn apply_retention(&self, policy: &RetentionPolicy) -> CacheResult<u64> {
        self.with_mutation(|| {
            if policy.max_receipts_per_profile.is_some() {
                self.ensure_table_loaded(Table::QueryReceipts)?;
                self.ensure_table_loaded(Table::PartitionMetadata)?;
            }
            if policy.max_snapshots_per_scope.is_some() {
                self.ensure_table_loaded(Table::CatalogSnapshots)?;
            }
            let evicted = self.inner.apply_retention_in_memory(policy);
            if evicted > 0 {
                if policy.max_receipts_per_profile.is_some() {
                    let receipts = self.inner.all_query_receipts();
                    self.rewrite_table_atomic(Table::QueryReceipts, &receipts)?;
                    self.table_line_counts[Table::QueryReceipts.index()]
                        .set(u64::try_from(receipts.len()).unwrap_or(u64::MAX));
                    let partitions = self.inner.all_partition_metadata();
                    self.rewrite_table_atomic(Table::PartitionMetadata, &partitions)?;
                    self.table_line_counts[Table::PartitionMetadata.index()]
                        .set(u64::try_from(partitions.len()).unwrap_or(u64::MAX));
                }
                if policy.max_snapshots_per_scope.is_some() {
                    let snapshots = self.inner.all_catalog_snapshots();
                    self.rewrite_table_atomic(Table::CatalogSnapshots, &snapshots)?;
                    self.table_line_counts[Table::CatalogSnapshots.index()]
                        .set(u64::try_from(snapshots.len()).unwrap_or(u64::MAX));
                }
            }
            Ok(evicted)
        })
    }

    fn upsert_profile(&self, record: ProfileRecord) -> CacheResult<()> {
        self.with_mutation(|| {
            self.ensure_table_loaded(Table::Profiles)?;
            self.inner.upsert_profile(record.clone())?;
            self.append_line(Table::Profiles, &record)?;
            self.maybe_lazy_compact_upsert(Table::Profiles, |inner| {
                inner.profiles().unwrap_or_default()
            })
        })
    }

    fn profile(&self, profile_id: &str) -> CacheResult<Option<ProfileRecord>> {
        self.with_read(|| {
            self.ensure_table_loaded(Table::Profiles)?;
            self.inner.profile(profile_id)
        })
    }

    fn profiles(&self) -> CacheResult<Vec<ProfileRecord>> {
        self.with_read(|| {
            self.ensure_table_loaded(Table::Profiles)?;
            self.inner.profiles()
        })
    }

    fn insert_catalog_snapshot(&self, record: CatalogSnapshotRecord) -> CacheResult<()> {
        self.with_mutation(|| {
            self.ensure_table_loaded(Table::CatalogSnapshots)?;
            self.inner.insert_catalog_snapshot(record.clone())?;
            self.append_line(Table::CatalogSnapshots, &record)
        })
    }

    fn catalog_snapshot(&self, snapshot_id: &str) -> CacheResult<Option<CatalogSnapshotRecord>> {
        self.with_read(|| {
            self.ensure_table_loaded(Table::CatalogSnapshots)?;
            self.inner.catalog_snapshot(snapshot_id)
        })
    }

    fn latest_catalog_snapshot(
        &self,
        profile_id: &str,
        database_name: Option<&str>,
        schema_name: Option<&str>,
    ) -> CacheResult<Option<CatalogSnapshotRecord>> {
        self.with_read(|| {
            self.ensure_table_loaded(Table::CatalogSnapshots)?;
            self.inner
                .latest_catalog_snapshot(profile_id, database_name, schema_name)
        })
    }

    fn catalog_snapshots(
        &self,
        profile_id: &str,
        database_name: Option<&str>,
        schema_name: Option<&str>,
    ) -> CacheResult<Vec<CatalogSnapshotRecord>> {
        self.with_read(|| {
            self.ensure_table_loaded(Table::CatalogSnapshots)?;
            self.inner
                .catalog_snapshots(profile_id, database_name, schema_name)
        })
    }

    fn upsert_dataset_manifest(&self, record: DatasetManifestRecord) -> CacheResult<()> {
        self.with_mutation(|| {
            self.ensure_table_loaded(Table::DatasetManifests)?;
            self.inner.upsert_dataset_manifest(record.clone())?;
            self.append_line(Table::DatasetManifests, &record)?;
            self.maybe_lazy_compact_upsert(
                Table::DatasetManifests,
                InMemoryCache::all_dataset_manifests,
            )
        })
    }

    fn dataset_manifest(&self, dataset_id: &str) -> CacheResult<Option<DatasetManifestRecord>> {
        self.with_read(|| {
            self.ensure_table_loaded(Table::DatasetManifests)?;
            self.inner.dataset_manifest(dataset_id)
        })
    }

    fn dataset_ids(&self) -> CacheResult<Vec<String>> {
        self.with_read(|| {
            self.ensure_table_loaded(Table::DatasetManifests)?;
            self.inner.dataset_ids()
        })
    }

    fn upsert_query_plan(&self, record: QueryPlanRecord) -> CacheResult<()> {
        self.with_mutation(|| {
            self.ensure_table_loaded(Table::QueryPlans)?;
            self.inner.upsert_query_plan(record.clone())?;
            self.append_line(Table::QueryPlans, &record)?;
            self.maybe_lazy_compact_upsert(Table::QueryPlans, InMemoryCache::all_query_plans)
        })
    }

    fn query_plan(&self, plan_id: &str) -> CacheResult<Option<QueryPlanRecord>> {
        self.with_read(|| {
            self.ensure_table_loaded(Table::QueryPlans)?;
            self.inner.query_plan(plan_id)
        })
    }

    fn append_query_receipt(&self, record: QueryReceiptRecord) -> CacheResult<()> {
        self.with_mutation(|| {
            self.ensure_table_loaded(Table::QueryReceipts)?;
            self.inner.append_query_receipt(record.clone())?;
            self.append_line(Table::QueryReceipts, &record)
        })
    }

    fn query_receipt(&self, receipt_id: &str) -> CacheResult<Option<QueryReceiptRecord>> {
        self.with_read(|| {
            self.ensure_table_loaded(Table::QueryReceipts)?;
            self.inner.query_receipt(receipt_id)
        })
    }

    fn latest_successful_receipt(&self, plan_id: &str) -> CacheResult<Option<QueryReceiptRecord>> {
        self.with_read(|| {
            self.ensure_table_loaded(Table::QueryReceipts)?;
            self.inner.latest_successful_receipt(plan_id)
        })
    }

    fn receipt_by_snowflake_query_id(
        &self,
        profile_id: &str,
        snowflake_query_id: &str,
    ) -> CacheResult<Option<QueryReceiptRecord>> {
        self.with_read(|| {
            self.ensure_table_loaded(Table::QueryReceipts)?;
            self.inner
                .receipt_by_snowflake_query_id(profile_id, snowflake_query_id)
        })
    }

    fn append_partition_metadata(&self, record: PartitionMetadataRecord) -> CacheResult<()> {
        self.with_mutation(|| {
            self.ensure_table_loaded(Table::PartitionMetadata)?;
            self.inner.append_partition_metadata(record.clone())?;
            self.append_line(Table::PartitionMetadata, &record)
        })
    }

    fn partitions_for_receipt(
        &self,
        receipt_id: &str,
    ) -> CacheResult<Vec<PartitionMetadataRecord>> {
        self.with_read(|| {
            self.ensure_table_loaded(Table::PartitionMetadata)?;
            self.inner.partitions_for_receipt(receipt_id)
        })
    }

    fn append_export(&self, record: ExportRecord) -> CacheResult<()> {
        self.with_mutation(|| {
            self.ensure_table_loaded(Table::Exports)?;
            self.inner.append_export(record.clone())?;
            self.append_line(Table::Exports, &record)
        })
    }

    fn exports_for_receipt(&self, receipt_id: &str) -> CacheResult<Vec<ExportRecord>> {
        self.with_read(|| {
            self.ensure_table_loaded(Table::Exports)?;
            self.inner.exports_for_receipt(receipt_id)
        })
    }

    fn export(&self, export_id: &str) -> CacheResult<Option<ExportRecord>> {
        self.with_read(|| {
            self.ensure_table_loaded(Table::Exports)?;
            self.inner.export(export_id)
        })
    }

    fn append_cost_history(&self, record: CostHistoryRecord) -> CacheResult<()> {
        self.with_mutation(|| {
            self.ensure_table_loaded(Table::CostHistory)?;
            self.inner.append_cost_history(record.clone())?;
            self.append_line(Table::CostHistory, &record)
        })
    }

    fn cost_history_for_profile(&self, profile_id: &str) -> CacheResult<Vec<CostHistoryRecord>> {
        self.with_read(|| {
            self.ensure_table_loaded(Table::CostHistory)?;
            self.inner.cost_history_for_profile(profile_id)
        })
    }

    fn append_replay_bundle(&self, record: OfflineReplayBundleRecord) -> CacheResult<()> {
        self.with_mutation(|| {
            self.ensure_table_loaded(Table::ReplayBundles)?;
            self.inner.append_replay_bundle(record.clone())?;
            self.append_line(Table::ReplayBundles, &record)
        })
    }

    fn append_audit_event(&self, record: AuditEventRecord) -> CacheResult<()> {
        self.with_mutation(|| {
            self.ensure_table_loaded(Table::AuditLog)?;
            self.inner.append_audit_event(record.clone())?;
            self.append_line(Table::AuditLog, &record)
        })
    }

    fn audit_events(&self) -> CacheResult<Vec<AuditEventRecord>> {
        self.with_read(|| {
            self.ensure_table_loaded(Table::AuditLog)?;
            self.inner.audit_events()
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ContentAddress, VerifiedPayload};
    use std::sync::atomic::{AtomicU64, Ordering};

    fn temp_dir(label: &str) -> PathBuf {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let nonce = COUNTER.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|elapsed| elapsed.as_nanos())
            .unwrap_or(0);
        std::env::temp_dir().join(format!("fsnow-file-cache-{label}-{pid}-{nanos}-{nonce}"))
    }

    fn payload(text: &str) -> VerifiedPayload {
        VerifiedPayload {
            canonical: text.to_owned(),
            address: ContentAddress::blake3(text.as_bytes()),
        }
    }

    fn receipt(id: &str, plan: &str, outcome: &str, created_at_ms: u64) -> QueryReceiptRecord {
        QueryReceiptRecord {
            receipt_id: id.to_owned(),
            plan_id: plan.to_owned(),
            profile_id: "demo".to_owned(),
            command_id: "query.run".to_owned(),
            trace_id: format!("trace-{id}"),
            outcome_kind: outcome.to_owned(),
            receipt_state: "completed".to_owned(),
            statement_handle: Some(format!("handle-{id}")),
            snowflake_query_id: Some(format!("qid-{id}")),
            request_id: Some(format!("req-{id}")),
            row_count: Some(3),
            receipt: payload(&format!("{{\"receipt\":\"{id}\"}}")),
            created_at_ms,
        }
    }

    fn audit(id: &str, created_at_ms: u64) -> AuditEventRecord {
        AuditEventRecord {
            event_id: id.to_owned(),
            receipt_id: None,
            command_id: "query.run".to_owned(),
            trace_id: "trace".to_owned(),
            event_kind: "statement_executed".to_owned(),
            event_json: "{}".to_owned(),
            created_at_ms,
        }
    }

    fn plan(id: &str, version: u64) -> QueryPlanRecord {
        QueryPlanRecord {
            plan_id: id.to_owned(),
            profile_id: "demo".to_owned(),
            dataset_id: None,
            mode: "raw_sql".to_owned(),
            normalized_sql_hash: format!("hash-{version}"),
            normalized_sql_redacted: format!("select {version}"),
            bindings_shape_json: "{}".to_owned(),
            safety_class: "read".to_owned(),
            estimated_row_limit: Some(10),
            requires_export: false,
            created_at_ms: version,
        }
    }

    fn snapshot(id: &str, captured_at_ms: u64) -> CatalogSnapshotRecord {
        CatalogSnapshotRecord {
            snapshot_id: id.to_owned(),
            profile_id: "demo".to_owned(),
            source_kind: "information_schema".to_owned(),
            database_name: Some("DB".to_owned()),
            schema_name: Some("PUBLIC".to_owned()),
            captured_at_ms,
            payload: payload(&format!("{{\"snapshot\":\"{id}\"}}")),
        }
    }

    fn partition(receipt_id: &str) -> PartitionMetadataRecord {
        PartitionMetadataRecord {
            receipt_id: receipt_id.to_owned(),
            partition_index: 0,
            row_count: 3,
            compressed_bytes: None,
            uncompressed_bytes: None,
            payload_hash: None,
            content_encoding: None,
        }
    }

    /// One of every record the CLI writes, with a duplicate receipt id so
    /// first-write-wins is part of what is compared.
    #[cfg(feature = "frankensqlite")]
    fn fill(backend: &dyn CacheBackend) -> CacheResult<()> {
        backend.upsert_query_plan(QueryPlanRecord {
            plan_id: "plan-a".to_owned(),
            profile_id: "demo".to_owned(),
            dataset_id: None,
            mode: "raw_sql".to_owned(),
            normalized_sql_hash: "hash-a".to_owned(),
            normalized_sql_redacted: "select 1".to_owned(),
            bindings_shape_json: "[]".to_owned(),
            safety_class: "read".to_owned(),
            estimated_row_limit: Some(10),
            requires_export: false,
            created_at_ms: 5,
        })?;
        backend.append_query_receipt(receipt("r1", "plan-a", "ok", 10))?;
        backend.append_query_receipt(receipt("r2", "plan-a", "ok", 20))?;
        backend.append_query_receipt(receipt("r1", "plan-a", "error", 30))?;
        backend.append_partition_metadata(PartitionMetadataRecord {
            receipt_id: "r1".to_owned(),
            partition_index: 0,
            row_count: 3,
            compressed_bytes: Some(10),
            uncompressed_bytes: Some(30),
            payload_hash: Some("p0".to_owned()),
            content_encoding: None,
        })?;
        backend.append_export(ExportRecord {
            export_id: "x1".to_owned(),
            receipt_id: "r1".to_owned(),
            export_kind: crate::ExportKind::LocalCsv,
            target_uri_redacted: "file:///tmp/out.csv".to_owned(),
            content_address: ContentAddress::blake3(b"a,b\n"),
            row_count: Some(1),
            created_at_ms: 40,
        })?;
        for (id, schema, at) in [("s1", "PUBLIC", 50), ("s2", "ANALYTICS", 60)] {
            backend.insert_catalog_snapshot(CatalogSnapshotRecord {
                snapshot_id: id.to_owned(),
                profile_id: "demo".to_owned(),
                source_kind: "information_schema".to_owned(),
                database_name: Some("DB".to_owned()),
                schema_name: Some(schema.to_owned()),
                captured_at_ms: at,
                payload: payload(&format!("{{\"snapshot\":\"{id}\"}}")),
            })?;
        }
        backend.upsert_dataset_manifest(DatasetManifestRecord {
            dataset_id: "events".to_owned(),
            profile_id: "demo".to_owned(),
            snapshot_id: Some("s1".to_owned()),
            database_name: "DB".to_owned(),
            schema_name: "PUBLIC".to_owned(),
            object_name: "EVENTS".to_owned(),
            rights_class: "internal".to_owned(),
            default_limit: 100,
            max_rows_without_export: 1_000,
            manifest: payload("{\"dataset\":\"events\"}"),
            created_at_ms: 70,
        })?;
        backend.append_audit_event(audit("e2", 200))?;
        backend.append_audit_event(audit("e1", 100))?;
        Ok(())
    }

    /// Every lookup the CLI makes, as one comparable value.
    #[cfg(feature = "frankensqlite")]
    fn lookups(backend: &dyn CacheBackend) -> CacheResult<String> {
        Ok(format!(
            "{:?}",
            (
                backend.query_plan("plan-a")?,
                backend.query_receipt("r1")?,
                backend.latest_successful_receipt("plan-a")?,
                backend.receipt_by_snowflake_query_id("demo", "qid-r2")?,
                backend.partitions_for_receipt("r1")?,
                backend.exports_for_receipt("r1")?,
                backend.export("x1")?,
                backend.latest_catalog_snapshot("demo", Some("DB"), None)?,
                backend.catalog_snapshots("demo", None, None)?,
                backend.dataset_manifest("events")?,
                backend.dataset_ids()?,
                backend.audit_events()?,
            )
        ))
    }

    /// Bead oj0.40: the file store and the FrankenSQLite store answer every
    /// lookup alike for the same writes, and replaying a file store into an
    /// empty FrankenSQLite store reproduces it (a second replay changes
    /// nothing).
    #[cfg(feature = "frankensqlite")]
    #[test]
    fn the_file_and_sqlite_stores_answer_alike_and_a_replay_reproduces_one() -> CacheResult<()> {
        let dir = temp_dir("parity");
        let file = FileCache::open(&dir)?;
        let sqlite = crate::FrankenSqliteCache::open_memory()?;
        fill(&file)?;
        fill(&sqlite)?;
        let expected = lookups(&file)?;
        assert_eq!(lookups(&sqlite)?, expected);

        let imported = crate::FrankenSqliteCache::open_memory()?;
        assert_ne!(lookups(&imported)?, expected, "an empty store differs");
        let reopened = FileCache::open(&dir)?;
        assert_eq!(reopened.replay_into(&imported)?, 0);
        assert_eq!(lookups(&imported)?, expected);
        assert_eq!(reopened.replay_into(&imported)?, 0);
        assert_eq!(lookups(&imported)?, expected);
        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn reopening_existing_export_lines_recovers_each_receipt() -> CacheResult<()> {
        let dir = temp_dir("export-occurrences");
        let cache = FileCache::open(&dir)?;
        crate::tests::append_export_occurrences(&cache)?;
        drop(cache);
        let reopened = FileCache::open(&dir)?;
        crate::tests::assert_export_occurrences(&reopened)?;
        let _ = fs::remove_dir_all(dir);
        Ok(())
    }

    #[test]
    fn reopened_cache_recovers_receipts_from_the_trace_without_an_audit_event() -> CacheResult<()> {
        use crate::ReceiptTraceLookup;
        let dir = temp_dir("trace-recovery");
        let cache = FileCache::open(&dir)?;
        let mut record = receipt("recovered", "plan", "error", 10);
        record.trace_id = "Trace-id".to_owned();
        cache.append_query_receipt(record)?;
        drop(cache);
        let reopened = FileCache::open(&dir)?;
        assert_eq!(reopened.receipt_ids_for_trace("Trace-id")?, ["recovered"]);
        assert!(reopened.receipt_ids_for_trace("trace-id")?.is_empty());
        let _ = fs::remove_dir_all(dir);
        Ok(())
    }

    #[test]
    fn file_cache_persists_across_reopen_and_keeps_first_write() -> CacheResult<()> {
        let dir = temp_dir("reopen");
        {
            let cache = FileCache::open(&dir)?;
            cache.append_query_receipt(receipt("r1", "plan-a", "ok", 10))?;
            cache.append_query_receipt(receipt("r2", "plan-a", "ok", 20))?;
            // Duplicate receipt id: append-only ledgers keep the first write.
            cache.append_query_receipt(receipt("r1", "plan-a", "error", 30))?;
            cache.append_audit_event(audit("e2", 200))?;
            cache.append_audit_event(audit("e1", 100))?;
            cache.upsert_dataset_manifest(DatasetManifestRecord {
                dataset_id: "ds".to_owned(),
                profile_id: "demo".to_owned(),
                snapshot_id: Some("snap".to_owned()),
                database_name: "DB".to_owned(),
                schema_name: "PUBLIC".to_owned(),
                object_name: "T".to_owned(),
                rights_class: "restricted".to_owned(),
                default_limit: 1000,
                max_rows_without_export: 50_000,
                manifest: payload("{\"v\":1}"),
                created_at_ms: 1,
            })?;
            cache.upsert_dataset_manifest(DatasetManifestRecord {
                dataset_id: "ds".to_owned(),
                profile_id: "demo".to_owned(),
                snapshot_id: Some("snap2".to_owned()),
                database_name: "DB".to_owned(),
                schema_name: "PUBLIC".to_owned(),
                object_name: "T".to_owned(),
                rights_class: "restricted".to_owned(),
                default_limit: 1000,
                max_rows_without_export: 50_000,
                manifest: payload("{\"v\":2}"),
                created_at_ms: 2,
            })?;
        }

        let reopened = FileCache::open(&dir)?;
        assert_eq!(reopened.skipped_lines(), 0);
        let r1 = reopened
            .query_receipt("r1")?
            .ok_or_else(|| CacheError::NotFound {
                entity: "query_receipt",
                id: "r1".to_owned(),
            })?;
        assert_eq!(r1.outcome_kind, "ok", "first write wins across reopen");
        assert_eq!(r1.created_at_ms, 10);
        let latest = reopened
            .latest_successful_receipt("plan-a")?
            .ok_or_else(|| CacheError::NotFound {
                entity: "query_receipt",
                id: "plan-a".to_owned(),
            })?;
        assert_eq!(latest.receipt_id, "r2");
        let events = reopened.audit_events()?;
        assert_eq!(
            events
                .iter()
                .map(|e| e.event_id.as_str())
                .collect::<Vec<_>>(),
            vec!["e1", "e2"],
            "audit events replay in chronological order"
        );
        let manifest = reopened
            .dataset_manifest("ds")?
            .ok_or_else(|| CacheError::NotFound {
                entity: "dataset_manifest",
                id: "ds".to_owned(),
            })?;
        assert_eq!(
            manifest.snapshot_id.as_deref(),
            Some("snap2"),
            "manifests upsert (last write wins)"
        );
        assert_eq!(reopened.query_receipt("missing")?, None);

        let audit_path = dir.join("query_audit_log.jsonl");
        let audit_log = fs::read_to_string(&audit_path)
            .map_err(|e| io_error("read audit log", &audit_path, &e))?;
        assert_eq!(audit_log.lines().count(), 2, "one line per appended event");

        fs::remove_dir_all(&dir).ok();
        Ok(())
    }

    #[test]
    fn file_cache_skips_malformed_lines_instead_of_failing_open() -> CacheResult<()> {
        let dir = temp_dir("malformed");
        {
            let cache = FileCache::open(&dir)?;
            cache.append_query_receipt(receipt("good", "plan", "ok", 1))?;
        }
        let path = dir.join("query_receipts.jsonl");
        let mut file = OpenOptions::new()
            .append(true)
            .open(&path)
            .map_err(|e| io_error("open query receipts", &path, &e))?;
        file.write_all(b"{this is not json}\n{\"v\":99,\"r\":{}}\n")
            .map_err(|e| io_error("write junk receipts", &path, &e))?;
        drop(file);

        let reopened = FileCache::open(&dir)?;
        assert_eq!(reopened.skipped_lines(), 2);
        assert!(reopened.query_receipt("good")?.is_some());
        fs::remove_dir_all(&dir).ok();
        Ok(())
    }

    #[test]
    fn file_cache_rejects_tampered_content_addresses_on_write() -> CacheResult<()> {
        let dir = temp_dir("tamper");
        let cache = FileCache::open(&dir)?;
        let mut bad = receipt("bad", "plan", "ok", 1);
        bad.receipt.address.digest_hex = "00".to_owned();
        assert!(matches!(
            cache.append_query_receipt(bad),
            Err(CacheError::HashMismatch { .. })
        ));
        assert!(
            !dir.join("query_receipts.jsonl").exists(),
            "a rejected record must not reach the log"
        );
        fs::remove_dir_all(&dir).ok();
        Ok(())
    }

    #[test]
    fn file_cache_round_trips_catalog_snapshots_and_orders_newest_first() -> CacheResult<()> {
        let dir = temp_dir("snapshots");
        {
            let cache = FileCache::open(&dir)?;
            let snap = |id: &str, time: u64| CatalogSnapshotRecord {
                snapshot_id: id.to_owned(),
                profile_id: "demo".to_owned(),
                source_kind: "information_schema".to_owned(),
                database_name: Some("DB".to_owned()),
                schema_name: Some("PUBLIC".to_owned()),
                captured_at_ms: time,
                payload: payload(&format!("{{\"id\":\"{id}\"}}")),
            };
            cache.insert_catalog_snapshot(snap("snap-1", 100))?;
            cache.insert_catalog_snapshot(snap("snap-2", 200))?;
        }

        let reopened = FileCache::open(&dir)?;
        let snapshots = reopened.catalog_snapshots("demo", Some("DB"), Some("PUBLIC"))?;
        let ids: Vec<_> = snapshots.into_iter().map(|s| s.snapshot_id).collect();
        assert_eq!(ids, vec!["snap-2", "snap-1"]);
        fs::remove_dir_all(&dir).ok();
        Ok(())
    }

    #[test]
    fn file_cache_loads_tables_lazily_and_compacts_superseded_upserts() -> CacheResult<()> {
        let dir = temp_dir("lazy-compact");
        {
            let cache = FileCache::open(&dir)?;
            assert_eq!(cache.loaded_table_count(), 0);
            cache.append_query_receipt(receipt("r1", "plan-a", "ok", 10))?;
            assert_eq!(
                cache.loaded_table_count(),
                1,
                "only query_receipts is loaded"
            );
            cache.append_audit_event(audit("e1", 100))?;
            assert_eq!(cache.loaded_table_count(), 2);

            for version in 0..80_u64 {
                cache.upsert_dataset_manifest(DatasetManifestRecord {
                    dataset_id: "events".to_owned(),
                    profile_id: "demo".to_owned(),
                    snapshot_id: Some(format!("snap-{version}")),
                    database_name: "DB".to_owned(),
                    schema_name: "PUBLIC".to_owned(),
                    object_name: "EVENTS".to_owned(),
                    rights_class: "internal".to_owned(),
                    default_limit: 100,
                    max_rows_without_export: 1_000,
                    manifest: payload(&format!("{{\"v\":{version}}}")),
                    created_at_ms: version,
                })?;
            }
        }

        // Lazy compaction should have rewritten dataset_manifests.jsonl once superseded lines >= 64.
        let manifest_lines = fs::read_to_string(dir.join("dataset_manifests.jsonl"))
            .map_err(|e| io_error("read dataset manifests", &dir, &e))?
            .lines()
            .count();
        assert!(
            manifest_lines < 20,
            "expected lazy compaction to shrink 80 upserts, got {manifest_lines} lines"
        );

        let reopened = FileCache::open(&dir)?;
        assert_eq!(reopened.loaded_table_count(), 0);
        let manifest =
            reopened
                .dataset_manifest("events")?
                .ok_or_else(|| CacheError::NotFound {
                    entity: "dataset_manifest",
                    id: "events".to_owned(),
                })?;
        assert_eq!(manifest.snapshot_id.as_deref(), Some("snap-79"));
        assert_eq!(
            reopened.loaded_table_count(),
            1,
            "reading dataset_manifest must not load query_receipts or audit_log"
        );

        let report = reopened.compact()?;
        assert_eq!(report.lines_after, 1);
        let final_lines = fs::read_to_string(dir.join("dataset_manifests.jsonl"))
            .map_err(|e| io_error("read dataset manifests", &dir, &e))?
            .lines()
            .count();
        assert_eq!(final_lines, 1);

        // Audit log remains untouched.
        assert_eq!(reopened.audit_events()?.len(), 1);
        fs::remove_dir_all(&dir).ok();
        Ok(())
    }

    #[test]
    fn file_cache_retention_policy_evicts_oldest_receipts_and_snapshots_preserving_audit()
    -> CacheResult<()> {
        let dir = temp_dir("retention");
        let cache = FileCache::open(&dir)?;
        for idx in 1..=5_u64 {
            cache.append_query_receipt(receipt(&format!("r{idx}"), "plan-a", "ok", idx * 10))?;
            cache.insert_catalog_snapshot(CatalogSnapshotRecord {
                snapshot_id: format!("s{idx}"),
                profile_id: "demo".to_owned(),
                source_kind: "information_schema".to_owned(),
                database_name: Some("DB".to_owned()),
                schema_name: Some("PUBLIC".to_owned()),
                captured_at_ms: idx * 100,
                payload: payload(&format!("{{\"snap\":{idx}}}")),
            })?;
        }
        cache.append_audit_event(audit("e1", 1))?;

        let evicted = cache.apply_retention(&RetentionPolicy {
            max_receipts_per_profile: Some(2),
            max_snapshots_per_scope: Some(2),
        })?;
        assert_eq!(evicted, 6);

        let reopened = FileCache::open(&dir)?;
        assert!(reopened.query_receipt("r1")?.is_none());
        assert!(reopened.query_receipt("r3")?.is_none());
        assert!(reopened.query_receipt("r4")?.is_some());
        assert!(reopened.query_receipt("r5")?.is_some());
        let snaps = reopened.catalog_snapshots("demo", Some("DB"), Some("PUBLIC"))?;
        let snap_ids: Vec<_> = snaps.into_iter().map(|s| s.snapshot_id).collect();
        assert_eq!(snap_ids, vec!["s5", "s4"]);
        assert_eq!(reopened.audit_events()?.len(), 1);
        fs::remove_dir_all(&dir).ok();
        Ok(())
    }

    #[test]
    fn file_cache_compaction_preserves_other_handles_writes() -> CacheResult<()> {
        let dir = temp_dir("multi-handle-compact");
        let first = FileCache::open(&dir)?;
        let second = FileCache::open(&dir)?;
        first.upsert_query_plan(plan("a", 0))?;
        first.upsert_query_plan(plan("a", 1))?;
        second.upsert_query_plan(plan("b", 0))?;

        // first loaded its table before b existed. Manual compaction must
        // refresh before replacing the log, not discard the other handle's row.
        assert_eq!(first.compact()?.tables_rewritten, 1);
        assert_eq!(first.query_plan("b")?, Some(plan("b", 0)));
        second.upsert_query_plan(plan("a", 2))?;
        assert_eq!(first.query_plan("a")?, Some(plan("a", 2)));

        for version in 3..80 {
            if version == 30 {
                second.upsert_query_plan(plan("c", 1))?;
            }
            first.upsert_query_plan(plan("a", version))?;
        }
        let lines = fs::read_to_string(dir.join("query_plans.jsonl"))
            .map_err(|error| io_error("read compacted plans", &dir, &error))?
            .lines()
            .count();
        assert!(
            lines < 30,
            "lazy compaction must have run, got {lines} lines"
        );
        let reopened = FileCache::open(&dir)?;
        for cache in [&first, &second, &reopened] {
            assert_eq!(cache.query_plan("a")?, Some(plan("a", 79)));
            assert_eq!(cache.query_plan("b")?, Some(plan("b", 0)));
            assert_eq!(cache.query_plan("c")?, Some(plan("c", 1)));
        }
        fs::remove_dir_all(&dir).ok();
        Ok(())
    }

    #[test]
    fn file_cache_retention_refreshes_and_invalidates_other_handles() -> CacheResult<()> {
        let dir = temp_dir("multi-handle-retention");
        let first = FileCache::open(&dir)?;
        let second = FileCache::open(&dir)?;
        for (id, time) in [("old", 1), ("middle", 2)] {
            first.append_query_receipt(receipt(id, "plan-a", "ok", time))?;
            first.append_partition_metadata(partition(id))?;
            first.insert_catalog_snapshot(snapshot(id, time))?;
        }
        first.append_audit_event(audit("first", 1))?;
        second.append_query_receipt(receipt("new", "plan-a", "ok", 3))?;
        second.append_partition_metadata(partition("new"))?;
        second.insert_catalog_snapshot(snapshot("new", 3))?;
        second.append_audit_event(audit("second", 2))?;
        let audit_path = dir.join("query_audit_log.jsonl");
        let audit_before = fs::read(&audit_path)
            .map_err(|error| io_error("read audit log", &audit_path, &error))?;
        assert_eq!(
            first.apply_retention(&RetentionPolicy {
                max_receipts_per_profile: Some(1),
                max_snapshots_per_scope: Some(1),
            })?,
            4
        );
        let reopened = FileCache::open(&dir)?;
        for cache in [&first, &second, &reopened] {
            assert!(cache.query_receipt("old")?.is_none());
            assert!(cache.query_receipt("middle")?.is_none());
            assert_eq!(
                cache.query_receipt("new")?,
                Some(receipt("new", "plan-a", "ok", 3))
            );
            assert!(cache.partitions_for_receipt("old")?.is_empty());
            assert_eq!(cache.partitions_for_receipt("new")?, vec![partition("new")]);
            assert_eq!(
                cache.catalog_snapshots("demo", None, None)?,
                vec![snapshot("new", 3)]
            );
            assert_eq!(
                cache.audit_events()?,
                vec![audit("first", 1), audit("second", 2)]
            );
        }
        assert_eq!(
            fs::read(&audit_path).map_err(|error| io_error(
                "read audit log",
                &audit_path,
                &error
            ))?,
            audit_before
        );
        fs::remove_dir_all(&dir).ok();
        Ok(())
    }

    #[test]
    fn file_cache_failed_mutations_reload_actual_persisted_state() -> CacheResult<()> {
        let dir = temp_dir("failed-mutation");
        let cache = FileCache::open(&dir)?;
        cache.upsert_query_plan(plan("saved", 1))?;
        let path = dir.join("query_plans.jsonl");
        let backup = dir.join("query_plans.backup");
        fs::rename(&path, &backup).map_err(|error| io_error("park plans", &path, &error))?;
        fs::create_dir(&path).map_err(|error| io_error("block plans append", &path, &error))?;
        assert!(cache.upsert_query_plan(plan("unsaved", 2)).is_err());
        fs::rename(&path, dir.join("blocked-plans"))
            .map_err(|error| io_error("park blocked plans", &path, &error))?;
        fs::rename(&backup, &path).map_err(|error| io_error("restore plans", &path, &error))?;
        assert_eq!(cache.query_plan("saved")?, Some(plan("saved", 1)));
        assert!(
            cache.query_plan("unsaved")?.is_none(),
            "failed append must not publish an in-memory row"
        );

        cache.append_query_receipt(receipt("old", "plan-a", "ok", 1))?;
        cache.append_query_receipt(receipt("new", "plan-a", "ok", 2))?;
        let blocked_temp = dir.join("query_receipts.jsonl.tmp");
        fs::create_dir(&blocked_temp)
            .map_err(|error| io_error("block retention rewrite", &blocked_temp, &error))?;
        assert!(
            cache
                .apply_retention(&RetentionPolicy {
                    max_receipts_per_profile: Some(1),
                    max_snapshots_per_scope: None,
                })
                .is_err()
        );
        assert!(
            cache.query_receipt("old")?.is_some(),
            "failed retention must restore the on-disk view"
        );
        assert!(cache.query_receipt("new")?.is_some());
        fs::remove_dir_all(&dir).ok();
        Ok(())
    }

    #[test]
    fn file_cache_isolates_an_interrupted_append_before_the_next_record() -> CacheResult<()> {
        let dir = temp_dir("append-tail");
        let cache = FileCache::open(&dir)?;
        let path = dir.join("query_audit_log.jsonl");
        fs::write(&path, b"{\"v\":1,\"r\":")
            .map_err(|error| io_error("plant interrupted append", &path, &error))?;
        cache.append_audit_event(audit("complete", 1))?;
        assert_eq!(cache.audit_events()?, vec![audit("complete", 1)]);
        let reopened = FileCache::open(&dir)?;
        assert_eq!(reopened.audit_events()?, vec![audit("complete", 1)]);
        assert_eq!(reopened.skipped_lines(), 1);
        fs::remove_dir_all(&dir).ok();
        Ok(())
    }

    #[test]
    fn file_cache_recovers_an_interrupted_utf8_append_without_losing_audit_records()
    -> CacheResult<()> {
        let dir = temp_dir("utf8-append-tail");
        {
            let cache = FileCache::open(&dir)?;
            cache.append_audit_event(audit("before", 1))?;
        }
        let path = dir.join("query_audit_log.jsonl");
        let mut file = OpenOptions::new()
            .append(true)
            .open(&path)
            .map_err(|error| io_error("open audit log", &path, &error))?;
        // The first two bytes of the three-byte UTF-8 encoding of 雪.
        file.write_all(b"{\"v\":1,\"r\":{\"event_id\":\"\xe9\x9b")
            .map_err(|error| io_error("plant interrupted UTF-8 append", &path, &error))?;
        drop(file);
        let interrupted = fs::read(&path)
            .map_err(|error| io_error("read interrupted audit log", &path, &error))?;

        let cache = FileCache::open(&dir)?;
        assert_eq!(cache.audit_events()?, vec![audit("before", 1)]);
        assert_eq!(cache.skipped_lines(), 0, "the incomplete tail is ignored");
        let before_replay = InMemoryCache::new();
        assert_eq!(cache.replay_into(&before_replay)?, 0);
        assert_eq!(before_replay.audit_events()?, vec![audit("before", 1)]);

        cache.append_audit_event(audit("after-雪", 2))?;
        let persisted =
            fs::read(&path).map_err(|error| io_error("read recovered audit log", &path, &error))?;
        assert!(
            persisted.starts_with(&interrupted),
            "recovery must preserve every byte of the append-only audit log"
        );
        assert_eq!(persisted.get(interrupted.len()), Some(&b'\n'));
        let expected = vec![audit("before", 1), audit("after-雪", 2)];
        assert_eq!(cache.audit_events()?, expected);

        let reopened = FileCache::open(&dir)?;
        assert_eq!(reopened.audit_events()?, expected);
        assert_eq!(reopened.skipped_lines(), 1);
        let replayed = InMemoryCache::new();
        assert_eq!(reopened.replay_into(&replayed)?, 1);
        assert_eq!(replayed.audit_events()?, expected);
        fs::remove_dir_all(&dir).ok();
        Ok(())
    }

    #[test]
    fn file_cache_skips_a_complete_invalid_utf8_record_and_preserves_surrounding_rows()
    -> CacheResult<()> {
        let dir = temp_dir("invalid-utf8-line");
        {
            let cache = FileCache::open(&dir)?;
            cache.append_audit_event(audit("before", 1))?;
            cache.append_audit_event(audit("after-雪", 3))?;
        }
        let path = dir.join("query_audit_log.jsonl");
        let original =
            fs::read(&path).map_err(|error| io_error("read audit log", &path, &error))?;
        let first_line_len = original
            .iter()
            .position(|byte| *byte == b'\n')
            .ok_or_else(|| CacheError::Io {
                message: "the seeded audit log must contain a complete record".to_owned(),
            })?
            + 1;
        let mut damaged = original[..first_line_len].to_vec();
        // Otherwise-valid audit JSON: lossy decoding would invent a third event.
        damaged.extend_from_slice(
            b"{\"v\":1,\"r\":{\"event_id\":\"bad\xff\",\"receipt_id\":null,\
              \"command_id\":\"query.run\",\"trace_id\":\"trace\",\
              \"event_kind\":\"statement_executed\",\"event_json\":\"{}\",\
              \"created_at_ms\":2}}\n",
        );
        // Unknown fields must not hide invalid UTF-8 from a derived deserializer.
        damaged.extend_from_slice(
            b"{\"v\":1,\"r\":{\"event_id\":\"bad-extension\",\"receipt_id\":null,\
              \"command_id\":\"query.run\",\"trace_id\":\"trace\",\
              \"event_kind\":\"statement_executed\",\"event_json\":\"{}\",\
              \"created_at_ms\":2},\"ignored\":\"\xff\"}\n",
        );
        damaged.extend_from_slice(&original[first_line_len..]);
        fs::write(&path, &damaged)
            .map_err(|error| io_error("plant invalid UTF-8 record", &path, &error))?;

        let cache = FileCache::open(&dir)?;
        assert_eq!(
            cache.audit_events()?,
            vec![audit("before", 1), audit("after-雪", 3)]
        );
        assert_eq!(cache.skipped_lines(), 2);
        cache.append_audit_event(audit("last", 4))?;
        let persisted =
            fs::read(&path).map_err(|error| io_error("read appended audit log", &path, &error))?;
        assert!(
            persisted.starts_with(&damaged),
            "invalid bytes remain as append-only evidence"
        );

        let expected = vec![audit("before", 1), audit("after-雪", 3), audit("last", 4)];
        let reopened = FileCache::open(&dir)?;
        assert_eq!(reopened.audit_events()?, expected);
        assert_eq!(reopened.skipped_lines(), 2);
        let replayed = InMemoryCache::new();
        assert_eq!(reopened.replay_into(&replayed)?, 2);
        assert_eq!(replayed.audit_events()?, expected);
        fs::remove_dir_all(&dir).ok();
        Ok(())
    }

    #[test]
    fn file_cache_replay_releases_its_lock_before_calling_another_handle() -> CacheResult<()> {
        let dir = temp_dir("same-store-replay");
        let source = FileCache::open(&dir)?;
        source.upsert_query_plan(plan("a", 1))?;
        source.append_audit_event(audit("event", 1))?;
        let replay_dir = dir.clone();
        let (done_tx, done_rx) = std::sync::mpsc::channel();
        let replay = std::thread::spawn(move || {
            let result = (|| {
                let from = FileCache::open(&replay_dir)?;
                let to = FileCache::open(&replay_dir)?;
                from.replay_into(&to)
            })();
            let _ = done_tx.send(result);
        });
        let skipped = done_rx
            .recv_timeout(std::time::Duration::from_secs(10))
            .map_err(|error| CacheError::Io {
                message: format!("replay deadlocked or failed to report: {error}"),
            })??;
        replay.join().map_err(|_| CacheError::Io {
            message: "replay thread panicked".to_owned(),
        })?;
        assert_eq!(skipped, 0);
        assert_eq!(source.query_plan("a")?, Some(plan("a", 1)));
        assert_eq!(source.audit_events()?, vec![audit("event", 1)]);
        fs::remove_dir_all(&dir).ok();
        Ok(())
    }

    #[test]
    fn file_cache_serializes_large_concurrent_appends() -> CacheResult<()> {
        const WRITERS: u64 = 4;
        const RECORDS: u64 = 6;
        let dir = temp_dir("concurrent-appends");
        let barrier = std::sync::Arc::new(std::sync::Barrier::new(WRITERS as usize));
        let mut writers = Vec::new();
        for writer in 0..WRITERS {
            let dir = dir.clone();
            let barrier = std::sync::Arc::clone(&barrier);
            writers.push(std::thread::spawn(move || -> CacheResult<()> {
                barrier.wait();
                let cache = FileCache::open(&dir)?;
                for row in 0..RECORDS {
                    let mut event =
                        audit(&format!("writer-{writer}-{row}"), writer * RECORDS + row);
                    // Larger than normal I/O buffers: write_all may need
                    // several writes, all of which must hold the same lock.
                    event.event_json = format!("{{\"text\":\"{}\"}}", "x".repeat(65_536));
                    cache.append_audit_event(event)?;
                }
                Ok(())
            }));
        }
        for writer in writers {
            writer.join().map_err(|_| CacheError::Io {
                message: "cache writer panicked".to_owned(),
            })??;
        }
        let reopened = FileCache::open(&dir)?;
        let events = reopened.audit_events()?;
        assert_eq!(events.len() as u64, WRITERS * RECORDS);
        for writer in 0..WRITERS {
            for row in 0..RECORDS {
                let expected = format!("writer-{writer}-{row}");
                let found = events
                    .iter()
                    .find(|event| event.event_id == expected)
                    .ok_or(CacheError::NotFound {
                        entity: "audit_event",
                        id: expected,
                    })?;
                assert_eq!(
                    found.event_json,
                    format!("{{\"text\":\"{}\"}}", "x".repeat(65_536))
                );
            }
        }
        assert_eq!(reopened.skipped_lines(), 0);
        fs::remove_dir_all(&dir).ok();
        Ok(())
    }
}
