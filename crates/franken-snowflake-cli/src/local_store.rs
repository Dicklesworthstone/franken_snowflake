//! The CLI's local store: where receipts, the append-only audit log, catalog
//! snapshots, and dataset manifests live between invocations.
//!
//! Backed by [`franken_snowflake_cache::FileCache`] under the platform data
//! directory (`FRANKEN_SNOWFLAKE_DATA_DIR` overrides it), or by FrankenSQLite
//! with `FRANKEN_SNOWFLAKE_STORE=sqlite` (the `sqlite-store` build). Every
//! command that needs the store opens it lazily; a store that cannot be opened
//! degrades to a typed warning or a `FSNOW-7001` error, never a fabricated
//! result.

use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

#[cfg(not(test))]
use franken_snowflake_cache::default_data_dir;
use franken_snowflake_cache::{
    AuditEventRecord, CacheError, ContentAddress, DATA_DIR_ENV, FileCache, StatementReceiptHistory,
};

/// `FRANKEN_SNOWFLAKE_STORE`: the local store backend, `file` (the default:
/// append-only JSONL logs) or `sqlite` (FrankenSQLite, in a build with the
/// `sqlite-store` feature). The first `sqlite` open imports the JSONL store
/// in the same directory, once (reality-check bead oj0.40).
pub const STORE_ENV: &str = "FRANKEN_SNOWFLAKE_STORE";
/// The FrankenSQLite database file inside the data directory.
#[cfg(feature = "sqlite-store")]
pub const SQLITE_STORE_FILE: &str = "store.sqlite3";
/// Written once the JSONL store was imported into the database.
#[cfg(feature = "sqlite-store")]
pub const SQLITE_IMPORT_MARKER: &str = "store.sqlite3.imported";

/// Which local store backend a process uses.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StoreBackend {
    /// The append-only JSONL store.
    File,
    /// The FrankenSQLite store.
    Sqlite,
}

impl StoreBackend {
    /// The backend a `FRANKEN_SNOWFLAKE_STORE` value names (unset or empty:
    /// the file store).
    ///
    /// # Errors
    /// Any other value.
    pub fn from_setting(value: Option<&str>) -> Result<Self, StoreError> {
        match value.map(str::trim).filter(|value| !value.is_empty()) {
            None | Some("file") => Ok(Self::File),
            Some("sqlite") => Ok(Self::Sqlite),
            Some(other) => Err(StoreError::Open(format!(
                "{STORE_ENV} must be file or sqlite (got {other})"
            ))),
        }
    }

    /// Resolve the backend for `dir`: honours an explicit `FRANKEN_SNOWFLAKE_STORE`
    /// setting, or when unset in a `sqlite-store` build, automatically selects
    /// `Sqlite` if `store.sqlite3` is already present in `dir`.
    ///
    /// # Errors
    /// An invalid `FRANKEN_SNOWFLAKE_STORE` value.
    pub fn resolve_for_dir(value: Option<&str>, dir: &Path) -> Result<Self, StoreError> {
        match value.map(str::trim).filter(|value| !value.is_empty()) {
            Some("file") => Ok(Self::File),
            Some("sqlite") => Ok(Self::Sqlite),
            None => {
                #[cfg(feature = "sqlite-store")]
                if dir.join(SQLITE_STORE_FILE).exists() {
                    return Ok(Self::Sqlite);
                }
                #[cfg(not(feature = "sqlite-store"))]
                let _ = dir;
                Ok(Self::File)
            }
            Some(other) => Err(StoreError::Open(format!(
                "{STORE_ENV} must be file or sqlite (got {other})"
            ))),
        }
    }

    /// The setting's spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::File => "file",
            Self::Sqlite => "sqlite",
        }
    }
}

/// An opened local store plus the directory it lives in.
pub struct Store {
    /// The store: the same repository contract whichever backend it is.
    pub cache: Box<dyn StatementReceiptHistory>,
    /// Which backend is open.
    pub backend: StoreBackend,
    /// Cached skipped-line count if pre-computed (prefer [`Store::skipped_lines`]).
    pub skipped_lines: u64,
    /// Resolved data directory.
    pub dir: PathBuf,
}

impl Store {
    /// Number of unreadable log lines skipped when loading the store (scans all
    /// table logs on demand for `FileCache`; `0` for `FrankenSqliteCache`).
    #[must_use]
    pub fn skipped_lines(&self) -> u64 {
        self.cache.skipped_lines().max(self.skipped_lines)
    }
}

/// Why the local store could not be opened.
#[derive(Debug)]
pub enum StoreError {
    /// No data directory could be derived (no override, no HOME/APPDATA).
    NoDataDir,
    /// The directory or its logs could not be opened.
    Open(String),
}

impl StoreError {
    /// Human-readable, secret-free explanation with the repair hint inline.
    pub fn message(&self) -> String {
        match self {
            Self::NoDataDir => format!(
                "no local data directory could be resolved; set {DATA_DIR_ENV} to a writable directory"
            ),
            Self::Open(detail) => format!("local store could not be opened: {detail}"),
        }
    }
}

/// The data directory this process uses. Unit tests get a per-process temp
/// directory so they never touch (or race on) the developer's real store; the
/// workspace forbids mutating the process environment in tests, so this is the
/// isolation seam instead of an env override.
pub fn data_dir() -> Option<PathBuf> {
    #[cfg(test)]
    {
        Some(std::env::temp_dir().join(format!("fsnow-cli-tests-{}", std::process::id())))
    }
    #[cfg(not(test))]
    {
        default_data_dir()
    }
}

/// Open the local store at the resolved data directory, with the backend
/// `FRANKEN_SNOWFLAKE_STORE` names (or `Sqlite` if `store.sqlite3` exists in a
/// `sqlite-store` build).
pub fn open_store() -> Result<Store, StoreError> {
    let dir = data_dir().ok_or(StoreError::NoDataDir)?;
    let backend = StoreBackend::resolve_for_dir(std::env::var(STORE_ENV).ok().as_deref(), &dir)?;
    open_store_at(&dir, backend)
}

/// Open the store in `dir` with `backend`.
pub fn open_store_at(dir: &Path, backend: StoreBackend) -> Result<Store, StoreError> {
    match backend {
        StoreBackend::File => {
            let cache = FileCache::open(dir).map_err(open_error)?;
            Ok(Store {
                skipped_lines: 0,
                cache: Box::new(cache),
                backend,
                dir: dir.to_path_buf(),
            })
        }
        StoreBackend::Sqlite => open_sqlite(dir),
    }
}

fn open_error(error: impl std::fmt::Display) -> StoreError {
    StoreError::Open(error.to_string())
}

/// The FrankenSQLite store in `dir`. Its first open replays the JSONL store
/// found there into the database (idempotent, so an import interrupted before
/// its marker is written is simply redone).
#[cfg(feature = "sqlite-store")]
fn open_sqlite(dir: &Path) -> Result<Store, StoreError> {
    std::fs::create_dir_all(dir)
        .map_err(|error| StoreError::Open(format!("create {}: {error}", dir.display())))?;
    let database = dir.join(SQLITE_STORE_FILE);
    let cache = franken_snowflake_cache::FrankenSqliteCache::open_file(database.to_string_lossy())
        .map_err(open_error)?;
    let marker = dir.join(SQLITE_IMPORT_MARKER);
    if !marker.exists() {
        let not_replayed = FileCache::open(dir)
            .and_then(|file| file.replay_into(&cache))
            .map_err(open_error)?;
        std::fs::write(
            &marker,
            format!("{{\"imported_from\":\"jsonl\",\"lines_not_replayed\":{not_replayed}}}\n"),
        )
        .map_err(|error| StoreError::Open(format!("write {}: {error}", marker.display())))?;
    }
    Ok(Store {
        cache: Box::new(cache),
        backend: StoreBackend::Sqlite,
        skipped_lines: 0,
        dir: dir.to_path_buf(),
    })
}

#[cfg(not(feature = "sqlite-store"))]
fn open_sqlite(_dir: &Path) -> Result<Store, StoreError> {
    Err(StoreError::Open(format!(
        "{STORE_ENV}=sqlite needs a build with the sqlite-store feature"
    )))
}

/// Milliseconds since the Unix epoch (0 if the clock is before the epoch).
pub fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

/// Whole seconds since the Unix epoch.
pub fn now_unix_seconds() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|duration| i64::try_from(duration.as_secs()).ok())
        .unwrap_or(0)
}

/// Format Unix seconds as an RFC 3339 UTC timestamp (`YYYY-MM-DDTHH:MM:SSZ`)
/// without pulling a date-time crate into the production graph. Uses the
/// civil-from-days algorithm (Howard Hinnant), valid for the proleptic
/// Gregorian calendar.
pub fn rfc3339_utc(unix_seconds: i64) -> String {
    let days = unix_seconds.div_euclid(86_400);
    let secs_of_day = unix_seconds.rem_euclid(86_400);
    let (year, month, day) = civil_from_days(days);
    let hour = secs_of_day / 3600;
    let minute = (secs_of_day % 3600) / 60;
    let second = secs_of_day % 60;
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
}

fn civil_from_days(days: i64) -> (i64, i64, i64) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let year = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if month <= 2 { year + 1 } else { year };
    (year, month, day)
}

/// A UUID-shaped, per-invocation identifier: unique across runs (time + pid
/// + a caller-supplied seed) while still deterministic in shape for goldens.
pub fn invocation_id(seed: &str) -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| u128::from(elapsed.as_nanos() as u64))
        .unwrap_or(0);
    let pid = u128::from(std::process::id());
    let seed_hash = ContentAddress::blake3(seed.as_bytes()).digest_hex;
    let seed_bits = u128::from_str_radix(&seed_hash[..8], 16).unwrap_or(0);
    let mixed = nanos ^ (pid << 64) ^ (seed_bits << 96);
    format!(
        "{:08x}-{:04x}-4{:03x}-8{:03x}-{:012x}",
        (mixed >> 96) as u32,
        ((mixed >> 80) & 0xffff) as u16,
        ((mixed >> 68) & 0xfff) as u16,
        ((mixed >> 56) & 0xfff) as u16,
        (mixed & 0xffff_ffff_ffff) as u64,
    )
}

/// Append one audit event to the local store (no receipt attached). Used for
/// write refusals and other policy decisions an operator wants on the ledger.
/// Returns the event id.
pub fn append_audit(
    store: &Store,
    command_id: &str,
    trace_id: &str,
    event_kind: &str,
    event: &serde_json::Value,
    receipt_id: Option<&str>,
) -> Result<String, CacheError> {
    let created_at_ms = now_unix_ms();
    // Every audit event names the build that wrote it (reality-check bead H1),
    // and every string in it passes the shared redactor at this sink, whatever
    // the caller did (reality-check bead B5: the audit log is append-only).
    let mut event = event.clone();
    redact_json_strings(&mut event);
    if let Some(body) = event.as_object_mut() {
        body.insert(
            "build_git_sha".to_owned(),
            serde_json::Value::String(crate::BUILD_GIT_SHA.to_owned()),
        );
    }
    let event_json = serde_json::to_string(&event).unwrap_or_else(|_| "{}".to_owned());
    let event_id = format!(
        "evt-{}",
        ContentAddress::blake3(
            format!("{command_id}|{trace_id}|{event_kind}|{created_at_ms}|{event_json}").as_bytes()
        )
        .digest_hex
    );
    store.cache.append_audit_event(AuditEventRecord {
        event_id: event_id.clone(),
        receipt_id: receipt_id.map(str::to_owned),
        command_id: command_id.to_owned(),
        trace_id: trace_id.to_owned(),
        event_kind: event_kind.to_owned(),
        event_json,
        created_at_ms,
    })?;
    Ok(event_id)
}

fn redact_json_strings(value: &mut serde_json::Value) {
    match value {
        serde_json::Value::String(text) => {
            let redacted = franken_snowflake_core::redact::redact(text).into_owned();
            if redacted != *text {
                *text = redacted;
            }
        }
        serde_json::Value::Array(items) => items.iter_mut().for_each(redact_json_strings),
        serde_json::Value::Object(entries) => entries.values_mut().for_each(redact_json_strings),
        _ => {}
    }
}

/// BLAKE3 hex of any text (used for normalized-SQL hashes and plan ids).
pub fn blake3_hex(text: &str) -> String {
    ContentAddress::blake3(text.as_bytes()).digest_hex
}

/// Secret-free identity captured from the exact prepared SQL API request.
/// Only hashes and binding types survive submission; values are never stored.
#[cfg(feature = "live")]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RequestIdentity {
    pub sql_hash: String,
    pub request_fingerprint: String,
    pub bindings_shape_json: String,
    /// Nonsecret authority and output-format evidence from the exact request.
    pub observation_context: Option<serde_json::Value>,
}

/// Facts about a live execution, turned into a content-addressed receipt plus
/// partition evidence and an audit event by [`record_execution`]. SQL is stored
/// only as a redacted, compacted preview plus its hash. Existing-handle
/// observations use [`record_handle_observation`], which ignores these
/// submission-only SQL, request, and session fields because they are unknown.
#[cfg(feature = "live")]
pub struct ExecutionFacts<'a> {
    pub command_id: &'a str,
    pub profile: &'a str,
    pub trace_id: &'a str,
    pub sql_preview_redacted: &'a str,
    pub request_identity: Option<&'a RequestIdentity>,
    /// `None` when no handle was learned. An unanswered submission may already
    /// have been accepted; the terminal receipt's extra facts retain that
    /// uncertainty and its SQL API request ID for reconciliation.
    pub statement_handle: Option<&'a str>,
    pub sql_api_request_id: Option<&'a str>,
    /// The QUERY_TAG the statement ran with (reality-check bead L5).
    pub query_tag: Option<&'a str>,
    pub row_count: u64,
    pub partitions: &'a [(u32, u64, Option<u64>, Option<u64>)],
    pub columns: &'a [(String, String)],
    pub warehouse: Option<&'a str>,
    pub database: Option<&'a str>,
    pub schema: Option<&'a str>,
    pub role: Option<&'a str>,
    pub statement_timeout_seconds: u32,
    pub polls: u64,
    pub event_kind: &'a str,
    pub extra: serde_json::Value,
    /// What reached a bounded result envelope, when the command returns rows.
    /// Server execution can complete even when the client emits only a prefix.
    pub result_completeness: Option<ResultCompleteness>,
    /// `None` for a statement that completed with rows; otherwise how it ended.
    pub terminal_failure: Option<TerminalFailure<'a>>,
}

/// Counts that distinguish a complete server result from the prefix emitted
/// to a caller. A batch aggregates the counts and records each statement's
/// own cap separately; its aggregate `row_emit_cap` is therefore absent.
#[cfg(feature = "live")]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Serialize)]
pub struct ResultCompleteness {
    pub returned_rows: u64,
    pub fetched_rows: u64,
    pub partitions_fetched: u64,
    pub partition_count: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub row_emit_cap: Option<u64>,
    pub truncated: bool,
}

#[cfg(feature = "live")]
impl ResultCompleteness {
    pub const fn outcome_kind(self) -> &'static str {
        if self.truncated {
            "partial_success"
        } else {
            "success"
        }
    }
}

/// How a statement ended when it produced no rows: failed, cancelled, or
/// timed out (reality-check bead C6; the core cancel policy promises a receipt
/// for a user cancel).
#[cfg(feature = "live")]
#[derive(Clone, Copy)]
pub struct TerminalFailure<'a> {
    /// The SQL API's confirmed failure, separate from a local observation error.
    pub provider: Option<&'a franken_snowflake_core::error::ProviderStatementFailure>,
    /// Envelope vocabulary: `error`, `cancelled`, or `timeout`.
    pub outcome_kind: &'a str,
    /// Stable `FSNOW-*` code.
    pub error_code: &'a str,
    /// Already-redacted message.
    pub message: &'a str,
    /// Asupersync cancel kind, for cancellations.
    pub cancel_kind: Option<&'a str>,
}

/// Write the receipt, partition metadata, plan record, and audit event for one
/// live execution. Returns the receipt hash (the `receipt_id`).
#[cfg(feature = "live")]
pub fn record_execution(store: &Store, facts: &ExecutionFacts<'_>) -> Result<String, CacheError> {
    record_execution_with_origin(store, facts, ReceiptOrigin::Submission)
        .map(|(receipt, _audit)| receipt)
}

/// Record an explicitly handed-off read. Submission succeeded, but a running
/// handle is not a completed result and no rows were retrieved by this command.
/// Unlike a passive observation, this receipt knows the original request and
/// session and must retain them for later reconciliation.
#[cfg(feature = "live")]
pub(crate) fn record_statement_submission(
    store: &Store,
    facts: &ExecutionFacts<'_>,
    running: bool,
    statement_count: usize,
) -> Result<String, CacheError> {
    if !matches!(facts.command_id, "query.submit" | "query.recover") {
        return Err(CacheError::InvalidRow {
            field: "command_id",
            message: "submission handoff applies only to query.submit or query.recover".to_owned(),
        });
    }
    if facts
        .statement_handle
        .is_none_or(|handle| handle.trim().is_empty())
        || facts
            .sql_api_request_id
            .is_none_or(|request_id| request_id.trim().is_empty())
        || facts.request_identity.is_none()
    {
        return Err(CacheError::InvalidRow {
            field: "submission",
            message:
                "an accepted submission requires its handle, request ID, and exact request identity"
                    .to_owned(),
        });
    }
    if facts.terminal_failure.is_some()
        || facts.result_completeness.is_some()
        || facts.row_count != 0
        || !facts.partitions.is_empty()
    {
        return Err(CacheError::InvalidRow {
            field: "submission",
            message:
                "an accepted submission cannot claim a terminal failure or retrieved result rows"
                    .to_owned(),
        });
    }
    record_execution_with_origin(
        store,
        facts,
        ReceiptOrigin::SubmissionHandoff {
            running,
            statement_count,
        },
    )
    .map(|(receipt, _audit)| receipt)
}

/// A catalog scan can finish with incomplete metadata even when its individual
/// SQL statements completed. Preserve that command outcome in the receipt and
/// audit without labelling the TABLES statement's rows as truncated.
#[cfg(feature = "live")]
pub(crate) fn record_catalog_scan(
    store: &Store,
    facts: &ExecutionFacts<'_>,
    incomplete: bool,
) -> Result<String, CacheError> {
    if facts.command_id != "catalog.scan" {
        return Err(CacheError::InvalidRow {
            field: "command_id",
            message: "catalog coverage applies only to a catalog scan receipt".to_owned(),
        });
    }
    record_execution_with_origin(store, facts, ReceiptOrigin::CatalogScan { incomplete })
        .map(|(receipt, _audit)| receipt)
}

/// Record a passive GET of an existing statement without inventing its original
/// SQL, request ID, session, or execution time. The supplied handle identifies
/// the observation target; it is not evidence that this client submitted it.
#[cfg(feature = "live")]
pub(crate) fn record_handle_observation(
    store: &Store,
    facts: &ExecutionFacts<'_>,
    target_fingerprint: &str,
    running: bool,
) -> Result<String, CacheError> {
    if facts
        .statement_handle
        .is_none_or(|handle| handle.trim().is_empty())
    {
        return Err(CacheError::InvalidRow {
            field: "statement_handle",
            message: "an existing-statement observation requires its target handle".to_owned(),
        });
    }
    if target_fingerprint.trim().is_empty() {
        return Err(CacheError::InvalidRow {
            field: "target_fingerprint",
            message: "an existing-statement observation requires its target fingerprint".to_owned(),
        });
    }
    record_execution_with_origin(
        store,
        facts,
        ReceiptOrigin::Observation {
            target_fingerprint,
            running,
        },
    )
    .map(|(receipt, _audit)| receipt)
}

/// Record an explicit cancellation separately from execution and observation.
/// Acknowledging the cancel request does not prove the statement's final status,
/// original SQL, execution time, or result. Returns the receipt and audit IDs.
#[cfg(feature = "live")]
pub(crate) fn record_handle_cancellation(
    store: &Store,
    facts: &ExecutionFacts<'_>,
    target_fingerprint: &str,
    acknowledged: bool,
) -> Result<(String, String), CacheError> {
    if facts.command_id != "query.cancel"
        || facts
            .statement_handle
            .is_none_or(|handle| handle.trim().is_empty())
        || target_fingerprint.trim().is_empty()
    {
        return Err(CacheError::InvalidRow {
            field: "cancellation",
            message:
                "cancellation requires query.cancel, its target handle, and authority fingerprint"
                    .to_owned(),
        });
    }
    if acknowledged != facts.terminal_failure.is_none()
        || facts.row_count != 0
        || !facts.partitions.is_empty()
        || !facts.columns.is_empty()
        || facts.result_completeness.is_some()
    {
        return Err(CacheError::InvalidRow {
            field: "cancellation",
            message: "cancellation must retain its acknowledgement or failure without claiming result rows"
                .to_owned(),
        });
    }
    record_execution_with_origin(
        store,
        facts,
        ReceiptOrigin::Cancellation {
            target_fingerprint,
            acknowledged,
        },
    )
}

#[cfg(feature = "live")]
#[derive(Clone, Copy)]
enum ReceiptOrigin<'a> {
    Submission,
    SubmissionHandoff {
        running: bool,
        statement_count: usize,
    },
    CatalogScan {
        incomplete: bool,
    },
    Observation {
        target_fingerprint: &'a str,
        running: bool,
    },
    Cancellation {
        target_fingerprint: &'a str,
        acknowledged: bool,
    },
}

#[cfg(feature = "live")]
fn record_execution_with_origin(
    store: &Store,
    facts: &ExecutionFacts<'_>,
    origin: ReceiptOrigin<'_>,
) -> Result<(String, String), CacheError> {
    use franken_snowflake_cache::{
        PartitionMetadataRecord, QueryPlanRecord, QueryReceiptRecord, VerifiedPayload,
    };

    let observation = match origin {
        ReceiptOrigin::Submission
        | ReceiptOrigin::SubmissionHandoff { .. }
        | ReceiptOrigin::CatalogScan { .. } => None,
        ReceiptOrigin::Observation {
            target_fingerprint,
            running,
        } => Some((target_fingerprint, running)),
        ReceiptOrigin::Cancellation {
            target_fingerprint, ..
        } => Some((target_fingerprint, false)),
    };
    let passive = observation.is_some();
    let cancellation = matches!(origin, ReceiptOrigin::Cancellation { .. });
    let handed_off = matches!(origin, ReceiptOrigin::SubmissionHandoff { .. });
    let running = (observation.is_some_and(|(_, running)| running)
        || matches!(
            origin,
            ReceiptOrigin::SubmissionHandoff { running: true, .. }
        ))
        && facts.terminal_failure.is_none();
    let result_observed = !handed_off
        && (!passive
            || (!running
                && facts.terminal_failure.is_none()
                && facts.result_completeness.is_some()));
    let row_count = result_observed.then_some(facts.row_count);
    let result_completeness = result_observed
        .then_some(facts.result_completeness)
        .flatten();
    let request_identity = if passive {
        None
    } else {
        facts.request_identity
    };
    let sql_preview_redacted = (!passive).then_some(facts.sql_preview_redacted);
    let sql_api_request_id = if passive {
        None
    } else {
        facts.sql_api_request_id
    };
    let statement_status = if cancellation {
        "unknown"
    } else if let Some(failure) = facts.terminal_failure {
        failure
            .provider
            .and_then(|provider| match facts.statement_handle {
                Some(handle) => provider.status_for_handle(handle),
                None if !passive => Some(provider.status.as_str()),
                None => None,
            })
            .unwrap_or("unknown")
    } else if running {
        "running"
    } else {
        "completed"
    };
    let receipt_state = if let ReceiptOrigin::Cancellation { acknowledged, .. } = origin {
        if acknowledged {
            "cancellation_acknowledged"
        } else {
            "cancellation_unconfirmed"
        }
    } else if passive {
        match statement_status {
            "running" => "running",
            // Observing a completed handle now does not establish the original
            // execution time used by RESULT_SCAN's freshness checks.
            "completed" => "observed_completed",
            "failed" => "observed_failed",
            "timed_out" => "observed_timed_out",
            _ => "observation_failed",
        }
    } else {
        match facts.terminal_failure.map(|failure| failure.outcome_kind) {
            None if running => "running",
            None => "completed",
            Some("cancelled") => "cancelled",
            Some("timeout") => "timed_out",
            Some(_) => "failed",
        }
    };
    let created_at_ms = now_unix_ms();
    let catalog_incomplete = matches!(origin, ReceiptOrigin::CatalogScan { incomplete: true });
    let outcome_kind = if running && !handed_off {
        "partial_success"
    } else {
        facts.terminal_failure.map_or_else(
            || {
                if catalog_incomplete {
                    "partial_success"
                } else {
                    result_completeness.map_or("success", ResultCompleteness::outcome_kind)
                }
            },
            |failure| failure.outcome_kind,
        )
    };
    // A display preview can collapse literal whitespace or redact distinct
    // values to the same text. It is never the identity of a submitted query.
    let normalized_sql_hash = (!passive).then(|| {
        request_identity.map_or_else(
            || blake3_hex(facts.sql_preview_redacted),
            |identity| identity.sql_hash.clone(),
        )
    });
    let plan_id = match observation {
        Some((target_fingerprint, _)) => blake3_hex(
            &serde_json::json!([
                "existing_statement.v1",
                facts.profile,
                target_fingerprint,
                facts.statement_handle,
            ])
            .to_string(),
        ),
        None => request_identity.map_or_else(
            || {
                blake3_hex(
                    &serde_json::json!({
                        "identity_basis": "unsubmitted_preview.v1",
                        "profile": facts.profile,
                        "database": facts.database,
                        "schema": facts.schema,
                        "warehouse": facts.warehouse,
                        "role": facts.role,
                        "sql_preview_hash": normalized_sql_hash,
                    })
                    .to_string(),
                )
            },
            |identity| identity.request_fingerprint.clone(),
        ),
    };
    store.cache.upsert_query_plan(QueryPlanRecord {
        plan_id: plan_id.clone(),
        profile_id: facts.profile.to_owned(),
        dataset_id: None,
        mode: if passive {
            "existing_statement"
        } else {
            "raw_sql"
        }
        .to_owned(),
        // The plan table's SQL columns are non-nullable strings. Explicit
        // unavailable markers stay internal; the receipt uses JSON null.
        normalized_sql_hash: normalized_sql_hash
            .clone()
            .unwrap_or_else(|| "unknown:existing_statement.v1".to_owned()),
        normalized_sql_redacted: sql_preview_redacted
            .unwrap_or("[original SQL unavailable]")
            .to_owned(),
        bindings_shape_json: if passive {
            "null".to_owned()
        } else {
            request_identity.map_or_else(
                || "{}".to_owned(),
                |identity| identity.bindings_shape_json.clone(),
            )
        },
        safety_class: if passive {
            "unknown".to_owned()
        } else if matches!(facts.command_id, "query.write" | "export.copy") {
            "write".to_owned()
        } else {
            "read".to_owned()
        },
        estimated_row_limit: None,
        requires_export: false,
        created_at_ms,
    })?;

    let partitions_json: Vec<serde_json::Value> = facts
        .partitions
        .iter()
        .map(|(index, rows, compressed, uncompressed)| {
            serde_json::json!({
                "partition_index": index,
                "row_count": rows,
                "compressed_bytes": compressed,
                "uncompressed_bytes": uncompressed,
            })
        })
        .collect();
    let columns_json: Vec<serde_json::Value> = facts
        .columns
        .iter()
        .map(|(name, snowflake_type)| serde_json::json!({ "name": name, "type": snowflake_type }))
        .collect();
    // serde_json's Value::Object is key-sorted, so this canonical form is
    // deterministic regardless of insertion order.
    let mut receipt = serde_json::json!({
        "schema_version": "fsnow.query_receipt.v1",
        "command_id": facts.command_id,
        "profile_id": facts.profile,
        "trace_id": facts.trace_id,
        "plan_id": plan_id,
        "normalized_sql_hash": normalized_sql_hash,
        "identity_basis": if passive {
            "existing_statement.v1"
        } else if request_identity.is_some() && sql_api_request_id.is_some() {
            "submitted_request.v1"
        } else if request_identity.is_some() {
            "prepared_request.v1"
        } else {
            "unsubmitted_preview.v1"
        },
        "request_fingerprint": request_identity.map(|identity| &identity.request_fingerprint),
        "observation_context": request_identity.and_then(|identity| identity.observation_context.as_ref()),
        "sql_preview_redacted": sql_preview_redacted,
        "statement_handle": facts.statement_handle,
        "snowflake_query_id": facts.statement_handle,
        "sql_api_request_id": sql_api_request_id,
        "session": {
            "warehouse": if passive { None } else { facts.warehouse },
            "database": if passive { None } else { facts.database },
            "schema": if passive { None } else { facts.schema },
            "role": if passive { None } else { facts.role },
            "statement_timeout_seconds": (!passive).then_some(facts.statement_timeout_seconds),
            "query_tag": if passive { None } else { facts.query_tag },
        },
        "row_count": row_count,
        "partition_count": facts.partitions.len(),
        "partitions": partitions_json,
        "columns": columns_json,
        "budget_consumed": { "polls": facts.polls, "rows": facts.row_count },
        "outcome_kind": outcome_kind,
        "created_at_ms": created_at_ms,
        "extra": facts.extra,
        "build": {
            "version": env!("CARGO_PKG_VERSION"),
            "git_sha": crate::BUILD_GIT_SHA,
            "source_digest": env!("FSNOW_BUILD_SOURCE_DIGEST"),
        },
    });
    if let (Some((target_fingerprint, _)), Some(body)) = (observation, receipt.as_object_mut()) {
        body.insert("passive".to_owned(), serde_json::json!(!cancellation));
        body.insert("statements_submitted".to_owned(), serde_json::json!(0));
        body.insert("accepted_by_snowflake".to_owned(), serde_json::Value::Null);
        body.insert(
            "target_fingerprint".to_owned(),
            serde_json::json!(target_fingerprint),
        );
        body.insert(
            "statement_status".to_owned(),
            serde_json::json!(statement_status),
        );
        body.insert("receipt_state".to_owned(), serde_json::json!(receipt_state));
        body.insert(
            "original_execution_time_known".to_owned(),
            serde_json::json!(false),
        );
        if let Some(budget) = body
            .get_mut("budget_consumed")
            .and_then(serde_json::Value::as_object_mut)
        {
            budget.insert("statements_submitted".to_owned(), serde_json::json!(0));
        }
    }
    if let ReceiptOrigin::SubmissionHandoff {
        statement_count, ..
    } = origin
    {
        stamp_submission_handoff(
            &mut receipt,
            statement_status,
            receipt_state,
            statement_count,
        );
    }
    if let ReceiptOrigin::Cancellation { acknowledged, .. } = origin {
        stamp_cancellation(&mut receipt, acknowledged);
    }
    if let (Some(completeness), Some(body)) = (result_completeness, receipt.as_object_mut()) {
        body.insert(
            "result_completeness".to_owned(),
            serde_json::json!(completeness),
        );
    }
    // Failure receipts carry `error`; a completed result prefix never does.
    let mut crashpack_pointer = None;
    if let (Some(failure), Some(body)) = (facts.terminal_failure, receipt.as_object_mut()) {
        let crashpack_dir = store.dir.join("crashpacks");
        let pointer = franken_snowflake_core::outcome::build_and_write_failure_crashpack(
            Some(crashpack_dir.as_path()),
            facts.command_id,
            facts.profile,
            facts.trace_id,
            failure.outcome_kind,
            failure.error_code,
            failure.message,
            failure.cancel_kind,
            created_at_ms,
            vec![
                "receipt".to_owned(),
                "show".to_owned(),
                format!("--trace-id={}", facts.trace_id),
                "--json".to_owned(),
            ],
        );
        let mut error = serde_json::json!({
            "code": failure.error_code,
            "message": failure.message,
            "cancel_kind": failure.cancel_kind,
            "crashpack": &pointer,
        });
        if let Some(provider) = failure.provider {
            error["provider_failure"] = serde_json::json!(provider);
        }
        if passive {
            error["scope"] = serde_json::json!(if cancellation {
                "cancellation"
            } else {
                "observation"
            });
        }
        body.insert("error".to_owned(), error);
        crashpack_pointer = Some((failure, pointer));
    }
    let canonical = serde_json::to_string(&receipt).map_err(|error| CacheError::InvalidRow {
        field: "query_receipt",
        message: error.to_string(),
    })?;
    let address = ContentAddress::blake3(canonical.as_bytes());
    let receipt_id = address.digest_hex.clone();

    store.cache.append_query_receipt(QueryReceiptRecord {
        receipt_id: receipt_id.clone(),
        plan_id: plan_id.clone(),
        profile_id: facts.profile.to_owned(),
        command_id: facts.command_id.to_owned(),
        trace_id: facts.trace_id.to_owned(),
        outcome_kind: if outcome_kind == "success" {
            "ok"
        } else {
            outcome_kind
        }
        .to_owned(),
        receipt_state: receipt_state.to_owned(),
        statement_handle: facts.statement_handle.map(str::to_owned),
        snowflake_query_id: facts.statement_handle.map(str::to_owned),
        request_id: sql_api_request_id.map(str::to_owned),
        row_count,
        receipt: VerifiedPayload { canonical, address },
        created_at_ms,
    })?;
    if let Some((failure, pointer)) = crashpack_pointer {
        use franken_snowflake_cache::OfflineReplayBundleRecord;
        let bundle_json = serde_json::to_string(&serde_json::json!({
            "schema_version": "fsnow.crashpack_bundle.v1",
            "receipt_id": &receipt_id,
            "command_id": facts.command_id,
            "profile_id": facts.profile,
            "trace_id": facts.trace_id,
            "outcome_kind": failure.outcome_kind,
            "error_code": failure.error_code,
            "crashpack": &pointer,
            "created_at_ms": created_at_ms,
        }))
        .map_err(|error| CacheError::InvalidRow {
            field: "replay_bundle",
            message: error.to_string(),
        })?;
        let bundle_address = ContentAddress::blake3(bundle_json.as_bytes());
        let _ = store.cache.append_replay_bundle(OfflineReplayBundleRecord {
            bundle_id: format!("crashpack:{receipt_id}"),
            source_receipt_id: Some(receipt_id.clone()),
            snapshot_id: None,
            artifact_dir: store.dir.join("crashpacks").display().to_string(),
            manifest: VerifiedPayload {
                canonical: bundle_json,
                address: bundle_address,
            },
            created_at_ms,
        });
    }
    for (index, rows, compressed, uncompressed) in facts.partitions {
        store
            .cache
            .append_partition_metadata(PartitionMetadataRecord {
                receipt_id: receipt_id.clone(),
                partition_index: *index,
                row_count: *rows,
                compressed_bytes: *compressed,
                uncompressed_bytes: *uncompressed,
                payload_hash: None,
                content_encoding: None,
            })?;
    }
    let mut audit = serde_json::json!({
        "profile_id": facts.profile,
        "statement_handle": facts.statement_handle,
        "row_count": row_count,
        "normalized_sql_hash": normalized_sql_hash,
        "plan_id": plan_id,
        "outcome_kind": outcome_kind,
    });
    if let (Some((target_fingerprint, _)), Some(body)) = (observation, audit.as_object_mut()) {
        body.insert(
            "identity_basis".to_owned(),
            serde_json::json!("existing_statement.v1"),
        );
        body.insert(
            "target_fingerprint".to_owned(),
            serde_json::json!(target_fingerprint),
        );
        body.insert("passive".to_owned(), serde_json::json!(!cancellation));
        body.insert("statements_submitted".to_owned(), serde_json::json!(0));
        body.insert(
            "statement_status".to_owned(),
            serde_json::json!(statement_status),
        );
        body.insert("receipt_state".to_owned(), serde_json::json!(receipt_state));
    }
    if let ReceiptOrigin::SubmissionHandoff {
        statement_count, ..
    } = origin
    {
        stamp_submission_handoff(&mut audit, statement_status, receipt_state, statement_count);
    }
    if let ReceiptOrigin::Cancellation { acknowledged, .. } = origin {
        stamp_cancellation(&mut audit, acknowledged);
        if let Some(status) = facts
            .extra
            .get("cancel_status")
            .and_then(serde_json::Value::as_str)
        {
            audit["cancel_status"] = serde_json::json!(status);
        }
    }
    if let (Some(completeness), Some(body)) = (result_completeness, audit.as_object_mut()) {
        body.insert(
            "result_completeness".to_owned(),
            serde_json::json!(completeness),
        );
    }
    let audit_event_id = append_audit(
        store,
        facts.command_id,
        facts.trace_id,
        facts.event_kind,
        &audit,
        Some(&receipt_id),
    )?;
    Ok((receipt_id, audit_event_id))
}

#[cfg(feature = "live")]
fn stamp_cancellation(payload: &mut serde_json::Value, acknowledged: bool) {
    payload["acknowledged"] = serde_json::json!(acknowledged);
    payload["operation"] = serde_json::json!("cancel");
    payload["statement_status"] = serde_json::json!("unknown");
    payload["original_execution_time_known"] = serde_json::json!(false);
}

#[cfg(feature = "live")]
fn stamp_submission_handoff(
    payload: &mut serde_json::Value,
    statement_status: &str,
    receipt_state: &str,
    statement_count: usize,
) {
    let Some(body) = payload.as_object_mut() else {
        return;
    };
    for (key, value) in [
        ("accepted_by_snowflake", serde_json::json!(true)),
        ("submission_status", serde_json::json!("accepted")),
        ("statement_status", serde_json::json!(statement_status)),
        ("receipt_state", serde_json::json!(receipt_state)),
        ("execution_handed_off", serde_json::json!(true)),
        ("rows_included", serde_json::json!(false)),
        ("statements_submitted", serde_json::json!(statement_count)),
    ] {
        body.insert(key.to_owned(), value);
    }
    if let Some(budget) = body
        .get_mut("budget_consumed")
        .and_then(serde_json::Value::as_object_mut)
    {
        budget.insert(
            "statements_submitted".to_owned(),
            serde_json::json!(statement_count),
        );
    }
}

/// Nonsecret destination and session settings of a mutating statement.
/// Optional fields preserve an offline plan with incomplete configuration.
/// Values are used only in the keyed digest, never serialized into the audit.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WriteConfirmationTarget {
    pub account: Option<String>,
    pub user: Option<String>,
    pub warehouse: Option<String>,
    pub database: Option<String>,
    pub schema: Option<String>,
    pub role: Option<String>,
}

/// A dry run the write ladder issued a confirmation token for (reality-check
/// bead B4). Recorded on the append-only audit log; a `--confirm` must name one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IssuedConfirmation {
    /// Random, unguessable id; the token is `confirm:<kind>:<id>` and a
    /// confirmed write submits it as the SQL API `requestId`.
    pub confirm_id: String,
    pub profile: String,
    /// Keyed digest of the exact statement and destination/session settings
    /// ([`keyed_write_digest`]); the stored field name supports legacy reads.
    pub sql_digest: String,
    /// Statement-kind token (`insert`, `merge`, ...).
    pub statement_kind: String,
    pub issued_at_ms: u64,
}

const DRY_RUN_EVENT: &str = "write_dry_run";
const CONSUMED_EVENT: &str = "write_confirm_consumed";
const CONFIRM_KEY_FILE: &str = "write_confirm.key";
/// Confirmation records using this format bind exact SQL bytes and the
/// resolved destination/session. Earlier formats did not bind the target.
pub const EXACT_WRITE_DIGEST_PREFIX: &str = "exact-write-v2:";
/// Bound writes additionally bind each exact positional type and value.
pub const BOUND_WRITE_DIGEST_PREFIX: &str = "exact-write-v3:";

/// A fresh random UUID-shaped id from the OS random source.
///
/// # Errors
/// The OS random source failed.
pub fn random_id() -> Result<String, String> {
    let mut bytes = [0_u8; 16];
    getrandom::fill(&mut bytes).map_err(|error| format!("random source unavailable: {error}"))?;
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    let hex: String = bytes.iter().map(|byte| format!("{byte:02x}")).collect();
    Ok(format!(
        "{}-{}-{}-{}-{}",
        &hex[0..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..32]
    ))
}

/// The per-data-directory key for keyed SQL digests: 32 random bytes in
/// `<data dir>/write_confirm.key`, created on first use (owner-only on Unix).
fn confirm_key(store: &Store) -> Result<Vec<u8>, String> {
    let path = store.dir.join(CONFIRM_KEY_FILE);
    if let Ok(key) = std::fs::read(&path)
        && key.len() == 32
    {
        return Ok(key);
    }
    let mut key = [0_u8; 32];
    getrandom::fill(&mut key).map_err(|error| format!("random source unavailable: {error}"))?;
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    match options.open(&path) {
        Ok(mut file) => {
            use std::io::Write as _;
            file.write_all(&key)
                .map_err(|error| format!("cannot write {}: {error}", path.display()))?;
            Ok(key.to_vec())
        }
        // Another process created it first: use theirs.
        Err(_) => std::fs::read(&path)
            .ok()
            .filter(|key| key.len() == 32)
            .ok_or_else(|| format!("cannot create or read {}", path.display())),
    }
}

/// Versioned HMAC-SHA256 of the profile, exact SQL, and nonsecret execution
/// target. Presence and length framing distinguish missing settings and field
/// boundaries without normalizing quoted SQL identifiers. The audit log keeps
/// only this digest, so it cannot be used to test guesses at a secret in SQL.
///
/// # Errors
/// The key could not be created or read.
pub fn keyed_write_digest(
    store: &Store,
    profile: &str,
    sql: &str,
    target: &WriteConfirmationTarget,
) -> Result<String, String> {
    keyed_write_digest_with_bindings(store, profile, sql, target, std::iter::empty())
}

/// Versioned, keyed confirmation identity including typed positional values.
/// Ordering of JSON object fields is immaterial; the exact position, type and
/// value strings are significant. Unbound writes retain their v2 identity.
/// Values never leave this keyed digest or appear in audit records.
/// Callers supply validated wire bindings with unique positional keys.
///
/// # Errors
/// The key could not be created or read.
pub fn keyed_write_digest_with_bindings<'a>(
    store: &Store,
    profile: &str,
    sql: &str,
    target: &WriteConfirmationTarget,
    bindings: impl IntoIterator<Item = (&'a str, &'a str, &'a str)>,
) -> Result<String, String> {
    use hmac::{Hmac, KeyInit, Mac};
    let bindings: std::collections::BTreeMap<_, _> = bindings
        .into_iter()
        .map(|(position, kind, value)| (position, (kind, value)))
        .collect();
    let key = confirm_key(store)?;
    let mut mac = <Hmac<sha2::Sha256> as KeyInit>::new_from_slice(&key)
        .map_err(|error| format!("bad confirmation key: {error}"))?;
    let prefix = if bindings.is_empty() {
        mac.update(b"franken-snowflake/write-confirmation/exact-write-v2\0");
        EXACT_WRITE_DIGEST_PREFIX
    } else {
        mac.update(b"franken-snowflake/write-confirmation/exact-write-v3\0");
        BOUND_WRITE_DIGEST_PREFIX
    };
    for part in [
        Some(profile),
        Some(sql),
        target.account.as_deref(),
        target.user.as_deref(),
        target.warehouse.as_deref(),
        target.database.as_deref(),
        target.schema.as_deref(),
        target.role.as_deref(),
    ] {
        match part {
            Some(value) => {
                mac.update(&[1]);
                mac.update(&(value.len() as u64).to_be_bytes());
                mac.update(value.as_bytes());
            }
            None => mac.update(&[0]),
        }
    }
    if !bindings.is_empty() {
        mac.update(&(bindings.len() as u64).to_be_bytes());
        for (position, (kind, value)) in bindings {
            for part in [position, kind, value] {
                mac.update(&(part.len() as u64).to_be_bytes());
                mac.update(part.as_bytes());
            }
        }
    }
    let digest: String = mac
        .finalize()
        .into_bytes()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    Ok(format!("{prefix}{digest}"))
}

/// Record a dry run's confirmation on the audit log.
///
/// # Errors
/// The audit log could not be appended.
pub fn record_dry_run(
    store: &Store,
    trace_id: &str,
    issued: &IssuedConfirmation,
) -> Result<String, CacheError> {
    append_audit(
        store,
        "query.write",
        trace_id,
        DRY_RUN_EVENT,
        &serde_json::json!({
            "confirm_id": issued.confirm_id,
            "profile_id": issued.profile,
            "sql_digest": issued.sql_digest,
            "statement_kind": issued.statement_kind,
            "issued_at_ms": issued.issued_at_ms,
        }),
        None,
    )
}

fn audit_events_of(store: &Store, kind: &str) -> Vec<serde_json::Value> {
    store
        .cache
        .audit_events()
        .unwrap_or_default()
        .into_iter()
        .filter(|event| event.event_kind == kind)
        .filter_map(|event| serde_json::from_str(&event.event_json).ok())
        .collect()
}

/// The dry run a confirmation id names, if this store issued it.
#[must_use]
pub fn find_dry_run(store: &Store, confirm_id: &str) -> Option<IssuedConfirmation> {
    audit_events_of(store, DRY_RUN_EVENT)
        .into_iter()
        .find(|event| event["confirm_id"] == confirm_id)
        .map(|event| IssuedConfirmation {
            confirm_id: confirm_id.to_owned(),
            profile: event["profile_id"].as_str().unwrap_or_default().to_owned(),
            sql_digest: event["sql_digest"].as_str().unwrap_or_default().to_owned(),
            statement_kind: event["statement_kind"]
                .as_str()
                .unwrap_or_default()
                .to_owned(),
            issued_at_ms: event["issued_at_ms"].as_u64().unwrap_or(0),
        })
}

/// The receipt of the completed write that already used this confirmation, if
/// any (tokens are single-use once a write succeeds).
#[must_use]
pub fn confirmation_consumed_by(store: &Store, confirm_id: &str) -> Option<String> {
    audit_events_of(store, CONSUMED_EVENT)
        .into_iter()
        .find(|event| event["confirm_id"] == confirm_id)
        .map(|event| {
            event["receipt_hash"]
                .as_str()
                .unwrap_or_default()
                .to_owned()
        })
}

/// Record that a confirmed write completed, so its token cannot run it again.
///
/// # Errors
/// The audit log could not be appended.
#[cfg(any(feature = "live", test))]
pub fn record_confirmation_consumed(
    store: &Store,
    trace_id: &str,
    confirm_id: &str,
    receipt_hash: Option<&str>,
) -> Result<String, CacheError> {
    append_audit(
        store,
        "query.write",
        trace_id,
        CONSUMED_EVENT,
        &serde_json::json!({ "confirm_id": confirm_id, "receipt_hash": receipt_hash }),
        receipt_hash,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(feature = "live")]
    fn observation_store(name: &str) -> Store {
        Store {
            cache: Box::new(franken_snowflake_cache::InMemoryCache::new()),
            backend: StoreBackend::File,
            skipped_lines: 0,
            dir: std::env::temp_dir().join(format!(
                "fsnow-observation-{name}-{}-{}",
                std::process::id(),
                now_unix_ms()
            )),
        }
    }

    #[cfg(feature = "live")]
    fn observation_facts(handle: &str) -> ExecutionFacts<'_> {
        ExecutionFacts {
            command_id: "query.fetch",
            profile: "demo",
            trace_id: "observation-trace",
            // These are deliberately populated to prove that local connection
            // settings cannot masquerade as the unknown original request.
            sql_preview_redacted: "ORIGINAL_SQL_IS_NOT_KNOWN",
            request_identity: None,
            statement_handle: Some(handle),
            sql_api_request_id: Some("LOCAL_REQUEST_IS_NOT_THE_ORIGINAL"),
            query_tag: Some("LOCAL_QUERY_TAG"),
            row_count: 3,
            partitions: &[(0, 3, None, Some(64))],
            columns: &[],
            warehouse: Some("LOCAL_WAREHOUSE"),
            database: Some("LOCAL_DATABASE"),
            schema: Some("LOCAL_SCHEMA"),
            role: Some("LOCAL_ROLE"),
            statement_timeout_seconds: 60,
            polls: 1,
            event_kind: "statement_observed",
            extra: serde_json::json!({}),
            result_completeness: Some(ResultCompleteness {
                returned_rows: 3,
                fetched_rows: 3,
                partitions_fetched: 1,
                partition_count: 1,
                row_emit_cap: Some(100),
                truncated: false,
            }),
            terminal_failure: None,
        }
    }

    #[cfg(feature = "live")]
    #[test]
    fn submitted_handoff_preserves_request_identity_without_claiming_result_rows()
    -> Result<(), Box<dyn std::error::Error>> {
        let store = observation_store("submitted-handoff");
        let identity = RequestIdentity {
            sql_hash: "exact-sql-hash".to_owned(),
            request_fingerprint: "exact-request-hash".to_owned(),
            bindings_shape_json: r#"{"1":{"type":"TEXT","value_redacted":true}}"#.to_owned(),
            observation_context: None,
        };
        for (running, handle, expected_state) in [
            (true, "running-handoff", "running"),
            (false, "completed-handoff", "completed"),
        ] {
            let facts = ExecutionFacts {
                command_id: "query.submit",
                request_identity: Some(&identity),
                sql_preview_redacted: "SELECT ?",
                row_count: 0,
                partitions: &[],
                result_completeness: None,
                polls: 0,
                event_kind: "statement_submitted",
                ..observation_facts(handle)
            };
            let hash = record_statement_submission(&store, &facts, running, 1)?;
            let record = store
                .cache
                .query_receipt(&hash)?
                .ok_or("submission receipt")?;
            let body: serde_json::Value = serde_json::from_str(&record.receipt.canonical)?;
            assert_eq!(record.outcome_kind, "ok");
            assert_eq!(record.receipt_state, expected_state);
            assert_eq!(record.row_count, None);
            assert_eq!(record.plan_id, identity.request_fingerprint);
            assert_eq!(record.request_id.as_deref(), facts.sql_api_request_id);
            assert_eq!(record.statement_handle.as_deref(), Some(handle));
            assert_eq!(record.is_successful_result_scan_candidate(), !running);
            assert_eq!(
                store
                    .cache
                    .latest_successful_receipt(&record.plan_id)?
                    .is_some(),
                !running
            );
            assert_eq!(body["identity_basis"], "submitted_request.v1");
            assert_eq!(body["request_fingerprint"], identity.request_fingerprint);
            assert_eq!(body["normalized_sql_hash"], identity.sql_hash);
            assert_eq!(body["sql_preview_redacted"], "SELECT ?");
            assert_eq!(body["session"]["warehouse"], "LOCAL_WAREHOUSE");
            assert_eq!(body["session"]["role"], "LOCAL_ROLE");
            assert_eq!(body["session"]["query_tag"], "LOCAL_QUERY_TAG");
            assert_eq!(body["session"]["statement_timeout_seconds"], 60);
            assert_eq!(body["outcome_kind"], "success");
            assert_eq!(body["statement_status"], expected_state);
            assert_eq!(body["receipt_state"], expected_state);
            assert_eq!(body["accepted_by_snowflake"], true);
            assert_eq!(body["execution_handed_off"], true);
            assert_eq!(body["rows_included"], false);
            assert_eq!(body["statements_submitted"], 1);
            assert_eq!(body["budget_consumed"]["statements_submitted"], 1);
            assert!(body["row_count"].is_null());
            assert!(body.get("result_completeness").is_none());
            assert!(body.get("error").is_none());
            assert!(body.get("passive").is_none());
            assert!(store.cache.partitions_for_receipt(&hash)?.is_empty());
            let plan = store
                .cache
                .query_plan(&record.plan_id)?
                .ok_or("submission plan")?;
            assert_eq!(plan.safety_class, "read");
            assert_eq!(plan.mode, "raw_sql");
            assert_eq!(plan.bindings_shape_json, identity.bindings_shape_json);
            let audit = store.cache.audit_events()?;
            let event = audit
                .iter()
                .find(|event| event.receipt_id.as_deref() == Some(hash.as_str()))
                .ok_or("submission audit event")?;
            let event: serde_json::Value = serde_json::from_str(&event.event_json)?;
            assert_eq!(event["outcome_kind"], "success");
            assert_eq!(event["statement_status"], expected_state);
            assert_eq!(event["receipt_state"], expected_state);
            assert_eq!(event["accepted_by_snowflake"], true);
            assert!(event["row_count"].is_null());
        }
        Ok(())
    }

    #[cfg(feature = "live")]
    #[test]
    fn submitted_handoff_requires_accepted_identity_and_cannot_record_fetched_results()
    -> Result<(), Box<dyn std::error::Error>> {
        let store = observation_store("invalid-handoff");
        let identity = RequestIdentity {
            sql_hash: "sql-hash".to_owned(),
            request_fingerprint: "request-hash".to_owned(),
            bindings_shape_json: "{}".to_owned(),
            observation_context: None,
        };
        let facts = || ExecutionFacts {
            command_id: "query.submit",
            request_identity: Some(&identity),
            row_count: 0,
            partitions: &[],
            result_completeness: None,
            ..observation_facts("accepted-handle")
        };
        for invalid in [
            ExecutionFacts {
                command_id: "query.run",
                ..facts()
            },
            ExecutionFacts {
                statement_handle: None,
                ..facts()
            },
            ExecutionFacts {
                sql_api_request_id: None,
                ..facts()
            },
            ExecutionFacts {
                request_identity: None,
                ..facts()
            },
            ExecutionFacts {
                row_count: 3,
                ..facts()
            },
            ExecutionFacts {
                partitions: &[(0, 3, None, None)],
                ..facts()
            },
            ExecutionFacts {
                result_completeness: Some(ResultCompleteness::default()),
                ..facts()
            },
            ExecutionFacts {
                terminal_failure: Some(TerminalFailure {
                    provider: None,
                    outcome_kind: "timeout",
                    error_code: "FSNOW-5004",
                    message: "submission deadline expired",
                    cancel_kind: Some("Deadline"),
                }),
                ..facts()
            },
        ] {
            assert!(record_statement_submission(&store, &invalid, true, 1).is_err());
        }
        assert!(store.cache.audit_events()?.is_empty());
        Ok(())
    }

    #[cfg(feature = "live")]
    #[test]
    fn handle_observation_keeps_unknown_fields_null_and_disables_result_scan()
    -> Result<(), Box<dyn std::error::Error>> {
        let store = observation_store("completed");
        let identity = RequestIdentity {
            sql_hash: "NOT_THE_ORIGINAL_SQL_HASH".to_owned(),
            request_fingerprint: "NOT_THE_ORIGINAL_REQUEST".to_owned(),
            bindings_shape_json: "{\"1\":\"TEXT\"}".to_owned(),
            observation_context: Some(serde_json::json!({"must_not_be_adopted": true})),
        };
        let facts = ExecutionFacts {
            request_identity: Some(&identity),
            ..observation_facts("known-handle")
        };
        let hash = record_handle_observation(&store, &facts, "target-a", false)?;
        let record = store
            .cache
            .query_receipt(&hash)?
            .ok_or("observation receipt")?;
        let body: serde_json::Value = serde_json::from_str(&record.receipt.canonical)?;
        assert_eq!(record.receipt_state, "observed_completed");
        assert_eq!(record.outcome_kind, "ok");
        assert_eq!(record.row_count, Some(3));
        assert_eq!(record.request_id, None);
        assert_eq!(record.statement_handle.as_deref(), Some("known-handle"));
        assert!(!record.is_successful_result_scan_candidate());
        assert!(
            store
                .cache
                .latest_successful_receipt(&record.plan_id)?
                .is_none()
        );
        assert_eq!(body["identity_basis"], "existing_statement.v1");
        assert_eq!(body["statement_status"], "completed");
        assert_eq!(body["passive"], true);
        assert_eq!(body["statements_submitted"], 0);
        assert_eq!(body["budget_consumed"]["statements_submitted"], 0);
        assert_eq!(body["original_execution_time_known"], false);
        for field in [
            "normalized_sql_hash",
            "sql_preview_redacted",
            "request_fingerprint",
            "observation_context",
            "sql_api_request_id",
            "accepted_by_snowflake",
        ] {
            assert!(
                body.get(field).is_some_and(serde_json::Value::is_null),
                "{field}: {body}"
            );
        }
        for field in [
            "warehouse",
            "database",
            "schema",
            "role",
            "statement_timeout_seconds",
            "query_tag",
        ] {
            assert!(
                body["session"]
                    .get(field)
                    .is_some_and(serde_json::Value::is_null),
                "{field}: {body}"
            );
        }
        assert!(!record.receipt.canonical.contains("NOT_THE_ORIGINAL"));
        assert!(!record.receipt.canonical.contains("LOCAL_"));
        assert!(
            !record
                .receipt
                .canonical
                .contains("ORIGINAL_SQL_IS_NOT_KNOWN")
        );
        let plan = store
            .cache
            .query_plan(&record.plan_id)?
            .ok_or("observation plan")?;
        assert_eq!(plan.mode, "existing_statement");
        assert_eq!(plan.safety_class, "unknown");
        assert_eq!(plan.normalized_sql_hash, "unknown:existing_statement.v1");
        assert_eq!(plan.normalized_sql_redacted, "[original SQL unavailable]");
        assert_eq!(plan.bindings_shape_json, "null");
        assert_eq!(store.cache.partitions_for_receipt(&hash)?.len(), 1);
        let audit = store.cache.audit_events()?;
        assert_eq!(audit.len(), 1);
        let event: serde_json::Value = serde_json::from_str(&audit[0].event_json)?;
        assert_eq!(event["identity_basis"], "existing_statement.v1");
        assert_eq!(event["statements_submitted"], 0);

        // The existing submission path still records its exact known request
        // and remains eligible for RESULT_SCAN when it completes successfully.
        let submitted = record_execution(&store, &facts)?;
        let submitted = store
            .cache
            .query_receipt(&submitted)?
            .ok_or("submitted receipt")?;
        assert!(submitted.is_successful_result_scan_candidate());
        assert_ne!(record.plan_id, submitted.plan_id);
        let submitted: serde_json::Value = serde_json::from_str(&submitted.receipt.canonical)?;
        assert_eq!(submitted["identity_basis"], "submitted_request.v1");
        assert_eq!(submitted["normalized_sql_hash"], identity.sql_hash);
        assert_eq!(submitted["session"]["warehouse"], "LOCAL_WAREHOUSE");
        assert!(submitted.get("passive").is_none());
        Ok(())
    }

    #[cfg(feature = "live")]
    #[test]
    fn handle_observation_identity_is_stable_and_target_bound()
    -> Result<(), Box<dyn std::error::Error>> {
        let store = observation_store("identity");
        let base = observation_facts("handle-a");
        let hash = record_handle_observation(&store, &base, "target-a", false)?;
        let expected = store
            .cache
            .query_receipt(&hash)?
            .ok_or("baseline receipt")?
            .plan_id;
        let changed = ExecutionFacts {
            command_id: "query.status",
            trace_id: "later-observation",
            sql_preview_redacted: "A_DIFFERENT_UNRELATED_PREVIEW",
            warehouse: Some("OTHER_LOCAL_WAREHOUSE"),
            sql_api_request_id: Some("OTHER_LOCAL_REQUEST"),
            row_count: 0,
            partitions: &[],
            ..observation_facts("handle-a")
        };
        let hash = record_handle_observation(&store, &changed, "target-a", true)?;
        assert_eq!(
            store
                .cache
                .query_receipt(&hash)?
                .ok_or("later receipt")?
                .plan_id,
            expected
        );
        for (profile, target, handle) in [
            ("other-profile", "target-a", "handle-a"),
            ("demo", "target-b", "handle-a"),
            ("demo", "target-a", "handle-b"),
        ] {
            let facts = ExecutionFacts {
                profile,
                ..observation_facts(handle)
            };
            let hash = record_handle_observation(&store, &facts, target, false)?;
            assert_ne!(
                store
                    .cache
                    .query_receipt(&hash)?
                    .ok_or("distinct receipt")?
                    .plan_id,
                expected
            );
        }
        let audit_count = store.cache.audit_events()?.len();
        let missing_handle = ExecutionFacts {
            statement_handle: None,
            ..observation_facts("unused")
        };
        assert!(record_handle_observation(&store, &missing_handle, "target-a", true).is_err());
        assert!(record_handle_observation(&store, &base, "", false).is_err());
        assert_eq!(store.cache.audit_events()?.len(), audit_count);
        Ok(())
    }

    #[cfg(feature = "live")]
    #[test]
    fn handle_observation_running_and_local_failure_do_not_claim_remote_completion()
    -> Result<(), Box<dyn std::error::Error>> {
        let store = observation_store("running-failure");
        let running = ExecutionFacts {
            command_id: "query.status",
            row_count: 0,
            partitions: &[],
            ..observation_facts("provided-handle")
        };
        let hash = record_handle_observation(&store, &running, "target-a", true)?;
        let record = store.cache.query_receipt(&hash)?.ok_or("running receipt")?;
        let body: serde_json::Value = serde_json::from_str(&record.receipt.canonical)?;
        assert_eq!(record.receipt_state, "running");
        assert_eq!(record.outcome_kind, "partial_success");
        assert_eq!(record.row_count, None);
        assert!(!record.is_successful_result_scan_candidate());
        assert_eq!(body["statement_status"], "running");
        assert_eq!(body["outcome_kind"], "partial_success");
        assert!(body["row_count"].is_null());
        assert!(body.get("result_completeness").is_none());
        assert!(body.get("error").is_none());

        // A completed status GET observes metadata, without retrieving a
        // result. Its absent row count must not look like an empty result.
        let status_completed = ExecutionFacts {
            trace_id: "completed-status-observation",
            result_completeness: None,
            ..observation_facts("provided-handle")
        };
        let hash = record_handle_observation(&store, &status_completed, "target-a", false)?;
        let record = store
            .cache
            .query_receipt(&hash)?
            .ok_or("completed status receipt")?;
        let body: serde_json::Value = serde_json::from_str(&record.receipt.canonical)?;
        assert_eq!(record.receipt_state, "observed_completed");
        assert_eq!(record.row_count, None);
        assert!(!record.is_successful_result_scan_candidate());
        assert_eq!(body["statement_status"], "completed");
        assert!(body["row_count"].is_null());
        assert!(body.get("result_completeness").is_none());

        let failure = ExecutionFacts {
            trace_id: "observation-timeout",
            event_kind: "observation_failed",
            terminal_failure: Some(TerminalFailure {
                provider: None,
                outcome_kind: "timeout",
                error_code: "FSNOW-5004",
                message: "local observation deadline expired",
                cancel_kind: Some("Deadline"),
            }),
            ..running
        };
        let hash = record_handle_observation(&store, &failure, "target-a", false)?;
        let record = store
            .cache
            .query_receipt(&hash)?
            .ok_or("failed observation receipt")?;
        let body: serde_json::Value = serde_json::from_str(&record.receipt.canonical)?;
        assert_eq!(record.receipt_state, "observation_failed");
        assert_eq!(record.outcome_kind, "timeout");
        assert_eq!(record.statement_handle.as_deref(), Some("provided-handle"));
        assert_eq!(record.request_id, None);
        assert_eq!(record.row_count, None);
        assert!(!record.is_successful_result_scan_candidate());
        assert_eq!(body["statement_status"], "unknown");
        assert!(body["accepted_by_snowflake"].is_null());
        assert_eq!(body["error"]["scope"], "observation");
        assert_eq!(body["error"]["code"], "FSNOW-5004");
        assert_eq!(body["statements_submitted"], 0);
        assert!(body.get("result_completeness").is_none());
        assert!(
            body["error"]["crashpack"]["artifact_path"]
                .as_str()
                .is_some()
        );
        Ok(())
    }

    #[cfg(feature = "live")]
    #[test]
    fn explicit_cancellation_receipts_preserve_unknown_execution_and_link_the_audit()
    -> Result<(), Box<dyn std::error::Error>> {
        let store = observation_store("explicit-cancellation");
        for acknowledged in [true, false] {
            let facts = ExecutionFacts {
                command_id: "query.cancel",
                trace_id: if acknowledged {
                    "cancel-ack"
                } else {
                    "cancel-timeout"
                },
                row_count: 0,
                partitions: &[],
                columns: &[],
                polls: 0,
                event_kind: "statement_cancel_requested",
                extra: serde_json::json!({
                    "cancel_status": if acknowledged { "completed" } else { "unconfirmed" },
                }),
                result_completeness: None,
                terminal_failure: (!acknowledged).then_some(TerminalFailure {
                    provider: None,
                    outcome_kind: "timeout",
                    error_code: "FSNOW-5004",
                    message: "cancel acknowledgement did not arrive",
                    cancel_kind: Some("Deadline"),
                }),
                ..observation_facts("cancel-target")
            };
            let (hash, audit_id) =
                record_handle_cancellation(&store, &facts, "target-a", acknowledged)?;
            let record = store.cache.query_receipt(&hash)?.ok_or("cancel receipt")?;
            record.receipt.verify("query_receipt")?;
            let body: serde_json::Value = serde_json::from_str(&record.receipt.canonical)?;
            let expected_state = if acknowledged {
                "cancellation_acknowledged"
            } else {
                "cancellation_unconfirmed"
            };
            assert_eq!(record.command_id, "query.cancel");
            assert_eq!(record.receipt_state, expected_state);
            assert_eq!(record.statement_handle.as_deref(), Some("cancel-target"));
            assert_eq!(record.request_id, None);
            assert_eq!(record.row_count, None);
            assert!(!record.is_successful_result_scan_candidate());
            assert!(
                store
                    .cache
                    .latest_successful_receipt(&record.plan_id)?
                    .is_none()
            );
            assert!(store.cache.partitions_for_receipt(&hash)?.is_empty());
            assert_eq!(body["acknowledged"], acknowledged);
            assert_eq!(body["operation"], "cancel");
            assert_eq!(body["statement_status"], "unknown");
            assert_eq!(body["receipt_state"], expected_state);
            assert_eq!(body["passive"], false);
            assert_eq!(body["statements_submitted"], 0);
            assert_eq!(body["original_execution_time_known"], false);
            assert!(body["sql_api_request_id"].is_null());
            assert!(body["request_fingerprint"].is_null());
            assert!(body["sql_preview_redacted"].is_null());
            assert!(body["normalized_sql_hash"].is_null());
            assert!(body["accepted_by_snowflake"].is_null());
            assert!(
                body["session"]
                    .as_object()
                    .ok_or("session")?
                    .values()
                    .all(serde_json::Value::is_null)
            );
            if !acknowledged {
                assert_eq!(body["error"]["scope"], "cancellation");
                assert_eq!(body["error"]["cancel_kind"], "Deadline");
                assert_eq!(body["outcome_kind"], "timeout");
            }
            let audit = store.cache.audit_events()?;
            let event = audit
                .iter()
                .find(|event| event.event_id == audit_id)
                .ok_or("cancel audit")?;
            assert_eq!(event.receipt_id.as_deref(), Some(hash.as_str()));
            assert_eq!(event.command_id, "query.cancel");
            let event: serde_json::Value = serde_json::from_str(&event.event_json)?;
            assert_eq!(event["acknowledged"], acknowledged);
            assert_eq!(event["cancel_status"], facts.extra["cancel_status"]);
            assert_eq!(event["statement_status"], "unknown");
            assert_eq!(event["passive"], false);
            assert_eq!(event["statements_submitted"], 0);
        }
        Ok(())
    }

    #[cfg(feature = "live")]
    #[test]
    fn explicit_cancellation_rejects_invented_results_and_inconsistent_acknowledgements() {
        let store = observation_store("invalid-cancellation");
        let mut facts = ExecutionFacts {
            command_id: "query.cancel",
            row_count: 0,
            partitions: &[],
            columns: &[],
            result_completeness: None,
            ..observation_facts("cancel-target")
        };
        assert!(record_handle_cancellation(&store, &facts, "", true).is_err());
        assert!(record_handle_cancellation(&store, &facts, "target-a", false).is_err());
        facts.row_count = 1;
        assert!(record_handle_cancellation(&store, &facts, "target-a", true).is_err());
        facts.row_count = 0;
        facts.command_id = "query.fetch";
        assert!(record_handle_cancellation(&store, &facts, "target-a", true).is_err());
        facts.command_id = "query.cancel";
        facts.statement_handle = None;
        assert!(record_handle_cancellation(&store, &facts, "target-a", true).is_err());
    }

    #[test]
    fn rfc3339_matches_known_instants() {
        assert_eq!(rfc3339_utc(0), "1970-01-01T00:00:00Z");
        assert_eq!(rfc3339_utc(951_782_400), "2000-02-29T00:00:00Z");
        assert_eq!(rfc3339_utc(1_756_857_600), "2025-09-03T00:00:00Z");
        assert_eq!(rfc3339_utc(-1), "1969-12-31T23:59:59Z");
    }

    #[cfg(feature = "live")]
    #[test]
    fn record_execution_writes_receipt_partitions_and_audit_event()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = std::env::temp_dir().join(format!(
            "fsnow-receipt-test-{}-{}",
            std::process::id(),
            now_unix_ms()
        ));
        let store = Store {
            cache: Box::new(FileCache::open(&dir)?),
            backend: StoreBackend::File,
            skipped_lines: 0,
            dir: dir.clone(),
        };
        let partitions = [
            (0_u32, 2_u64, None, Some(64_u64)),
            (1, 3, Some(40), Some(90)),
        ];
        let columns = [("ID".to_string(), "FIXED".to_string())];
        let facts = ExecutionFacts {
            command_id: "query.run",
            profile: "demo",
            trace_id: "trace-1",
            sql_preview_redacted: "select 1",
            request_identity: None,
            statement_handle: Some("01aa-handle"),
            sql_api_request_id: Some("req-1"),
            query_tag: Some("fsnow:query.run:trace-1"),
            row_count: 5,
            partitions: &partitions,
            columns: &columns,
            warehouse: Some("WH"),
            database: Some("DB"),
            schema: None,
            role: None,
            statement_timeout_seconds: 60,
            polls: 2,
            event_kind: "statement_executed",
            extra: serde_json::json!({"note": "unit"}),
            result_completeness: None,
            terminal_failure: None,
        };
        let hash =
            record_execution(&store, &facts).map_err(|e| format!("receipt recorded: {e}"))?;
        assert_eq!(hash.len(), 64, "blake3 hex digest");

        let receipt = store
            .cache
            .query_receipt(&hash)?
            .ok_or("receipt stored under its content hash")?;
        assert_eq!(receipt.statement_handle.as_deref(), Some("01aa-handle"));
        assert_eq!(receipt.row_count, Some(5));
        assert_eq!(receipt.receipt.address.digest_hex, hash);
        let body: serde_json::Value = serde_json::from_str(&receipt.receipt.canonical)?;
        assert_eq!(body["budget_consumed"]["polls"], 2);
        assert_eq!(body["session"]["warehouse"], "WH");
        assert_eq!(body["session"]["query_tag"], "fsnow:query.run:trace-1");
        assert_eq!(body["build"]["git_sha"], crate::BUILD_GIT_SHA);
        assert_eq!(
            body["build"]["source_digest"].as_str().map(str::len),
            Some(64)
        );
        assert_eq!(store.cache.partitions_for_receipt(&hash)?.len(), 2);
        let events = store.cache.audit_events()?;
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].receipt_id.as_deref(), Some(hash.as_str()));
        assert_eq!(events[0].event_kind, "statement_executed");
        assert!(
            events[0]
                .event_json
                .contains(&format!("\"build_git_sha\":\"{}\"", crate::BUILD_GIT_SHA)),
            "{}",
            events[0].event_json
        );
        // The plan record links back through the same plan id.
        assert!(store.cache.query_plan(&receipt.plan_id)?.is_some());
        // Re-recording identical facts yields a different receipt only through
        // created_at_ms; the ledger keeps both (append-only).
        let again = record_execution(&store, &facts).map_err(|e| format!("second receipt: {e}"))?;
        assert!(store.cache.query_receipt(&again)?.is_some());

        // A statement cancelled before it had a handle still gets a receipt
        // that says how it ended (reality-check bead C6).
        let cancelled = ExecutionFacts {
            statement_handle: None,
            sql_api_request_id: None,
            row_count: 0,
            partitions: &[],
            columns: &[],
            polls: 0,
            event_kind: "statement_terminal",
            extra: serde_json::json!({}),
            terminal_failure: Some(TerminalFailure {
                provider: None,
                outcome_kind: "timeout",
                error_code: "FSNOW-5004",
                message: "the statement was cancelled before completion",
                cancel_kind: Some("Deadline"),
            }),
            ..facts
        };
        let failed = record_execution(&store, &cancelled)
            .map_err(|e| format!("terminal receipt recorded: {e}"))?;
        let record = store
            .cache
            .query_receipt(&failed)?
            .ok_or("terminal receipt stored")?;
        assert_eq!(record.receipt_state, "timed_out");
        assert_eq!(record.outcome_kind, "timeout");
        assert_eq!(record.statement_handle, None);
        let body: serde_json::Value = serde_json::from_str(&record.receipt.canonical)?;
        assert_eq!(body["outcome_kind"], "timeout");
        assert_eq!(body["error"]["code"], "FSNOW-5004");
        assert_eq!(body["error"]["cancel_kind"], "Deadline");
        let crashpack = &body["error"]["crashpack"];
        assert_eq!(crashpack["schema_version"], 1);
        assert_eq!(
            crashpack["fingerprint"].as_str().map(str::len),
            Some(16),
            "crashpack fingerprint must be 16 hex chars: {crashpack}"
        );
        let crashpack_path = crashpack["artifact_path"]
            .as_str()
            .ok_or("crashpack artifact_path present")?;
        assert!(
            std::path::Path::new(crashpack_path).exists(),
            "crashpack artifact should exist on disk at {crashpack_path}"
        );
        let replay_bundles_log = std::fs::read_to_string(dir.join("replay_bundles.jsonl"))?;
        assert!(
            replay_bundles_log.contains(&format!("crashpack:{failed}")),
            "crashpack replay bundle persisted in replay_bundles.jsonl: {replay_bundles_log}"
        );
        // The completed receipt carries no `error` key at all.
        let completed = store
            .cache
            .query_receipt(&hash)?
            .ok_or("completed receipt")?;
        let completed: serde_json::Value = serde_json::from_str(&completed.receipt.canonical)?;
        assert!(completed.get("error").is_none(), "{completed}");
        assert_eq!(completed["outcome_kind"], "success");
        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    /// Reality-check bead B4: confirmation records bind a random id to one
    /// statement under a keyed digest; consumption is recorded.
    #[test]
    fn confirmations_are_random_keyed_and_single_use() -> Result<(), Box<dyn std::error::Error>> {
        let dir = std::env::temp_dir().join(format!(
            "fsnow-confirm-test-{}-{}",
            std::process::id(),
            now_unix_ms()
        ));
        let store = Store {
            cache: Box::new(FileCache::open(&dir)?),
            backend: StoreBackend::File,
            skipped_lines: 0,
            dir: dir.clone(),
        };
        let a = random_id()?;
        let b = random_id()?;
        assert_ne!(a, b);
        assert_eq!(a.len(), 36);
        assert_eq!(&a[14..15], "4");

        let target = WriteConfirmationTarget::default();
        let digest = keyed_write_digest(&store, "p", "insert into t values (1)", &target)?;
        assert_eq!(digest.len(), EXACT_WRITE_DIGEST_PREFIX.len() + 64);
        assert!(digest.starts_with(EXACT_WRITE_DIGEST_PREFIX));
        // Stable for the same statement under the same key...
        assert_eq!(
            digest,
            keyed_write_digest(&store, "p", "insert into t values (1)", &target)?
        );
        // ...different for another statement or profile...
        assert_ne!(
            digest,
            keyed_write_digest(&store, "p", "insert into t values (2)", &target)?
        );
        assert_ne!(
            digest,
            keyed_write_digest(&store, "q", "insert into t values (1)", &target)?
        );
        // ...and keyed: not the plain SHA-256 of the input.
        use sha2::Digest as _;
        let mut unkeyed = sha2::Sha256::new();
        unkeyed.update(b"franken-snowflake/write-confirmation/exact-write-v2\0");
        for part in ["p", "insert into t values (1)"] {
            unkeyed.update([1]);
            unkeyed.update((part.len() as u64).to_be_bytes());
            unkeyed.update(part.as_bytes());
        }
        unkeyed.update([0; 6]);
        let plain: String = unkeyed
            .finalize()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        assert_ne!(
            digest.strip_prefix(EXACT_WRITE_DIGEST_PREFIX),
            Some(plain.as_str())
        );
        // Profile/statement boundaries are unambiguous even with separator bytes.
        assert_ne!(
            keyed_write_digest(&store, "p\x1fq", "s", &target)?,
            keyed_write_digest(&store, "p", "q\x1fs", &target)?
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(dir.join(CONFIRM_KEY_FILE))?
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600, "the key is owner-only");
        }

        let issued = IssuedConfirmation {
            confirm_id: a.clone(),
            profile: "p".to_owned(),
            sql_digest: digest,
            statement_kind: "insert".to_owned(),
            issued_at_ms: now_unix_ms(),
        };
        record_dry_run(&store, "trace-1", &issued)?;
        assert_eq!(find_dry_run(&store, &a), Some(issued));
        assert_eq!(find_dry_run(&store, &b), None);
        assert_eq!(confirmation_consumed_by(&store, &a), None);
        record_confirmation_consumed(&store, "trace-2", &a, Some("receipt-1"))?;
        assert_eq!(
            confirmation_consumed_by(&store, &a).as_deref(),
            Some("receipt-1")
        );
        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn confirmation_digest_binds_each_target_setting_and_presence() -> Result<(), String> {
        let store = open_store().map_err(|error| error.message())?;
        let target = WriteConfirmationTarget {
            account: Some("ACCOUNT_SENTINEL".to_owned()),
            user: Some("USER_SENTINEL".to_owned()),
            warehouse: Some("WH".to_owned()),
            database: Some("\"CaseSensitiveDb\"".to_owned()),
            schema: Some("PUBLIC".to_owned()),
            role: Some("WRITER".to_owned()),
        };
        let sql = "insert into t values (1)";
        let digest = keyed_write_digest(&store, "p", sql, &target)?;
        for field in 0..6 {
            let mut changed = target.clone();
            let setting = match field {
                0 => &mut changed.account,
                1 => &mut changed.user,
                2 => &mut changed.warehouse,
                3 => &mut changed.database,
                4 => &mut changed.schema,
                _ => &mut changed.role,
            };
            *setting = Some("OTHER".to_owned());
            assert_ne!(
                digest,
                keyed_write_digest(&store, "p", sql, &changed)?,
                "target field {field} must bind the confirmation"
            );
        }
        let mut missing = target.clone();
        missing.role = None;
        let mut empty = missing.clone();
        empty.role = Some(String::new());
        assert_ne!(
            keyed_write_digest(&store, "p", sql, &missing)?,
            keyed_write_digest(&store, "p", sql, &empty)?
        );
        let mut other_case = target.clone();
        other_case.database = Some("\"casesensitivedb\"".to_owned());
        assert_ne!(digest, keyed_write_digest(&store, "p", sql, &other_case)?);
        let mut left = target.clone();
        left.database = Some("a\x1fb".to_owned());
        left.schema = Some("c".to_owned());
        let mut right = target.clone();
        right.database = Some("a".to_owned());
        right.schema = Some("b\x1fc".to_owned());
        assert_ne!(
            keyed_write_digest(&store, "p", sql, &left)?,
            keyed_write_digest(&store, "p", sql, &right)?
        );
        let issued = IssuedConfirmation {
            confirm_id: random_id()?,
            profile: "p".to_owned(),
            sql_digest: digest,
            statement_kind: "insert".to_owned(),
            issued_at_ms: now_unix_ms(),
        };
        record_dry_run(&store, "target-digest", &issued).map_err(|error| error.to_string())?;
        let events = audit_events_of(&store, DRY_RUN_EVENT);
        let recorded = events
            .iter()
            .find(|event| event["confirm_id"] == issued.confirm_id)
            .ok_or("missing confirmation audit record")?
            .to_string();
        assert!(!recorded.contains("ACCOUNT_SENTINEL"), "{recorded}");
        assert!(!recorded.contains("USER_SENTINEL"), "{recorded}");
        Ok(())
    }

    fn bound_confirmation_fixture(name: &str) -> Result<(Store, WriteConfirmationTarget), String> {
        let dir = std::env::temp_dir().join(format!("fsnow-bound-confirm-{name}-{}", random_id()?));
        let store = open_store_at(&dir, StoreBackend::File).map_err(|error| error.message())?;
        // A deterministic test-only key pins the pre-existing v2 wire identity.
        std::fs::write(dir.join(CONFIRM_KEY_FILE), [0x42; 32])
            .map_err(|error| error.to_string())?;
        let target = WriteConfirmationTarget {
            account: Some("ACCOUNT".to_owned()),
            user: Some("USER".to_owned()),
            warehouse: Some("WH".to_owned()),
            database: Some("DB".to_owned()),
            schema: Some("PUBLIC".to_owned()),
            role: Some("WRITER".to_owned()),
        };
        Ok((store, target))
    }

    #[test]
    fn bound_confirmation_digest_canonicalizes_order_and_binds_request_meaning()
    -> Result<(), String> {
        let (store, target) = bound_confirmation_fixture("identity")?;
        let sql = "UPDATE \"CaseSensitive\" SET value = ? WHERE id = ?";
        let bindings = [("1", "TEXT", "customer-code-6e91f4"), ("2", "FIXED", "41")];
        let digest = keyed_write_digest_with_bindings(&store, "demo", sql, &target, bindings)?;
        assert!(digest.starts_with(BOUND_WRITE_DIGEST_PREFIX));
        assert_eq!(digest.len(), BOUND_WRITE_DIGEST_PREFIX.len() + 64);
        assert_eq!(
            digest,
            keyed_write_digest_with_bindings(
                &store,
                "demo",
                sql,
                &target,
                bindings.into_iter().rev()
            )?,
            "JSON object iteration order must not invalidate an unchanged confirmation"
        );
        for (changed_part, changed) in [
            (
                "positions",
                vec![("2", "TEXT", "customer-code-6e91f4"), ("1", "FIXED", "41")],
            ),
            (
                "type",
                vec![("1", "TEXT", "customer-code-6e91f4"), ("2", "REAL", "41")],
            ),
            (
                "value",
                vec![("1", "TEXT", "customer-code-changed"), ("2", "FIXED", "41")],
            ),
            ("arity", vec![("1", "TEXT", "customer-code-6e91f4")]),
        ] {
            assert_ne!(
                digest,
                keyed_write_digest_with_bindings(&store, "demo", sql, &target, changed)?,
                "changed binding {changed_part} must invalidate the confirmation"
            );
        }
        assert_ne!(
            digest,
            keyed_write_digest_with_bindings(&store, "other-profile", sql, &target, bindings)?
        );
        assert_ne!(
            digest,
            keyed_write_digest_with_bindings(
                &store,
                "demo",
                "UPDATE \"CaseSensitive\" SET value=? WHERE id=?",
                &target,
                bindings
            )?,
            "confirmation retains exact SQL bytes"
        );
        for field in 0..6 {
            let mut changed = target.clone();
            let setting = match field {
                0 => &mut changed.account,
                1 => &mut changed.user,
                2 => &mut changed.warehouse,
                3 => &mut changed.database,
                4 => &mut changed.schema,
                _ => &mut changed.role,
            };
            *setting = Some("OTHER".to_owned());
            assert_ne!(
                digest,
                keyed_write_digest_with_bindings(&store, "demo", sql, &changed, bindings)?,
                "bound writes must still bind target field {field}"
            );
        }
        Ok(())
    }

    #[test]
    fn bound_confirmation_digest_frames_values_and_preserves_empty_v2_identity()
    -> Result<(), String> {
        let (store, target) = bound_confirmation_fixture("framing")?;
        let unbound_sql = "UPDATE \"CaseSensitive\" SET value = 1 WHERE id = 2";
        let empty = keyed_write_digest_with_bindings(
            &store,
            "demo",
            unbound_sql,
            &target,
            std::iter::empty(),
        )?;
        assert_eq!(
            empty,
            "exact-write-v2:fa30459a8f90165cc56a7bb6b72600d3fe9e970764623898e34326c0230d4ac5",
            "existing unbound confirmations retain their exact pre-v3 HMAC"
        );
        assert_eq!(
            empty,
            keyed_write_digest(&store, "demo", unbound_sql, &target)?
        );

        let sql = "UPDATE t SET value = ? WHERE id = ?";
        let digest = |bindings: Vec<(&str, &str, &str)>| {
            keyed_write_digest_with_bindings(&store, "demo", sql, &target, bindings)
        };
        assert_ne!(
            digest(vec![("1", "TEXT", "alpha\x1f2\x1fTEXT\x1fbeta")])?,
            digest(vec![("1", "TEXT", "alpha"), ("2", "TEXT", "beta")])?,
            "a separator inside a value is not another binding"
        );
        assert_ne!(
            digest(vec![("1", "TEXT", "a\0b"), ("2", "TEXT", "c")])?,
            digest(vec![("1", "TEXT", "a"), ("2", "TEXT", "b\0c")])?,
            "value boundaries must remain distinct even with embedded NULs"
        );
        let bindings = [("1", "TEXT", "same-bound-value")];
        assert_ne!(
            keyed_write_digest_with_bindings(&store, "p\x1fq", "s", &target, bindings)?,
            keyed_write_digest_with_bindings(&store, "p", "q\x1fs", &target, bindings)?,
            "bound writes retain the profile/SQL field boundary"
        );
        let mut missing = target.clone();
        missing.role = None;
        let mut present_empty = missing.clone();
        present_empty.role = Some(String::new());
        assert_ne!(
            keyed_write_digest_with_bindings(&store, "demo", sql, &missing, bindings)?,
            keyed_write_digest_with_bindings(&store, "demo", sql, &present_empty, bindings)?,
            "missing target settings are not empty settings"
        );
        Ok(())
    }

    #[test]
    fn bound_confirmation_audit_retains_only_the_keyed_digest() -> Result<(), String> {
        let (store, target) = bound_confirmation_fixture("audit")?;
        let values = ["private-customer-canary-074a", "private-event-canary-9fa3"];
        let digest = keyed_write_digest_with_bindings(
            &store,
            "demo",
            "UPDATE t SET customer = ? WHERE event = ?",
            &target,
            [("1", "TEXT", values[0]), ("2", "TEXT", values[1])],
        )?;
        let issued = IssuedConfirmation {
            confirm_id: random_id()?,
            profile: "demo".to_owned(),
            sql_digest: digest.clone(),
            statement_kind: "update".to_owned(),
            issued_at_ms: now_unix_ms(),
        };
        record_dry_run(&store, "bound-digest-audit", &issued).map_err(|error| error.to_string())?;
        assert_eq!(find_dry_run(&store, &issued.confirm_id), Some(issued));
        let audit = std::fs::read_to_string(store.dir.join("query_audit_log.jsonl"))
            .map_err(|error| error.to_string())?;
        assert!(audit.contains(&digest));
        for value in values {
            assert!(!digest.contains(value));
            assert!(
                !audit.contains(value),
                "binding values must not reach durable audit bytes"
            );
        }
        let events = audit_events_of(&store, DRY_RUN_EVENT);
        assert_eq!(events.len(), 1);
        assert!(events[0].get("bindings").is_none());
        assert_eq!(events[0]["sql_digest"], digest);
        Ok(())
    }

    #[test]
    fn invocation_ids_are_uuid_shaped_and_distinct() {
        let a = invocation_id("capabilities");
        let b = invocation_id("capabilities");
        assert_eq!(a.len(), 36);
        assert_eq!(a.matches('-').count(), 4);
        assert_eq!(&a[14..15], "4");
        assert_ne!(a, b, "two invocations must not share a request id");
    }
}
