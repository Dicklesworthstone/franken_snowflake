//! The statement lifecycle state machine: submit -> poll/await -> partition
//! assembly, as a **pure, synchronous** Mealy machine.
//!
//! Implements bead `fsnow-statement-lifecycle-ofl`. The machine holds *all* the
//! lifecycle logic — status routing, the bounded poll loop, and multi-partition
//! row assembly — but performs **no IO**: a caller feeds it each response
//! (status class + body bytes) and it returns the next [`Progress`] step. That
//! makes the whole flow testable end-to-end against the deterministic, no-socket
//! `franken_snowflake_testkit::mock::MockSqlApi` without a runtime.
//!
//! The async glue that pumps this machine against the live
//! `franken-snowflake-http` transport (and fires the remote cancel endpoint on
//! local cancellation) lives in [`crate::driver`]. Gzip partition bodies are
//! decompressed by the transport, so the machine always receives **decoded**
//! partition bytes.

mod page;
pub use page::{RowPage, StatementPage};

use std::io::Read;
use std::time::Duration;

use franken_snowflake_core::error::{SnowflakeError, SnowflakeErrorCode};
use franken_snowflake_core::ids::StatementHandle;

use crate::response::{QueryFailureStatus, QueryStatus, ResultSet};
use crate::status::ResponseClass;

/// Lower bound on the inter-poll wait so a `202` poll loop can never degrade into
/// a tight, API-hammering spin (which would also burn the whole poll quota in
/// milliseconds and provoke server-side `429` rate limiting).
pub const MIN_POLL_INTERVAL: Duration = Duration::from_millis(50);

/// Snowflake's billing minimum each time a warehouse starts or resumes
/// (<https://docs.snowflake.com/en/user-guide/cost-understanding-compute>,
/// consulted 2026-09-25: per-second billing, "with a 60-second (i.e. 1-minute)
/// minimum" each time a warehouse is started or resumed).
pub const RESUME_BILLING_MINIMUM: Duration = Duration::from_secs(60);

/// An advisory client-side credit cap for one statement (reality-check bead E3).
///
/// The driver turns the cap into a time bound on execution and cancels with
/// `CancelKind::CostBudget` past it, and it refuses to submit when resuming the
/// warehouse alone would exceed the cap. Advisory: the warehouse's real bill
/// (other queries, extra clusters) is Snowflake's to compute, and the server's
/// statement timeout stays the enforceable guard.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CostQuota {
    /// The warehouse's rate, in millionths of a credit per hour.
    pub microcredits_per_hour: u64,
    /// The cap, in millionths of a credit.
    pub max_microcredits: u64,
    /// Whether the statement resumes a suspended warehouse (billed
    /// [`RESUME_BILLING_MINIMUM`] at least).
    pub resumes_warehouse: bool,
}

impl CostQuota {
    const NANOS_PER_HOUR: u128 = 3_600_000_000_000;

    /// How long the statement may execute before its estimate reaches the cap
    /// (`None` for a zero rate, which never does).
    #[must_use]
    pub fn time_bound(&self) -> Option<Duration> {
        if self.microcredits_per_hour == 0 {
            return None;
        }
        // Keep sub-millisecond allowances. A large warehouse can consume a
        // whole microcredit in less than a millisecond.
        let nanos = u128::from(self.max_microcredits) * Self::NANOS_PER_HOUR
            / u128::from(self.microcredits_per_hour);
        Some(match u64::try_from(nanos / 1_000_000_000) {
            Ok(seconds) => Duration::new(seconds, (nanos % 1_000_000_000) as u32),
            Err(_) => Duration::MAX,
        })
    }

    /// Estimated whole microcredits for `execution`, including the minimum
    /// when this statement resumes the warehouse. Round down for display only.
    #[must_use]
    pub fn estimate(&self, execution: Duration) -> u64 {
        let billed = if self.resumes_warehouse {
            execution.max(RESUME_BILLING_MINIMUM)
        } else {
            execution
        };
        // A product exceeding u128 already exceeds u64 after division.
        let micro = u128::from(self.microcredits_per_hour).saturating_mul(billed.as_nanos())
            / Self::NANOS_PER_HOUR;
        u64::try_from(micro).unwrap_or(u64::MAX)
    }

    /// Whole microcredits required to cover the minimum charge. Round
    /// admission up so a fractional excess cannot disappear in the display.
    pub(crate) fn resume_minimum_microcredits(&self) -> u64 {
        let numerator = u128::from(self.microcredits_per_hour) * RESUME_BILLING_MINIMUM.as_nanos();
        u64::try_from(numerator.div_ceil(Self::NANOS_PER_HOUR)).unwrap_or(u64::MAX)
    }

    /// Whether resuming the warehouse alone would exceed the cap.
    #[must_use]
    pub fn below_resume_minimum(&self) -> bool {
        self.resumes_warehouse && self.resume_minimum_microcredits() > self.max_microcredits
    }
}

/// How a `202` handle is polled: how many times, and how long to wait between
/// `GET`s.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PollPlan {
    /// Maximum number of poll `GET`s. The async driver enforces this before
    /// each request, including authentication retries, and shares the ceiling
    /// across a multi-statement parent and its children. The pure lifecycle
    /// machine refuses responses beyond its own quota with
    /// [`LifecycleErrorCode::PollQuotaExhausted`].
    pub max_polls: u32,
    /// Wall-clock delay the async driver waits between successive poll `GET`s on a
    /// still-running (`202`) handle. The pure machine carries this as data only;
    /// the [`crate::driver`] performs the cancel-aware sleep. The transport only
    /// backs off on *retryable* statuses (`429`/`5xx`); a `202` returns
    /// immediately, so without this interval the poll loop would spin with no gap.
    pub poll_interval: Duration,
    /// How many non-inline partitions the driver fetches concurrently once a
    /// result set completes (a window; assembly stays in partition order).
    pub partition_concurrency: usize,
    /// Stop fetching further partitions once at least this many rows are
    /// assembled. The statement then completes early and reports itself
    /// partial (`CompletedStatement::is_partial`).
    pub row_cap: Option<usize>,
    /// Maximum cumulative decompressed JSON result bytes, including inline
    /// metadata and partition envelopes. The driver shares this allowance
    /// across a batch's parent and children; streaming drains do not reset it.
    /// Running/error responses do not count. Checked before decoding cells or
    /// retaining raw partitions. `None` leaves aggregate size unlimited (the
    /// transport still applies its per-response limits). The current response
    /// window is already fetched when checked; this is not a heap-size limit.
    pub result_byte_cap: Option<u64>,
    /// Client-side bound on execution, from submission to a terminal status:
    /// past it the driver cancels the statement with
    /// `CancelKind::Deadline`, remote cancel included. A backstop for the
    /// server's own statement timeout. Read submissions carrying the retry
    /// contract and all poll exchanges are interrupted at this bound, followed
    /// by bounded handle recovery/cancellation. A write or non-idempotent
    /// submission asks for an asynchronous handle up front and waits for its
    /// original response to avoid replaying an uncertain operation. Result
    /// downloads after completion, including child results of a successfully
    /// completed multi-statement batch, are excluded.
    pub execution_timeout: Option<Duration>,
    /// Advisory credit cap: past its time bound the driver cancels with
    /// `CancelKind::CostBudget`, remote cancel included.
    pub cost_quota: Option<CostQuota>,
}

/// Default partition fetch window.
pub const DEFAULT_PARTITION_CONCURRENCY: usize = 4;
/// Largest partition fetch window a caller may request.
pub const MAX_PARTITION_CONCURRENCY: usize = 16;

impl Default for PollPlan {
    fn default() -> Self {
        Self {
            max_polls: 120,
            poll_interval: Duration::from_millis(1_000),
            partition_concurrency: DEFAULT_PARTITION_CONCURRENCY,
            row_cap: None,
            result_byte_cap: None,
            execution_timeout: None,
            cost_quota: None,
        }
    }
}

impl PollPlan {
    /// A plan with an explicit poll ceiling (clamped to at least 1), keeping the
    /// default inter-poll interval.
    #[must_use]
    pub fn with_max_polls(max_polls: u32) -> Self {
        Self {
            max_polls: max_polls.max(1),
            ..Self::default()
        }
    }

    /// Set the inter-poll wait, clamped to [`MIN_POLL_INTERVAL`] so the `202` poll
    /// loop can never become a tight spin.
    #[must_use]
    pub fn with_poll_interval(mut self, poll_interval: Duration) -> Self {
        self.poll_interval = poll_interval.max(MIN_POLL_INTERVAL);
        self
    }

    /// The effective inter-poll wait, never below [`MIN_POLL_INTERVAL`] even if the
    /// public field was set directly.
    #[must_use]
    pub fn effective_poll_interval(&self) -> Duration {
        self.poll_interval.max(MIN_POLL_INTERVAL)
    }

    /// Set the partition fetch window, clamped to `1..=MAX_PARTITION_CONCURRENCY`.
    #[must_use]
    pub fn with_partition_concurrency(mut self, concurrency: usize) -> Self {
        self.partition_concurrency = concurrency.clamp(1, MAX_PARTITION_CONCURRENCY);
        self
    }

    /// Stop fetching partitions once `row_cap` rows are assembled (`None` fetches
    /// every partition).
    #[must_use]
    pub fn with_row_cap(mut self, row_cap: Option<usize>) -> Self {
        self.row_cap = row_cap;
        self
    }

    /// Set the aggregate decompressed result-byte ceiling. `Some(0)` permits
    /// no result bodies; `None` explicitly opts out of the aggregate ceiling.
    #[must_use]
    pub fn with_result_byte_cap(mut self, result_byte_cap: Option<u64>) -> Self {
        self.result_byte_cap = result_byte_cap;
        self
    }

    /// Bound execution client-side (see [`PollPlan::execution_timeout`]);
    /// `None` leaves it to the server.
    #[must_use]
    pub fn with_execution_timeout(mut self, execution_timeout: Option<Duration>) -> Self {
        self.execution_timeout = execution_timeout;
        self
    }

    /// Cap the statement's estimated credits (see [`CostQuota`]); `None` sets no
    /// cap.
    #[must_use]
    pub fn with_cost_quota(mut self, cost_quota: Option<CostQuota>) -> Self {
        self.cost_quota = cost_quota;
        self
    }

    /// The effective window size, never zero even if the field was set directly.
    #[must_use]
    pub fn effective_partition_concurrency(&self) -> usize {
        self.partition_concurrency
            .clamp(1, MAX_PARTITION_CONCURRENCY)
    }

    /// Build a [`franken_snowflake_core::budget::Budget`] from this poll plan's
    /// poll quota and optional credit cap (`CostQuota::max_microcredits`).
    #[must_use]
    pub fn to_query_budget(
        &self,
        deadline: Option<asupersync::Time>,
    ) -> franken_snowflake_core::budget::Budget {
        franken_snowflake_core::budget::query_budget(
            deadline,
            self.max_polls,
            self.cost_quota.map(|quota| quota.max_microcredits),
            128,
        )
    }
}

/// The fully-assembled result of a completed statement: the parsed terminal
/// [`ResultSet`] (metadata + inline partition-0 rows) plus every row across all
/// fetched partitions, concatenated in partition order.
#[derive(Clone, Debug, PartialEq)]
pub struct CompletedStatement {
    /// The statement handle (also the re-fetch / cancel id).
    pub statement_handle: StatementHandle,
    /// The terminal `200` result set, including column metadata.
    pub result_set: ResultSet,
    /// All rows across every fetched partition (`data` ++ each fetched partition).
    pub rows: Vec<Vec<Option<String>>>,
    /// Raw decompressed `jsonv2` 2D-array byte slices for each fetched partition
    /// (`0..fetched_partitions`), preserving exact wire bytes for zero-copy
    /// SWAR consumers (`franken-snowflake-frame` and `franken-snowflake-export`).
    pub raw_partitions: Vec<Vec<u8>>,
    /// Partitions whose rows are in `rows`, counting the inline partition 0.
    pub fetched_partitions: u32,
    /// Partitions the result set has in total (`partitionInfo` length, min 1).
    pub total_partitions: u32,
}

impl CompletedStatement {
    /// `true` when a row cap stopped the fetch before every partition was
    /// downloaded: `rows` is a prefix and `result_set` still carries the
    /// server-side `numRows`.
    #[must_use]
    pub fn is_partial(&self) -> bool {
        self.fetched_partitions < self.total_partitions
    }

    /// Borrow the raw `jsonv2` 2D-array slices of each fetched partition in order.
    #[must_use]
    pub fn raw_partition_slices(
        &self,
    ) -> Vec<franken_snowflake_core::jsonv2_scanner::RawResultPartition<'_>> {
        self.raw_partitions
            .iter()
            .enumerate()
            .map(|(idx, bytes)| {
                franken_snowflake_core::jsonv2_scanner::RawResultPartition::new(
                    u32::try_from(idx).unwrap_or(u32::MAX),
                    bytes.as_slice(),
                )
            })
            .collect()
    }
}

/// The next step a caller should take after feeding the machine a response.
// `Complete` carries the assembled `CompletedStatement` (~408 bytes) while the
// poll/fetch variants are tiny. A `Progress` is produced once per network
// round-trip, so the hot-stack-copy premise of `large_enum_variant` does not
// apply; boxing would add indirection to every consumer for no real benefit.
#[allow(clippy::large_enum_variant)]
#[derive(Clone, Debug, PartialEq)]
pub enum Progress {
    /// Poll this handle again (the statement is still running).
    PollAgain(StatementHandle),
    /// Fetch this result partition next (multi-partition assembly in progress).
    FetchPartition {
        /// The statement handle to fetch from.
        handle: StatementHandle,
        /// The 1-based partition index to fetch.
        partition: u32,
    },
    /// The statement completed and all partitions are assembled.
    Complete(CompletedStatement),
    /// Terminal: the statement hit its server-side `STATEMENT_TIMEOUT` (`408`).
    TimedOut(QueryFailureStatus),
    /// Terminal: the statement failed to compile or execute (`422`).
    Failed(QueryFailureStatus),
}

/// The `code` of a `200` result set that does not include the whole result.
const RESULT_SET_TOO_LARGE: &str = "391908";

/// A lifecycle-orchestration error (distinct from a *protocol* timeout/failure,
/// which are [`Progress::TimedOut`] / [`Progress::Failed`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LifecycleError {
    /// Stable error class.
    pub code: LifecycleErrorCode,
    /// A value-free explanation (never echoes row data).
    pub message: String,
}

/// Stable [`LifecycleError`] classes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum LifecycleErrorCode {
    /// A response body did not parse into its expected schema.
    DecodeFailed,
    /// A response carried a status the current phase cannot accept.
    UnexpectedStatus,
    /// The poll quota was exhausted while the statement was still running.
    PollQuotaExhausted,
    /// Row counts disagree with `numRows` or `partitionInfo`, or that metadata
    /// contains invalid counts.
    PartitionRowMismatch,
    /// Snowflake marked the result set too large (code `391908`): the
    /// response does not include all of it.
    ResultTooLarge,
    /// Accepting another decompressed result body would exceed the caller's
    /// aggregate result-byte allowance.
    ResultByteLimitExceeded,
}

impl LifecycleError {
    fn new(code: LifecycleErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }

    /// Map to the shared connector error registry for the CLI/MCP edge.
    #[must_use]
    pub fn into_snowflake_error(self) -> SnowflakeError {
        let code = match self.code {
            LifecycleErrorCode::DecodeFailed
            | LifecycleErrorCode::UnexpectedStatus
            | LifecycleErrorCode::PartitionRowMismatch
            | LifecycleErrorCode::ResultTooLarge => SnowflakeErrorCode::UpstreamError,
            LifecycleErrorCode::PollQuotaExhausted => SnowflakeErrorCode::RetryBudgetExhausted,
            LifecycleErrorCode::ResultByteLimitExceeded => SnowflakeErrorCode::SafetyLimitExceeded,
        };
        SnowflakeError::new(code, self.message)
    }
}

impl std::fmt::Display for LifecycleError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:?}: {}", self.code, self.message)
    }
}

impl std::error::Error for LifecycleError {}

/// Partition downloads accept only completed responses after transport retries
/// and credential refresh. This check is independent of assembly order, so a
/// rejected HTTP response can stop a concurrent window before slower siblings.
pub(crate) fn validate_partition_status(
    class: ResponseClass,
    partition: u32,
) -> Result<(), LifecycleError> {
    if matches!(class, ResponseClass::Completed) {
        Ok(())
    } else {
        Err(LifecycleError::new(
            LifecycleErrorCode::UnexpectedStatus,
            format!("partition {partition} returned a non-200 status"),
        ))
    }
}

/// Internal phase of the lifecycle.
// `Assembling` holds the in-flight `ResultSet`; `Pending`/`Done` are unit-like.
// The machine transitions once per network round-trip, so boxing the result set
// would add indirection for no real benefit (see `Progress` above).
#[allow(clippy::large_enum_variant)]
#[derive(Clone, Debug)]
enum Phase {
    /// Before submit, or polling a `202` handle.
    Pending,
    /// Completed; fetching the non-inline partitions `next..total`.
    Assembling {
        result_set: ResultSet,
        handle: StatementHandle,
        total: u32,
        next: u32,
        rows: Vec<Vec<Option<String>>>,
        raw_partitions: Vec<Vec<u8>>,
    },
    /// Terminal (completed, failed, timed out, or errored).
    Done,
}

/// The pure statement lifecycle driver. Construct with [`StatementMachine::new`],
/// then feed each response with [`StatementMachine::on_submit`] /
/// [`StatementMachine::on_poll`] / [`StatementMachine::on_partition`].
#[derive(Clone, Debug)]
pub struct StatementMachine {
    poll_plan: PollPlan,
    page: Option<RowPage>,
    /// First non-inline partition requested for this result.
    first_external: u32,
    polls_done: u32,
    phase: Phase,
    /// A statement keeps the same identity throughout its status and result
    /// responses. Never switch poll/partition targets based on another body.
    expected_handle: Option<StatementHandle>,
    /// Rows handed out by [`StatementMachine::drain_rows`] (streaming); they
    /// still count toward the row cap and the final `numRows` check.
    drained_rows: usize,
    /// Validated rows retained in the current window, independently of whether
    /// their cells were materialized. This also describes the final window
    /// after it has moved into `Progress::Complete`.
    buffered_row_count: usize,
    /// A raw-consuming streaming sink needs validation and wire bytes, not an
    /// intermediate owned String for every cell. The public machine defaults
    /// to decoded rows; the async driver opts in for such a sink only.
    raw_row_buffers: bool,
    /// Decompressed bytes charged for completed result responses, including
    /// metadata and envelopes. Retaining/delivering rows never resets it.
    result_bytes: u64,
}

impl StatementMachine {
    /// A fresh machine awaiting the submit response.
    #[must_use]
    pub fn new(poll_plan: PollPlan) -> Self {
        Self {
            poll_plan,
            page: None,
            first_external: 1,
            polls_done: 0,
            phase: Phase::Pending,
            expected_handle: None,
            drained_rows: 0,
            buffered_row_count: 0,
            raw_row_buffers: false,
            result_bytes: 0,
        }
    }

    pub(crate) fn with_page(mut self, page: Option<RowPage>) -> Self {
        self.page = page;
        self
    }

    pub(crate) fn with_raw_row_buffers(mut self, enabled: bool) -> Self {
        self.raw_row_buffers = enabled;
        self
    }

    /// A batch uses one allowance: each child starts where its parent and
    /// preceding children left off.
    pub(crate) fn with_prior_result_bytes(mut self, result_bytes: u64) -> Self {
        self.result_bytes = result_bytes;
        self
    }

    /// Decompressed result bytes accepted against the aggregate allowance.
    /// An oversized body is rejected without increasing this counter.
    #[must_use]
    pub const fn result_bytes(&self) -> u64 {
        self.result_bytes
    }

    /// Avoid issuing another result request after the allowance is spent.
    pub(crate) fn require_result_capacity(&mut self) -> Result<(), LifecycleError> {
        if let Some(cap) = self.poll_plan.result_byte_cap
            && self.result_bytes >= cap
        {
            self.phase = Phase::Done;
            self.buffered_row_count = 0;
            return Err(LifecycleError::new(
                LifecycleErrorCode::ResultByteLimitExceeded,
                format!(
                    "result byte cap {cap} is exhausted after {} decompressed JSON bytes; narrow the result or raise the byte limit",
                    self.result_bytes
                ),
            ));
        }
        Ok(())
    }

    /// Charge before serde/scanner decoding and before any raw-array copy.
    /// Byte accounting uses the actual decompressed body, never an upstream
    /// advertised size. Overflow cannot wrap a bounded result back under cap.
    fn accept_result_bytes(&mut self, body_len: usize) -> Result<(), LifecycleError> {
        let bytes = u64::try_from(body_len).unwrap_or(u64::MAX);
        let total = self.result_bytes.checked_add(bytes);
        if let Some(cap) = self.poll_plan.result_byte_cap
            && total.is_none_or(|total| total > cap)
        {
            self.phase = Phase::Done;
            self.buffered_row_count = 0;
            return Err(LifecycleError::new(
                LifecycleErrorCode::ResultByteLimitExceeded,
                format!(
                    "result would exceed the {cap}-byte limit: {} decompressed JSON bytes already accepted and the next response contains {bytes} bytes; narrow the result or raise the byte limit",
                    self.result_bytes
                ),
            ));
        }
        self.result_bytes = total.unwrap_or(u64::MAX);
        Ok(())
    }

    /// Number of validated rows in the retained window, including when the
    /// raw streaming mode intentionally leaves its decoded row vector empty.
    pub(crate) const fn buffered_row_count(&self) -> usize {
        self.buffered_row_count
    }

    /// Resume a statement whose handle was obtained earlier (for example, a
    /// multi-statement child's handle). Its first response must identify that
    /// exact statement rather than establish a different identity.
    ///
    /// # Errors
    /// [`LifecycleErrorCode::UnexpectedStatus`] if `handle` is empty.
    pub fn from_handle(
        poll_plan: PollPlan,
        handle: StatementHandle,
    ) -> Result<Self, LifecycleError> {
        let mut machine = Self::new(poll_plan);
        machine.observe_handle(&handle)?;
        Ok(machine)
    }

    /// Streaming (reality-check bead E5): take the rows assembled so far, in
    /// partition order, so a caller can write them out before the next
    /// partitions arrive. Drained rows still count toward
    /// [`StatementMachine::rows_assembled`] and the final `numRows` check; the
    /// completed statement then holds only the rows not yet drained.
    pub fn drain_rows(&mut self) -> Vec<Vec<Option<String>>> {
        match &mut self.phase {
            Phase::Assembling {
                rows,
                raw_partitions,
                ..
            } => {
                raw_partitions.clear();
                let drained = std::mem::take(rows);
                self.drained_rows = self.drained_rows.saturating_add(self.buffered_row_count);
                self.buffered_row_count = 0;
                drained
            }
            Phase::Pending | Phase::Done => Vec::new(),
        }
    }

    /// Streaming zero-copy: take the raw `jsonv2` 2D-array partition slices
    /// assembled so far, in partition order. Call before [`Self::drain_rows`].
    pub fn drain_raw_partitions(&mut self) -> Vec<Vec<u8>> {
        match &mut self.phase {
            Phase::Assembling { raw_partitions, .. } => std::mem::take(raw_partitions),
            Phase::Pending | Phase::Done => Vec::new(),
        }
    }

    /// While assembling: the terminal result set (metadata and column types).
    #[must_use]
    pub fn result_set(&self) -> Option<&ResultSet> {
        match &self.phase {
            Phase::Assembling { result_set, .. } => Some(result_set),
            Phase::Pending | Phase::Done => None,
        }
    }

    /// Number of poll `GET`s consumed so far.
    #[must_use]
    pub const fn polls_done(&self) -> u32 {
        self.polls_done
    }

    /// While assembling: `(next partition to fetch, total partitions)`.
    #[must_use]
    pub fn assembling_window(&self) -> Option<(u32, u32)> {
        match &self.phase {
            Phase::Assembling { next, total, .. } => Some((*next, *total)),
            Phase::Pending | Phase::Done => None,
        }
    }

    /// Plan one concurrent GET window. Partition row counts were validated
    /// against numRows before assembly. Use them to avoid scheduling any GET
    /// beyond the partition that satisfies the requested prefix. Actual bodies
    /// in the window still have to match their advertised counts.
    pub(crate) fn next_partition_window(&self) -> Option<std::ops::Range<u32>> {
        let Phase::Assembling {
            result_set,
            next,
            total,
            ..
        } = &self.phase
        else {
            return None;
        };
        let concurrency = self.poll_plan.effective_partition_concurrency() as u32;
        let end = next.saturating_add(concurrency).min(*total);
        if let Some(cap) = self.poll_plan.row_cap {
            let mut remaining = cap.saturating_sub(self.rows_assembled());
            for index in *next..end {
                let count =
                    result_set.result_set_meta_data.partition_info[index as usize].row_count;
                remaining = remaining.saturating_sub(usize::try_from(count).unwrap_or(usize::MAX));
                if remaining == 0 {
                    return Some(*next..index + 1);
                }
            }
        }
        Some(*next..end)
    }

    /// Rows assembled so far (the inline partition plus every fetched partition).
    #[must_use]
    pub fn rows_assembled(&self) -> usize {
        match &self.phase {
            Phase::Assembling { .. } => self.drained_rows.saturating_add(self.buffered_row_count),
            Phase::Pending | Phase::Done => 0,
        }
    }

    /// Finish with the partitions fetched so far (row-cap stop). The result is
    /// partial: `fetched_partitions < total_partitions`, `rows` is a prefix.
    ///
    /// # Errors
    /// [`LifecycleErrorCode::UnexpectedStatus`] outside the assembling phase.
    pub fn complete_early(&mut self) -> Result<CompletedStatement, LifecycleError> {
        let Phase::Assembling {
            result_set,
            handle,
            total,
            next,
            rows,
            raw_partitions,
        } = std::mem::replace(&mut self.phase, Phase::Done)
        else {
            return Err(LifecycleError::new(
                LifecycleErrorCode::UnexpectedStatus,
                "early completion requested outside the assembling phase",
            ));
        };
        Ok(CompletedStatement {
            statement_handle: handle,
            result_set,
            rows,
            raw_partitions,
            fetched_partitions: next,
            total_partitions: total,
        })
    }

    /// Feed the response to `POST /api/v2/statements`.
    ///
    /// # Errors
    /// [`LifecycleError`] if the body exceeds the result-byte allowance, fails
    /// to decode, or the status is one a submit can never legitimately return.
    pub fn on_submit(
        &mut self,
        class: ResponseClass,
        body: &[u8],
    ) -> Result<Progress, LifecycleError> {
        self.ensure_not_terminal()?;
        match class {
            ResponseClass::Completed => {
                let (result_set, inline_raw) = self.parse_result(body)?;
                self.observe_handle(&result_set.statement_handle)?;
                self.enter_terminal_result(result_set, inline_raw)
            }
            ResponseClass::Running => {
                let status = parse_query_status(body)?;
                self.observe_handle(&status.statement_handle)?;
                Ok(Progress::PollAgain(status.statement_handle))
            }
            ResponseClass::StatementTimeout => {
                let failure = self.checked_failure(body)?;
                self.enter_terminal_timeout(failure)
            }
            ResponseClass::StatementFailed => {
                let failure = self.checked_failure(body)?;
                self.enter_terminal_failure(failure)
            }
            ResponseClass::RateLimited | ResponseClass::Other(_) => Err(LifecycleError::new(
                LifecycleErrorCode::UnexpectedStatus,
                "submit returned a non-terminal, non-running status",
            )),
        }
    }

    /// Feed the response to a poll `GET /api/v2/statements/{handle}`.
    ///
    /// # Errors
    /// [`LifecycleError`] on an exhausted result-byte allowance, decode failure,
    /// an unexpected status, or an exhausted poll quota.
    pub fn on_poll(
        &mut self,
        class: ResponseClass,
        body: &[u8],
    ) -> Result<Progress, LifecycleError> {
        self.ensure_not_terminal()?;
        if self.polls_done >= self.poll_plan.max_polls {
            self.phase = Phase::Done;
            return Err(LifecycleError::new(
                LifecycleErrorCode::PollQuotaExhausted,
                format!(
                    "poll quota exhausted after {} polls",
                    self.poll_plan.max_polls
                ),
            ));
        }
        self.polls_done = self.polls_done.saturating_add(1);
        match class {
            ResponseClass::Completed => {
                let (result_set, inline_raw) = self.parse_result(body)?;
                self.observe_handle(&result_set.statement_handle)?;
                self.enter_terminal_result(result_set, inline_raw)
            }
            ResponseClass::StatementTimeout => {
                let failure = self.checked_failure(body)?;
                self.enter_terminal_timeout(failure)
            }
            ResponseClass::StatementFailed => {
                let failure = self.checked_failure(body)?;
                self.enter_terminal_failure(failure)
            }
            // Still running, or a transient 429 the transport will have backed off
            // on: keep polling unless the quota is spent.
            ResponseClass::Running | ResponseClass::RateLimited => {
                let status = parse_query_status(body)?;
                self.observe_handle(&status.statement_handle)?;
                Ok(Progress::PollAgain(status.statement_handle))
            }
            ResponseClass::Other(_) => Err(LifecycleError::new(
                LifecycleErrorCode::UnexpectedStatus,
                "poll returned an unexpected status",
            )),
        }
    }

    /// Feed the response to a partition `GET ...?partition=N`. `body` is the
    /// **decoded** (post-gzip) partition payload: a bare JSON array of rows or
    /// an object containing `data` and optional repeated result metadata.
    ///
    /// # Errors
    /// [`LifecycleError`] on an exhausted result-byte allowance, decode failure,
    /// a non-`200` status, an out-of-order partition, a row width that disagrees
    /// with `rowType`, contradictory response identity or metadata, an explicit
    /// incomplete-result code, a per-partition row count that disagrees with
    /// `partitionInfo[*].rowCount`, or a final row count that disagrees with
    /// `numRows`.
    pub fn on_partition(
        &mut self,
        class: ResponseClass,
        partition: u32,
        body: &[u8],
    ) -> Result<Progress, LifecycleError> {
        if let Err(error) = validate_partition_status(class, partition) {
            self.phase = Phase::Done;
            return Err(error);
        }
        let Phase::Assembling {
            result_set,
            handle,
            total,
            next,
            mut rows,
            mut raw_partitions,
        } = std::mem::replace(&mut self.phase, Phase::Done)
        else {
            return Err(LifecycleError::new(
                LifecycleErrorCode::UnexpectedStatus,
                "partition response arrived outside the assembling phase",
            ));
        };
        if partition != next {
            self.phase = Phase::Assembling {
                result_set,
                handle,
                total,
                next,
                rows,
                raw_partitions,
            };
            return Err(LifecycleError::new(
                LifecycleErrorCode::UnexpectedStatus,
                format!("expected partition {next}, received {partition}"),
            ));
        }

        self.accept_result_bytes(body.len())?;
        let raw_slice = checked_partition_data(body, &result_set, partition)?;
        let received_rows = if self.raw_row_buffers {
            validate_raw_rows(&result_set, partition, raw_slice)?
        } else {
            let mut partition_rows = parse_partition_rows(raw_slice)?;
            validate_row_widths(&result_set, partition, &partition_rows)?;
            let received_rows = partition_rows.len();
            rows.append(&mut partition_rows);
            received_rows
        };
        validate_partition_row_count(&result_set, partition, received_rows)?;
        self.buffered_row_count = self.buffered_row_count.saturating_add(received_rows);
        raw_partitions.push(raw_slice.to_vec());
        let upcoming = next.saturating_add(1);
        if upcoming >= total {
            if self.page.is_none() {
                validate_total_row_count(
                    self.drained_rows.saturating_add(self.buffered_row_count),
                    result_set.result_set_meta_data.num_rows,
                )?;
            }
            let total_partitions = partition_total(&result_set);
            Ok(Progress::Complete(CompletedStatement {
                statement_handle: handle,
                result_set,
                rows,
                raw_partitions,
                fetched_partitions: 1 + (total - self.first_external),
                total_partitions,
            }))
        } else {
            let resume = handle.clone();
            self.phase = Phase::Assembling {
                result_set,
                handle,
                total,
                next: upcoming,
                rows,
                raw_partitions,
            };
            Ok(Progress::FetchPartition {
                handle: resume,
                partition: upcoming,
            })
        }
    }

    /// Refuse a submit/poll response once the machine has reached a terminal
    /// state. `on_partition` enforces this structurally (it only proceeds from
    /// `Assembling`), but `on_submit`/`on_poll` reset the phase via
    /// `enter_terminal_result`, so without this guard a late or duplicate `200`
    /// would re-open a closed statement — silently turning a `408` timeout or
    /// `422` failure into a success. A `Done` machine is terminal: terminal.
    fn ensure_not_terminal(&self) -> Result<(), LifecycleError> {
        if matches!(self.phase, Phase::Done) {
            return Err(LifecycleError::new(
                LifecycleErrorCode::UnexpectedStatus,
                "statement machine already reached a terminal state",
            ));
        }
        Ok(())
    }

    /// The response identity must match the handle requested in every later
    /// GET. A mismatched result is not evidence that the original query ended;
    /// the driver must retain/cancel its original handle and expose no rows.
    /// Snowflake's status/results contract, consulted 2026-11-30:
    /// <https://docs.snowflake.com/en/developer-guide/sql-api/handling-responses>
    /// <https://docs.snowflake.com/en/developer-guide/sql-api/reference>
    /// Validated statement identity, including an existing handle used to start polling.
    pub(crate) fn expected_handle(&self) -> Option<&StatementHandle> {
        self.expected_handle.as_ref()
    }

    fn observe_handle(&mut self, handle: &StatementHandle) -> Result<(), LifecycleError> {
        let message = if handle.as_str().is_empty() {
            Some("SQL API response contains an empty statementHandle")
        } else if self
            .expected_handle
            .as_ref()
            .is_some_and(|expected| expected != handle)
        {
            Some("SQL API response statementHandle does not match the requested statement")
        } else {
            None
        };
        if let Some(message) = message {
            self.phase = Phase::Done;
            return Err(LifecycleError::new(
                LifecycleErrorCode::UnexpectedStatus,
                message,
            ));
        }
        if self.expected_handle.is_none() {
            self.expected_handle = Some(handle.clone());
        }
        Ok(())
    }

    fn checked_failure(&mut self, body: &[u8]) -> Result<QueryFailureStatus, LifecycleError> {
        let failure = parse_failure(body)?;
        if let Some(handle) = &failure.statement_handle {
            self.observe_handle(handle)?;
        }
        Ok(failure)
    }

    /// Parse metadata without constructing inline cell Strings for a raw sink.
    /// The raw array is borrowed from the fully validated envelope; feeding an
    /// empty array at that exact field lets the ordinary ResultSet deserializer
    /// remain the single schema authority. No JSON Value tree or second copy of
    /// the response is needed, and every other field is still checked normally.
    fn parse_result(&mut self, body: &[u8]) -> Result<(ResultSet, Vec<u8>), LifecycleError> {
        self.accept_result_bytes(body.len())?;
        let raw = franken_snowflake_core::jsonv2_scanner::extract_jsonv2_data_array(body).map_err(
            |error| LifecycleError::new(LifecycleErrorCode::DecodeFailed, error.to_string()),
        )?;
        let result_set = if self.raw_row_buffers {
            // `extract_jsonv2_data_array` returns a subslice of `body`, so both
            // boundaries are within that same allocation (no pointer deref or
            // unsafe operation is involved).
            let start = raw.as_ptr().addr() - body.as_ptr().addr();
            let metadata = (&body[..start])
                .chain(b"[]".as_slice())
                .chain(&body[start + raw.len()..]);
            serde_json::from_reader(metadata).map_err(|error| {
                LifecycleError::new(LifecycleErrorCode::DecodeFailed, error.to_string())
            })?
        } else {
            parse_result_set(body)?
        };
        Ok((result_set, raw.to_vec()))
    }

    fn enter_terminal_timeout(
        &mut self,
        failure: QueryFailureStatus,
    ) -> Result<Progress, LifecycleError> {
        self.phase = Phase::Done;
        Ok(Progress::TimedOut(failure))
    }

    fn enter_terminal_failure(
        &mut self,
        failure: QueryFailureStatus,
    ) -> Result<Progress, LifecycleError> {
        self.phase = Phase::Done;
        Ok(Progress::Failed(failure))
    }

    /// Enter partition assembly (or finish immediately for a single partition).
    fn enter_terminal_result(
        &mut self,
        mut result_set: ResultSet,
        inline_raw_partition: Vec<u8>,
    ) -> Result<Progress, LifecycleError> {
        // This response has ended execution. An invalid result must close the
        // machine too, without leaving any previously assembled rows available.
        self.phase = Phase::Done;
        self.buffered_row_count = 0;
        // "If the `code` field in the response is set to `391908`, the result
        // set is too large, and the response does not include the entire
        // result set" (SQL API reference, POST /api/v2/statements, 200;
        // consulted 2026-09-27). Its counts may still agree with its rows, so
        // refuse it by code rather than pass part of a result as the whole.
        if result_set.code == RESULT_SET_TOO_LARGE {
            return Err(incomplete_result_error());
        }
        let handle = result_set.statement_handle.clone();
        // A multi-statement parent's rows are only a status message ("Multiple
        // statements executed successfully."); the results are its children's,
        // fetched by the handles it lists. Nothing to assemble or reconcile.
        if result_set.is_multi_statement() {
            // Batch status rows have their own metadata/count semantics and
            // are never the large row-transfer path. Preserve their existing
            // representation even if a library caller streams a batch parent.
            if self.raw_row_buffers {
                result_set.data = parse_partition_rows(&inline_raw_partition)?;
            }
            self.phase = Phase::Done;
            let rows = result_set.data.clone();
            self.buffered_row_count = rows.len();
            return Ok(Progress::Complete(CompletedStatement {
                statement_handle: handle,
                result_set,
                rows,
                raw_partitions: vec![inline_raw_partition],
                fetched_partitions: 1,
                total_partitions: 1,
            }));
        }
        validate_result_metadata(&result_set)?;
        let inline_rows = if self.raw_row_buffers {
            validate_raw_rows(&result_set, 0, &inline_raw_partition)?
        } else {
            validate_row_widths(&result_set, 0, &result_set.data)?;
            result_set.data.len()
        };
        validate_partition_row_count(&result_set, 0, inline_rows)?;
        self.buffered_row_count = inline_rows;
        let raw_partitions = vec![inline_raw_partition];
        let total = partition_total(&result_set);
        let rows = result_set.data.clone();
        let range = page::assembly_range(&result_set, self.page);
        self.first_external = range.start;
        if range.is_empty() {
            self.phase = Phase::Done;
            // Apply the same aggregate integrity check as the multi-partition path:
            // for a single inline partition, `data` must hold exactly `numRows`.
            if total == 1 {
                validate_total_row_count(inline_rows, result_set.result_set_meta_data.num_rows)?;
            }
            Ok(Progress::Complete(CompletedStatement {
                statement_handle: handle,
                result_set,
                rows,
                raw_partitions,
                fetched_partitions: 1,
                total_partitions: total,
            }))
        } else {
            let resume = handle.clone();
            self.phase = Phase::Assembling {
                result_set,
                handle,
                total: range.end,
                next: range.start,
                rows,
                raw_partitions,
            };
            Ok(Progress::FetchPartition {
                handle: resume,
                partition: range.start,
            })
        }
    }
}

/// Total partitions for a result set (partition 0 is the inline `data`). An
/// absent or single-entry `partitionInfo` means everything is inline.
#[must_use]
fn partition_total(result_set: &ResultSet) -> u32 {
    u32::try_from(result_set.result_set_meta_data.partition_info.len().max(1)).unwrap_or(u32::MAX)
}

fn parse_result_set(body: &[u8]) -> Result<ResultSet, LifecycleError> {
    serde_json::from_slice(body)
        .map_err(|error| LifecycleError::new(LifecycleErrorCode::DecodeFailed, error.to_string()))
}

fn parse_query_status(body: &[u8]) -> Result<QueryStatus, LifecycleError> {
    serde_json::from_slice(body)
        .map_err(|error| LifecycleError::new(LifecycleErrorCode::DecodeFailed, error.to_string()))
}

fn parse_failure(body: &[u8]) -> Result<QueryFailureStatus, LifecycleError> {
    serde_json::from_slice(body)
        .map_err(|error| LifecycleError::new(LifecycleErrorCode::DecodeFailed, error.to_string()))
}

/// Decode a non-inline partition body: either a `{"data": [[...]]}` object
/// (live Snowflake wire) or a bare JSON 2D array `[[...]]` (fixtures/replays),
/// using the single-pass SWAR `ZeroCopyJsonv2Scanner`.
///
/// # Errors
/// [`LifecycleErrorCode::DecodeFailed`] if the body is not a valid `jsonv2` row array.
pub fn parse_partition_rows(body: &[u8]) -> Result<Vec<Vec<Option<String>>>, LifecycleError> {
    let mut scanner = franken_snowflake_core::jsonv2_scanner::ZeroCopyJsonv2Scanner::new();
    scanner
        .decode_partition_rows(body)
        .map_err(|error| LifecycleError::new(LifecycleErrorCode::DecodeFailed, error.to_string()))
}

fn incomplete_result_error() -> LifecycleError {
    LifecycleError::new(
        LifecycleErrorCode::ResultTooLarge,
        "Snowflake returned code 391908: the result set is too large and the response \
         does not include all of it; narrow the query (filters or LIMIT) or export it \
         server-side with COPY INTO",
    )
}

/// Later partitions normally contain only data, but the SQL API reference also
/// shows GET responses with repeated result metadata. Preserve both shapes while
/// refusing explicit incompleteness or a contradictory identity/schema before
/// these bytes enter a raw sink or decoded row buffer. The first response remains
/// authoritative; repeated metadata never changes how already delivered rows are
/// interpreted. Unknown extension fields remain forward-compatible.
/// <https://docs.snowflake.com/en/developer-guide/sql-api/handling-responses>
/// <https://docs.snowflake.com/en/developer-guide/sql-api/reference>
/// (consulted 2026-12-14).
fn checked_partition_data<'a>(
    body: &'a [u8],
    result_set: &ResultSet,
    partition: u32,
) -> Result<&'a [u8], LifecycleError> {
    if body.iter().find(|byte| !byte.is_ascii_whitespace()) != Some(&b'{') {
        return franken_snowflake_core::jsonv2_scanner::extract_jsonv2_data_array(body).map_err(
            |error| LifecycleError::new(LifecycleErrorCode::DecodeFailed, error.to_string()),
        );
    }

    #[derive(serde::Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct Envelope<'a> {
        #[serde(borrow, default)]
        data: Option<&'a serde_json::value::RawValue>,
        #[serde(default, deserialize_with = "present_partition_field")]
        code: Option<String>,
        #[serde(default, deserialize_with = "present_partition_field")]
        statement_handle: Option<StatementHandle>,
        #[serde(default)]
        statement_handles: Option<Vec<StatementHandle>>,
        #[serde(default, deserialize_with = "present_partition_field")]
        result_set_meta_data: Option<PartitionMetadata>,
    }

    let envelope: Envelope<'_> = serde_json::from_slice(body).map_err(|_| {
        LifecycleError::new(
            LifecycleErrorCode::DecodeFailed,
            format!("partition {partition} has an invalid response envelope or metadata"),
        )
    })?;
    if envelope.code.as_deref() == Some(RESULT_SET_TOO_LARGE) {
        return Err(incomplete_result_error());
    }
    if envelope
        .statement_handle
        .as_ref()
        .is_some_and(|handle| handle != &result_set.statement_handle)
    {
        return Err(LifecycleError::new(
            LifecycleErrorCode::UnexpectedStatus,
            format!("partition {partition} statementHandle does not match the requested statement"),
        ));
    }
    if envelope
        .statement_handles
        .as_ref()
        .is_some_and(|handles| !handles.is_empty())
    {
        return Err(LifecycleError::new(
            LifecycleErrorCode::UnexpectedStatus,
            format!("partition {partition} returned a multi-statement result instead of rows"),
        ));
    }
    if let Some(metadata) = envelope.result_set_meta_data {
        metadata.validate(&result_set.result_set_meta_data, partition)?;
    }
    let data = envelope
        .data
        .ok_or_else(|| {
            LifecycleError::new(
                LifecycleErrorCode::DecodeFailed,
                format!("partition {partition} response is missing its data array"),
            )
        })?
        .get()
        .as_bytes();
    if data.first() != Some(&b'[') {
        return Err(LifecycleError::new(
            LifecycleErrorCode::DecodeFailed,
            format!("partition {partition} data must be a jsonv2 row array"),
        ));
    }
    Ok(data)
}

/// Optional fields may be absent, but explicitly supplied null is not a valid
/// statement identity, response code, row count or result schema.
fn present_partition_field<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: serde::Deserialize<'de>,
{
    T::deserialize(deserializer).map(Some)
}

#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase")]
struct PartitionMetadata {
    #[serde(default, deserialize_with = "present_partition_field")]
    partition: Option<u32>,
    #[serde(default, deserialize_with = "present_partition_field")]
    num_rows: Option<i64>,
    #[serde(default, deserialize_with = "present_partition_field")]
    format: Option<String>,
    #[serde(default, deserialize_with = "present_partition_field")]
    row_type: Option<Vec<crate::response::ColumnType>>,
    #[serde(default, deserialize_with = "present_partition_field")]
    partition_info: Option<Vec<crate::response::PartitionInfo>>,
}

impl PartitionMetadata {
    fn validate(
        &self,
        expected: &crate::response::ResultSetMetaData,
        partition: u32,
    ) -> Result<(), LifecycleError> {
        let inconsistent = if self.partition.is_some_and(|index| index != partition) {
            Some("partition")
        } else if self.num_rows.is_some_and(|rows| rows != expected.num_rows) {
            Some("numRows")
        } else if self
            .format
            .as_ref()
            .is_some_and(|format| !format.eq_ignore_ascii_case(&expected.format))
        {
            Some("format")
        } else if self.row_type.as_ref().is_some_and(|columns| {
            columns.len() != expected.row_type.len()
                || columns
                    .iter()
                    .zip(&expected.row_type)
                    .any(|(actual, expected)| !repeated_column_matches(actual, expected))
        }) {
            Some("rowType")
        } else if self.partition_info.as_ref().is_some_and(|partitions| {
            partitions.len() != expected.partition_info.len()
                || partitions
                    .iter()
                    .zip(&expected.partition_info)
                    .any(|(actual, expected)| actual.row_count != expected.row_count)
        }) {
            Some("partitionInfo")
        } else {
            None
        };
        if let Some(field) = inconsistent {
            return Err(LifecycleError::new(
                LifecycleErrorCode::UnexpectedStatus,
                format!("partition {partition} {field} does not match the initial result metadata"),
            ));
        }
        Ok(())
    }
}

fn repeated_column_matches(
    actual: &crate::response::ColumnType,
    expected: &crate::response::ColumnType,
) -> bool {
    // A supplied rowType keeps the same required name/type/nullable fields as
    // the initial response. Logical types are case-insensitive on the wire.
    // Column names and their order are not. Optional attributes may be omitted;
    // when both responses report one, it must agree. Byte sizes of partitions
    // are transport evidence, not a replacement schema or row layout.
    fn agrees<T: PartialEq>(actual: &Option<T>, expected: &Option<T>) -> bool {
        match (actual, expected) {
            (Some(actual), Some(expected)) => actual == expected,
            _ => true,
        }
    }
    actual.name == expected.name
        && actual
            .column_type
            .eq_ignore_ascii_case(&expected.column_type)
        && actual.nullable == expected.nullable
        && agrees(&actual.scale, &expected.scale)
        && agrees(&actual.precision, &expected.precision)
        && agrees(&actual.length, &expected.length)
        && agrees(&actual.byte_length, &expected.byte_length)
        && agrees(&actual.database, &expected.database)
        && agrees(&actual.schema, &expected.schema)
        && agrees(&actual.table, &expected.table)
        && agrees(&actual.collation, &expected.collation)
}

/// Validate all advertised counts before exposing even the inline partition:
/// a row cap or streaming sink may finish before later partitions are fetched.
///
/// Snowflake defines `numRows` as the total result rows and `partitionInfo` as
/// the complete list, starting with the inline partition. The multi-statement
/// parent's status-only data is exempted by the caller.
/// <https://docs.snowflake.com/en/developer-guide/sql-api/reference>
/// <https://docs.snowflake.com/en/developer-guide/sql-api/handling-responses>
/// (consulted 2026-11-30).
fn validate_result_metadata(result_set: &ResultSet) -> Result<(), LifecycleError> {
    let metadata = &result_set.result_set_meta_data;
    if metadata.num_rows < 0 {
        return Err(LifecycleError::new(
            LifecycleErrorCode::PartitionRowMismatch,
            "numRows is negative",
        ));
    }
    if metadata.partition_info.is_empty() {
        return Ok(());
    }

    let mut declared_rows = 0_i64;
    for (partition, info) in metadata.partition_info.iter().enumerate() {
        if info.row_count < 0 {
            return Err(LifecycleError::new(
                LifecycleErrorCode::PartitionRowMismatch,
                format!("partition {partition} rowCount is negative"),
            ));
        }
        declared_rows = declared_rows.checked_add(info.row_count).ok_or_else(|| {
            LifecycleError::new(
                LifecycleErrorCode::PartitionRowMismatch,
                "partitionInfo row counts exceed the range of numRows",
            )
        })?;
    }
    if declared_rows != metadata.num_rows {
        return Err(LifecycleError::new(
            LifecycleErrorCode::PartitionRowMismatch,
            format!(
                "partitionInfo declares {declared_rows} rows but numRows is {}",
                metadata.num_rows
            ),
        ));
    }
    Ok(())
}

/// Every row must have exactly the columns described by `rowType`. Validate
/// the whole partition before it enters either the decoded or raw row buffers.
/// Diagnostics name only positions and counts, never returned cell values.
fn validate_row_widths(
    result_set: &ResultSet,
    partition: u32,
    rows: &[Vec<Option<String>>],
) -> Result<(), LifecycleError> {
    let expected = result_set.result_set_meta_data.row_type.len();
    for (row_index, row) in rows.iter().enumerate() {
        if row.len() != expected {
            return Err(LifecycleError::new(
                LifecycleErrorCode::DecodeFailed,
                format!(
                    "partition {partition} row {row_index} has {} columns but rowType declares {expected}",
                    row.len()
                ),
            ));
        }
    }
    Ok(())
}

/// Validate JSON strings, nulls, complete row structure and every row's width
/// without retaining decoded cells. The scanner reuses one scratch buffer for
/// escaped strings; the row count is independent of any materialized vectors.
fn validate_raw_rows(
    result_set: &ResultSet,
    partition: u32,
    raw: &[u8],
) -> Result<usize, LifecycleError> {
    franken_snowflake_core::jsonv2_scanner::ZeroCopyJsonv2Scanner::new().scan_rows_with(
        raw,
        partition,
        result_set.result_set_meta_data.row_type.len(),
        |error| LifecycleError::new(LifecycleErrorCode::DecodeFailed, error.to_string()),
        |_, _, _| Ok(()),
    )
}

fn validate_partition_row_count(
    result_set: &ResultSet,
    partition: u32,
    actual_rows: usize,
) -> Result<(), LifecycleError> {
    let Some(expected) = usize::try_from(partition)
        .ok()
        .and_then(|index| result_set.result_set_meta_data.partition_info.get(index))
        .map(|info| info.row_count)
    else {
        return Ok(());
    };
    if expected < 0 {
        return Err(LifecycleError::new(
            LifecycleErrorCode::PartitionRowMismatch,
            format!("partition {partition} rowCount is negative"),
        ));
    }
    if i64::try_from(actual_rows).ok() != Some(expected) {
        return Err(LifecycleError::new(
            LifecycleErrorCode::PartitionRowMismatch,
            format!("partition {partition} returned {actual_rows} rows but rowCount is {expected}"),
        ));
    }
    Ok(())
}

fn validate_total_row_count(actual_rows: usize, expected: i64) -> Result<(), LifecycleError> {
    if expected < 0 {
        return Err(LifecycleError::new(
            LifecycleErrorCode::PartitionRowMismatch,
            "numRows is negative",
        ));
    }
    if i64::try_from(actual_rows).ok() != Some(expected) {
        return Err(LifecycleError::new(
            LifecycleErrorCode::PartitionRowMismatch,
            format!("assembled {actual_rows} rows but numRows is {expected}"),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn poll_plan_interval_is_always_sane() {
        // The default paces the 202 poll loop (never a tight spin).
        assert_eq!(
            PollPlan::default().poll_interval,
            Duration::from_millis(1_000)
        );
        assert!(PollPlan::default().effective_poll_interval() >= MIN_POLL_INTERVAL);
        // with_max_polls keeps the default interval.
        assert_eq!(
            PollPlan::with_max_polls(5).poll_interval,
            PollPlan::default().poll_interval
        );
        // A too-small (or zero) interval is clamped to the floor, both via the
        // setter and via the effective accessor (guarding a direct field write).
        assert_eq!(
            PollPlan::default()
                .with_poll_interval(Duration::ZERO)
                .poll_interval,
            MIN_POLL_INTERVAL
        );
        let hand_set = PollPlan {
            poll_interval: Duration::ZERO,
            ..PollPlan::default()
        };
        assert_eq!(hand_set.effective_poll_interval(), MIN_POLL_INTERVAL);
    }

    #[test]
    fn a_credit_cap_becomes_a_time_bound_and_an_estimate() {
        // An X-Small warehouse: 1 credit per hour.
        let running = CostQuota {
            microcredits_per_hour: 1_000_000,
            max_microcredits: 1_000,
            resumes_warehouse: false,
        };
        assert_eq!(running.time_bound(), Some(Duration::from_millis(3_600)));
        assert_eq!(running.estimate(Duration::from_millis(3_600)), 1_000);
        assert!(!running.below_resume_minimum());

        // Resuming bills a minute at least: 1/60 credit, over a 0.001 cap.
        let resuming = CostQuota {
            resumes_warehouse: true,
            ..running
        };
        assert_eq!(resuming.estimate(Duration::ZERO), 16_666);
        assert_eq!(resuming.estimate(Duration::from_secs(120)), 33_333);
        assert!(resuming.below_resume_minimum());
        let enough = CostQuota {
            max_microcredits: 20_000,
            ..resuming
        };
        assert!(!enough.below_resume_minimum());
        assert_eq!(enough.time_bound(), Some(Duration::from_secs(72)));

        let free = CostQuota {
            microcredits_per_hour: 0,
            ..running
        };
        assert_eq!(free.time_bound(), None);
        assert_eq!(free.estimate(Duration::from_secs(60)), 0);
    }

    #[test]
    fn credit_admission_and_deadlines_do_not_round_to_display_units() {
        let mut quota = CostQuota {
            microcredits_per_hour: 1_000_000,
            max_microcredits: 16_666,
            resumes_warehouse: true,
        };
        assert!(quota.below_resume_minimum());
        quota.max_microcredits = 16_667;
        assert!(!quota.below_resume_minimum());
        quota.microcredits_per_hour = 60 * quota.max_microcredits;
        assert!(!quota.below_resume_minimum());
        assert_eq!(quota.time_bound(), Some(RESUME_BILLING_MINIMUM));

        quota.resumes_warehouse = false;
        quota.microcredits_per_hour = 512_000_000;
        quota.max_microcredits = 1;
        assert_eq!(quota.time_bound(), Some(Duration::from_nanos(7_031)));
        assert_eq!(quota.estimate(Duration::from_nanos(7_031)), 0);
        assert_eq!(quota.estimate(Duration::from_nanos(7_032)), 1);

        quota.max_microcredits = u64::MAX;
        quota.microcredits_per_hour = 1;
        assert_eq!(quota.time_bound(), Some(Duration::MAX));
        quota.microcredits_per_hour = u64::MAX;
        assert_eq!(quota.estimate(Duration::MAX), u64::MAX);
    }

    #[test]
    fn partition_total_treats_absent_or_single_info_as_inline() -> Result<(), String> {
        let body = br#"{"resultSetMetaData":{"numRows":0,"format":"jsonv2","rowType":[]},
            "data":[],"code":"090001","statementHandle":"h"}"#;
        let result_set = parse_result_set(body).map_err(|error| error.to_string())?;
        assert_eq!(partition_total(&result_set), 1);
        Ok(())
    }

    #[test]
    fn single_partition_completes_immediately() -> Result<(), String> {
        let body = br#"{"resultSetMetaData":{"numRows":1,"format":"jsonv2",
            "rowType":[{"name":"A","type":"TEXT","nullable":false}],
            "partitionInfo":[{"rowCount":1,"compressedSize":1,"uncompressedSize":1}]},
            "data":[["x"]],"code":"090001","statementHandle":"h"}"#;
        let mut machine = StatementMachine::new(PollPlan::default());
        match machine.on_submit(ResponseClass::Completed, body) {
            Ok(Progress::Complete(done)) => {
                assert_eq!(done.rows.len(), 1);
                assert_eq!(done.statement_handle, StatementHandle::new("h"));
                Ok(())
            }
            other => Err(format!("expected Complete, got {other:?}")),
        }
    }

    #[test]
    fn result_byte_cap_rejects_inline_bodies_before_decoding_and_accepts_exact_limits() {
        let body = br#"{"resultSetMetaData":{"numRows":1,"format":"jsonv2",
            "rowType":[{"name":"A","type":"TEXT","nullable":false}]},
            "data":[["private-cell"]],"code":"090001","statementHandle":"h"}"#;
        let length = u64::try_from(body.len()).expect("small fixture");
        for raw in [false, true] {
            for cap in [0, length - 1] {
                let mut machine =
                    StatementMachine::new(PollPlan::default().with_result_byte_cap(Some(cap)))
                        .with_raw_row_buffers(raw);
                let error = machine
                    .on_submit(ResponseClass::Completed, body)
                    .expect_err("the full inline result exceeds its byte allowance");
                assert_eq!(error.code, LifecycleErrorCode::ResultByteLimitExceeded);
                assert!(!error.message.contains("private-cell"));
                assert_eq!(
                    error.into_snowflake_error().code,
                    SnowflakeErrorCode::SafetyLimitExceeded
                );
                assert_eq!(machine.result_bytes(), 0);
                assert!(machine.result_set().is_none());
                assert!(machine.drain_rows().is_empty());
            }
            for cap in [Some(length), None] {
                let mut machine =
                    StatementMachine::new(PollPlan::default().with_result_byte_cap(cap))
                        .with_raw_row_buffers(raw);
                assert!(matches!(
                    machine.on_submit(ResponseClass::Completed, body),
                    Ok(Progress::Complete(_))
                ));
                assert_eq!(machine.result_bytes(), length);
            }

            // A malformed oversized body must fail the byte check before any
            // JSON parser/scanner can inspect or materialize its cells.
            let mut machine =
                StatementMachine::new(PollPlan::default().with_result_byte_cap(Some(1)))
                    .with_raw_row_buffers(raw);
            assert_eq!(
                machine
                    .on_submit(ResponseClass::Completed, b"not JSON and never decoded")
                    .expect_err("size precedes decoding")
                    .code,
                LifecycleErrorCode::ResultByteLimitExceeded
            );
        }
    }

    #[test]
    fn result_byte_cap_accumulates_actual_partition_bodies_across_drains() {
        let inline = br#"{"resultSetMetaData":{"numRows":3,"format":"jsonv2",
            "rowType":[{"name":"A","type":"TEXT","nullable":false}],
            "partitionInfo":[{"rowCount":1,"uncompressedSize":1},
                {"rowCount":1,"uncompressedSize":1},{"rowCount":1,"uncompressedSize":1}]},
            "data":[["inline"]],"code":"090001","statementHandle":"h"}"#;
        let first = br#"{"data":[["first"]]}"#;
        let final_body = br#"[["private-final-cell"]]"#;
        let accepted = u64::try_from(inline.len() + first.len()).expect("small fixtures");
        let cap = accepted + u64::try_from(final_body.len()).expect("small fixture") - 1;
        for raw in [false, true] {
            for drain in [false, true] {
                let mut machine =
                    StatementMachine::new(PollPlan::default().with_result_byte_cap(Some(cap)))
                        .with_raw_row_buffers(raw);
                assert!(matches!(
                    machine.on_submit(ResponseClass::Completed, inline),
                    Ok(Progress::FetchPartition { partition: 1, .. })
                ));
                if drain {
                    assert_eq!(machine.drain_raw_partitions().len(), 1);
                    let _ = machine.drain_rows();
                }
                assert!(matches!(
                    machine.on_partition(ResponseClass::Completed, 1, first),
                    Ok(Progress::FetchPartition { partition: 2, .. })
                ));
                if drain {
                    assert_eq!(machine.drain_raw_partitions().len(), 1);
                    let _ = machine.drain_rows();
                }
                assert_eq!(machine.result_bytes(), accepted);
                let error = machine
                    .on_partition(ResponseClass::Completed, 2, final_body)
                    .expect_err("draining rows must not replenish the result allowance");
                assert_eq!(error.code, LifecycleErrorCode::ResultByteLimitExceeded);
                assert!(!error.message.contains("private-final-cell"));
                assert_eq!(machine.result_bytes(), accepted);
                assert!(machine.result_set().is_none());
                assert!(machine.drain_raw_partitions().is_empty());
                assert!(machine.drain_rows().is_empty());
                assert_eq!(machine.buffered_row_count(), 0);
            }
        }
    }

    #[test]
    fn result_byte_accounting_ignores_running_and_failed_status_bodies() {
        let running = br#"{"code":"333334","statementHandle":"h","message":"Still running"}"#;
        let failure = br#"{"code":"001003","statementHandle":"h","message":"Statement failed"}"#;
        for terminal in [
            ResponseClass::StatementFailed,
            ResponseClass::StatementTimeout,
        ] {
            let mut machine =
                StatementMachine::new(PollPlan::default().with_result_byte_cap(Some(0)));
            assert!(matches!(
                machine.on_submit(ResponseClass::Running, running),
                Ok(Progress::PollAgain(_))
            ));
            assert!(matches!(
                machine.on_poll(ResponseClass::Running, running),
                Ok(Progress::PollAgain(_))
            ));
            assert!(machine.on_poll(terminal, failure).is_ok());
            assert_eq!(machine.result_bytes(), 0);
        }
    }

    #[test]
    fn result_byte_accounting_cannot_wrap_under_a_limit() {
        let body = br#"{"resultSetMetaData":{"numRows":0,"format":"jsonv2","rowType":[]},
            "data":[],"code":"090001","statementHandle":"h"}"#;
        let mut bounded =
            StatementMachine::new(PollPlan::default().with_result_byte_cap(Some(u64::MAX)))
                .with_prior_result_bytes(u64::MAX - 1);
        assert_eq!(
            bounded
                .on_submit(ResponseClass::Completed, body)
                .expect_err("overflow must fail a bounded allowance")
                .code,
            LifecycleErrorCode::ResultByteLimitExceeded
        );
        assert_eq!(bounded.result_bytes(), u64::MAX - 1);

        let mut unlimited =
            StatementMachine::new(PollPlan::default()).with_prior_result_bytes(u64::MAX - 1);
        assert!(matches!(
            unlimited.on_submit(ResponseClass::Completed, body),
            Ok(Progress::Complete(_))
        ));
        assert_eq!(unlimited.result_bytes(), u64::MAX);
    }

    #[test]
    fn raw_buffers_keep_metadata_and_counts_without_materializing_cells() {
        // Escaped field names and a nested data key must not confuse the
        // metadata-only reader about which bytes belong to the inline rows.
        let inline = br#"{
            "stats":{"data":["metadata only"]},
            "da\u0074a":[["quoted\"value",null],["\uD834\uDD1E","line\nfeed"]],
            "resultSetMetaData":{"numRows":5,"format":"jsonv2",
                "rowType":[{"name":"A","type":"TEXT","nullable":false},
                    {"name":"B","type":"TEXT","nullable":true}],
                "partitionInfo":[{"rowCount":2},{"rowCount":2},{"rowCount":1}]},
            "code":"090001","statementHandle":"raw-window","createdOn":1234
        }"#;
        let expected = parse_result_set(inline).expect("the ordinary schema accepts the result");
        let mut machine = StatementMachine::new(PollPlan::default()).with_raw_row_buffers(true);
        assert!(matches!(
            machine.on_submit(ResponseClass::Completed, inline),
            Ok(Progress::FetchPartition { partition: 1, .. })
        ));
        let mut retained = machine.result_set().expect("retained metadata").clone();
        assert!(
            retained.data.is_empty(),
            "no inline cell allocation is retained"
        );
        retained.data = expected.data.clone();
        assert_eq!(retained, expected);
        assert_eq!(machine.buffered_row_count(), 2);
        let raw = machine.drain_raw_partitions();
        assert_eq!(raw.len(), 1);
        assert_eq!(
            parse_partition_rows(&raw[0]).expect("wire rows"),
            expected.data
        );
        assert!(machine.drain_rows().is_empty());
        assert_eq!(machine.rows_assembled(), 2, "drained raw rows still count");
        assert_eq!(machine.buffered_row_count(), 0);

        let partition = br#"{"data":[["next","value"],[null,"last"]]}"#;
        assert!(matches!(
            machine.on_partition(ResponseClass::Completed, 1, partition),
            Ok(Progress::FetchPartition { partition: 2, .. })
        ));
        assert_eq!(machine.buffered_row_count(), 2);
        assert_eq!(machine.rows_assembled(), 4);
        assert_eq!(machine.drain_raw_partitions().len(), 1);
        assert!(
            machine.drain_rows().is_empty(),
            "later cells were not materialized"
        );
        assert_eq!(machine.rows_assembled(), 4);
        let progress = machine
            .on_partition(ResponseClass::Completed, 2, br#"[["final",null]]"#)
            .expect("the final aggregate count agrees");
        let Progress::Complete(done) = progress else {
            panic!("the complete raw result must be terminal");
        };
        assert_eq!(machine.buffered_row_count(), 1);
        assert!(done.rows.is_empty());
        assert!(done.result_set.data.is_empty());
        assert_eq!(done.raw_partitions, vec![br#"[["final",null]]"#.to_vec()]);
        assert!(!done.is_partial());
        assert_eq!(done.fetched_partitions, 3);
    }

    #[test]
    fn raw_buffering_preserves_batch_parent_status_rows() {
        // A batch parent's data is a status message, exempt from the child
        // result's row-width/numRows contract in both buffering modes.
        let body = br#"{"resultSetMetaData":{"numRows":0,"format":"jsonv2","rowType":[]},
            "data":[["Multiple statements executed successfully."]],"code":"090001",
            "statementHandle":"batch","statementHandles":["child-one","child-two"]}"#;
        let decoded = StatementMachine::new(PollPlan::default())
            .on_submit(ResponseClass::Completed, body)
            .expect("batch status result");
        let raw = StatementMachine::new(PollPlan::default())
            .with_raw_row_buffers(true)
            .on_submit(ResponseClass::Completed, body)
            .expect("raw batch status result");
        assert_eq!(raw, decoded);
    }

    #[test]
    fn raw_buffering_refuses_invalid_inline_cells_and_envelopes() {
        let valid = br#"{"resultSetMetaData":{"numRows":1,"format":"jsonv2",
            "rowType":[{"name":"A","type":"TEXT","nullable":true}]},
            "data":[["ok"]],"code":"090001","statementHandle":"raw-validate"}"#;
        for bad_rows in [
            "[[true]]",
            "[[1]]",
            "[[{}]]",
            "[[\"\\uD800\"]]",
            "[[\"\\q\"]]",
            "[[\"private-cell\",null]]",
            "[[]]",
            "[[\"ok\"]] false",
        ] {
            let text = std::str::from_utf8(valid)
                .expect("fixture UTF-8")
                .replace("[[\"ok\"]]", bad_rows);
            for raw in [false, true] {
                let mut machine =
                    StatementMachine::new(PollPlan::default()).with_raw_row_buffers(raw);
                let error = machine
                    .on_submit(ResponseClass::Completed, text.as_bytes())
                    .expect_err("the entire inline array must validate");
                assert!(!error.message.contains("private-cell"));
                assert!(machine.drain_rows().is_empty());
                assert!(machine.drain_raw_partitions().is_empty());
            }
        }
        for broken in [
            std::str::from_utf8(valid)
                .expect("fixture UTF-8")
                .replace("\"data\":[[\"ok\"]],", ""),
            std::str::from_utf8(valid)
                .expect("fixture UTF-8")
                .replace("\"data\":[[\"ok\"]]", "\"data\":null"),
            std::str::from_utf8(valid)
                .expect("fixture UTF-8")
                .replace("\"numRows\":1", "\"numRows\":2"),
            std::str::from_utf8(valid)
                .expect("fixture UTF-8")
                .replace("\"code\":\"090001\"", "\"code\":false"),
            std::str::from_utf8(valid)
                .expect("fixture UTF-8")
                .replace("\"data\":", "\"data\":[],\"data\":"),
            format!(
                "{} trailing",
                std::str::from_utf8(valid).expect("fixture UTF-8")
            ),
        ] {
            for raw in [false, true] {
                let mut machine =
                    StatementMachine::new(PollPlan::default()).with_raw_row_buffers(raw);
                assert!(
                    machine
                        .on_submit(ResponseClass::Completed, broken.as_bytes())
                        .is_err()
                );
                assert!(machine.drain_rows().is_empty());
                assert!(machine.drain_raw_partitions().is_empty());
            }
        }
    }

    #[test]
    fn running_then_completed_polls_then_finishes() -> Result<(), String> {
        let running = br#"{"code":"333334","statementHandle":"h2"}"#;
        let completed = br#"{"resultSetMetaData":{"numRows":0,"format":"jsonv2","rowType":[]},
            "data":[],"code":"090001","statementHandle":"h2"}"#;
        let mut machine = StatementMachine::new(PollPlan::default());
        match machine.on_submit(ResponseClass::Running, running) {
            Ok(Progress::PollAgain(h)) => assert_eq!(h, StatementHandle::new("h2")),
            other => return Err(format!("expected PollAgain, got {other:?}")),
        }
        match machine.on_poll(ResponseClass::Completed, completed) {
            Ok(Progress::Complete(_)) => Ok(()),
            other => Err(format!("expected Complete, got {other:?}")),
        }
    }

    #[test]
    fn poll_responses_cannot_change_the_statement_identity() {
        let running = br#"{"code":"333334","statementHandle":"original"}"#;
        let other_running = br#"{"code":"333334","statementHandle":"other"}"#;
        let other_single = br#"{"resultSetMetaData":{"numRows":1,"format":"jsonv2",
            "rowType":[{"name":"A","type":"TEXT","nullable":false}]},
            "data":[["private-other-row"]],"code":"090001","statementHandle":"other"}"#;
        let other_partitioned = br#"{"resultSetMetaData":{"numRows":2,"format":"jsonv2",
            "rowType":[{"name":"A","type":"TEXT","nullable":false}],
            "partitionInfo":[{"rowCount":1},{"rowCount":1}]},
            "data":[["private-other-row"]],"code":"090001","statementHandle":"other"}"#;
        let other_failure = br#"{"code":"001003","message":"private-other-error",
            "statementHandle":"other"}"#;
        for (class, body) in [
            (ResponseClass::Running, other_running.as_slice()),
            (ResponseClass::RateLimited, other_running.as_slice()),
            (ResponseClass::Completed, other_single.as_slice()),
            (ResponseClass::Completed, other_partitioned.as_slice()),
            (ResponseClass::StatementTimeout, other_failure.as_slice()),
            (ResponseClass::StatementFailed, other_failure.as_slice()),
        ] {
            let mut machine = StatementMachine::new(PollPlan::default());
            assert!(matches!(
                machine.on_submit(ResponseClass::Running, running),
                Ok(Progress::PollAgain(handle)) if handle.as_str() == "original"
            ));
            let error = machine.on_poll(class, body).unwrap_err();
            assert_eq!(error.code, LifecycleErrorCode::UnexpectedStatus);
            assert!(error.message.contains("does not match"));
            assert!(!error.message.contains("private-other"));
            assert!(machine.drain_rows().is_empty());
            assert!(machine.drain_raw_partitions().is_empty());
            assert!(machine.result_set().is_none());
            assert!(machine.assembling_window().is_none());
            assert!(machine.complete_early().is_err());
            assert_eq!(
                machine
                    .on_poll(ResponseClass::Running, running)
                    .unwrap_err()
                    .code,
                LifecycleErrorCode::UnexpectedStatus,
                "a mismatched response must close the machine"
            );
        }
    }

    #[test]
    fn resumed_statements_validate_the_first_response_handle() {
        let running = br#"{"code":"333334","statementHandle":"resumed"}"#;
        let other = br#"{"code":"333334","statementHandle":"other"}"#;
        let mut machine =
            StatementMachine::from_handle(PollPlan::default(), StatementHandle::new("resumed"))
                .unwrap();
        assert!(matches!(
            machine.on_poll(ResponseClass::Running, running),
            Ok(Progress::PollAgain(handle)) if handle.as_str() == "resumed"
        ));
        let mut machine =
            StatementMachine::from_handle(PollPlan::default(), StatementHandle::new("resumed"))
                .unwrap();
        assert_eq!(
            machine
                .on_poll(ResponseClass::Running, other)
                .unwrap_err()
                .code,
            LifecycleErrorCode::UnexpectedStatus
        );
    }

    #[test]
    fn empty_response_and_resume_handles_are_rejected() {
        let running = br#"{"code":"333334","statementHandle":""}"#;
        let completed = br#"{"resultSetMetaData":{"numRows":0,"format":"jsonv2","rowType":[]},
            "data":[],"code":"090001","statementHandle":""}"#;
        let failure = br#"{"code":"001003","message":"bad sql","statementHandle":""}"#;
        for (class, body) in [
            (ResponseClass::Running, running.as_slice()),
            (ResponseClass::Completed, completed.as_slice()),
            (ResponseClass::StatementTimeout, failure.as_slice()),
            (ResponseClass::StatementFailed, failure.as_slice()),
        ] {
            let mut machine = StatementMachine::new(PollPlan::default());
            let error = machine.on_submit(class, body).unwrap_err();
            assert_eq!(error.code, LifecycleErrorCode::UnexpectedStatus);
            assert!(error.message.contains("empty statementHandle"));
            assert!(machine.drain_rows().is_empty());
            assert!(machine.drain_raw_partitions().is_empty());
        }
        assert!(
            StatementMachine::from_handle(PollPlan::default(), StatementHandle::new("")).is_err()
        );
    }

    #[test]
    fn failures_may_omit_the_optional_statement_handle() {
        let running = br#"{"code":"333334","statementHandle":"original"}"#;
        let failure = br#"{"code":"001003","message":"bad sql"}"#;
        for class in [
            ResponseClass::StatementTimeout,
            ResponseClass::StatementFailed,
        ] {
            let mut machine = StatementMachine::new(PollPlan::default());
            machine.on_submit(ResponseClass::Running, running).unwrap();
            assert!(matches!(
                machine.on_poll(class, failure),
                Ok(Progress::TimedOut(_) | Progress::Failed(_))
            ));
        }
    }

    #[test]
    fn poll_quota_is_enforced() -> Result<(), String> {
        let running = br#"{"code":"333334","statementHandle":"h3"}"#;
        let mut machine = StatementMachine::new(PollPlan::with_max_polls(2));
        machine
            .on_poll(ResponseClass::Running, running)
            .map_err(|e| e.to_string())?;
        machine
            .on_poll(ResponseClass::Running, running)
            .map_err(|e| e.to_string())?;
        match machine.on_poll(ResponseClass::Running, running) {
            Err(error) => {
                assert_eq!(error.code, LifecycleErrorCode::PollQuotaExhausted);
                Ok(())
            }
            Ok(progress) => Err(format!("expected quota error, got {progress:?}")),
        }
    }

    #[test]
    fn completed_responses_cannot_bypass_the_poll_quota() {
        let running = br#"{"code":"333334","statementHandle":"h3"}"#;
        let complete = br#"{
            "resultSetMetaData":{"numRows":0,"format":"jsonv2","rowType":[]},
            "data":[],"code":"090001","statementHandle":"h3"
        }"#;
        for quota in [0, 1, 2] {
            let mut machine = StatementMachine::new(PollPlan {
                max_polls: quota,
                ..PollPlan::default()
            });
            for _ in 0..quota {
                machine
                    .on_poll(ResponseClass::Running, running)
                    .expect("permitted poll");
            }
            // Even a valid terminal result cannot legitimize a GET beyond the
            // configured ceiling, including when no poll was permitted.
            let error = machine
                .on_poll(ResponseClass::Completed, complete)
                .expect_err("no response may exceed the poll ceiling");
            assert_eq!(error.code, LifecycleErrorCode::PollQuotaExhausted);
            assert_eq!(machine.polls_done(), quota);
            let terminal = machine
                .on_poll(ResponseClass::Running, running)
                .expect_err("exhausted machine is terminal");
            assert_eq!(terminal.code, LifecycleErrorCode::UnexpectedStatus);
        }
    }

    #[test]
    fn timeout_and_failure_are_distinct_terminal_states() -> Result<(), String> {
        let timeout = br#"{"code":"000630","message":"timed out","statementHandle":"h"}"#;
        let failure = br#"{"code":"001003","message":"bad sql","statementHandle":"h"}"#;
        let mut machine = StatementMachine::new(PollPlan::default());
        assert!(matches!(
            machine.on_submit(ResponseClass::StatementTimeout, timeout),
            Ok(Progress::TimedOut(_))
        ));
        let mut other = StatementMachine::new(PollPlan::default());
        assert!(matches!(
            other.on_submit(ResponseClass::StatementFailed, failure),
            Ok(Progress::Failed(_))
        ));
        Ok(())
    }

    #[test]
    fn timeout_and_failure_close_the_machine() -> Result<(), String> {
        let timeout = br#"{"code":"000630","message":"timed out","statementHandle":"h"}"#;
        let completed = br#"{"resultSetMetaData":{"numRows":0,"format":"jsonv2","rowType":[]},
            "data":[],"code":"090001","statementHandle":"h"}"#;
        let mut machine = StatementMachine::new(PollPlan::default());
        assert!(matches!(
            machine.on_submit(ResponseClass::StatementTimeout, timeout),
            Ok(Progress::TimedOut(_))
        ));
        match machine.on_poll(ResponseClass::Completed, completed) {
            Err(error) => {
                assert_eq!(error.code, LifecycleErrorCode::UnexpectedStatus);
                Ok(())
            }
            Ok(progress) => Err(format!(
                "expected terminal machine refusal, got {progress:?}"
            )),
        }
    }

    #[test]
    fn terminal_machine_refuses_every_reentry_path() -> Result<(), String> {
        let failure = br#"{"code":"001003","message":"bad sql","statementHandle":"h"}"#;
        let completed = br#"{"resultSetMetaData":{"numRows":0,"format":"jsonv2","rowType":[]},
            "data":[],"code":"090001","statementHandle":"h"}"#;

        // A 422 failure closes the machine; a follow-up 200 poll must not re-open
        // it into a success (the original re-open hole).
        let mut after_failure = StatementMachine::new(PollPlan::default());
        assert!(matches!(
            after_failure.on_submit(ResponseClass::StatementFailed, failure),
            Ok(Progress::Failed(_))
        ));
        assert_eq!(
            after_failure
                .on_poll(ResponseClass::Completed, completed)
                .map(|_| ())
                .unwrap_err()
                .code,
            LifecycleErrorCode::UnexpectedStatus
        );

        // A completed statement is terminal too: a duplicate submit/poll is refused
        // rather than silently restarting the lifecycle.
        let mut after_success = StatementMachine::new(PollPlan::default());
        assert!(matches!(
            after_success.on_submit(ResponseClass::Completed, completed),
            Ok(Progress::Complete(_))
        ));
        assert_eq!(
            after_success
                .on_submit(ResponseClass::Completed, completed)
                .map(|_| ())
                .unwrap_err()
                .code,
            LifecycleErrorCode::UnexpectedStatus
        );
        assert_eq!(
            after_success
                .on_poll(ResponseClass::Completed, completed)
                .map(|_| ())
                .unwrap_err()
                .code,
            LifecycleErrorCode::UnexpectedStatus
        );
        // A refused poll must not be billed against the poll quota.
        assert_eq!(after_success.polls_done(), 0);
        Ok(())
    }

    #[test]
    fn multi_partition_assembles_rows_in_order() -> Result<(), String> {
        // 3 partitions, numRows 5: 2 inline + 2 (partition 1) + 1 (partition 2).
        let terminal = br#"{"resultSetMetaData":{"numRows":5,"format":"jsonv2",
            "rowType":[{"name":"ID","type":"FIXED","nullable":false},
                       {"name":"NAME","type":"TEXT","nullable":false}],
            "partitionInfo":[{"rowCount":2,"compressedSize":1,"uncompressedSize":1},
                             {"rowCount":2,"compressedSize":1,"uncompressedSize":1},
                             {"rowCount":1,"compressedSize":1,"uncompressedSize":1}]},
            "data":[["1","a"],["2","b"]],"code":"090001","statementHandle":"hp"}"#;
        let mut machine = StatementMachine::new(PollPlan::default());
        let first = machine.on_submit(ResponseClass::Completed, terminal);
        let handle = match first {
            Ok(Progress::FetchPartition {
                handle,
                partition: 1,
            }) => handle,
            other => return Err(format!("expected FetchPartition 1, got {other:?}")),
        };
        assert_eq!(handle, StatementHandle::new("hp"));
        match machine.on_partition(ResponseClass::Completed, 1, br#"[["3","c"],["4","d"]]"#) {
            Ok(Progress::FetchPartition { partition: 2, .. }) => {}
            other => return Err(format!("expected FetchPartition 2, got {other:?}")),
        }
        match machine.on_partition(ResponseClass::Completed, 2, br#"[["5","e"]]"#) {
            Ok(Progress::Complete(done)) => {
                assert_eq!(done.rows.len(), 5);
                assert_eq!(
                    done.rows[4],
                    vec![Some("5".to_owned()), Some("e".to_owned())]
                );
                Ok(())
            }
            other => Err(format!("expected Complete, got {other:?}")),
        }
    }

    #[test]
    fn parse_partition_rows_accepts_live_object_data_form() -> Result<(), String> {
        // Live-decode regression (bug #2): a real `GET ...?partition=N` returns the
        // rows wrapped in `{"data":[[...]]}`, not a bare top-level array. The
        // bare-array assumption made every live partition fetch fail with
        // `invalid type: map, expected a sequence`.
        let rows = parse_partition_rows(br#"{"data":[["3","c"],["4","d"]]}"#)
            .map_err(|error| error.to_string())?;
        assert_eq!(
            rows,
            vec![
                vec![Some("3".to_owned()), Some("c".to_owned())],
                vec![Some("4".to_owned()), Some("d".to_owned())],
            ]
        );
        Ok(())
    }

    #[test]
    fn parse_partition_rows_still_accepts_bare_array_form() -> Result<(), String> {
        // Backward-compat: replay/mock fixtures emit the bare array form, which the
        // object-form fix must not regress.
        let rows = parse_partition_rows(br#"[["5","e"]]"#).map_err(|error| error.to_string())?;
        assert_eq!(rows, vec![vec![Some("5".to_owned()), Some("e".to_owned())]]);
        Ok(())
    }

    #[test]
    fn partition_info_decodes_when_compressed_size_is_omitted() -> Result<(), String> {
        // Live-decode regression (bug #1): the real API omits `compressedSize` for
        // the inline, uncompressed partition 0. A required field made every live
        // response fail with `missing field compressedSize`; the field is now
        // optional and absent decodes to `None`.
        let body = br#"{"resultSetMetaData":{"numRows":2,"format":"jsonv2",
            "rowType":[{"name":"A","type":"TEXT","nullable":false}],
            "partitionInfo":[{"rowCount":2,"uncompressedSize":64}]},
            "data":[["x"],["y"]],"code":"090001","statementHandle":"h"}"#;
        let result_set = parse_result_set(body).map_err(|error| error.to_string())?;
        let info = result_set
            .result_set_meta_data
            .partition_info
            .first()
            .ok_or("expected partition_info[0]")?;
        assert_eq!(info.row_count, 2);
        assert_eq!(info.compressed_size, None);
        assert_eq!(info.uncompressed_size, Some(64));
        Ok(())
    }

    #[test]
    fn live_shaped_multi_partition_flow_decodes_end_to_end() -> Result<(), String> {
        // Both live-discovered decode bugs together, exercised through the real
        // StatementMachine path (mirrors what the live proof did end-to-end):
        // (1) partition 0's info omits `compressedSize`, and
        // (2) the fetched partition body uses the `{"data":[...]}` object form.
        let terminal = br#"{"resultSetMetaData":{"numRows":3,"format":"jsonv2",
            "rowType":[{"name":"ID","type":"FIXED","nullable":false}],
            "partitionInfo":[{"rowCount":2,"uncompressedSize":16},
                             {"rowCount":1,"compressedSize":8,"uncompressedSize":16}]},
            "data":[["1"],["2"]],"code":"090001","statementHandle":"hp"}"#;
        let mut machine = StatementMachine::new(PollPlan::default());
        let handle = match machine.on_submit(ResponseClass::Completed, terminal) {
            Ok(Progress::FetchPartition {
                handle,
                partition: 1,
            }) => handle,
            other => return Err(format!("expected FetchPartition 1, got {other:?}")),
        };
        assert_eq!(handle, StatementHandle::new("hp"));
        match machine.on_partition(ResponseClass::Completed, 1, br#"{"data":[["3"]]}"#) {
            Ok(Progress::Complete(done)) => {
                assert_eq!(done.rows.len(), 3);
                assert_eq!(done.rows[2], vec![Some("3".to_owned())]);
                Ok(())
            }
            other => Err(format!("expected Complete, got {other:?}")),
        }
    }

    /// A result Snowflake marks too large (code 391908) is refused even when
    /// its counts agree with its rows; the same body with a success code is not.
    #[test]
    fn a_result_set_snowflake_marks_too_large_is_refused() {
        let body = |code: &str| {
            format!(
                r#"{{"resultSetMetaData":{{"numRows":1,"format":"jsonv2",
                "rowType":[{{"name":"A","type":"TEXT","nullable":false}}],
                "partitionInfo":[{{"rowCount":1,"uncompressedSize":1}}]}},
                "data":[["x"]],"code":"{code}","statementHandle":"hl"}}"#
            )
        };
        let complete = StatementMachine::new(PollPlan::default())
            .on_submit(ResponseClass::Completed, body("090001").as_bytes());
        assert!(
            matches!(complete, Ok(Progress::Complete(_))),
            "{complete:?}"
        );
        let refused = StatementMachine::new(PollPlan::default())
            .on_submit(ResponseClass::Completed, body("391908").as_bytes());
        assert!(
            matches!(
                &refused,
                Err(LifecycleError {
                    code: LifecycleErrorCode::ResultTooLarge,
                    ..
                })
            ),
            "{refused:?}"
        );
        // The same refusal when the result arrives on a poll.
        let mut machine = StatementMachine::new(PollPlan::default());
        let _ = machine.on_submit(
            ResponseClass::Running,
            br#"{"code":"333334","statementHandle":"hl"}"#,
        );
        let polled = machine.on_poll(ResponseClass::Completed, body("391908").as_bytes());
        assert!(
            matches!(
                &polled,
                Err(LifecycleError {
                    code: LifecycleErrorCode::ResultTooLarge,
                    ..
                })
            ),
            "{polled:?}"
        );
    }

    #[test]
    fn partition_metadata_total_mismatch_is_rejected_before_fetch() {
        let terminal = br#"{"resultSetMetaData":{"numRows":99,"format":"jsonv2",
            "rowType":[{"name":"A","type":"TEXT","nullable":false}],
            "partitionInfo":[{"rowCount":1,"compressedSize":1,"uncompressedSize":1},
                             {"rowCount":1,"compressedSize":1,"uncompressedSize":1}]},
            "data":[["x"]],"code":"090001","statementHandle":"hp"}"#;
        let mut machine = StatementMachine::new(PollPlan::default());
        let result = machine.on_submit(ResponseClass::Completed, terminal);
        assert!(matches!(
            result,
            Err(LifecycleError {
                code: LifecycleErrorCode::PartitionRowMismatch,
                ..
            })
        ));
    }

    #[test]
    fn fetched_partition_row_count_mismatch_is_rejected_before_total_can_compensate() {
        let terminal = br#"{"resultSetMetaData":{"numRows":3,"format":"jsonv2",
            "rowType":[{"name":"A","type":"TEXT","nullable":false}],
            "partitionInfo":[{"rowCount":1,"compressedSize":1,"uncompressedSize":1},
                             {"rowCount":1,"compressedSize":1,"uncompressedSize":1},
                             {"rowCount":1,"compressedSize":1,"uncompressedSize":1}]},
            "data":[["inline"]],"code":"090001","statementHandle":"hp"}"#;
        let mut machine = StatementMachine::new(PollPlan::default());
        assert!(matches!(
            machine.on_submit(ResponseClass::Completed, terminal),
            Ok(Progress::FetchPartition { partition: 1, .. })
        ));

        let result = machine.on_partition(
            ResponseClass::Completed,
            1,
            br#"[["too-many"],["would-hide-empty-next"]]"#,
        );

        assert!(matches!(
            result,
            Err(LifecycleError {
                code: LifecycleErrorCode::PartitionRowMismatch,
                ..
            })
        ));
    }

    #[test]
    fn empty_fetched_partition_with_positive_row_count_is_rejected() {
        let terminal = br#"{"resultSetMetaData":{"numRows":2,"format":"jsonv2",
            "rowType":[{"name":"A","type":"TEXT","nullable":false}],
            "partitionInfo":[{"rowCount":1,"compressedSize":1,"uncompressedSize":1},
                             {"rowCount":1,"compressedSize":1,"uncompressedSize":1}]},
            "data":[["inline"]],"code":"090001","statementHandle":"hp"}"#;
        let mut machine = StatementMachine::new(PollPlan::default());
        assert!(matches!(
            machine.on_submit(ResponseClass::Completed, terminal),
            Ok(Progress::FetchPartition { partition: 1, .. })
        ));

        let result = machine.on_partition(ResponseClass::Completed, 1, br#"[]"#);

        assert!(matches!(
            result,
            Err(LifecycleError {
                code: LifecycleErrorCode::PartitionRowMismatch,
                ..
            })
        ));
    }

    #[test]
    fn inline_partition_info_row_count_mismatch_is_rejected() {
        let terminal = br#"{"resultSetMetaData":{"numRows":1,"format":"jsonv2",
            "rowType":[{"name":"A","type":"TEXT","nullable":false}],
            "partitionInfo":[{"rowCount":2,"compressedSize":1,"uncompressedSize":1}]},
            "data":[["x"]],"code":"090001","statementHandle":"h"}"#;
        let mut machine = StatementMachine::new(PollPlan::default());

        assert!(matches!(
            machine.on_submit(ResponseClass::Completed, terminal),
            Err(LifecycleError {
                code: LifecycleErrorCode::PartitionRowMismatch,
                ..
            })
        ));
    }

    #[test]
    fn single_partition_row_count_mismatch_is_rejected() {
        // numRows claims 5 but the single inline partition has 1 row: the
        // integrity check applies to the single-partition path too.
        let terminal = br#"{"resultSetMetaData":{"numRows":5,"format":"jsonv2",
            "rowType":[{"name":"A","type":"TEXT","nullable":false}],
            "partitionInfo":[{"rowCount":5,"compressedSize":1,"uncompressedSize":1}]},
            "data":[["x"]],"code":"090001","statementHandle":"h"}"#;
        let mut machine = StatementMachine::new(PollPlan::default());
        assert!(matches!(
            machine.on_submit(ResponseClass::Completed, terminal),
            Err(LifecycleError {
                code: LifecycleErrorCode::PartitionRowMismatch,
                ..
            })
        ));
    }

    fn integrity_result_body(
        num_rows: i64,
        counts: Option<&[i64]>,
        columns: usize,
        rows: serde_json::Value,
    ) -> Vec<u8> {
        let mut metadata = serde_json::json!({
            "numRows": num_rows,
            "format": "jsonv2",
            "rowType": (0..columns).map(|column| serde_json::json!({
                "name": format!("C{column}"),
                "type": "TEXT",
                "nullable": true
            })).collect::<Vec<_>>()
        });
        if let Some(counts) = counts {
            metadata["partitionInfo"] = serde_json::json!(
                counts
                    .iter()
                    .map(|count| serde_json::json!({
                        "rowCount": count
                    }))
                    .collect::<Vec<_>>()
            );
        }
        serde_json::to_vec(&serde_json::json!({
            "resultSetMetaData": metadata,
            "data": rows,
            "code": "090001",
            "statementHandle": "h"
        }))
        .unwrap_or_default()
    }

    #[test]
    fn passive_pages_skip_unneeded_gets_and_preserve_partition_boundaries()
    -> Result<(), Box<dyn std::error::Error>> {
        let body = integrity_result_body(
            8,
            Some(&[2, 2, 0, 3, 1]),
            1,
            serde_json::json!([["0"], ["1"]]),
        );
        for (offset, limit, indices, expected) in [
            (0, 1, vec![], vec!["0"]),
            (1, 2, vec![1], vec!["1", "2"]),
            (4, 2, vec![3], vec!["4", "5"]),
            (6, 2, vec![3, 4], vec!["6", "7"]),
            (7, 5, vec![4], vec!["7"]),
            (8, 2, vec![], vec![]),
            (u64::MAX, 1, vec![], vec![]),
        ] {
            let page = RowPage {
                offset,
                limit: std::num::NonZeroUsize::new(limit).ok_or("zero page size")?,
            };
            let mut machine = StatementMachine::new(PollPlan::default()).with_page(Some(page));
            let mut progress = machine.on_poll(ResponseClass::Completed, &body)?;
            let mut gets = Vec::new();
            while let Progress::FetchPartition { partition, .. } = progress {
                gets.push(partition);
                let rows: &[u8] = match partition {
                    1 => br#"[["2"],["3"]]"#,
                    3 => br#"[["4"],["5"],["6"]]"#,
                    4 => br#"[["7"]]"#,
                    _ => return Err(format!("unexpected GET for {partition}").into()),
                };
                progress = machine.on_partition(ResponseClass::Completed, partition, rows)?;
            }
            let Progress::Complete(done) = progress else {
                return Err("expected a completed page".into());
            };
            assert_eq!(gets, indices);
            let result = page.take(done);
            assert_eq!(result.fetched_partitions as usize, 1 + gets.len());
            assert_eq!(result.result_set.total_rows(), 8);
            assert!(result.result_set.data.is_empty());
            assert_eq!(
                result
                    .rows
                    .iter()
                    .map(|r| r[0].as_deref().unwrap_or_default())
                    .collect::<Vec<_>>(),
                expected,
            );
        }
        Ok(())
    }

    #[test]
    fn invalid_partition_metadata_cannot_be_hidden_by_row_caps() {
        for (num_rows, counts) in [
            (-1, vec![1, 1]),
            (99, vec![1, 1]),
            (0, vec![1, -1]),
            (1, vec![-1, 2]),
            (i64::MAX, vec![1, i64::MAX]),
        ] {
            let body =
                integrity_result_body(num_rows, Some(&counts), 1, serde_json::json!([["inline"]]));
            for polled in [false, true] {
                let mut machine = StatementMachine::new(PollPlan::default().with_row_cap(Some(1)));
                let result = if polled {
                    assert!(matches!(
                        machine.on_submit(
                            ResponseClass::Running,
                            br#"{"code":"333334","statementHandle":"h"}"#,
                        ),
                        Ok(Progress::PollAgain(_))
                    ));
                    machine.on_poll(ResponseClass::Completed, &body)
                } else {
                    machine.on_submit(ResponseClass::Completed, &body)
                };
                assert!(
                    matches!(
                        result,
                        Err(LifecycleError {
                            code: LifecycleErrorCode::PartitionRowMismatch,
                            ..
                        })
                    ),
                    "invalid metadata must be refused before any row cap: {result:?}"
                );
                assert!(machine.drain_rows().is_empty());
                assert!(machine.drain_raw_partitions().is_empty());
                assert!(machine.complete_early().is_err());
            }
        }
    }

    #[test]
    fn inline_row_widths_are_validated_before_any_rows_are_exposed() {
        for (columns, rows) in [
            (1, serde_json::json!([[]])),
            (1, serde_json::json!([["first", "private-cell"]])),
            (0, serde_json::json!([["private-cell"]])),
        ] {
            for counts in [vec![1], vec![1, 1]] {
                let body = integrity_result_body(
                    counts.iter().sum(),
                    Some(&counts),
                    columns,
                    rows.clone(),
                );
                let mut machine = StatementMachine::new(PollPlan::default().with_row_cap(Some(1)));
                let error = machine
                    .on_submit(ResponseClass::Completed, &body)
                    .expect_err("a malformed row must not complete or enter assembly");
                assert_eq!(error.code, LifecycleErrorCode::DecodeFailed);
                assert!(error.message.contains("partition 0 row 0"));
                assert!(!error.message.contains("private-cell"));
                assert!(machine.drain_rows().is_empty());
                assert!(machine.drain_raw_partitions().is_empty());
                assert!(machine.complete_early().is_err());
            }
        }
    }

    #[test]
    fn a_malformed_fetched_row_rejects_the_entire_partition_before_drain() {
        let terminal =
            integrity_result_body(4, Some(&[1, 2, 1]), 1, serde_json::json!([["inline"]]));
        for rows in [
            serde_json::json!([["valid-prefix"], []]),
            serde_json::json!([["valid-prefix"], ["first", "private-cell"]]),
        ] {
            for object_form in [false, true] {
                let body = if object_form {
                    serde_json::to_vec(&serde_json::json!({ "data": rows.clone() }))
                } else {
                    serde_json::to_vec(&rows)
                }
                .unwrap_or_default();
                let mut machine = StatementMachine::new(PollPlan::default());
                assert!(matches!(
                    machine.on_submit(ResponseClass::Completed, &terminal),
                    Ok(Progress::FetchPartition { partition: 1, .. })
                ));
                assert_eq!(machine.drain_raw_partitions().len(), 1);
                assert_eq!(machine.drain_rows().len(), 1);

                let error = machine
                    .on_partition(ResponseClass::Completed, 1, &body)
                    .expect_err("no row in a malformed partition may reach the sink");
                assert_eq!(error.code, LifecycleErrorCode::DecodeFailed);
                assert!(error.message.contains("partition 1 row 1"));
                assert!(!error.message.contains("private-cell"));
                assert!(machine.drain_rows().is_empty());
                assert!(machine.drain_raw_partitions().is_empty());
                assert!(machine.complete_early().is_err());
            }
        }
    }

    #[test]
    fn later_partition_envelopes_cannot_replace_identity_schema_or_completeness() {
        let mut initial: serde_json::Value = serde_json::from_slice(&integrity_result_body(
            3,
            Some(&[1, 1, 1]),
            2,
            serde_json::json!([["1.00", "first"]]),
        ))
        .expect("initial result fixture");
        initial["resultSetMetaData"]["rowType"] = serde_json::json!([
            {"name":"AMOUNT", "type":"FIXED", "nullable":false, "scale":2, "precision":10},
            {"name":"LABEL", "type":"TEXT", "nullable":true, "length":8}
        ]);
        let mut partition = serde_json::json!({
            "data": [["2.00", "private-cell"]],
            "code": "090001",
            "statementHandle": "h",
            "statementHandles": [],
            "resultSetMetaData": initial["resultSetMetaData"].clone()
        });
        partition["resultSetMetaData"]["partition"] = serde_json::json!(1);
        let initial = serde_json::to_vec(&initial).expect("initial result fixture");
        for (pointer, replacement) in [
            ("/code", serde_json::json!("391908")),
            (
                "/statementHandle",
                serde_json::json!("private-other-statement"),
            ),
            ("/statementHandles", serde_json::json!(["private-child"])),
            ("/resultSetMetaData/partition", serde_json::json!(2)),
            ("/resultSetMetaData/numRows", serde_json::json!(4)),
            ("/resultSetMetaData/format", serde_json::json!("arrow")),
            (
                "/resultSetMetaData/rowType/0/name",
                serde_json::json!("OTHER"),
            ),
            (
                "/resultSetMetaData/rowType/0/type",
                serde_json::json!("TEXT"),
            ),
            (
                "/resultSetMetaData/rowType/0/nullable",
                serde_json::json!(true),
            ),
            ("/resultSetMetaData/rowType/0/scale", serde_json::json!(3)),
            (
                "/resultSetMetaData/rowType/0/precision",
                serde_json::json!(12),
            ),
            ("/resultSetMetaData/rowType/1/length", serde_json::json!(16)),
            ("/resultSetMetaData/rowType", serde_json::json!([])),
            (
                "/resultSetMetaData/partitionInfo",
                serde_json::json!([
                    {"rowCount":0}, {"rowCount":2}, {"rowCount":1}
                ]),
            ),
            ("/resultSetMetaData/partitionInfo", serde_json::json!([])),
        ] {
            let mut response = partition.clone();
            *response.pointer_mut(pointer).expect("known fixture field") = replacement;
            let response = serde_json::to_vec(&response).expect("partition fixture");
            for raw in [false, true] {
                let mut machine = StatementMachine::new(PollPlan::default().with_row_cap(Some(2)))
                    .with_raw_row_buffers(raw);
                assert!(matches!(
                    machine.on_submit(ResponseClass::Completed, &initial),
                    Ok(Progress::FetchPartition { partition: 1, .. })
                ));
                machine.drain_rows();
                machine.drain_raw_partitions();
                let error = machine
                    .on_partition(ResponseClass::Completed, 1, &response)
                    .expect_err("contradictory partition metadata must not expose any rows");
                assert_eq!(
                    error.code,
                    if pointer == "/code" {
                        LifecycleErrorCode::ResultTooLarge
                    } else {
                        LifecycleErrorCode::UnexpectedStatus
                    },
                    "{pointer}, raw={raw}: {error:?}",
                );
                assert!(!error.message.contains("private-"));
                assert!(machine.drain_rows().is_empty());
                assert!(machine.drain_raw_partitions().is_empty());
                assert!(machine.complete_early().is_err());
            }
        }
    }

    #[test]
    fn partial_repeated_metadata_and_data_only_partitions_remain_compatible() {
        let initial = integrity_result_body(2, Some(&[1, 1]), 1, serde_json::json!([["first"]]));
        let result: ResultSet = serde_json::from_slice(&initial).expect("initial result fixture");
        let mut repeated =
            serde_json::to_value(&result.result_set_meta_data).expect("metadata fixture");
        repeated["format"] = serde_json::json!("JSONV2");
        repeated["partition"] = serde_json::json!(1);
        repeated["rowType"][0]["type"] = serde_json::json!("text");
        repeated["partitionInfo"] = serde_json::json!([
            {"rowCount":1}, {"rowCount":1, "compressedSize":42}
        ]);
        for response in [
            serde_json::json!([["last"]]),
            serde_json::json!({"data":[["last"]]}),
            serde_json::json!({
                "data":[["last"]], "statementHandle":"h", "code":"090001",
                "resultSetMetaData": repeated,
                "newProviderField": {"version":2}
            }),
            serde_json::json!({"data":[["last"]], "resultSetMetaData":{"numRows":2}}),
            serde_json::json!({"data":[["last"]], "resultSetMetaData":{}}),
        ] {
            let response = serde_json::to_vec(&response).expect("partition fixture");
            for raw in [false, true] {
                let mut machine =
                    StatementMachine::new(PollPlan::default()).with_raw_row_buffers(raw);
                assert!(matches!(
                    machine.on_submit(ResponseClass::Completed, &initial),
                    Ok(Progress::FetchPartition { partition: 1, .. })
                ));
                let Progress::Complete(done) = machine
                    .on_partition(ResponseClass::Completed, 1, &response)
                    .expect("compatible partition")
                else {
                    panic!("partition did not complete the result");
                };
                assert_eq!(
                    done.result_set.result_set_meta_data,
                    result.result_set_meta_data
                );
                assert_eq!(done.fetched_partitions, 2);
                let rows: Vec<_> = done
                    .raw_partitions
                    .iter()
                    .flat_map(|body| parse_partition_rows(body).expect("validated rows"))
                    .collect();
                assert_eq!(
                    rows,
                    vec![
                        vec![Some("first".to_owned())],
                        vec![Some("last".to_owned())]
                    ]
                );
                if !raw {
                    assert_eq!(done.rows, rows);
                }
            }
        }
    }

    #[test]
    fn invalid_optional_partition_fields_are_not_treated_as_absent() {
        let initial = integrity_result_body(2, Some(&[1, 1]), 1, serde_json::json!([["first"]]));
        for response in [
            br#"{"data":[["last"]],"code":"391908"}"#.as_slice(),
            br#"{"data":[["last"]],"statementHandle":null}"#,
            br#"{"data":[["last"]],"code":391908}"#,
            br#"{"data":[["last"]],"resultSetMetaData":null}"#,
            br#"{"data":[["last"]],"resultSetMetaData":{"numRows":null}}"#,
            br#"{"data":[["last"]],"resultSetMetaData":{"rowType":null}}"#,
            br#"{"data":[["last"]],"resultSetMetaData":{"partition":null}}"#,
            br#"{"data":[["last"]],"resultSetMetaData":{"partition":-1}}"#,
            br#"{"data":[["last"]],"statementHandle":"h","statementHandle":"h"}"#,
            br#"{"data":[["last"]],"code":"090001","code":"391908"}"#,
            br#"{"data":[["last"]],"resultSetMetaData":{"numRows":2,"numRows":2}}"#,
        ] {
            let mut machine = StatementMachine::new(PollPlan::default());
            assert!(matches!(
                machine.on_submit(ResponseClass::Completed, &initial),
                Ok(Progress::FetchPartition { partition: 1, .. })
            ));
            assert!(
                machine
                    .on_partition(ResponseClass::Completed, 1, response)
                    .is_err()
            );
            assert!(machine.drain_rows().is_empty());
            assert!(machine.drain_raw_partitions().is_empty());
        }
    }

    #[test]
    fn incomplete_partition_without_data_keeps_actionable_error() {
        let initial = integrity_result_body(2, Some(&[1, 1]), 1, serde_json::json!([["first"]]));
        for response in [
            br#"{"code":"391908"}"#.as_slice(),
            br#"{"code":"391908","data":null}"#,
        ] {
            for raw in [false, true] {
                let mut machine =
                    StatementMachine::new(PollPlan::default()).with_raw_row_buffers(raw);
                assert!(matches!(
                    machine.on_submit(ResponseClass::Completed, &initial),
                    Ok(Progress::FetchPartition { partition: 1, .. })
                ));
                let error = machine
                    .on_partition(ResponseClass::Completed, 1, response)
                    .expect_err("explicit incomplete response must fail");
                assert_eq!(error.code, LifecycleErrorCode::ResultTooLarge);
                assert!(error.message.contains("391908"));
                assert!(machine.drain_rows().is_empty());
                assert!(machine.drain_raw_partitions().is_empty());
            }
        }
    }

    #[test]
    fn missing_partition_info_empty_results_and_null_cells_remain_valid() {
        for (num_rows, columns, rows) in [
            (0, 0, serde_json::json!([])),
            (1, 0, serde_json::json!([[]])),
            (2, 2, serde_json::json!([["first", null], [null, "last"]])),
        ] {
            for counts in [None, Some(vec![num_rows])] {
                let body =
                    integrity_result_body(num_rows, counts.as_deref(), columns, rows.clone());
                let mut machine = StatementMachine::new(PollPlan::default());
                let result = machine.on_submit(ResponseClass::Completed, &body);
                assert!(
                    matches!(&result, Ok(Progress::Complete(done))
                        if i64::try_from(done.rows.len()).ok() == Some(num_rows)),
                    "valid result rejected: {result:?}"
                );
            }
        }

        let terminal =
            integrity_result_body(2, Some(&[1, 0, 1]), 2, serde_json::json!([["first", null]]));
        let mut machine = StatementMachine::new(PollPlan::default());
        assert!(matches!(
            machine.on_submit(ResponseClass::Completed, &terminal),
            Ok(Progress::FetchPartition { partition: 1, .. })
        ));
        assert_eq!(
            machine.drain_rows(),
            vec![vec![Some("first".to_owned()), None]]
        );
        assert!(matches!(
            machine.on_partition(ResponseClass::Completed, 1, br#"[]"#),
            Ok(Progress::FetchPartition { partition: 2, .. })
        ));
        let result =
            machine.on_partition(ResponseClass::Completed, 2, br#"{"data":[[null,"last"]]}"#);
        assert!(
            matches!(&result, Ok(Progress::Complete(done))
                if done.rows == vec![vec![None, Some("last".to_owned())]]),
            "valid nullable rows must survive drained and empty partitions: {result:?}"
        );
    }

    #[test]
    fn multi_statement_parent_status_rows_are_not_reconciled_as_child_results() {
        // The documented parent envelope has status-only data and partition
        // counts belonging to its children; each child is validated separately.
        let body = integrity_result_body(
            99,
            Some(&[12, 23]),
            1,
            serde_json::json!([["Multiple statements executed successfully."]]),
        );
        let mut body: serde_json::Value = serde_json::from_slice(&body).unwrap_or_default();
        body["statementHandles"] = serde_json::json!(["child1", "child2"]);
        let body = serde_json::to_vec(&body).unwrap_or_default();
        let mut machine = StatementMachine::new(PollPlan::default());
        let result = machine.on_submit(ResponseClass::Completed, &body);
        assert!(
            matches!(&result, Ok(Progress::Complete(done))
                if done.rows.len() == 1 && done.total_partitions == 1),
            "the parent status envelope is not a child result: {result:?}"
        );
    }
}
