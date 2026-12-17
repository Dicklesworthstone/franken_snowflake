//! The async statement driver: pump the pure [`StatementMachine`] against the
//! live `franken-snowflake-http` transport, cancel-correctly.
//!
//! This is the thin async glue over the pure lifecycle logic. All decisions
//! (status routing, the poll loop, partition assembly) live in
//! [`crate::lifecycle`]; this module only performs the network steps the machine
//! asks for and, crucially, **fires the SQL API cancel endpoint when the
//! ambient `Cx` is cancelled after a statement handle exists** — so no Snowflake
//! statement is orphaned. A running statement is an Asupersync `Lease`
//! obligation of the driving task, resolved on every path (see `DropGuard` and
//! `docs/asupersync_leverage.md`).
//!
//! The cancel path delegates to the transport's own
//! `cancel_after_local_cancel`, which masks local cancellation for the bounded
//! cleanup request and single-sources the cancel-policy table. Either way the
//! local outcome is `Cancelled`.

use std::future::Future;
use std::sync::{Mutex, PoisonError};
use std::time::Duration;

use std::pin::Pin;
use std::task::{Context, Poll};

use asupersync::Cx;
use asupersync::record::{ObligationAbortReason, ObligationKind};
use asupersync::runtime::obligation_mailbox::ObligationToken;
use franken_snowflake_core::cancel::CancelReason;
use franken_snowflake_core::error::{SnowflakeError, SnowflakeErrorCode};
use franken_snowflake_core::ids::StatementHandle;
use franken_snowflake_core::outcome::SnowflakeOutcome;
use franken_snowflake_core::redact::redact;
use franken_snowflake_core::sql_lexer;
use franken_snowflake_http::{
    AuthorizationDescriptor, CancelHttpResponse, PartitionBody, PartitionHttpRequest,
    PollHttpRequest, PollHttpResponse, PollRequestQuota, RawHttp, SnowflakeHttpClient, StatusClass,
    SubmitHttpRequest, SubmitHttpResponse, TransportOutcome, TransportRoute,
    run_with_cancellation_mask,
};

use crate::lifecycle::{
    CompletedStatement, CostQuota, MIN_POLL_INTERVAL, PollPlan, Progress, StatementMachine,
};
use crate::request::{SubmitQueryParams, SubmitStatementRequest};
use crate::response::{QueryStatus, ResultSet, StatementCancelResponse};
use crate::status::ResponseClass;

/// The driver outcome: a fully-assembled [`CompletedStatement`] or one of the
/// four `SnowflakeOutcome` terminal states.
pub type StatementOutcome = SnowflakeOutcome<CompletedStatement>;

/// The transport operations the driver needs. `SnowflakeHttpClient` is the
/// production implementation; tests inject a scripted fake so the driver's
/// error and cancellation paths are provable without a socket or an account.
pub trait StatementTransport {
    /// `POST /api/v2/statements`.
    fn submit_statement(
        &self,
        cx: &Cx,
        request: SubmitHttpRequest,
    ) -> impl Future<Output = TransportOutcome<SubmitHttpResponse>>;
    /// Look up an interrupted, idempotent read's handle for cleanup. The
    /// request retains its original ID and body with `retry=true&async=true`.
    /// Production transports reserve bounded cleanup time even if the query's
    /// budget is exhausted; the default retains custom transports' submit path.
    fn recover_read_submission(
        &self,
        cx: &Cx,
        request: SubmitHttpRequest,
    ) -> impl Future<Output = TransportOutcome<SubmitHttpResponse>> {
        self.submit_statement(cx, request)
    }
    /// `GET /api/v2/statements/{handle}`.
    fn poll_statement(
        &self,
        cx: &Cx,
        request: PollHttpRequest,
    ) -> impl Future<Output = TransportOutcome<PollHttpResponse>>;
    /// Poll against the operation's request ceiling. A single-exchange
    /// transport can use this default. Transports that retry internally must
    /// charge the quota immediately before each GET, including retries.
    fn poll_statement_with_quota(
        &self,
        cx: &Cx,
        request: PollHttpRequest,
        mut quota: PollRequestQuota<'_>,
    ) -> impl Future<Output = TransportOutcome<PollHttpResponse>> {
        async move {
            if !quota.try_consume() {
                return TransportOutcome::cancelled(CancelReason::poll_quota());
            }
            self.poll_statement(cx, request).await
        }
    }
    /// `GET /api/v2/statements/{handle}?partition=N` (gzip already decoded).
    fn fetch_partition(
        &self,
        cx: &Cx,
        request: PartitionHttpRequest,
    ) -> impl Future<Output = TransportOutcome<PartitionBody>>;
    /// Policy-routed remote cancel after a local cancellation.
    fn cancel_after_local_cancel(
        &self,
        cx: &Cx,
        auth: AuthorizationDescriptor,
        statement_handle: StatementHandle,
        reason: CancelReason,
    ) -> impl Future<Output = TransportOutcome<CancelHttpResponse>>;
    /// Best-effort remote cancel when the driver abandons a handle after an error.
    fn cancel_orphaned_statement(
        &self,
        cx: &Cx,
        auth: AuthorizationDescriptor,
        statement_handle: StatementHandle,
    ) -> impl Future<Output = TransportOutcome<CancelHttpResponse>>;
    /// Total time available for awaited remote cleanup, including its one
    /// authentication refresh and every transport retry. The driver never
    /// extends this beyond the standard short cleanup reserve.
    fn cleanup_timeout(&self) -> Duration {
        franken_snowflake_http::DEFAULT_CANCEL_ATTEMPT_TIMEOUT
    }
    /// Remote cancel for a running statement whose driver future was dropped
    /// before it ended (reality-check bead E1): `Drop` has no `Cx` and cannot
    /// await, so this must not block on, or depend on, the caller's runtime.
    /// The default sends nothing.
    fn cancel_on_drop(&self, auth: AuthorizationDescriptor, statement_handle: StatementHandle) {
        let _ = (auth, statement_handle);
    }
    /// Recover a read submission abandoned without a definitive server answer,
    /// including a dropped driver future or an ambiguous transport failure.
    /// The request keeps the original body and requestId and uses
    /// `retry=true&async=true`; only a side-effect-free read with that retry
    /// contract may enter this path. Implementations must bound the entire
    /// recovery and cancellation and must not depend on the caller's runtime.
    /// The default sends nothing.
    fn cancel_pending_submit_on_drop(&self, request: SubmitHttpRequest) {
        let _ = request;
    }
}

impl<H: RawHttp> StatementTransport for SnowflakeHttpClient<H> {
    async fn submit_statement(
        &self,
        cx: &Cx,
        request: SubmitHttpRequest,
    ) -> TransportOutcome<SubmitHttpResponse> {
        Self::submit_statement(self, cx, request).await
    }

    async fn recover_read_submission(
        &self,
        cx: &Cx,
        request: SubmitHttpRequest,
    ) -> TransportOutcome<SubmitHttpResponse> {
        Self::recover_read_submission(self, cx, request).await
    }

    async fn poll_statement(
        &self,
        cx: &Cx,
        request: PollHttpRequest,
    ) -> TransportOutcome<PollHttpResponse> {
        Self::poll_statement(self, cx, request).await
    }

    async fn poll_statement_with_quota(
        &self,
        cx: &Cx,
        request: PollHttpRequest,
        quota: PollRequestQuota<'_>,
    ) -> TransportOutcome<PollHttpResponse> {
        Self::poll_statement_with_quota(self, cx, request, quota).await
    }

    async fn fetch_partition(
        &self,
        cx: &Cx,
        request: PartitionHttpRequest,
    ) -> TransportOutcome<PartitionBody> {
        Self::fetch_partition(self, cx, request).await
    }

    async fn cancel_after_local_cancel(
        &self,
        cx: &Cx,
        auth: AuthorizationDescriptor,
        statement_handle: StatementHandle,
        reason: CancelReason,
    ) -> TransportOutcome<CancelHttpResponse> {
        Self::cancel_after_local_cancel(self, cx, auth, statement_handle, reason).await
    }

    async fn cancel_orphaned_statement(
        &self,
        cx: &Cx,
        auth: AuthorizationDescriptor,
        statement_handle: StatementHandle,
    ) -> TransportOutcome<CancelHttpResponse> {
        Self::cancel_orphaned_statement(self, cx, auth, statement_handle).await
    }

    fn cleanup_timeout(&self) -> Duration {
        self.config()
            .attempt_timeout_for(franken_snowflake_http::TransportRouteKind::Cancel)
            .unwrap_or(franken_snowflake_http::DEFAULT_CANCEL_ATTEMPT_TIMEOUT)
            .min(franken_snowflake_http::DEFAULT_CANCEL_ATTEMPT_TIMEOUT)
    }

    /// A fresh client (connections belong to the runtime that opened them) on
    /// its own thread and runtime; the cancel exchange keeps its short bound.
    fn cancel_on_drop(&self, auth: AuthorizationDescriptor, statement_handle: StatementHandle) {
        let config = self.config().clone();
        spawn_detached_cancel(move || async move {
            let (Some(cx), Ok(client)) = (Cx::current(), SnowflakeHttpClient::for_runtime(config))
            else {
                return;
            };
            let _ = client
                .cancel_orphaned_statement(&cx, auth, statement_handle)
                .await;
        });
    }

    fn cancel_pending_submit_on_drop(&self, request: SubmitHttpRequest) {
        let config = self.config().clone();
        spawn_detached_cancel(move || async move {
            let (Some(cx), Ok(client)) = (Cx::current(), SnowflakeHttpClient::for_runtime(config))
            else {
                return;
            };
            // A caller may have configured long retries or no exchange timeout.
            // Bound the whole lookup + cancel, including every retry/backoff.
            let cleanup = recover_dropped_submit(&cx, &client, request);
            let _ = asupersync::time::timeout(
                asupersync::time::wall_now(),
                DROPPED_SUBMIT_CLEANUP_TIMEOUT,
                std::pin::pin!(cleanup),
            )
            .await;
        });
    }
}

const DROPPED_SUBMIT_CLEANUP_TIMEOUT: Duration = Duration::from_secs(10);

/// A cooperative cancellation must not wait for the normal submit timeout
/// (which can be several minutes) while asking for the abandoned read's handle.
const SUBMIT_HANDLE_RECOVERY_TIMEOUT: Duration =
    franken_snowflake_http::DEFAULT_SUBMIT_RECOVERY_TIMEOUT;

/// Learn the handle of an abandoned idempotent read, then cancel it if it is
/// still running. A completed/failed response needs no cancel, and a malformed
/// answer must not cause a request to an invented handle.
async fn recover_dropped_submit<T: StatementTransport>(
    cx: &Cx,
    client: &T,
    request: SubmitHttpRequest,
) {
    let auth = request.auth.clone();
    let SnowflakeOutcome::Ok(response) = client.submit_statement(cx, request).await else {
        return;
    };
    if response.status == StatusClass::Running
        && let Ok(status) = serde_json::from_slice::<crate::response::QueryStatus>(&response.body)
        && valid_statement_handle(&status.statement_handle)
    {
        let _ = client
            .cancel_orphaned_statement(cx, auth, status.statement_handle)
            .await;
    }
}

fn valid_statement_handle(handle: &StatementHandle) -> bool {
    !handle.is_empty()
        && handle.as_str().len() <= 128
        && handle
            .as_str()
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
}

/// Remote cancels of dropped statements still in flight (see
/// [`wait_for_dropped_cancels`]).
static DROPPED_CANCELS: std::sync::Mutex<Vec<std::thread::JoinHandle<()>>> =
    std::sync::Mutex::new(Vec::new());

/// Run `cancel` on a thread and runtime of its own, so a dropped statement's
/// cancel neither blocks the dropping thread nor needs its runtime (which may
/// be unwinding).
fn spawn_detached_cancel<F, Fut>(cancel: F)
where
    F: FnOnce() -> Fut + Send + 'static,
    Fut: Future<Output = ()>,
{
    let spawned = std::thread::Builder::new()
        .name("fsnow-drop-cancel".to_owned())
        .spawn(move || {
            if let Ok(runtime) = asupersync::runtime::RuntimeBuilder::current_thread().build() {
                runtime.block_on(cancel());
            }
        });
    if let (Ok(thread), Ok(mut pending)) = (spawned, DROPPED_CANCELS.lock()) {
        pending.retain(|thread| !thread.is_finished());
        pending.push(thread);
    }
}

/// Wait up to `timeout` for the remote cancels of dropped statements to
/// finish; a binary calls this before it exits, since a detached cancel dies
/// with the process. Returns how many were still running.
pub fn wait_for_dropped_cancels(timeout: Duration) -> usize {
    let deadline = std::time::Instant::now() + timeout;
    loop {
        let running = DROPPED_CANCELS.lock().map_or(0, |mut pending| {
            pending.retain(|thread| !thread.is_finished());
            pending.len()
        });
        if running == 0 || std::time::Instant::now() >= deadline {
            return running;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// Supplies the bearer for each SQL API request and decides what to do when the
/// API answers `401`.
///
/// The driver asks for a fresh [`AuthorizationDescriptor`] before every submit,
/// poll, and partition fetch, so a lane that re-signs near expiry (key-pair
/// JWT) keeps a long-polling statement authenticated past the token lifetime
/// without any special casing. On a `401` the driver calls
/// [`AuthProvider::on_unauthorized`]; `Ok(true)` means the credential was
/// refreshed and the same step is retried exactly once, `Ok(false)` means the
/// lane cannot recover (PAT/OAuth) and the statement fails with a typed
/// `CredentialExpired` error (and an orphan cancel if a handle exists).
pub trait AuthProvider {
    /// The descriptor to attach to the next request.
    fn descriptor(&mut self) -> Result<AuthorizationDescriptor, SnowflakeError>;
    /// The API rejected the last descriptor with `401`. Return `Ok(true)` after
    /// refreshing the credential so the step is retried once.
    fn on_unauthorized(&mut self) -> Result<bool, SnowflakeError>;
}

/// A frozen bearer: never refreshes, so a `401` is terminal.
impl AuthProvider for AuthorizationDescriptor {
    fn descriptor(&mut self) -> Result<AuthorizationDescriptor, SnowflakeError> {
        Ok(self.clone())
    }

    fn on_unauthorized(&mut self) -> Result<bool, SnowflakeError> {
        Ok(false)
    }
}

/// Observed effort for one driven statement, and the bounds it ran under, for
/// `budget_consumed` reporting.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DriverStats {
    /// Number of `GET /statements/{handle}` requests, including the initial
    /// GET for an existing handle, authentication retries, and transport retries.
    pub polls: u32,
    /// Number of non-inline partitions fetched.
    pub partitions_fetched: u32,
    /// Cumulative decompressed bytes accepted for result decoding, including
    /// inline metadata and partition envelopes. Running/error responses and a
    /// rejected over-limit body do not count; streaming drains do not reset it.
    pub result_bytes: u64,
    /// The aggregate result-byte ceiling, shared by all batch children.
    pub result_byte_cap: Option<u64>,
    /// The total poll quota it ran under ([`PollPlan::max_polls`]), shared by
    /// the parent and all children of a multi-statement request.
    pub poll_quota: u32,
    /// The client-side execution bound it ran under, if any
    /// ([`PollPlan::execution_timeout`]).
    pub execution_timeout: Option<Duration>,
    /// The credit cap it ran under, if any ([`PollPlan::cost_quota`]).
    pub cost_quota: Option<CostQuota>,
    /// Execution time for submitted statements, excluding result downloads.
    /// Existing-handle operations report total local observation time, including
    /// result downloads; their earlier server execution cannot be measured.
    pub execution: Option<Duration>,
}

/// Submit a statement and drive it to completion: submit -> poll/await ->
/// partition fetch -> assemble, firing the remote cancel endpoint if the ambient
/// `Cx` is cancelled mid-flight.
///
/// `request` is the SQL API submit body; `params` carries the idempotency
/// `requestId`/`retry` query contract that makes a resubmit safe.
pub async fn run_statement<T: StatementTransport>(
    cx: &Cx,
    client: &T,
    auth: AuthorizationDescriptor,
    request: SubmitStatementRequest,
    params: SubmitQueryParams,
    poll_plan: PollPlan,
) -> StatementOutcome {
    run_statement_with_stats(cx, client, auth, request, params, poll_plan)
        .await
        .0
}

/// [`run_statement`] plus the poll/partition counts it consumed.
pub async fn run_statement_with_stats<T: StatementTransport>(
    cx: &Cx,
    client: &T,
    auth: AuthorizationDescriptor,
    request: SubmitStatementRequest,
    params: SubmitQueryParams,
    poll_plan: PollPlan,
) -> (StatementOutcome, DriverStats) {
    let mut frozen = auth;
    run_statement_with_auth(cx, client, &mut frozen, request, params, poll_plan).await
}

/// [`run_statement_with_stats`] with a refreshing [`AuthProvider`]: the bearer
/// is re-derived before every request and a `401` triggers one re-sign + retry
/// of the same step when the provider can refresh.
pub async fn run_statement_with_auth<T: StatementTransport, A: AuthProvider>(
    cx: &Cx,
    client: &T,
    auth: &mut A,
    request: SubmitStatementRequest,
    params: SubmitQueryParams,
    poll_plan: PollPlan,
) -> (StatementOutcome, DriverStats) {
    run_statement_hooked(
        cx,
        client,
        auth,
        request,
        params,
        poll_plan,
        StatementHooks::default(),
    )
    .await
}

/// Receives a statement's rows in partition order while it streams
/// (reality-check bead E5). `Send`, like every hook, so a statement can be
/// driven from a spawned task.
pub trait RowSink: Send {
    /// Opt into raw-only row buffering. The driver still validates complete
    /// JSON, column widths and row counts before delivery, but does not create
    /// per-cell Strings that this sink would immediately discard. In this mode
    /// `result_set.data` may be empty: the rows are in the delivered partitions.
    /// Returning `None` from [`Self::accept_raw_partitions`] remains supported
    /// and materializes only that delivery window for [`Self::accept`].
    fn prefers_raw_partitions(&self) -> bool {
        false
    }

    /// Take the next rows: the inline rows, then each fetched partition. An
    /// error stops the fetch and cancels the statement server-side.
    ///
    /// # Errors
    /// Whatever the sink could not do with the rows (a write failure, a
    /// row limit).
    fn accept(
        &mut self,
        result_set: &ResultSet,
        rows: Vec<Vec<Option<String>>>,
    ) -> Result<(), SnowflakeError>;

    /// Zero-copy fast path: accept raw `jsonv2` 2D-array partition byte slices
    /// directly without materializing per-row `Vec<Option<String>>`.
    ///
    /// Return `Some(result)` when handled, or `None` to fall back to [`Self::accept`].
    fn accept_raw_partitions(
        &mut self,
        _result_set: &ResultSet,
        _raw_partitions: &[Vec<u8>],
        _row_count: usize,
    ) -> Option<Result<(), SnowflakeError>> {
        None
    }
}

/// Deliver validated rows, decoding only when a raw-only sink declines its
/// fast path for this particular window. Legacy sinks keep their existing
/// decoded buffers and the optional raw callback without any contract change.
#[allow(clippy::too_many_arguments)]
fn deliver_rows(
    cx: &Cx,
    observation_bounds: &mut Option<ExecutionBounds>,
    sink: &mut dyn RowSink,
    result_set: &ResultSet,
    raw_partitions: Vec<Vec<u8>>,
    mut rows: Vec<Vec<Option<String>>>,
    row_count: usize,
    raw_row_buffers: bool,
) -> SnowflakeOutcome<()> {
    if let Some(reason) = delivery_interruption(cx, observation_bounds) {
        return SnowflakeOutcome::cancelled(reason);
    }
    let raw_result = if raw_partitions.is_empty() {
        None
    } else {
        sink.accept_raw_partitions(result_set, &raw_partitions, row_count)
    };
    let delivered = match raw_result {
        Some(delivered) => delivered,
        None => {
            // A raw callback may cancel even when it declines the fast path.
            // Do not follow that callback with decoded delivery or allocation.
            if let Some(reason) = delivery_interruption(cx, observation_bounds) {
                return SnowflakeOutcome::cancelled(reason);
            }
            if raw_row_buffers && rows.is_empty() && row_count > 0 {
                for partition in &raw_partitions {
                    let mut decoded = match crate::lifecycle::parse_partition_rows(partition) {
                        Ok(rows) => rows,
                        Err(error) => return SnowflakeOutcome::err(error.into_snowflake_error()),
                    };
                    rows.append(&mut decoded);
                }
                if rows.len() != row_count {
                    return SnowflakeOutcome::err(SnowflakeError::new(
                        SnowflakeErrorCode::Internal,
                        "raw streaming fallback did not retain every validated row",
                    ));
                }
            }
            if let Some(reason) = delivery_interruption(cx, observation_bounds) {
                return SnowflakeOutcome::cancelled(reason);
            }
            sink.accept(result_set, rows)
        }
    };
    if let Some(reason) = delivery_interruption(cx, observation_bounds) {
        return SnowflakeOutcome::cancelled(reason);
    }
    match delivered {
        Ok(()) => SnowflakeOutcome::ok(()),
        Err(error) => SnowflakeOutcome::err(error),
    }
}

/// Observers and sinks are synchronous extension points, but they can still
/// cancel the caller or spend its remaining time. Check both sides of those
/// callbacks before delivering more rows, fetching another window, or returning
/// success. A completed execution no longer accrues its execution/credit bound;
/// a passive observation retains its whole-operation bound through delivery.
fn delivery_interruption(
    cx: &Cx,
    observation_bounds: &mut Option<ExecutionBounds>,
) -> Option<CancelReason> {
    if cx.checkpoint().is_err() {
        Some(local_cancel_reason(cx))
    } else {
        observation_bounds
            .as_mut()
            .and_then(ExecutionBounds::passed)
    }
}

/// What happened during a statement run, for progress reporting
/// (reality-check bead E5). Carries no SQL text and no credential.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DriverEvent {
    /// Observation began for an existing handle. No SQL was submitted and
    /// stopping this observation does not cancel the remote statement.
    Attached {
        /// The handle supplied by the caller.
        statement_handle: String,
    },
    /// The submit was answered; `running` when the statement continues
    /// asynchronously and will be polled.
    Submitted {
        /// The statement handle, when the response carried one.
        statement_handle: Option<String>,
        /// Whether the statement is still running.
        running: bool,
    },
    /// A status poll was answered (`polls` issued so far).
    Polled {
        /// Polls issued so far.
        polls: u32,
    },
    /// A result partition was received and validated. The inline partition
    /// (`index = 0`) is reported immediately after the submit or poll event
    /// that supplied it, including for empty and single-partition results.
    PartitionFetched {
        /// The zero-based partition index (`0` is inline).
        index: u32,
        /// Rows in the partition.
        rows: u64,
        /// Body bytes after gzip decoding. For the inline partition this is
        /// the whole submit/poll response, including its result metadata.
        bytes: u64,
    },
    /// The statement completed.
    Completed {
        /// Total rows per the result metadata.
        rows: i64,
        /// Partitions fetched, the inline partition 0 included.
        partitions: u32,
    },
    /// The driver sent the SQL API cancel for a statement it stopped
    /// following (a local cancel, or an error after the handle existed).
    RemoteCancel {
        /// The cancelled statement.
        statement_handle: String,
        /// Whether Snowflake answered the cancel with `200`.
        acknowledged: bool,
        /// The answer's status class, or why no answer arrived.
        detail: String,
    },
}

/// Receives [`DriverEvent`]s while a statement runs.
pub trait DriverObserver: Send {
    /// One event, in order.
    fn event(&mut self, event: DriverEvent);
}

/// Optional per-run hooks: a streaming row sink and a progress observer.
#[derive(Default)]
pub struct StatementHooks<'a> {
    /// Receives the rows instead of the completed statement (streaming).
    pub sink: Option<&'a mut dyn RowSink>,
    /// Receives progress events.
    pub observer: Option<&'a mut dyn DriverObserver>,
}

/// [`run_statement_with_auth`], handing rows to `sink` as each fetch window
/// completes instead of assembling them, so peak memory is one window of
/// partitions. The returned [`CompletedStatement`] keeps the metadata; its
/// `rows` are empty because every row went to the sink.
pub async fn run_statement_streaming<T: StatementTransport, A: AuthProvider>(
    cx: &Cx,
    client: &T,
    auth: &mut A,
    request: SubmitStatementRequest,
    params: SubmitQueryParams,
    poll_plan: PollPlan,
    sink: &mut dyn RowSink,
) -> (StatementOutcome, DriverStats) {
    let hooks = StatementHooks {
        sink: Some(sink),
        observer: None,
    };
    run_statement_hooked(cx, client, auth, request, params, poll_plan, hooks).await
}

/// [`run_statement_with_auth`] with optional [`StatementHooks`].
pub async fn run_statement_hooked<T: StatementTransport, A: AuthProvider>(
    cx: &Cx,
    client: &T,
    auth: &mut A,
    request: SubmitStatementRequest,
    params: SubmitQueryParams,
    poll_plan: PollPlan,
    hooks: StatementHooks<'_>,
) -> (StatementOutcome, DriverStats) {
    let mut stats = DriverStats::default();
    let outcome = drive(
        cx,
        client,
        auth,
        Start::Submit {
            request,
            params,
            require_batch: false,
        },
        poll_plan,
        &mut stats,
        hooks,
    )
    .await;
    (outcome, stats)
}

/// Fetch an existing statement without submitting SQL or taking ownership of
/// its remote execution. The first GET is immediate; `202` responses are
/// polled within `poll_plan`, and completed results are fetched in order.
/// Local cancellation, errors, sink refusal, and dropping the future end only
/// this observation. Use the explicit SQL API cancel operation to stop the
/// remote statement.
///
/// Execution/credit bounds measure the entire local observation, including
/// result downloads, from attachment. An explicit credit rate estimates only
/// this interval and never incurs a new warehouse-resume floor. Row and byte
/// limits apply normally. For a batch handle this returns its parent status result;
/// use [`fetch_statement_results_hooked`] to fetch all children too.
pub async fn fetch_statement_hooked<T: StatementTransport, A: AuthProvider>(
    cx: &Cx,
    client: &T,
    auth: &mut A,
    statement_handle: StatementHandle,
    poll_plan: PollPlan,
    hooks: StatementHooks<'_>,
) -> (StatementOutcome, DriverStats) {
    fetch_single_observation(cx, client, auth, statement_handle, poll_plan, hooks, None).await
}

/// Fetch just the partitions intersecting a zero-based row range on an existing
/// single statement. The same GET-only lifecycle enforces the deadline, poll
/// quota, byte cap, credential refresh and cancellation. A batch parent must be
/// addressed by one of its child handles.
pub async fn fetch_statement_page<T: StatementTransport, A: AuthProvider>(
    cx: &Cx,
    client: &T,
    auth: &mut A,
    statement_handle: StatementHandle,
    poll_plan: PollPlan,
    page: crate::lifecycle::RowPage,
    observer: Option<&mut dyn DriverObserver>,
) -> (
    SnowflakeOutcome<crate::lifecycle::StatementPage>,
    DriverStats,
) {
    if poll_plan.row_cap.is_some_and(|cap| page.limit.get() > cap) {
        return (
            SnowflakeOutcome::err(SnowflakeError::new(
                SnowflakeErrorCode::RowCapExceeded,
                "requested page exceeds the configured row cap",
            )),
            stats_for_plan(poll_plan),
        );
    }
    let hooks = StatementHooks {
        sink: None,
        observer,
    };
    let (outcome, stats) = fetch_single_observation(
        cx,
        client,
        auth,
        statement_handle,
        poll_plan.with_row_cap(None),
        hooks,
        Some(page),
    )
    .await;
    (outcome.map(|done| page.take(done)), stats)
}

async fn fetch_single_observation<T: StatementTransport, A: AuthProvider>(
    cx: &Cx,
    client: &T,
    auth: &mut A,
    statement_handle: StatementHandle,
    poll_plan: PollPlan,
    hooks: StatementHooks<'_>,
    page: Option<crate::lifecycle::RowPage>,
) -> (StatementOutcome, DriverStats) {
    let poll_plan = observation_plan(poll_plan);
    let mut stats = stats_for_plan(poll_plan);
    if let Err(error) = validate_existing_handle(&statement_handle) {
        return (SnowflakeOutcome::err(error), stats);
    }
    let started = asupersync::time::wall_now();
    let outcome = observe_operation(
        cx,
        poll_plan,
        started,
        drive(
            cx,
            client,
            auth,
            Start::Observe {
                page,
                handle: statement_handle,
                started,
            },
            poll_plan,
            &mut stats,
            hooks,
        ),
    )
    .await;
    stats.execution = Some(elapsed_since(started));
    (outcome, stats)
}

/// [`fetch_statement_hooked`] without streaming/progress hooks.
pub async fn fetch_statement_with_auth<T: StatementTransport, A: AuthProvider>(
    cx: &Cx,
    client: &T,
    auth: &mut A,
    statement_handle: StatementHandle,
    poll_plan: PollPlan,
) -> (StatementOutcome, DriverStats) {
    fetch_statement_hooked(
        cx,
        client,
        auth,
        statement_handle,
        poll_plan,
        StatementHooks::default(),
    )
    .await
}

/// [`fetch_statement_hooked`] delivering bounded windows to a decoded or raw
/// sink. A sink error never cancels the existing remote statement.
pub async fn fetch_statement_streaming<T: StatementTransport, A: AuthProvider>(
    cx: &Cx,
    client: &T,
    auth: &mut A,
    statement_handle: StatementHandle,
    poll_plan: PollPlan,
    sink: &mut dyn RowSink,
) -> (StatementOutcome, DriverStats) {
    fetch_statement_hooked(
        cx,
        client,
        auth,
        statement_handle,
        poll_plan,
        StatementHooks {
            sink: Some(sink),
            observer: None,
        },
    )
    .await
}

fn validate_existing_handle(handle: &StatementHandle) -> Result<(), SnowflakeError> {
    if valid_statement_handle(handle) {
        Ok(())
    } else {
        Err(SnowflakeError::new(
            SnowflakeErrorCode::UsageError,
            "statement handle must contain 1 to 128 ASCII letters, digits, hyphens, or underscores",
        ))
    }
}

fn observation_plan(mut plan: PollPlan) -> PollPlan {
    if let Some(quota) = plan.cost_quota.as_mut() {
        // A GET never resumes a warehouse. Earlier execution/billing is not
        // observable from the time this client attached to the handle.
        quota.resumes_warehouse = false;
    }
    plan
}

fn stats_for_plan(plan: PollPlan) -> DriverStats {
    DriverStats {
        poll_quota: plan.max_polls,
        execution_timeout: plan.execution_timeout,
        cost_quota: plan.cost_quota,
        result_byte_cap: plan.result_byte_cap,
        ..DriverStats::default()
    }
}

/// One deadline spans a passive operation, including batch children and result
/// downloads. Counters live outside this timed future so dropping it preserves
/// measured effort without taking ownership of the remote statement.
async fn observe_operation<T>(
    cx: &Cx,
    poll_plan: PollPlan,
    started: asupersync::Time,
    operation: impl Future<Output = SnowflakeOutcome<T>>,
) -> SnowflakeOutcome<T> {
    let mut bounds = ExecutionBounds::new(started, &poll_plan);
    match within_execution_bounds(cx, &mut bounds, answered_before_cancel(cx, operation)).await {
        Ok(Some(outcome)) => match bounds.interruption(cx) {
            Some(reason) => SnowflakeOutcome::cancelled(reason),
            None => outcome,
        },
        Ok(None) => SnowflakeOutcome::cancelled(local_cancel_reason(cx)),
        Err(reason) => SnowflakeOutcome::cancelled(reason),
    }
}

/// One accepted response to a passive status lookup. Completed metadata has
/// its inline `data` removed after validation; no result partitions are fetched.
#[allow(clippy::large_enum_variant)]
#[derive(Clone, Debug, PartialEq)]
pub enum StatementStatus {
    /// Snowflake returned `202`; the existing statement continues running.
    Running(QueryStatus),
    /// Snowflake returned a validated `200` result envelope.
    Completed(ResultSet),
}

/// Inspect an existing statement once, without submitting SQL, fetching later
/// partitions, or cancelling the remote statement. A `202` is a successful
/// [`StatementStatus::Running`] observation, not poll-quota exhaustion.
///
/// One `401` refresh/retry is allowed and consumes the same poll quota. The
/// client timeout applies to this lookup; result bytes are checked before
/// parsing. `408`/`422`, malformed responses, and handle mismatches remain
/// typed failures. Cancellation ends only this observation.
pub async fn check_statement_status_with_auth<T: StatementTransport, A: AuthProvider>(
    cx: &Cx,
    client: &T,
    auth: &mut A,
    statement_handle: StatementHandle,
    poll_plan: PollPlan,
) -> (SnowflakeOutcome<StatementStatus>, DriverStats) {
    let poll_plan = observation_plan(poll_plan);
    let mut stats = stats_for_plan(poll_plan);
    if let Err(error) = validate_existing_handle(&statement_handle) {
        return (SnowflakeOutcome::err(error), stats);
    }
    let started = asupersync::time::wall_now();
    let client = CancelRecorder::passive(client);
    let outcome = observe_operation(
        cx,
        poll_plan,
        started,
        check_statement_status(
            cx,
            &client,
            auth,
            statement_handle,
            poll_plan,
            &mut stats,
            started,
        ),
    )
    .await;
    stats.execution = Some(elapsed_since(started));
    (outcome, stats)
}

async fn check_statement_status<T: StatementTransport, A: AuthProvider>(
    cx: &Cx,
    client: &T,
    provider: &mut A,
    handle: StatementHandle,
    poll_plan: PollPlan,
    stats: &mut DriverStats,
    started: asupersync::Time,
) -> SnowflakeOutcome<StatementStatus> {
    let mut machine = match StatementMachine::from_handle(poll_plan, handle.clone()) {
        Ok(machine) => machine.with_raw_row_buffers(true),
        Err(error) => return SnowflakeOutcome::err(error.into_snowflake_error()),
    };
    let mut bounds = ExecutionBounds::new(started, &poll_plan);
    if let Some(reason) = bounds.interruption(cx) {
        return SnowflakeOutcome::cancelled(reason);
    }
    let mut auth = match provider.descriptor() {
        Ok(auth) => auth,
        Err(error) => return SnowflakeOutcome::err(error),
    };
    let mut reauth_left = 1;
    loop {
        if cx.checkpoint().is_err() {
            return SnowflakeOutcome::cancelled(local_cancel_reason(cx));
        }
        if let Some(reason) = bounds.passed() {
            return SnowflakeOutcome::cancelled(reason);
        }
        if stats.polls >= poll_plan.max_polls {
            return SnowflakeOutcome::cancelled(CancelReason::poll_quota());
        }
        let outcome = within_execution_bounds(
            cx,
            &mut bounds,
            client.poll_statement_with_quota(
                cx,
                PollHttpRequest {
                    auth: auth.clone(),
                    statement_handle: handle.clone(),
                },
                PollRequestQuota::new(&mut stats.polls, poll_plan.max_polls),
            ),
        )
        .await;
        let outcome = match outcome {
            Ok(outcome) => outcome,
            Err(reason) => return SnowflakeOutcome::cancelled(reason),
        };
        // Observations have no remote cleanup obligation: a simultaneous
        // caller cancellation wins before inspecting or publishing any body.
        if let Some(reason) = bounds.interruption(cx) {
            return SnowflakeOutcome::cancelled(reason);
        }
        let response = match outcome {
            SnowflakeOutcome::Ok(response) => response,
            SnowflakeOutcome::Err(error) => return SnowflakeOutcome::err(error),
            SnowflakeOutcome::Cancelled(reason) => return SnowflakeOutcome::cancelled(reason),
            SnowflakeOutcome::Panicked(payload) => return SnowflakeOutcome::panicked(payload),
        };
        if response.status == StatusClass::Unauthorized {
            auth = match refresh_after_unauthorized(provider, &mut reauth_left, "status lookup") {
                Ok(auth) => auth,
                Err(error) => return SnowflakeOutcome::err(error),
            };
            continue;
        }
        if response.status == StatusClass::RateLimited {
            return SnowflakeOutcome::err(SnowflakeError::new(
                SnowflakeErrorCode::RetryBudgetExhausted,
                "statement status lookup remained rate-limited after transport retries",
            ));
        }
        let progress = machine.on_poll(response_class(response.status), &response.body);
        stats.result_bytes = machine.result_bytes();
        return match progress {
            Ok(Progress::PollAgain(_)) => match serde_json::from_slice(&response.body) {
                Ok(status) => SnowflakeOutcome::ok(StatementStatus::Running(status)),
                Err(error) => SnowflakeOutcome::err(SnowflakeError::new(
                    SnowflakeErrorCode::UpstreamError,
                    format!("failed to decode validated query status: {error}"),
                )),
            },
            Ok(Progress::Complete(done)) => checked_completed_status(done.result_set),
            Ok(Progress::FetchPartition { .. }) => match machine.result_set() {
                Some(result_set) => checked_completed_status(result_set.clone()),
                None => SnowflakeOutcome::err(SnowflakeError::new(
                    SnowflakeErrorCode::Internal,
                    "validated completed status has no result metadata",
                )),
            },
            Ok(Progress::TimedOut(failure)) => SnowflakeOutcome::err(terminal_failure_error(
                SnowflakeErrorCode::StatementTimeout,
                failure,
                machine.expected_handle(),
            )),
            Ok(Progress::Failed(failure)) => SnowflakeOutcome::err(terminal_failure_error(
                SnowflakeErrorCode::StatementFailed,
                failure,
                machine.expected_handle(),
            )),
            Err(error) => SnowflakeOutcome::err(error.into_snowflake_error()),
        };
    }
}

fn checked_completed_status(mut result_set: ResultSet) -> SnowflakeOutcome<StatementStatus> {
    if let Err(error) = ResultShape::Either.validate(&result_set) {
        return SnowflakeOutcome::err(error);
    }
    // A batch's status row is materialized even in raw-buffer mode.
    result_set.data.clear();
    SnowflakeOutcome::ok(StatementStatus::Completed(result_set))
}

/// Convert a capability-narrowed `Cx<Caps>` into an owned `Cx` whose runtime
/// capability mask is intersected with `Caps::MASK` (without holding a `!Send`
/// thread-local guard across `.await`).
fn runtime_masked_cx<Caps: asupersync::cx::cap::CapSetRuntimeMask>(cx: &Cx<Caps>) -> Option<Cx> {
    let _guard = cx.clone().set_current_restricted();
    Cx::current()
}

/// Execute a read-only statement under a narrowed [`franken_snowflake_core::capabilities::TransportCx`].
///
/// Refuses any statement that [`sql_lexer::is_side_effect_free_read`] classifies
/// as mutating before touching the transport.
pub async fn run_read_statement_with_transport_cx<T: StatementTransport, A: AuthProvider>(
    cx: &franken_snowflake_core::capabilities::TransportCx,
    client: &T,
    auth: &mut A,
    request: SubmitStatementRequest,
    params: SubmitQueryParams,
    poll_plan: PollPlan,
    hooks: StatementHooks<'_>,
) -> (StatementOutcome, DriverStats) {
    if !sql_lexer::is_side_effect_free_read(&request.statement) {
        return (
            SnowflakeOutcome::err(SnowflakeError::new(
                SnowflakeErrorCode::MutationRefused,
                "mutating SQL is refused on a read-only TransportCx",
            )),
            DriverStats::default(),
        );
    }
    let Some(masked) = runtime_masked_cx(cx) else {
        return (
            SnowflakeOutcome::cancelled(CancelReason::shutdown()),
            DriverStats::default(),
        );
    };
    run_statement_hooked(&masked, client, auth, request, params, poll_plan, hooks).await
}

/// An explicitly handed-off read statement. Both variants carry a validated
/// handle that can later be passed to the GET-only status/result APIs. No rows
/// or result partitions are delivered by submission itself.
#[allow(clippy::large_enum_variant)]
#[derive(Clone, Debug, PartialEq)]
pub enum StatementSubmission {
    /// Snowflake accepted the statement and returned `202`. The caller now
    /// owns the decision to observe or explicitly cancel its execution.
    Running(StatementHandle),
    /// Snowflake already returned `200`. Inline rows were validated and
    /// discarded; this retains only the completed result's metadata.
    Completed(ResultSet),
}

impl StatementSubmission {
    /// The accepted statement, whether it is running or already completed.
    #[must_use]
    pub fn statement_handle(&self) -> &StatementHandle {
        match self {
            Self::Running(handle) => handle,
            Self::Completed(result) => &result.statement_handle,
        }
    }

    /// Ordered child handles from an already completed batch acceptance.
    #[must_use]
    pub fn child_handles(&self) -> &[StatementHandle] {
        match self {
            Self::Running(_) => &[],
            Self::Completed(result) => result.statement_handles.as_deref().unwrap_or_default(),
        }
    }

    /// Whether the accepted response said the statement was still executing.
    #[must_use]
    pub const fn is_running(&self) -> bool {
        matches!(self, Self::Running(_))
    }
}

/// Submit a side-effect-free read or explicitly counted read batch with `async=true` and hand its accepted
/// handle to the caller, without polling or fetching result partitions.
///
/// A stable `requestId`, `retry=true`, and a positive server-side `timeout`
/// are mandatory. The ordinary submission recovery and cancellation rules
/// remain in force until a valid response is handed off: ambiguous failures,
/// cancellation, or dropping the future cannot silently orphan a submission.
/// After an `Ok`, dropping the result or its runtime sends no remote cancel.
///
/// `poll_plan.execution_timeout` bounds only acceptance of the submission;
/// `DriverStats::execution` likewise measures submission time, not subsequent
/// execution. The server timeout continues to bound the handed-off statement.
/// A client credit cap is refused because it cannot be enforced after handoff.
/// Result-byte bounds still validate an immediate `200`, but no rows are
/// returned and neither the poll quota nor row cap is spent.
///
/// Snowflake's async and idempotent-resubmit contract (consulted 2026-12-03):
/// <https://docs.snowflake.com/en/developer-guide/sql-api/submitting-requests>
pub async fn submit_read_statement_with_transport_cx<T: StatementTransport, A: AuthProvider>(
    cx: &franken_snowflake_core::capabilities::TransportCx,
    client: &T,
    auth: &mut A,
    request: SubmitStatementRequest,
    mut params: SubmitQueryParams,
    poll_plan: PollPlan,
    mut observer: Option<&mut dyn DriverObserver>,
) -> (SnowflakeOutcome<StatementSubmission>, DriverStats) {
    let mut stats = stats_for_plan(PollPlan {
        max_polls: 0,
        ..poll_plan
    });
    let count = match validate_handoff_request(&request, &params, &poll_plan) {
        Ok(count) => count,
        Err(error) => return (SnowflakeOutcome::err(error), stats),
    };
    let Some(masked) = runtime_masked_cx(cx) else {
        return (SnowflakeOutcome::cancelled(CancelReason::shutdown()), stats);
    };
    params.asynchronous = true;
    let recorder = CancelRecorder {
        inner: client,
        cancels: Mutex::new(Vec::new()),
        can_submit: true,
        owns_statement: true,
    };
    let mut guard = DropGuard::new(&recorder, true);
    let outcome = Box::pin(submit_read_handoff(
        &masked,
        &recorder,
        auth,
        &request,
        &params,
        count,
        poll_plan,
        &mut stats,
        &mut guard,
        observer
            .as_mut()
            .map(|observer| &mut **observer as &mut dyn DriverObserver),
    ))
    .await;
    guard.settle(&outcome);
    drop(guard);
    for event in recorder
        .cancels
        .into_inner()
        .unwrap_or_else(PoisonError::into_inner)
    {
        notify(&mut observer, event);
    }
    (outcome, stats)
}

fn validate_handoff_request(
    request: &SubmitStatementRequest,
    params: &SubmitQueryParams,
    poll_plan: &PollPlan,
) -> Result<usize, SnowflakeError> {
    if !sql_lexer::is_side_effect_free_read(&request.statement) {
        return Err(SnowflakeError::new(
            SnowflakeErrorCode::MutationRefused,
            "asynchronous handoff requires side-effect-free read-only SQL",
        ));
    }
    let lexed = sql_lexer::lex(&request.statement);
    let count = lexed.statement_count();
    let mut configured = configured_statement_counts(request);
    if lexed.has_empty_statement()
        || configured.next().unwrap_or("1") != count.to_string()
        || configured.next().is_some()
    {
        return Err(SnowflakeError::new(
            SnowflakeErrorCode::UsageError,
            "handoff requires nonempty SQL and an exact MULTI_STATEMENT_COUNT for a batch",
        ));
    }
    if count > 1 && request.bindings.is_some() {
        return Err(SnowflakeError::new(
            SnowflakeErrorCode::UsageError,
            "bindings are unsupported for multi-statement handoff",
        ));
    }
    if !submit_route(params).has_retry_contract() {
        return Err(SnowflakeError::new(
            SnowflakeErrorCode::UsageError,
            "asynchronous handoff requires a nonempty requestId and retry=true",
        ));
    }
    if request.timeout.is_none_or(|seconds| seconds == 0) {
        return Err(SnowflakeError::new(
            SnowflakeErrorCode::UsageError,
            "asynchronous handoff requires a positive server-side statement timeout",
        ));
    }
    if poll_plan.cost_quota.is_some() {
        return Err(SnowflakeError::new(
            SnowflakeErrorCode::SafetyLimitExceeded,
            "a client credit cap cannot be enforced after asynchronous handoff; use a waited execution with this cap",
        ));
    }
    Ok(count)
}

#[allow(clippy::too_many_arguments)]
async fn submit_read_handoff<T: StatementTransport, A: AuthProvider>(
    cx: &Cx,
    client: &T,
    provider: &mut A,
    request: &SubmitStatementRequest,
    params: &SubmitQueryParams,
    count: usize,
    poll_plan: PollPlan,
    stats: &mut DriverStats,
    guard: &mut DropGuard<'_, T>,
    mut observer: Option<&mut dyn DriverObserver>,
) -> SnowflakeOutcome<StatementSubmission> {
    let mut auth = match provider.descriptor() {
        Ok(auth) => auth,
        Err(error) => return SnowflakeOutcome::err(error),
    };
    let started = asupersync::time::wall_now();
    let mut bounds = ExecutionBounds::new(started, &poll_plan);
    let mut machine = StatementMachine::new(poll_plan).with_raw_row_buffers(true);
    let mut reauth_left = 1;
    let submitted = Box::pin(submit(
        cx,
        client,
        provider,
        &mut auth,
        &mut reauth_left,
        request,
        params,
        &mut machine,
        &mut bounds,
    ))
    .await;
    stats.execution = Some(elapsed_since(started));
    stats.result_bytes = machine.result_bytes();
    let (progress, _body_bytes, interrupted) = match submitted {
        SnowflakeOutcome::Ok(accepted) => accepted,
        SnowflakeOutcome::Err(error) => return SnowflakeOutcome::err(error),
        SnowflakeOutcome::Cancelled(reason) => return SnowflakeOutcome::cancelled(reason),
        SnowflakeOutcome::Panicked(payload) => return SnowflakeOutcome::panicked(payload),
    };
    // Guard before calling user-supplied hooks: an unwinding observer has not
    // completed the handoff and must not leave a running statement behind.
    guard.arm(cx, &auth, &progress);
    notify(
        &mut observer,
        DriverEvent::Submitted {
            statement_handle: progress_handle(&progress),
            running: matches!(progress, Progress::PollAgain(_)),
        },
    );
    if let Some(reason) = interrupted.or_else(|| bounds.interruption(cx)) {
        if let Progress::PollAgain(handle) = &progress {
            guard
                .cleanup(cx, provider, &auth, handle, Some(&reason))
                .await;
        } else {
            guard.finish();
        }
        return SnowflakeOutcome::cancelled(reason);
    }
    let mut result = match progress {
        Progress::PollAgain(handle) => StatementSubmission::Running(handle),
        Progress::Complete(done) => StatementSubmission::Completed(done.result_set),
        Progress::FetchPartition { .. } => match machine.result_set() {
            Some(result) => StatementSubmission::Completed(result.clone()),
            None => {
                guard.finish();
                return SnowflakeOutcome::err(SnowflakeError::new(
                    SnowflakeErrorCode::Internal,
                    "accepted completed submission has no result metadata",
                ));
            }
        },
        Progress::TimedOut(failure) => {
            return SnowflakeOutcome::err(terminal_failure_error(
                SnowflakeErrorCode::StatementTimeout,
                failure,
                machine.expected_handle(),
            ));
        }
        Progress::Failed(failure) => {
            return SnowflakeOutcome::err(terminal_failure_error(
                SnowflakeErrorCode::StatementFailed,
                failure,
                machine.expected_handle(),
            ));
        }
    };
    if let StatementSubmission::Completed(result) = &mut result {
        if let Err(error) = ResultShape::counted(count).validate(result) {
            guard.finish();
            return SnowflakeOutcome::err(error);
        }
        result.data.clear();
    }
    // Materialize ambient deadline/poll/cost exhaustion too: a transport can
    // answer on the first wake after its parent's budget expired, before any
    // other runtime checkpoint has marked that context cancelled.
    let interruption = if cx.checkpoint().is_err() {
        Some(local_cancel_reason(cx))
    } else {
        bounds.interruption(cx)
    };
    if let Some(reason) = interruption {
        if result.is_running() {
            guard
                .cleanup(
                    cx,
                    provider,
                    &auth,
                    result.statement_handle(),
                    Some(&reason),
                )
                .await;
        } else {
            guard.finish();
        }
        return SnowflakeOutcome::cancelled(reason);
    }
    // This is the ownership transfer. There are no awaits or user callbacks
    // after it, and neither the remote execution nor its future observation
    // belongs to this driver after success.
    guard.finish();
    SnowflakeOutcome::ok(result)
}

/// Execute a mutating statement under a narrowed [`franken_snowflake_core::capabilities::WriteCx`]
/// and an unforgeable [`franken_snowflake_core::write_intent::WriteAuthorization`] grant.
///
/// Refuses the statement before authentication or transport unless the grant
/// covers the exact SQL, every positional binding's type and value, and the
/// nonempty SQL API `requestId`. A new ID requires a new write authorization;
/// retries keep the approved ID and use the ordinary `retry=true` contract.
#[allow(clippy::too_many_arguments)]
pub async fn run_write_statement_with_write_cx<T: StatementTransport, A: AuthProvider>(
    cx: &franken_snowflake_core::capabilities::WriteCx,
    grant: &franken_snowflake_core::write_intent::WriteAuthorization,
    client: &T,
    auth: &mut A,
    request: SubmitStatementRequest,
    params: SubmitQueryParams,
    poll_plan: PollPlan,
    hooks: StatementHooks<'_>,
) -> (StatementOutcome, DriverStats) {
    let bindings = request.bindings.iter().flat_map(|bindings| {
        bindings.iter().map(|(position, binding)| {
            (
                position.as_str(),
                binding.value_type.as_str(),
                binding.value.as_str(),
            )
        })
    });
    if !grant.covers_bindings(&request.statement, bindings) {
        return (
            SnowflakeOutcome::err(SnowflakeError::new(
                SnowflakeErrorCode::MutationRefused,
                "write authorization grant does not cover the submitted SQL and typed bindings",
            )),
            DriverStats::default(),
        );
    }
    let approved_request_id = grant.plan().receipt.request_id.as_str();
    if approved_request_id.trim().is_empty()
        || params.request_id.as_deref() != Some(approved_request_id)
    {
        return (
            SnowflakeOutcome::err(SnowflakeError::new(
                SnowflakeErrorCode::MutationRefused,
                "write submission requires the nonempty requestId from its authorization receipt; reuse that ID or authorize a new write",
            )),
            DriverStats::default(),
        );
    }
    let Some(masked) = runtime_masked_cx(cx) else {
        return (
            SnowflakeOutcome::cancelled(CancelReason::shutdown()),
            DriverStats::default(),
        );
    };
    run_statement_hooked(&masked, client, auth, request, params, poll_plan, hooks).await
}

/// The results of a multi-statement request (reality-check bead L1).
#[derive(Clone, Debug, PartialEq)]
pub struct MultiStatementResult {
    /// The parent statement. For a batch its row is Snowflake's status message;
    /// for a fetched single statement this is the actual result.
    pub parent: CompletedStatement,
    /// Each batch child's result, in statement order. Empty for a fetched
    /// single statement.
    pub statements: Vec<CompletedStatement>,
}

/// Run a request whose `MULTI_STATEMENT_COUNT` is above one (reality-check
/// bead L1): the parent statement, then each statement fetched by the handle
/// the parent lists (`GET /api/v2/statements/{handle}`), in statement order.
/// Each statement assembles like a single one (polls, partitions, the plan's
/// row cap), sharing poll and result-byte quotas across the parent and every
/// child, including authentication retries. A failing statement fails the request
/// with `422` before any result is fetched. The observer sees every step.
pub async fn run_multi_statement_hooked<T: StatementTransport, A: AuthProvider>(
    cx: &Cx,
    client: &T,
    auth: &mut A,
    request: SubmitStatementRequest,
    params: SubmitQueryParams,
    poll_plan: PollPlan,
    observer: Option<&mut dyn DriverObserver>,
) -> (SnowflakeOutcome<MultiStatementResult>, DriverStats) {
    let mut stats = stats_for_plan(poll_plan);
    let outcome = run_statement_results(
        cx,
        client,
        auth,
        Start::Submit {
            request,
            params,
            require_batch: true,
        },
        poll_plan,
        &mut stats,
        observer,
    )
    .await;
    (outcome, stats)
}

/// Passively fetch a single statement or a whole SQL API batch by its existing
/// parent handle. A single statement is returned as `parent` with no children;
/// a batch's validated child inventory is fetched in its listed order. Parent
/// and children share poll/byte quotas and one whole-observation deadline,
/// including all partition downloads. No SQL or cancellation POST is sent,
/// including on an error, cancellation, or dropped future.
pub async fn fetch_statement_results_hooked<T: StatementTransport, A: AuthProvider>(
    cx: &Cx,
    client: &T,
    auth: &mut A,
    statement_handle: StatementHandle,
    poll_plan: PollPlan,
    observer: Option<&mut dyn DriverObserver>,
) -> (SnowflakeOutcome<MultiStatementResult>, DriverStats) {
    let poll_plan = observation_plan(poll_plan);
    let mut stats = stats_for_plan(poll_plan);
    if let Err(error) = validate_existing_handle(&statement_handle) {
        return (SnowflakeOutcome::err(error), stats);
    }
    let started = asupersync::time::wall_now();
    let outcome = observe_operation(
        cx,
        poll_plan,
        started,
        run_statement_results(
            cx,
            client,
            auth,
            Start::Observe {
                page: None,
                handle: statement_handle,
                started,
            },
            poll_plan,
            &mut stats,
            observer,
        ),
    )
    .await;
    stats.execution = Some(elapsed_since(started));
    (outcome, stats)
}

async fn run_statement_results<T: StatementTransport, A: AuthProvider>(
    cx: &Cx,
    client: &T,
    auth: &mut A,
    start: Start,
    poll_plan: PollPlan,
    stats: &mut DriverStats,
    mut observer: Option<&mut dyn DriverObserver>,
) -> SnowflakeOutcome<MultiStatementResult> {
    let owns_statement = start.owns_statement();
    let observation_started = start.observation_started();
    let parent = match drive(
        cx,
        client,
        auth,
        start,
        poll_plan,
        stats,
        StatementHooks {
            sink: None,
            observer: observer
                .as_mut()
                .map(|observer| &mut **observer as &mut dyn DriverObserver),
        },
    )
    .await
    {
        SnowflakeOutcome::Ok(parent) => parent,
        SnowflakeOutcome::Err(error) => return SnowflakeOutcome::err(error),
        SnowflakeOutcome::Cancelled(reason) => return SnowflakeOutcome::cancelled(reason),
        SnowflakeOutcome::Panicked(payload) => return SnowflakeOutcome::panicked(payload),
    };
    // The driver checks the full inventory before it reports inline progress.
    let handles = parent
        .result_set
        .statement_handles
        .as_deref()
        .unwrap_or_default();
    // Snowflake completes the parent after executing the entire SQL batch.
    // Child GETs read its results. Include their poll and partition counts in
    // diagnostics, but keep the parent's execution time for the cost receipt.
    let batch_execution = stats.execution;
    let mut statements = Vec::with_capacity(handles.len());
    for handle in handles {
        let outcome = drive(
            cx,
            client,
            auth,
            Start::CompletedChild {
                handle: handle.clone(),
                owns_statement,
                observation_started,
            },
            poll_plan,
            stats,
            StatementHooks {
                sink: None,
                observer: observer
                    .as_mut()
                    .map(|observer| &mut **observer as &mut dyn DriverObserver),
            },
        )
        .await;
        stats.execution = batch_execution;
        match outcome {
            SnowflakeOutcome::Ok(done) => statements.push(done),
            SnowflakeOutcome::Err(error) => return SnowflakeOutcome::err(error),
            SnowflakeOutcome::Cancelled(reason) => {
                return SnowflakeOutcome::cancelled(reason);
            }
            SnowflakeOutcome::Panicked(payload) => {
                return SnowflakeOutcome::panicked(payload);
            }
        }
    }
    SnowflakeOutcome::ok(MultiStatementResult { parent, statements })
}

fn configured_statement_counts(request: &SubmitStatementRequest) -> impl Iterator<Item = &str> {
    request
        .parameters
        .iter()
        .flat_map(|parameters| parameters.iter())
        .filter(|(key, _)| key.eq_ignore_ascii_case("MULTI_STATEMENT_COUNT"))
        .map(|(_, value)| value.as_str())
}

/// A batch parent carries a status row instead of query data. The lifecycle
/// permits different metadata for that row, so only accept it where a parent
/// is legal. Children are always individual results.
#[derive(Clone, Copy)]
enum ResultShape {
    Single,
    Batch(Option<usize>),
    Either,
    Page,
}

impl ResultShape {
    fn counted(count: usize) -> Self {
        match count {
            0 => Self::Either,
            1 => Self::Single,
            n => Self::Batch(Some(n)),
        }
    }

    fn for_start(start: &Start) -> Result<Self, SnowflakeError> {
        match start {
            Start::CompletedChild { .. } => Ok(Self::Single),
            Start::Observe { page: Some(_), .. } => Ok(Self::Page),
            Start::Observe { page: None, .. } => Ok(Self::Either),
            Start::Submit {
                request,
                require_batch,
                ..
            } => {
                // MULTI_STATEMENT_COUNT defaults to 1. A zero allows a variable
                // count. The aggregate API always needs a parent with children.
                let mut counts = configured_statement_counts(request);
                let count = counts.next().map(str::parse::<usize>).transpose();
                match (count, counts.next()) {
                    (Ok(None | Some(0)), None) if *require_batch => Ok(Self::Batch(None)),
                    (Ok(Some(1)), None) if *require_batch => Err(SnowflakeError::new(
                        SnowflakeErrorCode::UsageError,
                        "multi-statement execution cannot request a single result",
                    )),
                    (Ok(count), None) => Ok(Self::counted(count.unwrap_or(1))),
                    _ => Err(SnowflakeError::new(
                        SnowflakeErrorCode::UsageError,
                        "expected one nonnegative MULTI_STATEMENT_COUNT",
                    )),
                }
            }
        }
    }

    fn validate(self, result_set: &ResultSet) -> Result<(), SnowflakeError> {
        let handles = result_set.statement_handles.as_deref().unwrap_or_default();
        let invalid = match self {
            Self::Single if !handles.is_empty() => {
                Some("the SQL API returned a batch for a single statement")
            }
            Self::Batch(_) if handles.is_empty() => {
                Some("the SQL API answered a multi-statement request without statementHandles")
            }
            Self::Batch(Some(count)) if count != handles.len() => {
                Some("the number of child statement handles does not match MULTI_STATEMENT_COUNT")
            }
            _ if handles.is_empty() => return Ok(()),
            _ => {
                let mut seen = std::collections::HashSet::with_capacity(handles.len());
                handles
                    .iter()
                    .any(|handle| {
                        !valid_statement_handle(handle)
                            || handle == &result_set.statement_handle
                            || !seen.insert(handle)
                    })
                    .then_some("invalid or repeated child identity in the multi-statement response")
            }
        };
        if let Some(message) = invalid {
            return Err(SnowflakeError::new(
                SnowflakeErrorCode::UpstreamError,
                message,
            ));
        }
        if matches!(self, Self::Page) {
            return Err(SnowflakeError::new(
                SnowflakeErrorCode::UsageError,
                "a row offset addresses one result; use query status to list the batch's child handles and fetch a child",
            ));
        }
        Ok(())
    }
}

/// Where a driven statement starts.
enum Start {
    /// `POST` a new statement.
    Submit {
        request: SubmitStatementRequest,
        params: SubmitQueryParams,
        require_batch: bool,
    },
    /// Observe an existing handle, which may still be running. This does not
    /// grant authority to submit SQL or cancel the remote statement.
    Observe {
        page: Option<crate::lifecycle::RowPage>,
        handle: StatementHandle,
        started: asupersync::Time,
    },
    /// Fetch a child of a completed batch. Downloads do not restart its
    /// execution timer; passive batch observation stays passive for children.
    CompletedChild {
        handle: StatementHandle,
        owns_statement: bool,
        observation_started: Option<asupersync::Time>,
    },
}

impl Start {
    const fn can_submit(&self) -> bool {
        matches!(self, Self::Submit { .. })
    }

    const fn owns_statement(&self) -> bool {
        match self {
            Self::Submit { .. } => true,
            Self::Observe { .. } => false,
            Self::CompletedChild { owns_statement, .. } => *owns_statement,
        }
    }

    const fn observation_started(&self) -> Option<asupersync::Time> {
        match self {
            Self::Submit { .. } => None,
            Self::Observe { started, .. } => Some(*started),
            Self::CompletedChild {
                observation_started,
                ..
            } => *observation_started,
        }
    }
}

fn notify(observer: &mut Option<&mut dyn DriverObserver>, event: DriverEvent) {
    if let Some(observer) = observer.as_mut() {
        observer.event(event);
    }
}

/// Check the inventory on the first terminal response, before reporting any
/// result progress, calling a sink, or scheduling a partition or child GET.
/// The server's total row count is not a received-row count for a partial result.
fn accept_inline_partition(
    observer: &mut Option<&mut dyn DriverObserver>,
    progress: &Progress,
    machine: &StatementMachine,
    body_bytes: usize,
    shape: ResultShape,
) -> Result<(), SnowflakeError> {
    let result_set = match progress {
        Progress::Complete(done) => Some(&done.result_set),
        Progress::FetchPartition { .. } => machine.result_set(),
        Progress::PollAgain(_) | Progress::TimedOut(_) | Progress::Failed(_) => None,
    };
    if let Some(result_set) = result_set {
        shape.validate(result_set)?;
        notify(
            observer,
            DriverEvent::PartitionFetched {
                index: 0,
                rows: u64::try_from(machine.buffered_row_count()).unwrap_or(u64::MAX),
                bytes: u64::try_from(body_bytes).unwrap_or(u64::MAX),
            },
        );
    }
    Ok(())
}

fn progress_handle(progress: &Progress) -> Option<String> {
    progress_statement_handle(progress).map(|handle| handle.as_str().to_owned())
}

fn progress_statement_handle(progress: &Progress) -> Option<&StatementHandle> {
    match progress {
        Progress::PollAgain(handle) | Progress::FetchPartition { handle, .. } => Some(handle),
        Progress::Complete(done) => Some(&done.statement_handle),
        Progress::TimedOut(_) | Progress::Failed(_) => None,
    }
}

/// Build the typed error for a `401` the driver could not recover from.
fn unauthorized_error(step: &str, detail: &str) -> SnowflakeError {
    SnowflakeError::new(
        SnowflakeErrorCode::CredentialExpired,
        format!("SQL API returned 401 Unauthorized on {step}: {detail}"),
    )
}

/// After a `401`: spend the one retry allowed for this step by asking the
/// provider to refresh. Returns the new descriptor to retry with, or the typed
/// error to surface.
fn refresh_after_unauthorized<A: AuthProvider>(
    provider: &mut A,
    reauth_left: &mut u8,
    step: &str,
) -> Result<AuthorizationDescriptor, SnowflakeError> {
    if *reauth_left == 0 {
        return Err(unauthorized_error(
            step,
            "the re-signed credential was rejected again; not retrying further",
        ));
    }
    *reauth_left = reauth_left.saturating_sub(1);
    match provider.on_unauthorized()? {
        true => provider.descriptor(),
        false => Err(unauthorized_error(
            step,
            "this credential lane cannot re-sign mid-flight; issue a fresh token and retry",
        )),
    }
}

/// Wraps the transport to record the result of every remote cancel the
/// driver fires; the cancel paths are best-effort and otherwise discard it.
struct CancelRecorder<'t, T> {
    inner: &'t T,
    cancels: Mutex<Vec<DriverEvent>>,
    can_submit: bool,
    owns_statement: bool,
}

/// A shared cleanup deadline may drop an unanswered exchange before its
/// transport returns a timeout outcome. Retain truthful attempted-but-not-
/// acknowledged evidence instead of losing that cancel from the receipt.
struct PendingCancelEvidence<'a> {
    events: &'a Mutex<Vec<DriverEvent>>,
    handle: &'a StatementHandle,
    finished: bool,
}

impl Drop for PendingCancelEvidence<'_> {
    fn drop(&mut self) {
        if !self.finished {
            self.events
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(DriverEvent::RemoteCancel {
                    statement_handle: self.handle.as_str().to_owned(),
                    acknowledged: false,
                    detail: "the cancel request ended before acknowledgement".to_owned(),
                });
        }
    }
}

impl<'t, T> CancelRecorder<'t, T> {
    fn passive(inner: &'t T) -> Self {
        Self {
            inner,
            cancels: Mutex::new(Vec::new()),
            can_submit: false,
            owns_statement: false,
        }
    }

    fn record(&self, handle: &StatementHandle, outcome: &TransportOutcome<CancelHttpResponse>) {
        let (acknowledged, detail) = match outcome {
            SnowflakeOutcome::Ok(response) if response.status == StatusClass::Completed => {
                match StatementCancelResponse::parse_acknowledgement(&response.body, handle) {
                    Ok(_) => (true, status_class_label(response.status).to_owned()),
                    Err(error) => (false, redact(&error.message).into_owned()),
                }
            }
            SnowflakeOutcome::Ok(response) => {
                (false, status_class_label(response.status).to_owned())
            }
            SnowflakeOutcome::Err(error) => (false, redact(&error.message).into_owned()),
            SnowflakeOutcome::Cancelled(reason) => (
                false,
                format!(
                    "the cancel request was itself cancelled ({:?})",
                    reason.kind
                ),
            ),
            SnowflakeOutcome::Panicked(_) => (false, "the cancel request panicked".to_owned()),
        };
        let mut cancels = self.cancels.lock().unwrap_or_else(PoisonError::into_inner);
        cancels.push(DriverEvent::RemoteCancel {
            statement_handle: handle.as_str().to_owned(),
            acknowledged,
            detail,
        });
    }
}

const fn status_class_label(status: StatusClass) -> &'static str {
    match status {
        StatusClass::Completed => "completed",
        StatusClass::Running => "running",
        StatusClass::StatementTimeout => "statement_timeout",
        StatusClass::QueryFailure => "query_failure",
        StatusClass::RateLimited => "rate_limited",
        StatusClass::ServerErrorRetryable => "server_error",
        StatusClass::Unauthorized => "unauthorized",
        StatusClass::Unexpected => "unexpected",
    }
}

impl<T: StatementTransport> StatementTransport for CancelRecorder<'_, T> {
    fn cleanup_timeout(&self) -> Duration {
        self.inner.cleanup_timeout()
    }

    async fn submit_statement(
        &self,
        cx: &Cx,
        request: SubmitHttpRequest,
    ) -> TransportOutcome<SubmitHttpResponse> {
        if !self.can_submit {
            return TransportOutcome::err(SnowflakeError::new(
                SnowflakeErrorCode::MutationRefused,
                "existing-handle observation cannot submit or rerun SQL",
            ));
        }
        self.inner.submit_statement(cx, request).await
    }

    async fn recover_read_submission(
        &self,
        cx: &Cx,
        request: SubmitHttpRequest,
    ) -> TransportOutcome<SubmitHttpResponse> {
        if !self.can_submit || !self.owns_statement {
            return TransportOutcome::err(SnowflakeError::new(
                SnowflakeErrorCode::MutationRefused,
                "existing-handle observation cannot recover or rerun SQL",
            ));
        }
        self.inner.recover_read_submission(cx, request).await
    }

    async fn poll_statement(
        &self,
        cx: &Cx,
        request: PollHttpRequest,
    ) -> TransportOutcome<PollHttpResponse> {
        if self.owns_statement {
            self.inner.poll_statement(cx, request).await
        } else {
            match answered_before_cancel(cx, self.inner.poll_statement(cx, request)).await {
                Some(outcome) => outcome,
                None => TransportOutcome::cancelled(local_cancel_reason(cx)),
            }
        }
    }

    async fn poll_statement_with_quota(
        &self,
        cx: &Cx,
        request: PollHttpRequest,
        quota: PollRequestQuota<'_>,
    ) -> TransportOutcome<PollHttpResponse> {
        let poll = self.inner.poll_statement_with_quota(cx, request, quota);
        if self.owns_statement {
            poll.await
        } else {
            match answered_before_cancel(cx, poll).await {
                Some(outcome) => outcome,
                None => TransportOutcome::cancelled(local_cancel_reason(cx)),
            }
        }
    }

    async fn fetch_partition(
        &self,
        cx: &Cx,
        request: PartitionHttpRequest,
    ) -> TransportOutcome<PartitionBody> {
        // Result GETs cannot create a statement. An owned download must also
        // stop waiting for an unanswered GET when its caller cancels, so the
        // driver can reach the separately bounded remote cleanup promptly.
        match answered_before_cancel(cx, self.inner.fetch_partition(cx, request)).await {
            Some(outcome) => outcome,
            None => TransportOutcome::cancelled(local_cancel_reason(cx)),
        }
    }

    async fn cancel_after_local_cancel(
        &self,
        cx: &Cx,
        auth: AuthorizationDescriptor,
        statement_handle: StatementHandle,
        reason: CancelReason,
    ) -> TransportOutcome<CancelHttpResponse> {
        if !self.owns_statement {
            return TransportOutcome::cancelled(reason);
        }
        let mut pending = PendingCancelEvidence {
            events: &self.cancels,
            handle: &statement_handle,
            finished: false,
        };
        let outcome = self
            .inner
            .cancel_after_local_cancel(cx, auth, statement_handle.clone(), reason)
            .await;
        self.record(&statement_handle, &outcome);
        pending.finished = true;
        outcome
    }

    async fn cancel_orphaned_statement(
        &self,
        cx: &Cx,
        auth: AuthorizationDescriptor,
        statement_handle: StatementHandle,
    ) -> TransportOutcome<CancelHttpResponse> {
        if !self.owns_statement {
            // The abandonment helpers preserve their original outcome. This
            // refusal is internal, records no remote event, and sends nothing.
            return TransportOutcome::err(SnowflakeError::new(
                SnowflakeErrorCode::MutationRefused,
                "passive observation cannot cancel an existing statement",
            ));
        }
        let mut pending = PendingCancelEvidence {
            events: &self.cancels,
            handle: &statement_handle,
            finished: false,
        };
        let outcome = self
            .inner
            .cancel_orphaned_statement(cx, auth, statement_handle.clone())
            .await;
        self.record(&statement_handle, &outcome);
        pending.finished = true;
        outcome
    }

    fn cancel_on_drop(&self, auth: AuthorizationDescriptor, statement_handle: StatementHandle) {
        if self.owns_statement {
            self.inner.cancel_on_drop(auth, statement_handle);
        }
    }

    fn cancel_pending_submit_on_drop(&self, request: SubmitHttpRequest) {
        if self.can_submit && self.owns_statement {
            self.inner.cancel_pending_submit_on_drop(request);
        }
    }
}

/// Run the statement, then report each remote cancel it fired to the
/// observer as [`DriverEvent::RemoteCancel`] (reality-check bead E1: the
/// receipt of a cancelled statement says whether the cancel reached Snowflake).
#[allow(clippy::too_many_arguments)]
async fn drive<T: StatementTransport, A: AuthProvider>(
    cx: &Cx,
    client: &T,
    provider: &mut A,
    start: Start,
    poll_plan: PollPlan,
    stats: &mut DriverStats,
    hooks: StatementHooks<'_>,
) -> StatementOutcome {
    let recorder = CancelRecorder {
        inner: client,
        cancels: Mutex::new(Vec::new()),
        can_submit: start.can_submit(),
        owns_statement: start.owns_statement(),
    };
    let StatementHooks { sink, mut observer } = hooks;
    let outcome = Box::pin(drive_statement(
        cx,
        &recorder,
        provider,
        start,
        poll_plan,
        stats,
        // Both hooks are reborrowed for the inner run: `StatementHooks` is
        // invariant in its lifetime, and the observer is needed again after.
        StatementHooks {
            sink: sink.map(|sink| sink as &mut dyn RowSink),
            observer: observer
                .as_mut()
                .map(|observer| &mut **observer as &mut dyn DriverObserver),
        },
    ))
    .await;
    let cancels = recorder
        .cancels
        .into_inner()
        .unwrap_or_else(PoisonError::into_inner);
    for event in cancels {
        notify(&mut observer, event);
    }
    outcome
}

/// Submit `request` and feed Snowflake's answer to `machine`: the first
/// [`Progress`], decoded response length, and any cancellation that interrupted
/// submission, or how the statement ended before it had a handle. The length
/// supplies inline-partition progress telemetry. An interrupted read may recover
/// a terminal result; its rows must not escape after its execution budget ended.
#[allow(clippy::too_many_arguments)]
async fn submit<T: StatementTransport, A: AuthProvider>(
    cx: &Cx,
    client: &T,
    provider: &mut A,
    auth: &mut AuthorizationDescriptor,
    reauth_left: &mut u8,
    request: &SubmitStatementRequest,
    params: &SubmitQueryParams,
    machine: &mut StatementMachine,
    bounds: &mut ExecutionBounds,
) -> SnowflakeOutcome<(Progress, usize, Option<CancelReason>)> {
    let body = match serde_json::to_vec(request) {
        Ok(body) => body,
        Err(error) => {
            return SnowflakeOutcome::err(SnowflakeError::new(
                SnowflakeErrorCode::UsageError,
                format!("failed to serialize submit body: {error}"),
            ));
        }
    };
    // A read that carries the idempotency contract need not wait for its
    // synchronous answer to learn what to cancel (bead bsrp): resubmitted with
    // the same requestId, `retry=true` and `async=true`, Snowflake runs nothing
    // again and answers at once with the running statement's handle (observed
    // live 2026-09-29: 0.3 s, the original's handle, 4 s into a 25 s statement;
    // https://docs.snowflake.com/en/developer-guide/sql-api/submitting-requests,
    // consulted the same day). A write keeps waiting: should the first POST
    // never have arrived, the resubmit would start it.
    let recoverable_read = submit_route(params).has_retry_contract()
        && sql_lexer::is_side_effect_free_read(&request.statement);
    // A cancellation mask protects cooperative cancellation, not Future::drop.
    // Hold a separate cleanup obligation before waiting for the POST response:
    // a disconnect can destroy this whole future before a handle is available,
    // and a failed exchange cannot prove that Snowflake did not accept it.
    // Snowflake's resubmit contract (consulted 2026-11-29):
    // https://docs.snowflake.com/en/developer-guide/sql-api/submitting-requests#resubmitting-a-request-to-execute-sql-statements
    let mut pending = PendingSubmitGuard {
        transport: client,
        recovery: recoverable_read.then(|| SubmitHttpRequest {
            route: submit_route(&SubmitQueryParams {
                asynchronous: true,
                ..params.clone()
            }),
            auth: auth.clone(),
            body: body.clone(),
            retry_resubmit: true,
        }),
        armed: false,
    };
    let mut learn_handle = false;
    let mut interrupted = None;
    let mut recovery_deadline: Option<asupersync::Time> = None;
    let submit_response = loop {
        // A non-replayable POST must keep its first response even when a
        // local bound expires. Ask for its handle up front so a long-running
        // statement normally spends its execution time in interruptible GETs.
        let prefer_handle = !recoverable_read && bounds.first_deadline().is_some();
        let route = if learn_handle || prefer_handle {
            submit_route(&SubmitQueryParams {
                asynchronous: true,
                ..params.clone()
            })
        } else {
            submit_route(params)
        };
        let submit = SubmitHttpRequest {
            route,
            auth: auth.clone(),
            body: body.clone(),
            retry_resubmit: params.retry,
        };
        // Nothing is sent once the caller has given up, except the resubmit
        // that asks which statement an abandoned POST started.
        if !learn_handle && cx.checkpoint().is_err() {
            return SnowflakeOutcome::cancelled(local_cancel_reason(cx));
        }
        if !learn_handle && let Some(reason) = bounds.passed() {
            return SnowflakeOutcome::cancelled(reason);
        }
        pending.arm(auth);
        // One deadline covers the whole handle lookup, including transport
        // retries/backoff and credential refresh. Re-arming first preserves
        // the freshest credential for the pending-submit cleanup obligation.
        let recovery_now = cx.now_for_observability();
        let recovery_remaining = recovery_deadline
            .map(|deadline| Duration::from_nanos(deadline.duration_since(recovery_now)));
        if recovery_remaining.is_some_and(|remaining| remaining.is_zero()) {
            return SnowflakeOutcome::cancelled(
                interrupted
                    .clone()
                    .unwrap_or_else(|| local_cancel_reason(cx)),
            );
        }
        // Once the POST is on the wire Snowflake may accept the statement, and
        // only its answer names the handle to cancel (a synchronous submit is
        // answered within 45 s). So a cancel that arrives meanwhile waits for
        // that answer, bounded by the transport's deadline and attempt timeout,
        // and the poll loop's first checkpoint then cancels the statement.
        // Unmasked, the cancel would abandon the answer and orphan the
        // statement until its server-side timeout. A read abandons it instead
        // and asks for the handle with the async resubmit.
        let exchange = run_with_cancellation_mask(cx, async {
            if learn_handle {
                client.recover_read_submission(cx, submit).await
            } else {
                client.submit_statement(cx, submit).await
            }
        });
        let answer = if recoverable_read && !learn_handle {
            match within_execution_bounds(cx, bounds, answered_before_cancel(cx, exchange))
                .await
                .and_then(|answer| answer.ok_or_else(|| local_cancel_reason(cx)))
            {
                Ok(answer) => answer,
                Err(reason) => {
                    interrupted = Some(reason);
                    learn_handle = true;
                    recovery_deadline =
                        Some(cx.now_for_observability() + SUBMIT_HANDLE_RECOVERY_TIMEOUT);
                    continue;
                }
            }
        } else if let Some(deadline) = recovery_deadline {
            // Poll the cleanup deadline timer on an unexhausted runtime timer
            // context when available so an already-exhausted query Cx (e.g.
            // poll_quota == 0) cannot mutate its original CancelReason or end
            // recovery early.
            match timeout_cleanup_at(cx, deadline, exchange).await {
                Some(answer) => answer,
                None => {
                    // Acceptance is still unresolved. Keep the pending guard
                    // armed so its bounded detached recovery owns the query.
                    return SnowflakeOutcome::cancelled(
                        interrupted
                            .clone()
                            .unwrap_or_else(|| local_cancel_reason(cx)),
                    );
                }
            }
        } else {
            exchange.await
        };
        match answer {
            SnowflakeOutcome::Ok(response) if response.status == StatusClass::Unauthorized => {
                // This response did not issue a handle. Retrying with the same
                // requestId is safe, but a failed recovery does not establish
                // whether the original submission was accepted.
                match refresh_after_unauthorized(provider, reauth_left, "submit") {
                    Ok(fresh) => *auth = fresh,
                    Err(error) => {
                        return failed_submit_outcome(
                            interrupted.as_ref(),
                            SnowflakeOutcome::err(error),
                        );
                    }
                }
            }
            SnowflakeOutcome::Ok(response) => {
                // These statuses establish that execution ended even if the
                // result/failure body cannot be decoded. All other outcomes
                // leave acceptance unresolved until a running handle is parsed.
                // In particular, a timeout or connection reset after sending
                // the POST must not discard the pending cleanup obligation.
                if matches!(
                    response.status,
                    StatusClass::Completed
                        | StatusClass::StatementTimeout
                        | StatusClass::QueryFailure
                ) {
                    pending.armed = false;
                }
                break response;
            }
            SnowflakeOutcome::Err(error) => {
                return failed_submit_outcome(interrupted.as_ref(), SnowflakeOutcome::err(error));
            }
            SnowflakeOutcome::Cancelled(reason) if recoverable_read && !learn_handle => {
                // An HTTP deadline can return Cancelled before the outer
                // cancellation watcher observes a pending future. Acceptance is
                // just as uncertain: await the same bounded handle recovery,
                // rather than losing its acknowledgement to detached cleanup.
                interrupted = Some(if cx.is_cancel_requested() {
                    local_cancel_reason(cx)
                } else {
                    reason
                });
                learn_handle = true;
                recovery_deadline =
                    Some(cx.now_for_observability() + SUBMIT_HANDLE_RECOVERY_TIMEOUT);
            }
            SnowflakeOutcome::Cancelled(reason) => {
                return failed_submit_outcome(
                    interrupted.as_ref(),
                    SnowflakeOutcome::cancelled(reason),
                );
            }
            SnowflakeOutcome::Panicked(payload) => {
                return failed_submit_outcome(
                    interrupted.as_ref(),
                    SnowflakeOutcome::panicked(payload),
                );
            }
        }
    };
    // A terminal answer can be ready on the same wake as the user's cancel.
    // Inspect the accepted handle/status for cleanup and receipts, but never
    // publish rows after cancellation (including a masked write submission).
    let interrupted = interrupted.or_else(|| bounds.interruption(cx));
    *reauth_left = 1;
    match machine.on_submit(
        response_class(submit_response.status),
        &submit_response.body,
    ) {
        Ok(progress) => {
            // A nonempty but malformed handle is not a usable handoff or
            // cleanup target. Retain the pending read's idempotent recovery
            // obligation until Snowflake supplies a valid running identity.
            if progress_statement_handle(&progress)
                .is_some_and(|handle| !valid_statement_handle(handle))
            {
                return failed_submit_outcome(
                    interrupted.as_ref(),
                    SnowflakeOutcome::err(SnowflakeError::new(
                        SnowflakeErrorCode::UpstreamError,
                        "SQL API submission returned an invalid statementHandle",
                    )),
                );
            }
            // The lifecycle now knows the handle (or a terminal outcome), so
            // its normal guard takes over without a duplicate recovery submit.
            pending.armed = false;
            SnowflakeOutcome::ok((
                progress,
                submit_response.body.len(),
                interrupted.or_else(|| bounds.passed()),
            ))
        }
        Err(error) => failed_submit_outcome(
            interrupted.as_ref(),
            SnowflakeOutcome::err(error.into_snowflake_error()),
        ),
    }
}

/// Cleanup until a submitted read has a known handle or terminal server status.
/// Transport errors, deadlines and malformed running answers leave the
/// obligation armed: none establishes that the statement stopped running.
/// Arming occurs only after the pre-submit checkpoint; dropping an unpolled or
/// already-cancelled driver must not start a new statement.
struct PendingSubmitGuard<'t, T: StatementTransport> {
    transport: &'t T,
    recovery: Option<SubmitHttpRequest>,
    armed: bool,
}

impl<T: StatementTransport> PendingSubmitGuard<'_, T> {
    fn arm(&mut self, auth: &AuthorizationDescriptor) {
        if let Some(request) = self.recovery.as_mut() {
            request.auth.clone_from(auth);
            self.armed = true;
        }
    }
}

impl<T: StatementTransport> Drop for PendingSubmitGuard<'_, T> {
    fn drop(&mut self) {
        if self.armed
            && let Some(request) = self.recovery.take()
        {
            self.transport.cancel_pending_submit_on_drop(request);
        }
    }
}

async fn drive_statement<T: StatementTransport, A: AuthProvider>(
    cx: &Cx,
    client: &T,
    provider: &mut A,
    start: Start,
    poll_plan: PollPlan,
    stats: &mut DriverStats,
    hooks: StatementHooks<'_>,
) -> StatementOutcome {
    // A dropped driver future must not orphan an accepted statement: the guard,
    // armed once the statement runs, cancels it unless the drive ends first.
    let mut guard = DropGuard::new(client, start.owns_statement());
    let outcome = Box::pin(drive_guarded(
        cx, client, provider, start, poll_plan, stats, hooks, &mut guard,
    ))
    .await;
    guard.settle(&outcome);
    outcome
}

#[allow(clippy::too_many_arguments)]
async fn drive_guarded<T: StatementTransport, A: AuthProvider>(
    cx: &Cx,
    client: &T,
    provider: &mut A,
    start: Start,
    poll_plan: PollPlan,
    stats: &mut DriverStats,
    hooks: StatementHooks<'_>,
    guard: &mut DropGuard<'_, T>,
) -> StatementOutcome {
    let StatementHooks {
        mut sink,
        mut observer,
    } = hooks;
    let shape = match ResultShape::for_start(&start) {
        Ok(shape) => shape,
        Err(error) => return SnowflakeOutcome::err(error),
    };
    if let Start::Observe { handle, .. } = &start {
        notify(
            &mut observer,
            DriverEvent::Attached {
                statement_handle: handle.as_str().to_owned(),
            },
        );
    }
    let mut observation_bounds = start
        .observation_started()
        .map(|started| ExecutionBounds::new(started, &poll_plan));
    let mut auth = match provider.descriptor() {
        Ok(auth) => auth,
        Err(error) => return SnowflakeOutcome::err(error),
    };
    // One 401 retry per step; reset after any accepted response.
    let mut reauth_left: u8 = 1;
    // Captured before the machine takes ownership; `PollPlan` is `Copy`. The 202
    // poll loop waits this long between GETs (see `wait_poll_interval`).
    let poll_interval = poll_plan.effective_poll_interval();
    stats.poll_quota = poll_plan.max_polls;
    stats.execution_timeout = poll_plan.execution_timeout;
    stats.cost_quota = poll_plan.cost_quota;
    stats.result_byte_cap = poll_plan.result_byte_cap;
    let prior_result_bytes = stats.result_bytes;
    let started = asupersync::time::wall_now();
    // Child handles belong to a successfully completed SQL batch. Fetching
    // their existing results is transfer time, like later partition GETs, not
    // a new warehouse execution. Keep the caller's context/HTTP bounds and
    // shared poll quota, but do not restart execution or credit timers.
    // https://docs.snowflake.com/en/developer-guide/sql-api/handling-responses
    // (consulted 2026-12-01).
    let execution_plan = match &start {
        Start::Submit { .. } | Start::Observe { .. } => poll_plan,
        Start::CompletedChild { .. } => PollPlan {
            execution_timeout: None,
            cost_quota: None,
            ..poll_plan
        },
    };
    let mut bounds = ExecutionBounds::new(started, &execution_plan);
    let cost_quota = poll_plan.cost_quota;
    let raw_row_buffers = sink
        .as_ref()
        .is_some_and(|sink| sink.prefers_raw_partitions());
    let mut machine = StatementMachine::new(poll_plan)
        .with_raw_row_buffers(raw_row_buffers)
        .with_prior_result_bytes(prior_result_bytes);
    // Existing handles are inspected immediately; they may still be running.
    let mut poll_now = false;
    // A successful reauthentication has already derived the next poll's bearer.
    // Consume it once; later accepted-202 polls resume normal expiry refresh.
    let mut poll_auth_ready = false;
    let mut submit_interruption = None;
    let mut submit_body_bytes = None;
    let page = match &start {
        Start::Observe { page, .. } => *page,
        _ => None,
    };
    let mut progress = match start {
        Start::Observe { handle, .. } | Start::CompletedChild { handle, .. } => {
            machine = match StatementMachine::from_handle(poll_plan, handle.clone()) {
                Ok(machine) => machine
                    .with_page(page)
                    .with_raw_row_buffers(raw_row_buffers)
                    .with_prior_result_bytes(prior_result_bytes),
                Err(error) => return SnowflakeOutcome::err(error.into_snowflake_error()),
            };
            poll_now = true;
            Progress::PollAgain(handle)
        }
        Start::Submit {
            request, params, ..
        } => {
            if let Some(quota) = cost_quota.filter(CostQuota::below_resume_minimum) {
                return SnowflakeOutcome::err(SnowflakeError::new(
                    SnowflakeErrorCode::SafetyLimitExceeded,
                    format!(
                        "not submitted: resuming the suspended warehouse is billed a minute at \
                         least (~{} millionths of a credit), over the {}-millionth credit cap",
                        quota.resume_minimum_microcredits(),
                        quota.max_microcredits
                    ),
                ));
            }
            let submitted = Box::pin(submit(
                cx,
                client,
                provider,
                &mut auth,
                &mut reauth_left,
                &request,
                &params,
                &mut machine,
                &mut bounds,
            ))
            .await;
            stats.execution = Some(elapsed_since(started));
            stats.result_bytes = machine.result_bytes();
            let (progress, body_bytes, interrupted) = match submitted {
                SnowflakeOutcome::Ok(progress) => progress,
                SnowflakeOutcome::Err(error) => return SnowflakeOutcome::err(error),
                SnowflakeOutcome::Cancelled(reason) => return SnowflakeOutcome::cancelled(reason),
                SnowflakeOutcome::Panicked(payload) => return SnowflakeOutcome::panicked(payload),
            };
            submit_interruption = interrupted;
            submit_body_bytes = Some(body_bytes);
            progress
        }
    };

    // Submission recovery has handed us the accepted handle. Take ownership
    // before invoking user hooks: an unwinding observer must not leave a gap
    // between the pending-submit guard and this handle's cleanup obligation.
    guard.arm(cx, &auth, &progress);
    if let Some(body_bytes) = submit_body_bytes {
        notify(
            &mut observer,
            DriverEvent::Submitted {
                statement_handle: progress_handle(&progress),
                running: matches!(progress, Progress::PollAgain(_)),
            },
        );
        if submit_interruption.is_none()
            && let Err(error) =
                accept_inline_partition(&mut observer, &progress, &machine, body_bytes, shape)
        {
            guard.finish();
            return SnowflakeOutcome::err(error);
        }
    }

    if let Some(reason) = submit_interruption {
        if let Progress::PollAgain(handle) = &progress {
            return guard
                .cancel_locally(cx, provider, &auth, handle, reason)
                .await;
        }
        // Recovery (or a non-replayable submit) learned that execution already
        // ended. No remote cancel is needed, but rows that arrived after the
        // query's bound cannot turn its cancellation into a success.
        guard.finish();
        return SnowflakeOutcome::cancelled(reason);
    }

    // Execution lasts while the statement is being polled; it is measured up
    // to its first non-polling progress (terminal status or partitions).
    let mut executing = true;
    loop {
        // A ready response may win the same wake as the outer timeout. Check
        // the shared observation deadline before a sink or completion event
        // can publish rows, including after child and partition transfers.
        if let Some(bounds) = observation_bounds.as_mut()
            && let Some(reason) = bounds.interruption(cx)
        {
            return SnowflakeOutcome::cancelled(reason);
        }
        if executing {
            stats.execution = Some(elapsed_since(started));
            executing = matches!(progress, Progress::PollAgain(_));
        }
        match progress {
            Progress::Complete(mut completed) => {
                guard.finish();
                // A successful final partition can arrive on the same wake as
                // cancellation. Execution has ended server-side, so no remote
                // cancel is needed, but its rows must not escape as success or
                // reach a streaming sink after the caller has given up.
                if let Some(reason) = delivery_interruption(cx, &mut observation_bounds) {
                    return SnowflakeOutcome::cancelled(reason);
                }
                notify(
                    &mut observer,
                    DriverEvent::Completed {
                        rows: completed.result_set.total_rows(),
                        partitions: completed.fetched_partitions,
                    },
                );
                if let Some(reason) = delivery_interruption(cx, &mut observation_bounds) {
                    return SnowflakeOutcome::cancelled(reason);
                }
                // The statement is finished server-side: a sink error needs no
                // remote cancel.
                if let Some(sink) = sink.as_mut() {
                    let raw_partitions = std::mem::take(&mut completed.raw_partitions);
                    let rows = std::mem::take(&mut completed.rows);
                    return deliver_rows(
                        cx,
                        &mut observation_bounds,
                        &mut **sink,
                        &completed.result_set,
                        raw_partitions,
                        rows,
                        machine.buffered_row_count(),
                        raw_row_buffers,
                    )
                    .map(|()| completed);
                }
                return SnowflakeOutcome::ok(completed);
            }
            Progress::TimedOut(failure) => {
                guard.finish();
                return SnowflakeOutcome::err(terminal_failure_error(
                    SnowflakeErrorCode::StatementTimeout,
                    failure,
                    machine.expected_handle(),
                ));
            }
            Progress::Failed(failure) => {
                guard.finish();
                return SnowflakeOutcome::err(terminal_failure_error(
                    SnowflakeErrorCode::StatementFailed,
                    failure,
                    machine.expected_handle(),
                ));
            }
            Progress::PollAgain(handle) => {
                if cx.checkpoint().is_err() {
                    return guard
                        .cancel_locally(cx, provider, &auth, &handle, local_cancel_reason(cx))
                        .await;
                }
                if let Some(reason) = bounds.passed() {
                    return guard
                        .cancel_locally(cx, provider, &auth, &handle, reason)
                        .await;
                }
                if let Err(error) = machine.require_result_capacity() {
                    return guard
                        .abandon_with_error(
                            cx,
                            provider,
                            &auth,
                            &handle,
                            error.into_snowflake_error(),
                        )
                        .await;
                }
                // Skip the poll interval and credential lookup when no GET
                // remains. The transport charges the shared counter per send,
                // including retries after transient HTTP or network errors.
                if stats.polls >= poll_plan.max_polls {
                    return guard
                        .cancel_locally(cx, provider, &auth, &handle, CancelReason::poll_quota())
                        .await;
                }
                // Pace the 202 poll loop: a still-running statement returns 202
                // immediately (the transport only backs off on retryable 429/5xx),
                // so without this cancel-aware wait the loop would hammer the SQL
                // API and burn the poll quota in milliseconds. A cancellation
                // during the wait still fires the remote cancel for the live handle.
                if !std::mem::take(&mut poll_now)
                    && let Err(reason) = wait_poll_interval(cx, bounds.cap(poll_interval)).await
                {
                    return guard
                        .cancel_locally(cx, provider, &auth, &handle, reason)
                        .await;
                }
                // Still executing after the wait (a bound may end it here).
                stats.execution = Some(elapsed_since(started));
                if let Some(reason) = bounds.passed() {
                    return guard
                        .cancel_locally(cx, provider, &auth, &handle, reason)
                        .await;
                }
                // Normal polls refresh before expiry. The immediate 401 retry
                // uses the descriptor just returned by reauthentication; a
                // second derivation could read a rotating token source twice.
                if !std::mem::take(&mut poll_auth_ready) {
                    auth = match provider.descriptor() {
                        Ok(fresh) => fresh,
                        Err(error) => {
                            return guard
                                .abandon_with_error(cx, provider, &auth, &handle, error)
                                .await;
                        }
                    };
                }
                guard.track(&auth);
                let poll = within_execution_bounds(
                    cx,
                    &mut bounds,
                    client.poll_statement_with_quota(
                        cx,
                        PollHttpRequest {
                            auth: auth.clone(),
                            statement_handle: handle.clone(),
                        },
                        PollRequestQuota::new(&mut stats.polls, poll_plan.max_polls),
                    ),
                )
                .await;
                stats.execution = Some(elapsed_since(started));
                let poll = match poll {
                    Ok(poll) => poll,
                    Err(reason) => {
                        return guard
                            .cancel_locally(cx, provider, &auth, &handle, reason)
                            .await;
                    }
                };
                let response = match poll {
                    SnowflakeOutcome::Ok(response) => response,
                    SnowflakeOutcome::Err(error) => {
                        return guard
                            .abandon_with_error(cx, provider, &auth, &handle, error)
                            .await;
                    }
                    SnowflakeOutcome::Cancelled(reason) => {
                        return guard
                            .cancel_locally(cx, provider, &auth, &handle, reason)
                            .await;
                    }
                    SnowflakeOutcome::Panicked(payload) => {
                        return guard
                            .abandon_with_outcome(
                                cx,
                                provider,
                                &auth,
                                &handle,
                                SnowflakeOutcome::panicked(payload),
                            )
                            .await;
                    }
                };
                // Asupersync's timeout prefers ready work at the exact timer
                // boundary. Keep that boundary result until its identity is
                // validated below: a terminal body for another handle does not
                // prove that our original statement ended.
                let response_bound = bounds.interruption(cx);
                if response.status == StatusClass::Unauthorized {
                    if let Some(reason) = response_bound {
                        return guard
                            .cancel_locally(cx, provider, &auth, &handle, reason)
                            .await;
                    }
                    match refresh_after_unauthorized(provider, &mut reauth_left, "poll") {
                        Ok(fresh) => {
                            auth = fresh;
                            guard.track(&auth);
                            poll_auth_ready = true;
                            poll_now = true;
                            progress = Progress::PollAgain(handle);
                            continue;
                        }
                        Err(error) => {
                            return guard
                                .abandon_with_error(cx, provider, &auth, &handle, error)
                                .await;
                        }
                    }
                }
                reauth_left = 1;
                let polled = machine.on_poll(response_class(response.status), &response.body);
                stats.result_bytes = machine.result_bytes();
                progress = match polled {
                    Ok(progress) => progress,
                    Err(error) => {
                        if let Some(reason) = response_bound {
                            return guard
                                .cancel_locally(cx, provider, &auth, &handle, reason)
                                .await;
                        }
                        return guard
                            .abandon_with_error(
                                cx,
                                provider,
                                &auth,
                                &handle,
                                error.into_snowflake_error(),
                            )
                            .await;
                    }
                };
                notify(&mut observer, DriverEvent::Polled { polls: stats.polls });
                if let Some(reason) = response_bound {
                    if matches!(progress, Progress::PollAgain(_)) {
                        return guard
                            .cancel_locally(cx, provider, &auth, &handle, reason)
                            .await;
                    }
                    guard.finish();
                    return SnowflakeOutcome::cancelled(reason);
                }
                if let Err(error) = accept_inline_partition(
                    &mut observer,
                    &progress,
                    &machine,
                    response.body.len(),
                    shape,
                ) {
                    // The matching handle is terminal. Never cancel any of
                    // the untrusted children in a rejected inventory.
                    guard.finish();
                    return SnowflakeOutcome::err(error);
                }
            }
            Progress::FetchPartition { handle, partition } => {
                if cx.checkpoint().is_err() {
                    return guard
                        .cancel_locally(cx, provider, &auth, &handle, local_cancel_reason(cx))
                        .await;
                }
                // A capped result shares the final delivery boundary with a
                // fully downloaded one. Do not drain the same window through
                // the intermediate sink path and a second completion callback.
                if let Some(cap) = poll_plan.row_cap
                    && machine.rows_assembled() >= cap
                {
                    progress = match machine.complete_early() {
                        Ok(done) => Progress::Complete(done),
                        Err(error) => {
                            return guard
                                .abandon_with_error(
                                    cx,
                                    provider,
                                    &auth,
                                    &handle,
                                    error.into_snowflake_error(),
                                )
                                .await;
                        }
                    };
                    continue;
                }
                // Streaming: hand over what is assembled (the inline rows, then
                // the previous window) before fetching more.
                if let Some(sink) = sink.as_mut() {
                    let row_count = machine.buffered_row_count();
                    let raw_partitions = machine.drain_raw_partitions();
                    let rows = machine.drain_rows();
                    if row_count > 0
                        && let Some(result_set) = machine.result_set()
                    {
                        match deliver_rows(
                            cx,
                            &mut observation_bounds,
                            &mut **sink,
                            result_set,
                            raw_partitions,
                            rows,
                            row_count,
                            raw_row_buffers,
                        ) {
                            SnowflakeOutcome::Ok(()) => {}
                            SnowflakeOutcome::Err(error) => {
                                return guard
                                    .abandon_with_error(cx, provider, &auth, &handle, error)
                                    .await;
                            }
                            SnowflakeOutcome::Cancelled(reason) => {
                                return guard
                                    .cancel_locally(cx, provider, &auth, &handle, reason)
                                    .await;
                            }
                            SnowflakeOutcome::Panicked(payload) => {
                                return guard
                                    .abandon_with_outcome(
                                        cx,
                                        provider,
                                        &auth,
                                        &handle,
                                        SnowflakeOutcome::panicked(payload),
                                    )
                                    .await;
                            }
                        }
                    }
                }
                if let Err(error) = machine.require_result_capacity() {
                    return guard
                        .abandon_with_error(
                            cx,
                            provider,
                            &auth,
                            &handle,
                            error.into_snowflake_error(),
                        )
                        .await;
                }
                auth = match provider.descriptor() {
                    Ok(fresh) => fresh,
                    Err(error) => {
                        return guard
                            .abandon_with_error(cx, provider, &auth, &handle, error)
                            .await;
                    }
                };
                guard.track(&auth);
                let window = machine
                    .next_partition_window()
                    .unwrap_or(partition..partition.saturating_add(1));
                let next = window.start;
                let window_end = window.end;
                let window_auth = auth.clone();
                let fetched =
                    Box::pin(fetch_window(cx, client, &window_auth, &handle, window)).await;
                stats.partitions_fetched = stats
                    .partitions_fetched
                    .saturating_add(window_end.saturating_sub(next));
                let fetched = match fetched {
                    SnowflakeOutcome::Ok(responses) => responses,
                    SnowflakeOutcome::Err(error) => {
                        if let Some(reason) = delivery_interruption(cx, &mut observation_bounds) {
                            return guard
                                .cancel_locally(cx, provider, &auth, &handle, reason)
                                .await;
                        }
                        return guard
                            .abandon_with_error(cx, provider, &auth, &handle, error)
                            .await;
                    }
                    SnowflakeOutcome::Cancelled(reason) => {
                        let reason =
                            delivery_interruption(cx, &mut observation_bounds).unwrap_or(reason);
                        return guard
                            .cancel_locally(cx, provider, &auth, &handle, reason)
                            .await;
                    }
                    SnowflakeOutcome::Panicked(payload) => {
                        if let Some(reason) = delivery_interruption(cx, &mut observation_bounds) {
                            return guard
                                .cancel_locally(cx, provider, &auth, &handle, reason)
                                .await;
                        }
                        return guard
                            .abandon_with_outcome(
                                cx,
                                provider,
                                &auth,
                                &handle,
                                SnowflakeOutcome::panicked(payload),
                            )
                            .await;
                    }
                };
                let mut after_window = None;
                for (offset, mut response) in fetched.into_iter().enumerate() {
                    if let Some(bounds) = observation_bounds.as_mut()
                        && let Some(reason) = bounds.interruption(cx)
                    {
                        return SnowflakeOutcome::cancelled(reason);
                    }
                    let index = next.saturating_add(u32::try_from(offset).unwrap_or(u32::MAX));
                    if response.status == StatusClass::Unauthorized {
                        // A prior partition's progress callback may have
                        // cancelled this window. Do not refresh credentials or
                        // issue a replacement GET after that cancellation.
                        if let Some(reason) = delivery_interruption(cx, &mut observation_bounds) {
                            return guard
                                .cancel_locally(cx, provider, &auth, &handle, reason)
                                .await;
                        }
                        // A window shares one bearer: re-sign once for the first
                        // rejection, then refetch later rejections from the same
                        // window with the already-refreshed credential.
                        if auth == window_auth {
                            auth = match refresh_after_unauthorized(
                                provider,
                                &mut reauth_left,
                                "partition fetch",
                            ) {
                                Ok(fresh) => fresh,
                                Err(error) => {
                                    return guard
                                        .abandon_with_error(cx, provider, &auth, &handle, error)
                                        .await;
                                }
                            };
                            guard.track(&auth);
                        }
                        if let Some(reason) = delivery_interruption(cx, &mut observation_bounds) {
                            return guard
                                .cancel_locally(cx, provider, &auth, &handle, reason)
                                .await;
                        }
                        stats.partitions_fetched = stats.partitions_fetched.saturating_add(1);
                        let refetch = client
                            .fetch_partition(
                                cx,
                                PartitionHttpRequest {
                                    auth: auth.clone(),
                                    statement_handle: handle.clone(),
                                    partition: index,
                                },
                            )
                            .await;
                        response = match refetch {
                            SnowflakeOutcome::Ok(response)
                                if response.status == StatusClass::Unauthorized =>
                            {
                                return guard.abandon_with_error(
                                    cx,
                                    provider,
                                    &auth,
                                    &handle,
                                    unauthorized_error(
                                        "partition fetch",
                                        "the re-signed credential was rejected again; not retrying further",
                                    ),
                                )
                                .await;
                            }
                            SnowflakeOutcome::Ok(response) => response,
                            SnowflakeOutcome::Err(error) => {
                                return guard
                                    .abandon_with_error(cx, provider, &auth, &handle, error)
                                    .await;
                            }
                            SnowflakeOutcome::Cancelled(reason) => {
                                return guard
                                    .cancel_locally(cx, provider, &auth, &handle, reason)
                                    .await;
                            }
                            SnowflakeOutcome::Panicked(payload) => {
                                return guard
                                    .abandon_with_outcome(
                                        cx,
                                        provider,
                                        &auth,
                                        &handle,
                                        SnowflakeOutcome::panicked(payload),
                                    )
                                    .await;
                            }
                        };
                    }
                    reauth_left = 1;
                    // Validated against this count by `on_partition` below.
                    let partition_rows = machine
                        .result_set()
                        .and_then(|result_set| {
                            result_set
                                .result_set_meta_data
                                .partition_info
                                .get(usize::try_from(index).unwrap_or(usize::MAX))
                        })
                        .map_or(0, |info| u64::try_from(info.row_count).unwrap_or(0));
                    let partition_bytes = u64::try_from(response.body.len()).unwrap_or(u64::MAX);
                    // `response.body` is already gzip-decoded by the transport.
                    let partition_progress = machine.on_partition(
                        response_class(response.status),
                        index,
                        &response.body,
                    );
                    stats.result_bytes = machine.result_bytes();
                    let partition_progress = match partition_progress {
                        Ok(progress) => progress,
                        Err(error) => {
                            if cx.checkpoint().is_err() {
                                return guard
                                    .cancel_locally(
                                        cx,
                                        provider,
                                        &auth,
                                        &handle,
                                        local_cancel_reason(cx),
                                    )
                                    .await;
                            }
                            return guard
                                .abandon_with_error(
                                    cx,
                                    provider,
                                    &auth,
                                    &handle,
                                    error.into_snowflake_error(),
                                )
                                .await;
                        }
                    };
                    if delivery_interruption(cx, &mut observation_bounds).is_none() {
                        notify(
                            &mut observer,
                            DriverEvent::PartitionFetched {
                                index,
                                rows: partition_rows,
                                bytes: partition_bytes,
                            },
                        );
                    }
                    after_window = Some(partition_progress);
                }
                progress = match after_window {
                    Some(progress) => progress,
                    None => {
                        // The machine asked for a partition at or past `total`;
                        // that is a lifecycle invariant violation, not a retry.
                        return guard
                            .abandon_with_error(
                                cx,
                                provider,
                                &auth,
                                &handle,
                                SnowflakeError::new(
                                    SnowflakeErrorCode::Internal,
                                    format!("empty partition window {next}..{window_end}"),
                                ),
                            )
                            .await;
                    }
                };
            }
        }
    }
}

/// Owns a running statement's handle while the driver drives it. Dropped
/// before [`DropGuard::settle`] (the driver future itself was dropped
/// mid-flight), it asks the transport to cancel the statement; every path the
/// driver returns through leaves the statement terminal or already cancelled
/// and settles it first.
///
/// The handle is also an Asupersync [`ObligationKind::Lease`] held by the
/// driving task, so the runtime sees every accepted statement resolved:
/// committed once it ended server-side, aborted with
/// [`ObligationAbortReason::Cancel`] when the driver cancelled it or was
/// dropped (the remote cancel is then in flight), and with
/// [`ObligationAbortReason::Error`] when a local failure abandoned it behind a
/// best-effort cancel. A statement left neither way is a leaked lease, which
/// the lab runtime's obligation oracle reports. A `Cx` built without a runtime
/// (tests, request-scoped contexts) holds no lease; the guard still cancels.
struct DropGuard<'t, T: StatementTransport> {
    transport: &'t T,
    owns_statement: bool,
    armed: Option<(AuthorizationDescriptor, StatementHandle)>,
    lease: Option<ObligationToken>,
}

impl<'t, T: StatementTransport> DropGuard<'t, T> {
    const fn new(transport: &'t T, owns_statement: bool) -> Self {
        Self {
            transport,
            owns_statement,
            armed: None,
            lease: None,
        }
    }

    /// Hold the statement's handle, and take its lease, when it is still
    /// running. A refused lease (the region is closing) leaves the statement
    /// guarded by the cancel alone: it runs already, and the next checkpoint
    /// cancels it.
    fn arm(&mut self, cx: &Cx, auth: &AuthorizationDescriptor, progress: &Progress) {
        if !self.owns_statement {
            return;
        }
        self.armed = match progress {
            Progress::PollAgain(handle) | Progress::FetchPartition { handle, .. } => {
                Some((auth.clone(), handle.clone()))
            }
            Progress::Complete(_) | Progress::TimedOut(_) | Progress::Failed(_) => None,
        };
        if self.armed.is_some() {
            self.lease = cx
                .try_register_obligation_checked(ObligationKind::Lease, cx.task_id())
                .ok()
                .flatten();
        }
    }

    /// Cancel with the latest bearer (a JWT is re-signed while polling).
    fn track(&mut self, auth: &AuthorizationDescriptor) {
        if let Some((held, _)) = self.armed.as_mut() {
            held.clone_from(auth);
        }
    }

    /// Cancel an owned handle using the last valid bearer, then refresh once
    /// if Snowflake rejects it. Long requests can outlive a JWT or a projected
    /// workload credential even when authentication was fresh before the
    /// exchange. All attempts share this deadline; a rejected/failed refresh
    /// cannot turn cleanup into an unbounded authentication loop.
    async fn cleanup<A: AuthProvider>(
        &mut self,
        cx: &Cx,
        provider: &mut A,
        auth: &AuthorizationDescriptor,
        handle: &StatementHandle,
        reason: Option<&CancelReason>,
    ) {
        if !self.owns_statement {
            // An observation never owns the query. In particular it must not
            // refresh credentials in order to cancel somebody else's work.
            return;
        }
        let client = self.transport;
        let limit = client
            .cleanup_timeout()
            .min(franken_snowflake_http::DEFAULT_CANCEL_ATTEMPT_TIMEOUT);
        let deadline = cx.now_for_observability() + limit;
        let operation = async {
            let mut current = auth.clone();
            let mut reauth_left = 1;
            loop {
                if cx.now_for_observability() >= deadline {
                    return;
                }
                let outcome = match reason {
                    Some(reason) => {
                        client
                            .cancel_after_local_cancel(
                                cx,
                                current.clone(),
                                handle.clone(),
                                reason.clone(),
                            )
                            .await
                    }
                    None => {
                        client
                            .cancel_orphaned_statement(cx, current.clone(), handle.clone())
                            .await
                    }
                };
                if cx.now_for_observability() >= deadline
                    || !matches!(
                        outcome,
                        SnowflakeOutcome::Ok(CancelHttpResponse {
                            status: StatusClass::Unauthorized,
                            ..
                        })
                    )
                {
                    return;
                }
                current = match refresh_after_unauthorized(
                    provider,
                    &mut reauth_left,
                    "automatic cancellation",
                ) {
                    Ok(fresh) => fresh,
                    Err(_) => return,
                };
                // A disconnect can drop cleanup while the second POST is
                // pending. Its drop guard must retain the refreshed bearer.
                self.track(&current);
            }
        };
        // The query may already be cancelled or have spent its execution
        // budget. Bound the cleanup loop on an independent timer context when
        // running under a runtime so polling the outer Sleep never checkpoints
        // or mutates the caller's exhausted Cx, without renewing this deadline
        // after a 401.
        let _ = timeout_cleanup_at(cx, deadline, operation).await;
    }

    /// A cleanup failure must not replace the original error or returned panic.
    async fn abandon_with_outcome<A: AuthProvider>(
        &mut self,
        cx: &Cx,
        provider: &mut A,
        auth: &AuthorizationDescriptor,
        handle: &StatementHandle,
        outcome: StatementOutcome,
    ) -> StatementOutcome {
        self.cleanup(cx, provider, auth, handle, None).await;
        outcome
    }

    async fn abandon_with_error<A: AuthProvider>(
        &mut self,
        cx: &Cx,
        provider: &mut A,
        auth: &AuthorizationDescriptor,
        handle: &StatementHandle,
        error: SnowflakeError,
    ) -> StatementOutcome {
        self.abandon_with_outcome(cx, provider, auth, handle, SnowflakeOutcome::err(error))
            .await
    }

    /// Preserve the caller's cancellation regardless of the cancel response or
    /// whether its single credential refresh succeeds.
    async fn cancel_locally<A: AuthProvider>(
        &mut self,
        cx: &Cx,
        provider: &mut A,
        auth: &AuthorizationDescriptor,
        handle: &StatementHandle,
        reason: CancelReason,
    ) -> StatementOutcome {
        self.cleanup(cx, provider, auth, handle, Some(&reason))
            .await;
        SnowflakeOutcome::cancelled(reason)
    }

    /// Execution ended or ownership was explicitly handed off: this driver
    /// has nothing left to cancel.
    fn finish(&mut self) {
        self.armed = None;
        if let Some(lease) = self.lease.take() {
            let _ = lease.commit();
        }
    }

    /// The driver returned `outcome`. A lease still held means it gave up on a
    /// live handle, and its remote cancel was already sent.
    fn settle<R>(&mut self, outcome: &SnowflakeOutcome<R>) {
        self.armed = None;
        if let Some(lease) = self.lease.take() {
            let _ = match outcome {
                SnowflakeOutcome::Ok(_) => lease.commit(),
                SnowflakeOutcome::Cancelled(_) => lease.abort(ObligationAbortReason::Cancel),
                SnowflakeOutcome::Err(_) | SnowflakeOutcome::Panicked(_) => {
                    lease.abort(ObligationAbortReason::Error)
                }
            };
        }
    }
}

impl<T: StatementTransport> Drop for DropGuard<'_, T> {
    fn drop(&mut self) {
        if let Some(lease) = self.lease.take() {
            let _ = lease.abort(ObligationAbortReason::Cancel);
        }
        if let Some((auth, handle)) = self.armed.take() {
            self.transport.cancel_on_drop(auth, handle);
        }
    }
}

/// Fetch `partitions` concurrently, returning successful bodies in partition
/// order. A terminal transport outcome stops the window; its remaining GET
/// futures are owned here and dropped before the driver performs remote cleanup.
/// HTTP responses such as 401 remain available for the driver's bounded retry.
async fn fetch_window<T: StatementTransport>(
    cx: &Cx,
    client: &T,
    auth: &AuthorizationDescriptor,
    handle: &StatementHandle,
    partitions: std::ops::Range<u32>,
) -> TransportOutcome<Vec<PartitionBody>> {
    let pending: Vec<_> = partitions
        .map(|partition| {
            let request = PartitionHttpRequest {
                auth: auth.clone(),
                statement_handle: handle.clone(),
                partition,
            };
            Some(Box::pin(async move {
                let outcome = client.fetch_partition(cx, request).await;
                if let SnowflakeOutcome::Ok(response) = &outcome
                    && response.status != StatusClass::Unauthorized
                    && let Err(error) = crate::lifecycle::validate_partition_status(
                        response_class(response.status),
                        partition,
                    )
                {
                    return SnowflakeOutcome::err(error.into_snowflake_error());
                }
                outcome
            }))
        })
        .collect();
    let done = pending.iter().map(|_| None).collect();
    JoinInOrder { pending, done }.await
}

/// Drives a fixed set of transport futures inside the current task. Poll every
/// sibling once per wake so ready exchanges settle, then stop on the first
/// terminal outcome without waiting for unrelated, unanswered GETs. Successful
/// windows retain their original order. No partition task outlives this join.
struct JoinInOrder<F, T> {
    pending: Vec<Option<Pin<Box<F>>>>,
    done: Vec<Option<T>>,
}

impl<F, T> Future for JoinInOrder<F, T>
where
    F: Future<Output = TransportOutcome<T>>,
    T: Unpin,
{
    type Output = TransportOutcome<Vec<T>>;

    fn poll(self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        let mut all_done = true;
        let mut terminal = None;
        for (slot, done) in this.pending.iter_mut().zip(this.done.iter_mut()) {
            if let Some(future) = slot.as_mut() {
                match future.as_mut().poll(context) {
                    Poll::Ready(value) => {
                        *slot = None;
                        let failure = match value {
                            SnowflakeOutcome::Ok(value) => {
                                *done = Some(value);
                                None
                            }
                            SnowflakeOutcome::Err(error) => Some(SnowflakeOutcome::err(error)),
                            SnowflakeOutcome::Cancelled(reason) => {
                                Some(SnowflakeOutcome::cancelled(reason))
                            }
                            SnowflakeOutcome::Panicked(payload) => {
                                Some(SnowflakeOutcome::panicked(payload))
                            }
                        };
                        if terminal.is_none() {
                            terminal = failure;
                        }
                    }
                    Poll::Pending => all_done = false,
                }
            }
        }
        match terminal {
            Some(outcome) => Poll::Ready(outcome),
            None if all_done => Poll::Ready(SnowflakeOutcome::ok(
                this.done.iter_mut().filter_map(Option::take).collect(),
            )),
            None => Poll::Pending,
        }
    }
}

/// Await `exchange`, or `None` once `cx` is asked to cancel while it is still
/// unanswered. The exchange is dropped with the `None`.
async fn answered_before_cancel<T>(cx: &Cx, exchange: impl Future<Output = T>) -> Option<T> {
    let mut exchange = std::pin::pin!(exchange);
    std::future::poll_fn(|task| {
        if let Poll::Ready(answer) = exchange.as_mut().poll(task) {
            return Poll::Ready(Some(answer));
        }
        if cx.is_cancel_requested() {
            Poll::Ready(None)
        } else {
            Poll::Pending
        }
    })
    .await
}

fn local_cancel_reason(cx: &Cx) -> CancelReason {
    cx.cancel_reason()
        .unwrap_or_else(CancelReason::parent_cancelled)
}

/// An unsuccessful handle lookup must not turn the caller's cancellation
/// into an error/panic outcome. This preserves local cancellation only:
/// without a handle, the remote statement's status remains unknown.
fn failed_submit_outcome<T>(
    interrupted: Option<&CancelReason>,
    failure: SnowflakeOutcome<T>,
) -> SnowflakeOutcome<T> {
    if let Some(reason) = interrupted {
        SnowflakeOutcome::cancelled(reason.clone())
    } else {
        failure
    }
}

fn terminal_failure_error(
    code: SnowflakeErrorCode,
    failure: crate::response::QueryFailureStatus,
    expected_handle: Option<&StatementHandle>,
) -> SnowflakeError {
    use franken_snowflake_core::error::{ProviderFailureStatus, ProviderStatementFailure};

    if let (Some(expected), Some(reported)) = (expected_handle, failure.statement_handle.as_ref())
        && expected != reported
    {
        return SnowflakeError::new(
            SnowflakeErrorCode::UpstreamError,
            "SQL API failure identifies a different statement than the requested handle",
        );
    }
    let mut error = SnowflakeError::new(code, redact(&failure.message).into_owned());
    let handle = failure
        .statement_handle
        .as_ref()
        .or(expected_handle)
        .filter(|h| valid_statement_handle(h) && redact(h.as_str()).as_ref() == h.as_str());
    error.provider_failure = Some(Box::new(ProviderStatementFailure {
        status: if code == SnowflakeErrorCode::StatementTimeout {
            ProviderFailureStatus::TimedOut
        } else {
            ProviderFailureStatus::Failed
        },
        // These fields are identifiers, not free-form provider message text.
        provider_code: (failure.code.len() == 6
            && failure.code.bytes().all(|b| b.is_ascii_digit()))
        .then_some(failure.code),
        sql_state: failure.sql_state.filter(|state| {
            state.len() == 5
                && state
                    .bytes()
                    .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
        }),
        statement_handle: handle.map(|h| h.as_str().to_owned()),
    }));
    error
}

/// Wall time since `started`.
fn elapsed_since(started: asupersync::Time) -> Duration {
    Duration::from_nanos(asupersync::time::wall_now().duration_since(started))
}

/// The client-side bounds on one statement's execution: the deadline
/// ([`PollPlan::execution_timeout`]), the credit cap's time bound
/// ([`PollPlan::cost_quota`]), and the Asupersync query [`franken_snowflake_core::budget::Budget`]
/// whose `cost_quota` is incrementally debited via `consume_cost`.
#[derive(Clone, Copy)]
struct ExecutionBounds {
    started: asupersync::Time,
    deadline: Option<asupersync::Time>,
    cost: Option<asupersync::Time>,
    cost_quota: Option<CostQuota>,
    budget: franken_snowflake_core::budget::Budget,
    consumed_microcredits: u64,
}

impl ExecutionBounds {
    fn new(started: asupersync::Time, poll_plan: &PollPlan) -> Self {
        let deadline = poll_plan.execution_timeout.map(|timeout| started + timeout);
        let cost = poll_plan
            .cost_quota
            .and_then(|quota| quota.time_bound())
            .map(|bound| started + bound);
        Self {
            started,
            deadline,
            cost,
            cost_quota: poll_plan.cost_quota,
            budget: poll_plan.to_query_budget(deadline),
            consumed_microcredits: 0,
        }
    }

    /// The cancel reason of a bound that has passed (the cost bound first).
    fn passed(&mut self) -> Option<CancelReason> {
        let now = asupersync::time::wall_now();
        if let Some(quota) = self.cost_quota {
            let elapsed = Duration::from_nanos(now.duration_since(self.started));
            let estimated = quota.estimate(elapsed);
            let target = if self.cost.is_some_and(|cost| now >= cost) {
                estimated.max(quota.max_microcredits.saturating_add(1))
            } else {
                estimated
            };
            let delta = target.saturating_sub(self.consumed_microcredits);
            if delta > 0 {
                if !self.budget.consume_cost(delta) {
                    return Some(CancelReason::cost_budget());
                }
                self.consumed_microcredits = target;
            }
        }
        if self.cost.is_some_and(|cost| now >= cost) {
            Some(CancelReason::cost_budget())
        } else if self.deadline.is_some_and(|deadline| now >= deadline) {
            Some(CancelReason::deadline())
        } else {
            None
        }
    }

    /// An answer and a cancellation may be ready on the same wake. Preserve
    /// the caller's reason when both it and a plan bound are observable.
    fn interruption(&mut self, cx: &Cx) -> Option<CancelReason> {
        if cx.is_cancel_requested() {
            Some(local_cancel_reason(cx))
        } else {
            self.passed()
        }
    }

    /// The wait before the next poll, cut short to end at the nearer bound.
    fn cap(&self, delay: Duration) -> Duration {
        let now = asupersync::time::wall_now();
        [self.deadline, self.cost]
            .into_iter()
            .flatten()
            .map(|bound| Duration::from_nanos(bound.duration_since(now)))
            .fold(delay, Duration::min)
    }

    /// The first execution bound, choosing the credit cap on a tie so its
    /// diagnostic keeps the same precedence as [`Self::passed`].
    fn first_deadline(&self) -> Option<(asupersync::Time, CancelReason)> {
        match (self.deadline, self.cost) {
            (Some(deadline), Some(cost)) if cost <= deadline => {
                Some((cost, CancelReason::cost_budget()))
            }
            (Some(deadline), _) => Some((deadline, CancelReason::deadline())),
            (None, Some(cost)) => Some((cost, CancelReason::cost_budget())),
            (None, None) => None,
        }
    }
}

/// Bound a cleanup or handle-recovery operation to `deadline` while keeping
/// the caller's exhausted `Cx` out of the outer timer's `Sleep::poll`
/// checkpoint. On a real runtime this derives a lightweight timer context from
/// the active handle; on executors without a handle (such as `LabRuntime`) it
/// falls back to the masked ambient context so virtual time remains authoritative.
async fn timeout_cleanup_at<T>(
    cx: &Cx,
    deadline: asupersync::Time,
    operation: impl Future<Output = T>,
) -> Option<T> {
    let timer_cx = asupersync::runtime::Runtime::current_handle().and_then(|runtime| {
        let budget = asupersync::Budget::new().with_priority(cx.budget().priority);
        runtime.try_request_cx_with_budget(budget).ok()
    });
    let mut operation = Box::pin(operation);
    let mut sleep = std::pin::pin!(asupersync::time::sleep_until(deadline));
    std::future::poll_fn(|task| {
        if let Poll::Ready(answer) = cx.masked(|| operation.as_mut().poll(task)) {
            return Poll::Ready(Some(answer));
        }
        let timed_out = if let Some(timer_cx) = &timer_cx {
            let _ambient = timer_cx.clone().set_current_restricted();
            timer_cx.masked(|| sleep.as_mut().poll(task))
        } else {
            cx.masked(|| sleep.as_mut().poll(task))
        };
        match timed_out {
            Poll::Ready(()) => Poll::Ready(None),
            Poll::Pending => Poll::Pending,
        }
    })
    .await
}

/// Enforce the plan's original execution bound while an HTTP exchange is
/// unanswered, including transport retries and backoff. This bound belongs to
/// execution, not to result downloads. Interrupting a submit is safe only with
/// the pending-read recovery obligation; a poll already has a known handle.
async fn within_execution_bounds<T>(
    cx: &Cx,
    bounds: &mut ExecutionBounds,
    exchange: impl Future<Output = T>,
) -> Result<T, CancelReason> {
    if let Some(reason) = bounds.passed() {
        return Err(reason);
    }
    let Some((deadline, reason)) = bounds.first_deadline() else {
        return Ok(exchange.await);
    };
    match asupersync::time::timeout_at(deadline, exchange).await {
        Ok(answer) => Ok(answer),
        Err(_elapsed) => {
            // Sleep is also a cancellation point. Preserve an earlier caller
            // cancellation rather than mislabel its early wake as this bound.
            if cx.is_cancel_requested() {
                Err(local_cancel_reason(cx))
            } else {
                Err(reason)
            }
        }
    }
}

/// Wait `delay` between poll `GET`s, cancel-aware. Returns the cancellation reason
/// if the ambient `Cx` is cancelled before or during the wait, so the caller can
/// fire the remote cancel for the live statement handle.
async fn wait_poll_interval(cx: &Cx, delay: Duration) -> Result<(), CancelReason> {
    let mut remaining = delay;
    while !remaining.is_zero() {
        if cx.checkpoint().is_err() {
            return Err(local_cancel_reason(cx));
        }

        let slice = remaining.min(MIN_POLL_INTERVAL);
        if asupersync::time::budget_sleep(cx, slice, cx.now_for_observability())
            .await
            .is_err()
        {
            // `budget_sleep` reports elapsed deadlines but does not itself mark
            // the `Cx` cancelled. Checkpoint once so budget exhaustion is
            // attributed as Deadline/PollQuota/CostBudget instead of falling
            // back to ParentCancelled.
            let _ = cx.checkpoint();
            return Err(local_cancel_reason(cx));
        }

        if cx.checkpoint().is_err() {
            return Err(local_cancel_reason(cx));
        }
        remaining = remaining.saturating_sub(slice);
    }
    Ok(())
}

/// Pick the submit route, preserving every typed submit query parameter.
fn submit_route(params: &SubmitQueryParams) -> TransportRoute {
    let query = params.to_query_pairs();
    if query.is_empty() {
        TransportRoute::Submit
    } else {
        TransportRoute::SubmitWithQuery { query }
    }
}

/// Map the transport's status classification onto the lifecycle machine's
/// [`ResponseClass`] vocabulary. The transport already retries `5xx`, so
/// `ServerErrorRetryable` rarely reaches the machine; it maps to a non-terminal
/// `Other` the machine treats as unexpected.
const fn response_class(status: StatusClass) -> ResponseClass {
    match status {
        StatusClass::Completed => ResponseClass::Completed,
        StatusClass::Running => ResponseClass::Running,
        StatusClass::StatementTimeout => ResponseClass::StatementTimeout,
        StatusClass::QueryFailure => ResponseClass::StatementFailed,
        StatusClass::RateLimited => ResponseClass::RateLimited,
        StatusClass::ServerErrorRetryable => ResponseClass::Other(503),
        // The driver intercepts 401 before the machine sees it; if one ever
        // reaches here it is terminal-unexpected, never "still running".
        StatusClass::Unauthorized => ResponseClass::Other(401),
        StatusClass::Unexpected => ResponseClass::Other(0),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::response::QueryFailureStatus;
    use asupersync::lab::runtime::InvariantViolation;
    use asupersync::lab::{LabConfig, LabRuntime};
    use asupersync::trace::{TraceData, TraceEventKind};
    use asupersync::{Budget, CancelKind, PanicPayload, Time};
    use franken_snowflake_core::outcome::{OutcomeKind, SnowflakeOutcomeExt};
    use franken_snowflake_http::{
        CompressionEvidence, ContentEncoding, SnowflakeAuthTokenType, SnowflakeEndpoint,
        TransportConfig, TransportError, TransportErrorCode,
    };
    use std::cell::{Cell, RefCell};
    use std::collections::{BTreeMap, VecDeque};

    /// Advance virtual time by `nanos` and pump any timers due at or before
    /// the new virtual clock without auto-advancing past it.
    fn advance_lab_and_run(lab: &mut LabRuntime, nanos: u64) {
        lab.advance_time(nanos);
        loop {
            let woke = lab
                .state
                .timer_driver_handle()
                .map_or(0, |timer| timer.process_timers());
            let ran = lab.run_until_idle();
            if woke == 0 && ran == 0 {
                break;
            }
        }
    }

    const RESP_202: &[u8] = include_bytes!("../tests/fixtures/resp_202_running.json");
    const RESP_200_MULTI: &[u8] =
        include_bytes!("../tests/fixtures/resp_200_resultset_multi_partition.json");
    const RESP_200_SINGLE: &[u8] =
        include_bytes!("../tests/fixtures/resp_200_resultset_single_partition.json");
    const CANCEL_ACK: &[u8] = br#"{"code":"000604"}"#;

    /// The standalone protocol fixtures describe different statements. Bind a
    /// terminal fixture explicitly when composing one running lifecycle.
    fn response_for_handle(body: &[u8], handle: &StatementHandle) -> Vec<u8> {
        let mut body: serde_json::Value = serde_json::from_slice(body).expect("JSON fixture");
        body["statementHandle"] = serde_json::json!(handle.as_str());
        if body.get("statementStatusUrl").is_some() {
            body["statementStatusUrl"] =
                serde_json::json!(format!("/api/v2/statements/{}", handle.as_str()));
        }
        serde_json::to_vec(&body).expect("JSON fixture")
    }

    /// What the fake answers on each route. `Panicked` is a caught outcome,
    /// not an unwind of the driver future.
    #[derive(Clone)]
    enum Scripted {
        Ok(StatusClass, Vec<u8>),
        Err,
        Cancelled(CancelReason),
        Panicked(&'static str),
    }

    /// A scripted transport recording every cancel the driver issues.
    struct FakeTransport {
        submit: Scripted,
        /// Consumed by the first submit only (models a 401 on the initial POST).
        submit_first: RefCell<Option<Scripted>>,
        polls: RefCell<Vec<Scripted>>,
        /// The handle of every poll, in order.
        polled: RefCell<Vec<String>>,
        /// Per-partition answer queues (a partition may be scripted more than
        /// once, e.g. `401` then the body).
        partitions: RefCell<BTreeMap<u32, VecDeque<Scripted>>>,
        /// Empty answer queues for these partitions remain pending until the
        /// test supplies an answer, or until their owned GET future is dropped.
        pending_partitions: RefCell<Vec<u32>>,
        cancels_after_local: RefCell<Vec<(StatementHandle, CancelKind)>>,
        local_cancel_auth: RefCell<Vec<String>>,
        orphan_cancels: RefCell<Vec<StatementHandle>>,
        orphan_cancel_auth: RefCell<Vec<String>>,
        orphan_cancel_result: Scripted,
        cleanup_replies: RefCell<VecDeque<Scripted>>,
        orphan_cleanup_finished: Cell<bool>,
        /// Credential fingerprint attached to every submit/poll/partition, in order.
        auth_seen: RefCell<Vec<String>>,
        /// `("start", p)` when a partition fetch is first polled and `("done", p)`
        /// when it resolves: proves whether fetches overlapped.
        partition_events: RefCell<Vec<(&'static str, u32)>>,
        /// When set, partition fetches and orphan cleanup stay pending for one
        /// poll so that draining and concurrent fetches interleave observably.
        yield_once: Cell<bool>,
        /// Every statement whose driver future was dropped mid-flight.
        dropped_cancels: RefCell<Vec<StatementHandle>>,
        dropped_cancel_auth: RefCell<Vec<String>>,
        /// Recovery requests scheduled when a submit is abandoned without a handle.
        dropped_submits: RefCell<Vec<SubmitHttpRequest>>,
        /// Leave the submit unanswered for one turn, without cancelling its Cx.
        yield_submit_once: Cell<bool>,
        /// The query pairs of every submit, in order.
        submit_queries: RefCell<Vec<Vec<(&'static str, String)>>>,
        /// When set, the caller's cancel lands while a synchronous submit is
        /// unanswered; the answer comes one poll later, if anyone still waits.
        cancel_mid_sync_submit: Cell<bool>,
        /// Request a user cancel as the poll returns its scripted answer.
        cancel_with_poll_response: Cell<bool>,
        /// Request a user cancel on the same wake as the submit answer.
        cancel_with_submit_response: Cell<bool>,
        /// Request a user cancel as this partition returns its scripted answer.
        cancel_with_partition_response: Cell<Option<u32>>,
        /// Whether a synchronous submit's answer was waited for.
        sync_submit_answered: Cell<bool>,
    }

    impl FakeTransport {
        fn new(submit: Scripted) -> Self {
            Self {
                submit,
                submit_first: RefCell::new(None),
                polls: RefCell::new(Vec::new()),
                polled: RefCell::new(Vec::new()),
                partitions: RefCell::new(BTreeMap::new()),
                pending_partitions: RefCell::new(Vec::new()),
                cancels_after_local: RefCell::new(Vec::new()),
                local_cancel_auth: RefCell::new(Vec::new()),
                orphan_cancels: RefCell::new(Vec::new()),
                orphan_cancel_auth: RefCell::new(Vec::new()),
                orphan_cancel_result: Scripted::Ok(StatusClass::Completed, CANCEL_ACK.to_vec()),
                cleanup_replies: RefCell::new(VecDeque::new()),
                orphan_cleanup_finished: Cell::new(false),
                auth_seen: RefCell::new(Vec::new()),
                partition_events: RefCell::new(Vec::new()),
                yield_once: Cell::new(false),
                dropped_cancels: RefCell::new(Vec::new()),
                dropped_cancel_auth: RefCell::new(Vec::new()),
                dropped_submits: RefCell::new(Vec::new()),
                yield_submit_once: Cell::new(false),
                submit_queries: RefCell::new(Vec::new()),
                cancel_mid_sync_submit: Cell::new(false),
                cancel_with_poll_response: Cell::new(false),
                cancel_with_submit_response: Cell::new(false),
                cancel_with_partition_response: Cell::new(None),
                sync_submit_answered: Cell::new(false),
            }
        }

        fn script_partition(&self, partition: u32, scripted: Scripted) {
            self.partitions
                .borrow_mut()
                .entry(partition)
                .or_default()
                .push_back(scripted);
        }

        fn events(&self) -> Vec<String> {
            self.partition_events
                .borrow()
                .iter()
                .map(|(kind, partition)| format!("{kind}{partition}"))
                .collect()
        }

        fn transport_error() -> SnowflakeError {
            TransportError::new(TransportErrorCode::NetworkError, "connection reset")
                .into_snowflake_error()
        }
    }

    impl StatementTransport for FakeTransport {
        async fn submit_statement(
            &self,
            cx: &Cx,
            request: SubmitHttpRequest,
        ) -> TransportOutcome<SubmitHttpResponse> {
            self.auth_seen
                .borrow_mut()
                .push(request.auth.redacted_fingerprint().to_owned());
            let query = match &request.route {
                TransportRoute::SubmitWithQuery { query } => query.clone(),
                _ => Vec::new(),
            };
            let asynchronous = query.iter().any(|(key, _)| *key == "async");
            self.submit_queries.borrow_mut().push(query);
            if self.yield_submit_once.get() {
                YieldOnce { yielded: false }.await;
            }
            if self.cancel_mid_sync_submit.get() && !asynchronous {
                let mut interrupted = false;
                std::future::poll_fn(|task| {
                    if interrupted {
                        return Poll::Ready(());
                    }
                    interrupted = true;
                    cx.cancel_with(CancelKind::User, Some("the caller gave up"));
                    task.waker().wake_by_ref();
                    Poll::Pending
                })
                .await;
                self.sync_submit_answered.set(true);
            }
            let scripted = self
                .submit_first
                .borrow_mut()
                .take()
                .unwrap_or_else(|| self.submit.clone());
            if self.cancel_with_submit_response.get() {
                cx.cancel_with(CancelKind::User, Some("cancelled during submit"));
            }
            match scripted {
                Scripted::Ok(status, body) => {
                    TransportOutcome::ok(SubmitHttpResponse { status, body })
                }
                Scripted::Err => TransportOutcome::err(Self::transport_error()),
                Scripted::Cancelled(reason) => TransportOutcome::cancelled(reason),
                Scripted::Panicked(message) => {
                    TransportOutcome::panicked(PanicPayload::new(message))
                }
            }
        }

        async fn poll_statement(
            &self,
            cx: &Cx,
            request: PollHttpRequest,
        ) -> TransportOutcome<PollHttpResponse> {
            if self.cancel_with_poll_response.get() {
                cx.cancel_with(CancelKind::User, Some("cancelled during poll"));
            }
            self.auth_seen
                .borrow_mut()
                .push(request.auth.redacted_fingerprint().to_owned());
            self.polled
                .borrow_mut()
                .push(request.statement_handle.as_str().to_owned());
            let next = self.polls.borrow_mut().remove(0);
            match next {
                Scripted::Ok(status, body) => {
                    TransportOutcome::ok(PollHttpResponse { status, body })
                }
                Scripted::Err => TransportOutcome::err(Self::transport_error()),
                Scripted::Cancelled(reason) => TransportOutcome::cancelled(reason),
                Scripted::Panicked(message) => {
                    TransportOutcome::panicked(PanicPayload::new(message))
                }
            }
        }

        async fn fetch_partition(
            &self,
            cx: &Cx,
            request: PartitionHttpRequest,
        ) -> TransportOutcome<PartitionBody> {
            self.auth_seen
                .borrow_mut()
                .push(request.auth.redacted_fingerprint().to_owned());
            self.partition_events
                .borrow_mut()
                .push(("start", request.partition));
            if self.yield_once.get() {
                YieldOnce { yielded: false }.await;
            }
            let mut next = self
                .partitions
                .borrow_mut()
                .get_mut(&request.partition)
                .and_then(VecDeque::pop_front);
            if next.is_none()
                && self
                    .pending_partitions
                    .borrow()
                    .contains(&request.partition)
            {
                let mut pending = PendingPartition {
                    events: &self.partition_events,
                    partition: request.partition,
                    answered: false,
                };
                next = std::future::poll_fn(|_| {
                    match self
                        .partitions
                        .borrow_mut()
                        .get_mut(&request.partition)
                        .and_then(VecDeque::pop_front)
                    {
                        Some(answer) => Poll::Ready(Some(answer)),
                        None => Poll::Pending,
                    }
                })
                .await;
                pending.answered = true;
            }
            if self.cancel_with_partition_response.get() == Some(request.partition) {
                cx.cancel_with(CancelKind::User, Some("cancelled during partition fetch"));
            }
            self.partition_events
                .borrow_mut()
                .push(("done", request.partition));
            match next {
                Some(Scripted::Ok(status, body)) => TransportOutcome::ok(PartitionBody {
                    status,
                    compression: CompressionEvidence {
                        content_encoding: ContentEncoding::Identity,
                        compressed_bytes: body.len() as u64,
                        uncompressed_bytes: body.len() as u64,
                    },
                    body,
                }),
                Some(Scripted::Err) | None => TransportOutcome::err(Self::transport_error()),
                Some(Scripted::Cancelled(reason)) => TransportOutcome::cancelled(reason),
                Some(Scripted::Panicked(message)) => {
                    TransportOutcome::panicked(PanicPayload::new(message))
                }
            }
        }

        async fn cancel_after_local_cancel(
            &self,
            _cx: &Cx,
            auth: AuthorizationDescriptor,
            statement_handle: StatementHandle,
            reason: CancelReason,
        ) -> TransportOutcome<CancelHttpResponse> {
            self.cancels_after_local
                .borrow_mut()
                .push((statement_handle, reason.kind));
            self.local_cancel_auth
                .borrow_mut()
                .push(auth.redacted_fingerprint().to_owned());
            let response = self
                .cleanup_replies
                .borrow_mut()
                .pop_front()
                .unwrap_or(Scripted::Cancelled(reason));
            cancel_reply(response)
        }

        async fn cancel_orphaned_statement(
            &self,
            _cx: &Cx,
            auth: AuthorizationDescriptor,
            statement_handle: StatementHandle,
        ) -> TransportOutcome<CancelHttpResponse> {
            self.orphan_cancels.borrow_mut().push(statement_handle);
            self.orphan_cancel_auth
                .borrow_mut()
                .push(auth.redacted_fingerprint().to_owned());
            if self.yield_once.get() {
                YieldOnce { yielded: false }.await;
            }
            self.orphan_cleanup_finished.set(true);
            let response = self
                .cleanup_replies
                .borrow_mut()
                .pop_front()
                .unwrap_or_else(|| self.orphan_cancel_result.clone());
            cancel_reply(response)
        }

        fn cancel_on_drop(&self, auth: AuthorizationDescriptor, statement_handle: StatementHandle) {
            self.dropped_cancels.borrow_mut().push(statement_handle);
            self.dropped_cancel_auth
                .borrow_mut()
                .push(auth.redacted_fingerprint().to_owned());
        }

        fn cancel_pending_submit_on_drop(&self, request: SubmitHttpRequest) {
            self.dropped_submits.borrow_mut().push(request);
        }
    }

    /// Records release of an unanswered GET without relying on a timer or
    /// background task to make a hanging-window regression finish.
    struct PendingPartition<'a> {
        events: &'a RefCell<Vec<(&'static str, u32)>>,
        partition: u32,
        answered: bool,
    }

    impl Drop for PendingPartition<'_> {
        fn drop(&mut self) {
            if !self.answered {
                self.events.borrow_mut().push(("drop", self.partition));
            }
        }
    }

    fn cancel_reply(response: Scripted) -> TransportOutcome<CancelHttpResponse> {
        match response {
            Scripted::Ok(status, body) => TransportOutcome::ok(CancelHttpResponse { status, body }),
            Scripted::Err => TransportOutcome::err(FakeTransport::transport_error()),
            Scripted::Cancelled(reason) => TransportOutcome::cancelled(reason),
            Scripted::Panicked(message) => TransportOutcome::panicked(PanicPayload::new(message)),
        }
    }

    fn fake_auth() -> AuthorizationDescriptor {
        AuthorizationDescriptor::bearer(
            SnowflakeAuthTokenType::ProgrammaticAccessToken,
            "fake-token",
            "cred_test",
        )
    }

    /// Pending once (self-waking), then ready: lets a fake fetch be observably
    /// "in flight" across one scheduler turn.
    struct YieldOnce {
        yielded: bool,
    }

    impl Future for YieldOnce {
        type Output = ();

        fn poll(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<()> {
            if self.yielded {
                Poll::Ready(())
            } else {
                self.yielded = true;
                context.waker().wake_by_ref();
                Poll::Pending
            }
        }
    }

    /// A completed `200` body with one TEXT column: `inline_rows` rows inline
    /// (`"p0"`) and one extra partition per entry of `partition_rows`.
    fn multi_partition_body(inline_rows: usize, partition_rows: &[usize]) -> Vec<u8> {
        let mut partition_info = vec![serde_json::json!({ "rowCount": inline_rows })];
        partition_info.extend(
            partition_rows
                .iter()
                .map(|rows| serde_json::json!({ "rowCount": rows, "uncompressedSize": 1 })),
        );
        let total: usize = inline_rows + partition_rows.iter().sum::<usize>();
        let body = serde_json::json!({
            "resultSetMetaData": {
                "numRows": total,
                "format": "jsonv2",
                "rowType": [{ "name": "P", "type": "TEXT", "nullable": false }],
                "partitionInfo": partition_info
            },
            "data": (0..inline_rows).map(|_| vec!["p0"]).collect::<Vec<_>>(),
            "code": "090001",
            "statementHandle": "01b2c3d4-0000-0000-0000-000000000002",
            "sqlState": "00000",
            "message": "Statement executed successfully.",
            "createdOn": 1_700_000_000_000_u64
        });
        serde_json::to_vec(&body).unwrap_or_default()
    }

    fn partition_body(partition: u32, rows: usize) -> Scripted {
        let body = serde_json::json!({
            "data": (0..rows).map(|_| vec![format!("p{partition}")]).collect::<Vec<_>>()
        });
        Scripted::Ok(
            StatusClass::Completed,
            serde_json::to_vec(&body).unwrap_or_default(),
        )
    }

    /// Submit completes immediately with `partition_rows.len()` extra partitions,
    /// each scripted with its rows.
    fn windowed_transport(inline_rows: usize, partition_rows: &[usize]) -> FakeTransport {
        let transport = FakeTransport::new(Scripted::Ok(
            StatusClass::Completed,
            multi_partition_body(inline_rows, partition_rows),
        ));
        for (offset, rows) in partition_rows.iter().enumerate() {
            let partition = u32::try_from(offset + 1).unwrap_or(u32::MAX);
            transport.script_partition(partition, partition_body(partition, *rows));
        }
        transport
    }

    fn column_values(done: &CompletedStatement) -> Vec<String> {
        done.rows
            .iter()
            .map(|row| row[0].clone().unwrap_or_default())
            .collect()
    }

    fn multi_parent(handles: &[&str]) -> Vec<u8> {
        let body = serde_json::json!({
            "resultSetMetaData": {
                "numRows": 1,
                "format": "jsonv2",
                "rowType": [{ "name": "multiple statement execution", "type": "text", "nullable": false }],
                // Snowflake's reference example lists more partitions than the
                // status row; a parent's partitions are never fetched.
                "partitionInfo": [{ "rowCount": 1 }, { "rowCount": 5 }]
            },
            "data": [["Multiple statements executed successfully."]],
            "code": "090001",
            "statementHandle": "01b2c3d4-0000-0000-0000-0000000000a0",
            "statementHandles": handles,
        });
        serde_json::to_vec(&body).unwrap_or_default()
    }

    fn one_value_result(handle: &str, value: &str) -> Scripted {
        let body = serde_json::json!({
            "resultSetMetaData": {
                "numRows": 1,
                "format": "jsonv2",
                "rowType": [{ "name": "V", "type": "TEXT", "nullable": false }]
            },
            "data": [[value]],
            "code": "090001",
            "statementHandle": handle,
        });
        Scripted::Ok(
            StatusClass::Completed,
            serde_json::to_vec(&body).unwrap_or_default(),
        )
    }

    fn passive_transport(polls: Vec<Scripted>) -> FakeTransport {
        let transport = FakeTransport::new(Scripted::Panicked("passive API submitted SQL"));
        *transport.polls.borrow_mut() = polls;
        transport
    }

    fn assert_no_statement_mutation(transport: &FakeTransport) {
        assert!(
            transport.submit_queries.borrow().is_empty(),
            "no submit POST"
        );
        assert!(
            transport.cancels_after_local.borrow().is_empty(),
            "no cancel POST"
        );
        assert!(
            transport.orphan_cancels.borrow().is_empty(),
            "no orphan cancel POST"
        );
        assert!(
            transport.dropped_cancels.borrow().is_empty(),
            "no drop cancel"
        );
        assert!(
            transport.dropped_submits.borrow().is_empty(),
            "no recovery submit"
        );
    }

    #[test]
    fn existing_handle_apis_validate_before_any_transport_work() {
        asupersync::test_utils::run_test(|| async {
            for invalid in [
                "".to_owned(),
                "a/b".to_owned(),
                "..".to_owned(),
                "a?partition=1".to_owned(),
                "é".to_owned(),
                "x".repeat(129),
            ] {
                let transport = passive_transport(Vec::new());
                let cx = Cx::for_testing();
                let plan = fast_poll_plan(3).with_result_byte_cap(Some(1024));
                let (fetch, fetch_stats) = fetch_statement_with_auth(
                    &cx,
                    &transport,
                    &mut fake_auth(),
                    StatementHandle::new(&invalid),
                    plan,
                )
                .await;
                let (batch, batch_stats) = fetch_statement_results_hooked(
                    &cx,
                    &transport,
                    &mut fake_auth(),
                    StatementHandle::new(&invalid),
                    plan,
                    None,
                )
                .await;
                let (status, status_stats) = check_statement_status_with_auth(
                    &cx,
                    &transport,
                    &mut fake_auth(),
                    StatementHandle::new(&invalid),
                    plan,
                )
                .await;
                assert!(
                    matches!(fetch, SnowflakeOutcome::Err(error) if error.code == SnowflakeErrorCode::UsageError)
                );
                assert!(
                    matches!(batch, SnowflakeOutcome::Err(error) if error.code == SnowflakeErrorCode::UsageError)
                );
                assert!(
                    matches!(status, SnowflakeOutcome::Err(error) if error.code == SnowflakeErrorCode::UsageError)
                );
                for stats in [fetch_stats, batch_stats, status_stats] {
                    assert_eq!(stats.polls, 0);
                    assert_eq!(stats.result_byte_cap, Some(1024));
                }
                assert!(transport.auth_seen.borrow().is_empty());
                assert!(transport.polled.borrow().is_empty());
                assert_no_statement_mutation(&transport);
            }
        });
    }

    #[test]
    fn status_reports_running_or_completed_after_one_accepted_response() {
        asupersync::test_utils::run_test(|| async {
            for (status, body) in [
                (StatusClass::Running, RESP_202.to_vec()),
                (
                    StatusClass::Completed,
                    response_for_handle(RESP_200_SINGLE, &fixture_handle()),
                ),
                (StatusClass::Completed, multi_partition_body(1, &[1, 1])),
                (
                    StatusClass::Completed,
                    response_for_handle(&multi_parent(&["first", "second"]), &fixture_handle()),
                ),
            ] {
                let length = body.len() as u64;
                let transport = passive_transport(vec![Scripted::Ok(status, body)]);
                let (outcome, stats) = check_statement_status_with_auth(
                    &Cx::for_testing(),
                    &transport,
                    &mut fake_auth(),
                    fixture_handle(),
                    fast_poll_plan(1).with_result_byte_cap(Some(length)),
                )
                .await;
                match outcome {
                    SnowflakeOutcome::Ok(StatementStatus::Running(running)) => {
                        assert_eq!(status, StatusClass::Running);
                        assert_eq!(running.statement_handle, fixture_handle());
                        assert_eq!(stats.result_bytes, 0);
                    }
                    SnowflakeOutcome::Ok(StatementStatus::Completed(completed)) => {
                        assert_eq!(status, StatusClass::Completed);
                        assert_eq!(completed.statement_handle, fixture_handle());
                        assert!(
                            completed.data.is_empty(),
                            "status returns metadata, not cells"
                        );
                        assert_eq!(stats.result_bytes, length);
                    }
                    other => panic!("valid one-shot status failed: {other:?}"),
                }
                assert_eq!(stats.polls, 1);
                assert_eq!(stats.partitions_fetched, 0);
                assert!(transport.events().is_empty(), "no partition GET for status");
                assert_no_statement_mutation(&transport);
            }
        });
    }

    #[test]
    fn status_preserves_typed_failures_identity_and_predecode_byte_limits() {
        asupersync::test_utils::run_test(|| async {
            let failure = serde_json::to_vec(&serde_json::json!({
                "code": "001003", "message": "statement failed",
                "statementHandle": fixture_handle().as_str(),
            }))
            .expect("failure fixture");
            let duplicate_children =
                response_for_handle(&multi_parent(&["child", "child"]), &fixture_handle());
            for (status, body, cap, expected) in [
                (
                    StatusClass::StatementTimeout,
                    failure.clone(),
                    None,
                    SnowflakeErrorCode::StatementTimeout,
                ),
                (
                    StatusClass::QueryFailure,
                    failure,
                    None,
                    SnowflakeErrorCode::StatementFailed,
                ),
                (
                    StatusClass::Running,
                    response_for_handle(RESP_202, &StatementHandle::new("another")),
                    None,
                    SnowflakeErrorCode::UpstreamError,
                ),
                (
                    StatusClass::Completed,
                    response_for_handle(RESP_200_SINGLE, &StatementHandle::new("another")),
                    None,
                    SnowflakeErrorCode::UpstreamError,
                ),
                (
                    StatusClass::Completed,
                    duplicate_children,
                    None,
                    SnowflakeErrorCode::UpstreamError,
                ),
                (
                    StatusClass::Completed,
                    b"not JSON".to_vec(),
                    None,
                    SnowflakeErrorCode::UpstreamError,
                ),
                (
                    StatusClass::Completed,
                    b"not JSON".to_vec(),
                    Some(1),
                    SnowflakeErrorCode::SafetyLimitExceeded,
                ),
                (
                    StatusClass::RateLimited,
                    RESP_202.to_vec(),
                    None,
                    SnowflakeErrorCode::RetryBudgetExhausted,
                ),
            ] {
                let transport = passive_transport(vec![Scripted::Ok(status, body)]);
                let (outcome, stats) = check_statement_status_with_auth(
                    &Cx::for_testing(),
                    &transport,
                    &mut fake_auth(),
                    fixture_handle(),
                    fast_poll_plan(2).with_result_byte_cap(cap),
                )
                .await;
                assert!(
                    matches!(&outcome, SnowflakeOutcome::Err(error) if error.code == expected),
                    "expected {expected:?}, got {outcome:?}"
                );
                assert_eq!(stats.polls, 1);
                if cap.is_some() {
                    assert_eq!(stats.result_bytes, 0);
                }
                assert!(transport.events().is_empty());
                assert_no_statement_mutation(&transport);
            }
        });
    }

    #[test]
    fn passive_status_and_fetch_refresh_once_without_submitting_or_cancelling() {
        asupersync::test_utils::run_test(|| async {
            for status_only in [false, true] {
                for rejected_again in [false, true] {
                    let body = response_for_handle(RESP_200_SINGLE, &fixture_handle());
                    let length = body.len() as u64;
                    let next = if rejected_again {
                        unauthorized()
                    } else {
                        Scripted::Ok(StatusClass::Completed, body)
                    };
                    let transport = passive_transport(vec![unauthorized(), next]);
                    let mut auth = FakeAuth::resigning();
                    let cx = Cx::for_testing();
                    let plan = fast_poll_plan(2).with_result_byte_cap(Some(length));
                    let (success, error, stats) = if status_only {
                        let (outcome, stats) = check_statement_status_with_auth(
                            &cx,
                            &transport,
                            &mut auth,
                            fixture_handle(),
                            plan,
                        )
                        .await;
                        (
                            matches!(&outcome, SnowflakeOutcome::Ok(_)),
                            match outcome {
                                SnowflakeOutcome::Err(error) => Some(error.code),
                                _ => None,
                            },
                            stats,
                        )
                    } else {
                        let (outcome, stats) = fetch_statement_with_auth(
                            &cx,
                            &transport,
                            &mut auth,
                            fixture_handle(),
                            plan,
                        )
                        .await;
                        (
                            matches!(&outcome, SnowflakeOutcome::Ok(_)),
                            match outcome {
                                SnowflakeOutcome::Err(error) => Some(error.code),
                                _ => None,
                            },
                            stats,
                        )
                    };
                    assert_eq!(success, !rejected_again);
                    assert_eq!(
                        error,
                        rejected_again.then_some(SnowflakeErrorCode::CredentialExpired)
                    );
                    assert_eq!(auth.resigns, 1);
                    assert_eq!(stats.polls, 2);
                    assert_eq!(stats.result_bytes, if rejected_again { 0 } else { length });
                    assert_eq!(
                        transport.auth_seen.borrow().as_slice(),
                        ["cred_gen0", "cred_gen1"]
                    );
                    assert_no_statement_mutation(&transport);
                }
            }
        });
    }

    #[test]
    fn passive_fetch_preserves_order_accounting_and_raw_fallback() {
        asupersync::test_utils::run_test(|| async {
            for mode in 0..4 {
                for concurrency in [1, 3] {
                    let transport = windowed_transport(1, &[1, 1]);
                    *transport.polls.borrow_mut() = vec![
                        Scripted::Ok(StatusClass::Running, RESP_202.to_vec()),
                        Scripted::Ok(StatusClass::Completed, multi_partition_body(1, &[1, 1])),
                    ];
                    let mut decoded = CollectingSink {
                        batches: Vec::new(),
                        refuse: false,
                    };
                    let mut raw = RawCollectingSink {
                        decline_raw: mode == 3,
                        ..Default::default()
                    };
                    let mut observer = CollectingObserver::default();
                    let sink: Option<&mut dyn RowSink> = match mode {
                        0 => None,
                        1 => Some(&mut decoded),
                        _ => Some(&mut raw),
                    };
                    let (outcome, stats) = fetch_statement_hooked(
                        &Cx::for_testing(),
                        &transport,
                        &mut fake_auth(),
                        fixture_handle(),
                        fast_poll_plan(3).with_partition_concurrency(concurrency),
                        StatementHooks {
                            sink,
                            observer: Some(&mut observer),
                        },
                    )
                    .await;
                    let SnowflakeOutcome::Ok(done) = outcome else {
                        panic!("mode={mode}, concurrency={concurrency}: {outcome:?}");
                    };
                    let values = match mode {
                        0 => column_values(&done),
                        1 => decoded
                            .batches
                            .iter()
                            .flatten()
                            .map(|row| row[0].clone().unwrap())
                            .collect(),
                        _ => raw.rows.iter().map(|row| row[0].clone().unwrap()).collect(),
                    };
                    assert_eq!(values, ["p0", "p1", "p2"]);
                    assert_eq!(stats.polls, 2);
                    assert_eq!(stats.partitions_fetched, 2);
                    assert!(stats.result_bytes > multi_partition_body(1, &[1, 1]).len() as u64);
                    assert_eq!(
                        observer.0.first(),
                        Some(&DriverEvent::Attached {
                            statement_handle: fixture_handle().as_str().to_owned(),
                        })
                    );
                    assert!(observer.0.iter().all(|event| !matches!(
                        event,
                        DriverEvent::Submitted { .. } | DriverEvent::RemoteCancel { .. }
                    )));
                    assert_no_statement_mutation(&transport);
                }
            }
        });
    }

    #[test]
    fn passive_fetch_failures_and_sink_refusal_never_cancel_the_existing_statement() {
        asupersync::test_utils::run_test(|| async {
            for scenario in [
                "network",
                "panic",
                "malformed",
                "identity",
                "partition",
                "bytes",
                "sink",
            ] {
                let inline = multi_partition_body(1, &[1]);
                let cap = (scenario == "bytes").then_some(inline.len() as u64 - 1);
                let response = match scenario {
                    "network" => Scripted::Err,
                    "panic" => Scripted::Panicked("status transport panic"),
                    "malformed" => Scripted::Ok(StatusClass::Completed, b"not JSON".to_vec()),
                    "identity" => Scripted::Ok(
                        StatusClass::Completed,
                        response_for_handle(&inline, &StatementHandle::new("another")),
                    ),
                    _ => Scripted::Ok(StatusClass::Completed, inline),
                };
                let transport = passive_transport(vec![response]);
                transport.script_partition(1, Scripted::Err);
                let mut observer = CollectingObserver::default();
                let mut sink = CollectingSink {
                    batches: Vec::new(),
                    refuse: scenario == "sink",
                };
                let (outcome, _) = fetch_statement_hooked(
                    &Cx::for_testing(),
                    &transport,
                    &mut fake_auth(),
                    fixture_handle(),
                    fast_poll_plan(3).with_result_byte_cap(cap),
                    StatementHooks {
                        sink: Some(&mut sink),
                        observer: Some(&mut observer),
                    },
                )
                .await;
                if scenario == "panic" {
                    assert!(
                        matches!(outcome, SnowflakeOutcome::Panicked(_)),
                        "{outcome:?}"
                    );
                } else {
                    let expected = match scenario {
                        "network" | "partition" => SnowflakeErrorCode::NetworkError,
                        "bytes" => SnowflakeErrorCode::SafetyLimitExceeded,
                        "sink" => SnowflakeErrorCode::UsageError,
                        _ => SnowflakeErrorCode::UpstreamError,
                    };
                    assert!(
                        matches!(&outcome, SnowflakeOutcome::Err(error) if error.code == expected),
                        "{scenario}: {outcome:?}"
                    );
                }
                assert!(observer.0.iter().all(|event| !matches!(
                    event,
                    DriverEvent::Submitted { .. } | DriverEvent::RemoteCancel { .. }
                )));
                assert_no_statement_mutation(&transport);
            }
        });
    }

    #[test]
    fn passive_poll_quota_and_caller_cancellation_only_stop_observation() {
        asupersync::test_utils::run_test(|| async {
            for user_cancel in [false, true] {
                let transport =
                    passive_transport(vec![Scripted::Ok(StatusClass::Running, RESP_202.to_vec())]);
                transport.cancel_with_poll_response.set(user_cancel);
                let (outcome, stats) = fetch_statement_with_auth(
                    &Cx::for_testing(),
                    &transport,
                    &mut fake_auth(),
                    fixture_handle(),
                    fast_poll_plan(1),
                )
                .await;
                let expected = if user_cancel {
                    CancelKind::User
                } else {
                    CancelKind::PollQuota
                };
                assert!(
                    matches!(&outcome, SnowflakeOutcome::Cancelled(reason) if reason.kind == expected),
                    "{outcome:?}"
                );
                assert_eq!(stats.polls, 1);
                assert_no_statement_mutation(&transport);
            }
        });
    }

    #[test]
    fn page_fetch_observes_one_handle_and_gets_only_its_intersecting_partitions() {
        asupersync::test_utils::run_test(|| async {
            let handle = "01b2c3d4-0000-0000-0000-000000000002";
            let body = multi_partition_body(2, &[3, 2, 2]);
            let transport = passive_transport(vec![Scripted::Ok(StatusClass::Completed, body)]);
            transport.script_partition(2, partition_body(2, 2));
            transport.script_partition(3, partition_body(3, 2));
            let page = crate::lifecycle::RowPage {
                offset: 6,
                limit: std::num::NonZeroUsize::new(2).unwrap(),
            };
            let (outcome, stats) = fetch_statement_page(
                &Cx::for_testing(),
                &transport,
                &mut fake_auth(),
                StatementHandle::new(handle),
                fast_poll_plan(1)
                    .with_row_cap(Some(2))
                    .with_partition_concurrency(1),
                page,
                None,
            )
            .await;
            let SnowflakeOutcome::Ok(result) = outcome else {
                panic!("page failed: {outcome:?}")
            };
            assert_eq!(
                result.rows,
                vec![vec![Some("p2".to_owned())], vec![Some("p3".to_owned())]]
            );
            assert_eq!(result.fetched_rows, 6);
            assert_eq!(result.fetched_partitions, 3);
            assert_eq!(stats.polls, 1);
            assert_eq!(stats.partitions_fetched, 2);
            assert_eq!(transport.events(), ["start2", "done2", "start3", "done3"]);
            assert_no_statement_mutation(&transport);
        });
    }

    #[test]
    fn passive_aggregate_fetches_single_or_ordered_batch_results_with_shared_quotas() {
        const PARENT: &str = "01b2c3d4-0000-0000-0000-0000000000a0";
        const FIRST: &str = "01b2c3d4-0000-0000-0000-0000000000a1";
        const SECOND: &str = "01b2c3d4-0000-0000-0000-0000000000a2";
        asupersync::test_utils::run_test(|| async {
            let parent = multi_parent(&[FIRST, SECOND]);
            let first = one_value_result(FIRST, "first");
            let second = one_value_result(SECOND, "second");
            let Scripted::Ok(_, ref first_body) = first else {
                unreachable!()
            };
            let Scripted::Ok(_, ref second_body) = second else {
                unreachable!()
            };
            let prefix = (parent.len() + first_body.len()) as u64;
            let total = prefix + second_body.len() as u64;
            for (polls, byte_cap) in [
                (3, Some(total)),
                (2, None),
                (3, Some(prefix)),
                (3, Some(total - 1)),
            ] {
                let transport = passive_transport(vec![
                    Scripted::Ok(StatusClass::Completed, parent.clone()),
                    first.clone(),
                    second.clone(),
                ]);
                let mut observer = CollectingObserver::default();
                let (outcome, stats) = fetch_statement_results_hooked(
                    &Cx::for_testing(),
                    &transport,
                    &mut fake_auth(),
                    StatementHandle::new(PARENT),
                    fast_poll_plan(polls).with_result_byte_cap(byte_cap),
                    Some(&mut observer),
                )
                .await;
                if byte_cap == Some(total) {
                    let SnowflakeOutcome::Ok(done) = outcome else {
                        panic!("{outcome:?}")
                    };
                    assert_eq!(
                        done.statements
                            .iter()
                            .map(column_values)
                            .collect::<Vec<_>>(),
                        [["first"], ["second"]]
                    );
                    assert_eq!(stats.result_bytes, total);
                    assert_eq!(
                        transport.polled.borrow().as_slice(),
                        [PARENT, FIRST, SECOND]
                    );
                } else if polls == 2 {
                    assert!(
                        matches!(outcome, SnowflakeOutcome::Cancelled(reason) if reason.kind == CancelKind::PollQuota)
                    );
                    assert_eq!(stats.result_bytes, prefix);
                    assert_eq!(transport.polled.borrow().as_slice(), [PARENT, FIRST]);
                } else {
                    assert!(
                        matches!(outcome, SnowflakeOutcome::Err(error) if error.code == SnowflakeErrorCode::SafetyLimitExceeded)
                    );
                    assert_eq!(stats.result_bytes, prefix);
                    assert_eq!(stats.polls, if byte_cap == Some(prefix) { 2 } else { 3 });
                }
                assert_eq!(
                    observer
                        .0
                        .iter()
                        .filter(|event| matches!(event, DriverEvent::Attached { .. }))
                        .count(),
                    1
                );
                assert_no_statement_mutation(&transport);
            }
            let transport = passive_transport(vec![one_value_result(FIRST, "single")]);
            let (outcome, stats) = fetch_statement_results_hooked(
                &Cx::for_testing(),
                &transport,
                &mut fake_auth(),
                StatementHandle::new(FIRST),
                fast_poll_plan(1),
                None,
            )
            .await;
            let SnowflakeOutcome::Ok(done) = outcome else {
                panic!("{outcome:?}")
            };
            assert_eq!(column_values(&done.parent), ["single"]);
            assert!(done.statements.is_empty());
            assert_eq!(stats.polls, 1);
            assert_no_statement_mutation(&transport);
        });
    }

    #[test]
    fn passive_batch_validates_the_entire_inventory_before_fetching_children() {
        const PARENT: &str = "01b2c3d4-0000-0000-0000-0000000000a0";
        asupersync::test_utils::run_test(|| async {
            for handles in [["child", "child"], ["child", PARENT], ["child", "../bad"]] {
                let transport = passive_transport(vec![Scripted::Ok(
                    StatusClass::Completed,
                    multi_parent(&handles),
                )]);
                let (outcome, stats) = fetch_statement_results_hooked(
                    &Cx::for_testing(),
                    &transport,
                    &mut fake_auth(),
                    StatementHandle::new(PARENT),
                    fast_poll_plan(3),
                    None,
                )
                .await;
                assert!(
                    matches!(outcome, SnowflakeOutcome::Err(error) if error.code == SnowflakeErrorCode::UpstreamError)
                );
                assert_eq!(stats.polls, 1);
                assert_eq!(transport.polled.borrow().as_slice(), [PARENT]);
                assert_no_statement_mutation(&transport);
            }
        });
    }

    #[test]
    fn invalid_batch_responses_never_reach_progress_or_either_sink() {
        asupersync::test_utils::run_test(|| async {
            for raw in [false, true] {
                for (passive, pending, children) in [
                    (false, false, ["a", "b"]),
                    (false, true, ["a", "b"]),
                    (true, true, ["a", "a"]),
                    (true, true, ["a", "bad/handle"]),
                ] {
                    let result = Scripted::Ok(
                        StatusClass::Completed,
                        response_for_handle(&multi_parent(&children), &fixture_handle()),
                    );
                    let transport = if passive {
                        passive_transport(vec![result])
                    } else if pending {
                        let transport = FakeTransport::new(Scripted::Ok(
                            StatusClass::Running,
                            RESP_202.to_vec(),
                        ));
                        transport.polls.borrow_mut().push(result);
                        transport
                    } else {
                        FakeTransport::new(result)
                    };
                    let mut observer = CollectingObserver::default();
                    let mut sink = IntegritySink {
                        raw,
                        batches: Vec::new(),
                    };
                    let hooks = StatementHooks {
                        sink: Some(&mut sink),
                        observer: Some(&mut observer),
                    };
                    let cx = Cx::for_testing();
                    let (outcome, stats) = if passive {
                        fetch_statement_hooked(
                            &cx,
                            &transport,
                            &mut fake_auth(),
                            fixture_handle(),
                            fast_poll_plan(1),
                            hooks,
                        )
                        .await
                    } else {
                        run_statement_hooked(
                            &cx,
                            &transport,
                            &mut fake_auth(),
                            SubmitStatementRequest::new("select 1"),
                            SubmitQueryParams::default(),
                            fast_poll_plan(1),
                            hooks,
                        )
                        .await
                    };
                    assert!(matches!(outcome, SnowflakeOutcome::Err(error)
                        if error.code == SnowflakeErrorCode::UpstreamError
                            && !error.message.contains("bad/handle")));
                    assert_eq!(stats.polls, u32::from(pending));
                    assert!(sink.batches.is_empty());
                    assert!(observer.0.iter().all(|event| !matches!(
                        event,
                        DriverEvent::PartitionFetched { .. } | DriverEvent::Completed { .. }
                    )));
                    if passive {
                        assert_no_statement_mutation(&transport);
                    }
                    assert!(transport.orphan_cancels.borrow().is_empty());
                    assert!(transport.dropped_cancels.borrow().is_empty());
                    assert!(transport.events().is_empty());
                }
            }
        });
    }

    #[test]
    fn nested_batch_stops_before_delivering_the_child_or_fetching_its_sibling() {
        const PARENT: &str = "01b2c3d4-0000-0000-0000-0000000000a0";
        asupersync::test_utils::run_test(|| async {
            for passive in [false, true] {
                let parent =
                    Scripted::Ok(StatusClass::Completed, multi_parent(&["first", "second"]));
                let nested = Scripted::Ok(
                    StatusClass::Completed,
                    response_for_handle(
                        &multi_parent(&["grandchild"]),
                        &StatementHandle::new("first"),
                    ),
                );
                let transport = if passive {
                    passive_transport(vec![parent, nested])
                } else {
                    let transport = FakeTransport::new(parent);
                    transport.polls.borrow_mut().push(nested);
                    transport
                };
                let mut observer = CollectingObserver::default();
                let cx = Cx::for_testing();
                let (outcome, _) = if passive {
                    fetch_statement_results_hooked(
                        &cx,
                        &transport,
                        &mut fake_auth(),
                        StatementHandle::new(PARENT),
                        fast_poll_plan(5),
                        Some(&mut observer),
                    )
                    .await
                } else {
                    run_multi_statement_hooked(
                        &cx,
                        &transport,
                        &mut fake_auth(),
                        SubmitStatementRequest::new("select 1; select 2"),
                        SubmitQueryParams::default(),
                        fast_poll_plan(5),
                        Some(&mut observer),
                    )
                    .await
                };
                assert!(matches!(outcome, SnowflakeOutcome::Err(error)
                    if error.code == SnowflakeErrorCode::UpstreamError));
                let polls = transport.polled.borrow();
                if passive {
                    assert_no_statement_mutation(&transport);
                    assert_eq!(polls.as_slice(), [PARENT, "first"]);
                } else {
                    assert_eq!(polls.as_slice(), ["first"]);
                }
                assert_eq!(
                    observer
                        .0
                        .iter()
                        .filter(|event| matches!(event, DriverEvent::Completed { .. }))
                        .count(),
                    1,
                    "only the top-level parent completed"
                );
                assert!(transport.events().is_empty());
                assert!(transport.orphan_cancels.borrow().is_empty());
                assert!(transport.dropped_cancels.borrow().is_empty());
            }
        });
    }

    #[test]
    fn low_level_submissions_respect_the_declared_result_shape() {
        asupersync::test_utils::run_test(|| async {
            for count in ["0", "1", "2", "3", "invalid"] {
                let mut request = SubmitStatementRequest::new("select 1; select 2");
                request.parameters = Some(BTreeMap::from([(
                    "multi_statement_count".to_owned(),
                    count.to_owned(),
                )]));
                let transport = FakeTransport::new(Scripted::Ok(
                    StatusClass::Completed,
                    multi_parent(&["first", "second"]),
                ));
                let outcome = run_statement(
                    &Cx::for_testing(),
                    &transport,
                    fake_auth(),
                    request,
                    SubmitQueryParams::default(),
                    fast_poll_plan(1),
                )
                .await;
                match count {
                    "0" | "2" => assert!(matches!(outcome, SnowflakeOutcome::Ok(done)
                        if done.result_set.is_multi_statement())),
                    "invalid" => {
                        assert!(matches!(outcome, SnowflakeOutcome::Err(error)
                            if error.code == SnowflakeErrorCode::UsageError));
                        assert!(transport.submit_queries.borrow().is_empty());
                    }
                    _ => assert!(matches!(outcome, SnowflakeOutcome::Err(error)
                        if error.code == SnowflakeErrorCode::UpstreamError)),
                }
                assert!(transport.events().is_empty());
                assert!(transport.polled.borrow().is_empty());
            }
        });
    }

    #[test]
    fn passive_authority_refuses_every_mutating_transport_entry_point() {
        asupersync::test_utils::run_test(|| async {
            let transport = passive_transport(Vec::new());
            let recorder = CancelRecorder::passive(&transport);
            let cx = Cx::for_testing();
            let request = SubmitHttpRequest {
                route: TransportRoute::Submit,
                auth: fake_auth(),
                body: b"must never be sent".to_vec(),
                retry_resubmit: false,
            };
            assert!(
                matches!(recorder.submit_statement(&cx, request.clone()).await,
                SnowflakeOutcome::Err(error) if error.code == SnowflakeErrorCode::MutationRefused)
            );
            let _ = recorder
                .cancel_after_local_cancel(
                    &cx,
                    fake_auth(),
                    fixture_handle(),
                    CancelReason::user("observer stopped"),
                )
                .await;
            let _ = recorder
                .cancel_orphaned_statement(&cx, fake_auth(), fixture_handle())
                .await;
            recorder.cancel_on_drop(fake_auth(), fixture_handle());
            recorder.cancel_pending_submit_on_drop(request);
            assert!(recorder.cancels.lock().expect("event log").is_empty());
            let mut guard = DropGuard::new(&recorder, false);
            guard.arm(&cx, &fake_auth(), &Progress::PollAgain(fixture_handle()));
            assert!(guard.armed.is_none());
            assert!(guard.lease.is_none());
            drop(guard);
            assert_no_statement_mutation(&transport);
        });
    }

    #[test]
    fn dropping_a_passive_partition_fetch_does_not_cancel_or_replay() {
        let transport = windowed_transport(1, &[1]);
        transport.polls.borrow_mut().push(Scripted::Ok(
            StatusClass::Completed,
            multi_partition_body(1, &[1]),
        ));
        transport.yield_once.set(true);
        let cx = Cx::for_testing();
        let mut auth = fake_auth();
        {
            let fetch = std::pin::pin!(fetch_statement_with_auth(
                &cx,
                &transport,
                &mut auth,
                fixture_handle(),
                fast_poll_plan(2),
            ));
            assert!(poll_once(fetch).is_pending());
            assert_eq!(transport.events(), ["start1"]);
        }
        assert_no_statement_mutation(&transport);
    }

    /// Reality-check bead L1: the parent lists the statement handles; each
    /// statement is fetched by its handle, in order, and assembled on its own.
    #[test]
    fn a_multi_statement_request_fetches_each_statement_by_handle_in_order() {
        asupersync::test_utils::run_test(|| async {
            const FIRST: &str = "01b2c3d4-0000-0000-0000-0000000000a1";
            const SECOND: &str = "01b2c3d4-0000-0000-0000-0000000000a2";
            let transport = FakeTransport::new(Scripted::Ok(
                StatusClass::Completed,
                multi_parent(&[FIRST, SECOND]),
            ));
            *transport.polls.borrow_mut() = vec![
                one_value_result(FIRST, "first"),
                one_value_result(SECOND, "second"),
            ];
            let cx = Cx::for_testing();
            let (outcome, stats) = run_multi_statement_hooked(
                &cx,
                &transport,
                &mut fake_auth(),
                SubmitStatementRequest::new("select 'first'; select 'second'"),
                SubmitQueryParams::default(),
                fast_poll_plan(5),
                None,
            )
            .await;
            let result = match outcome {
                SnowflakeOutcome::Ok(result) => result,
                other => panic!("expected both statements, got {other:?}"),
            };
            let values: Vec<Vec<String>> = result.statements.iter().map(column_values).collect();
            assert_eq!(values, [["first"], ["second"]]);
            assert_eq!(
                result.parent.rows,
                [[Some(
                    "Multiple statements executed successfully.".to_owned()
                )]]
            );
            assert_eq!(transport.polled.borrow().as_slice(), [FIRST, SECOND]);
            assert_eq!(stats.polls, 2);
            // The parent's listed partitions were not fetched.
            assert!(transport.events().is_empty(), "{:?}", transport.events());
            assert!(transport.orphan_cancels.borrow().is_empty());
        });
    }

    #[test]
    fn a_multi_statement_parent_without_handles_is_an_upstream_error() {
        asupersync::test_utils::run_test(|| async {
            let transport = FakeTransport::new(Scripted::Ok(
                StatusClass::Completed,
                RESP_200_SINGLE.to_vec(),
            ));
            let cx = Cx::for_testing();
            let (outcome, _) = run_multi_statement_hooked(
                &cx,
                &transport,
                &mut fake_auth(),
                SubmitStatementRequest::new("select 1; select 2"),
                SubmitQueryParams::default(),
                fast_poll_plan(5),
                None,
            )
            .await;
            let error = match outcome {
                SnowflakeOutcome::Err(error) => error,
                other => panic!("expected an error, got {other:?}"),
            };
            assert_eq!(error.code, SnowflakeErrorCode::UpstreamError);
            assert!(transport.polled.borrow().is_empty());
        });
    }

    #[test]
    fn a_malformed_batch_inventory_is_rejected_before_any_child_poll() {
        const PARENT: &str = "01b2c3d4-0000-0000-0000-0000000000a0";
        const FIRST: &str = "01b2c3d4-0000-0000-0000-0000000000a1";
        const SECOND: &str = "01b2c3d4-0000-0000-0000-0000000000a2";
        for handles in [
            vec![FIRST],
            vec![FIRST, SECOND, "extra"],
            vec![FIRST, FIRST],
            vec![FIRST, PARENT],
            vec![FIRST, ""],
            vec![FIRST, "bad/handle"],
        ] {
            asupersync::test_utils::run_test(move || async move {
                let mut request = SubmitStatementRequest::new("select 1; select 2");
                request.parameters = Some(BTreeMap::from([(
                    "MULTI_STATEMENT_COUNT".to_owned(),
                    "2".to_owned(),
                )]));
                let transport = FakeTransport::new(Scripted::Ok(
                    StatusClass::Completed,
                    multi_parent(&handles),
                ));
                let (outcome, stats) = run_multi_statement_hooked(
                    &Cx::for_testing(),
                    &transport,
                    &mut fake_auth(),
                    request,
                    SubmitQueryParams::default(),
                    fast_poll_plan(5),
                    None,
                )
                .await;
                assert!(matches!(outcome, SnowflakeOutcome::Err(error)
                    if error.code == SnowflakeErrorCode::UpstreamError));
                assert!(transport.polled.borrow().is_empty());
                assert_eq!(stats.polls, 0);
            });
        }
    }

    #[test]
    fn a_multi_statement_child_cannot_return_another_childs_results() {
        asupersync::test_utils::run_test(|| async {
            const FIRST: &str = "01b2c3d4-0000-0000-0000-0000000000a1";
            const SECOND: &str = "01b2c3d4-0000-0000-0000-0000000000a2";
            let transport = FakeTransport::new(Scripted::Ok(
                StatusClass::Completed,
                multi_parent(&[FIRST, SECOND]),
            ));
            transport
                .polls
                .borrow_mut()
                .push(one_value_result(SECOND, "private-other-child-row"));
            let (outcome, stats) = run_multi_statement_hooked(
                &Cx::for_testing(),
                &transport,
                &mut fake_auth(),
                SubmitStatementRequest::new("select 'first'; select 'second'"),
                SubmitQueryParams::default(),
                fast_poll_plan(5),
                None,
            )
            .await;
            let error = match outcome {
                SnowflakeOutcome::Err(error) => error,
                other => panic!("expected a child identity error, got {other:?}"),
            };
            assert_eq!(error.code, SnowflakeErrorCode::UpstreamError);
            assert!(error.message.contains("does not match"));
            assert!(!error.message.contains("private-other-child-row"));
            assert_eq!(transport.polled.borrow().as_slice(), [FIRST]);
            assert_eq!(stats.polls, 1);
            assert_eq!(
                transport.orphan_cancels.borrow().as_slice(),
                [StatementHandle::new(FIRST)],
                "only the requested child remains our cleanup obligation"
            );
            assert!(transport.orphan_cleanup_finished.get());
            assert!(transport.events().is_empty());
            assert!(transport.dropped_cancels.borrow().is_empty());
        });
    }

    #[test]
    fn a_failing_statement_fails_the_multi_statement_request_before_any_fetch() {
        asupersync::test_utils::run_test(|| async {
            let failure = serde_json::json!({
                "code": "100132",
                "sqlState": "P0000",
                "message": "JavaScript execution error: Uncaught Execution of multiple statements failed on statement \"select * from missing_table\"",
                "statementHandle": "01b2c3d4-0000-0000-0000-0000000000a0",
            });
            let transport = FakeTransport::new(Scripted::Ok(
                StatusClass::QueryFailure,
                serde_json::to_vec(&failure).unwrap_or_default(),
            ));
            let cx = Cx::for_testing();
            let (outcome, _) = run_multi_statement_hooked(
                &cx,
                &transport,
                &mut fake_auth(),
                SubmitStatementRequest::new("select 1; select * from missing_table"),
                SubmitQueryParams::default(),
                fast_poll_plan(5),
                None,
            )
            .await;
            let error = match outcome {
                SnowflakeOutcome::Err(error) => error,
                other => panic!("expected the statement failure, got {other:?}"),
            };
            assert_eq!(error.code, SnowflakeErrorCode::StatementFailed);
            assert!(error.message.contains("missing_table"), "{}", error.message);
            assert!(transport.polled.borrow().is_empty());
        });
    }

    #[test]
    fn window_fetches_partitions_concurrently_and_assembles_in_order() {
        asupersync::test_utils::run_test(|| async {
            let transport = windowed_transport(1, &[1, 1, 1, 1, 1]);
            transport.yield_once.set(true);
            let cx = Cx::for_testing();
            let (outcome, stats) = run_statement_with_stats(
                &cx,
                &transport,
                fake_auth(),
                SubmitStatementRequest::new("select 1"),
                SubmitQueryParams::default(),
                fast_poll_plan(5).with_partition_concurrency(3),
            )
            .await;
            let done = match outcome {
                SnowflakeOutcome::Ok(done) => done,
                other => {
                    assert!(
                        matches!(other, SnowflakeOutcome::Ok(_)),
                        "expected completion, got {other:?}"
                    );
                    return;
                }
            };
            assert_eq!(
                column_values(&done),
                vec!["p0", "p1", "p2", "p3", "p4", "p5"]
            );
            assert_eq!(done.fetched_partitions, 6);
            assert_eq!(done.total_partitions, 6);
            assert!(!done.is_partial());
            assert_eq!(stats.partitions_fetched, 5);
            // Window [1,2,3] was fully in flight before any of it resolved, then
            // window [4,5] likewise.
            assert_eq!(
                transport.events(),
                vec![
                    "start1", "start2", "start3", "done1", "done2", "done3", "start4", "start5",
                    "done4", "done5"
                ]
            );
        });
    }

    #[test]
    fn partition_window_terminal_outcomes_release_unanswered_siblings() {
        for passive in [false, true] {
            for failed_partition in [1, 3] {
                for failure in ["network", "cancelled", "panic", "http404", "http503"] {
                    let transport = windowed_transport(1, &[1, 1, 1, 1]);
                    let unanswered = 4 - failed_partition;
                    transport.partitions.borrow_mut().remove(&unanswered);
                    transport.pending_partitions.borrow_mut().push(unanswered);
                    let answer = match failure {
                        "network" => Scripted::Err,
                        "cancelled" => {
                            Scripted::Cancelled(CancelReason::user("partition download stopped"))
                        }
                        "panic" => Scripted::Panicked("partition download panic"),
                        "http404" => Scripted::Ok(
                            StatusClass::Unexpected,
                            b"untrusted partition error body".to_vec(),
                        ),
                        "http503" => Scripted::Ok(
                            StatusClass::ServerErrorRetryable,
                            b"untrusted partition error body".to_vec(),
                        ),
                        _ => unreachable!("enumerated failure"),
                    };
                    transport
                        .partitions
                        .borrow_mut()
                        .insert(failed_partition, VecDeque::from([answer]));
                    if passive {
                        transport.polls.borrow_mut().push(Scripted::Ok(
                            StatusClass::Completed,
                            multi_partition_body(1, &[1, 1, 1, 1]),
                        ));
                    }
                    let cx = Cx::for_testing();
                    let mut auth = fake_auth();
                    let mut sink = CollectingSink {
                        batches: Vec::new(),
                        refuse: false,
                    };
                    let (outcome, stats) = {
                        let running = std::pin::pin!(async {
                            let plan = fast_poll_plan(5).with_partition_concurrency(3);
                            if passive {
                                fetch_statement_streaming(
                                    &cx,
                                    &transport,
                                    &mut auth,
                                    fixture_handle(),
                                    plan,
                                    &mut sink,
                                )
                                .await
                            } else {
                                run_statement_streaming(
                                    &cx,
                                    &transport,
                                    &mut auth,
                                    SubmitStatementRequest::new("select 1"),
                                    SubmitQueryParams::default(),
                                    plan,
                                    &mut sink,
                                )
                                .await
                            }
                        });
                        let Poll::Ready(result) = poll_once(running) else {
                            panic!(
                                "{failure} in partition {failed_partition} waited for an unanswered sibling (passive={passive})"
                            );
                        };
                        result
                    };
                    match (&outcome, failure) {
                        (SnowflakeOutcome::Err(error), "network") => {
                            let expected = FakeTransport::transport_error();
                            assert_eq!(error.code, expected.code);
                            assert_eq!(error.message, expected.message);
                        }
                        (SnowflakeOutcome::Err(error), "http404" | "http503") => {
                            assert_eq!(error.code, SnowflakeErrorCode::UpstreamError);
                            assert_eq!(
                                error.message,
                                format!("partition {failed_partition} returned a non-200 status")
                            );
                        }
                        (SnowflakeOutcome::Cancelled(reason), "cancelled") => {
                            assert_eq!(reason.kind, CancelKind::User);
                        }
                        (SnowflakeOutcome::Panicked(payload), "panic") => {
                            assert_eq!(payload.message(), "partition download panic");
                        }
                        _ => panic!("lost the original {failure} outcome: {outcome:?}"),
                    }
                    assert_eq!(stats.partitions_fetched, 3);
                    let events = transport.events();
                    assert!(events.contains(&format!("drop{unanswered}")), "{events:?}");
                    assert!(!events.contains(&"start4".to_owned()), "{events:?}");
                    assert_eq!(sink.batches, [vec![vec![Some("p0".to_owned())]]]);
                    if passive {
                        assert_no_statement_mutation(&transport);
                    } else if failure == "cancelled" {
                        assert_eq!(
                            *transport.cancels_after_local.borrow(),
                            [(fixture_handle(), CancelKind::User)]
                        );
                        assert!(transport.orphan_cancels.borrow().is_empty());
                    } else {
                        assert_eq!(*transport.orphan_cancels.borrow(), [fixture_handle()]);
                        assert!(transport.orphan_cleanup_finished.get());
                        assert!(transport.cancels_after_local.borrow().is_empty());
                    }
                    assert!(transport.dropped_cancels.borrow().is_empty());
                    assert!(transport.dropped_submits.borrow().is_empty());
                }
            }
        }
    }

    #[test]
    fn partition_window_cancellation_releases_pending_gets_and_authentication_refetch() {
        for passive in [false, true] {
            for refetch in [false, true] {
                let transport = windowed_transport(1, &[1, 1, 1, 1]);
                if refetch {
                    transport
                        .partitions
                        .borrow_mut()
                        .insert(1, VecDeque::from([unauthorized()]));
                    transport.pending_partitions.borrow_mut().push(1);
                } else {
                    for partition in 1..=3 {
                        transport.partitions.borrow_mut().remove(&partition);
                        transport.pending_partitions.borrow_mut().push(partition);
                    }
                }
                if passive {
                    transport.polls.borrow_mut().push(Scripted::Ok(
                        StatusClass::Completed,
                        multi_partition_body(1, &[1, 1, 1, 1]),
                    ));
                }
                let cx = Cx::for_testing();
                let mut auth = FakeAuth::resigning();
                let mut sink = CollectingSink {
                    batches: Vec::new(),
                    refuse: false,
                };
                let (outcome, stats) = {
                    let mut running = std::pin::pin!(async {
                        let plan = fast_poll_plan(5).with_partition_concurrency(3);
                        if passive {
                            fetch_statement_streaming(
                                &cx,
                                &transport,
                                &mut auth,
                                fixture_handle(),
                                plan,
                                &mut sink,
                            )
                            .await
                        } else {
                            run_statement_streaming(
                                &cx,
                                &transport,
                                &mut auth,
                                SubmitStatementRequest::new("select 1"),
                                SubmitQueryParams::default(),
                                plan,
                                &mut sink,
                            )
                            .await
                        }
                    });
                    assert!(poll_once(running.as_mut()).is_pending());
                    cx.cancel_with(CancelKind::User, Some("stop the result download"));
                    let Poll::Ready(result) = poll_once(running) else {
                        panic!(
                            "cancellation waited for an unanswered partition GET (passive={passive}, refetch={refetch})"
                        );
                    };
                    result
                };
                assert!(
                    matches!(outcome, SnowflakeOutcome::Cancelled(reason) if reason.kind == CancelKind::User)
                );
                assert_eq!(stats.partitions_fetched, if refetch { 4 } else { 3 });
                assert_eq!(auth.resigns, if refetch { 1 } else { 0 });
                let dropped = transport
                    .partition_events
                    .borrow()
                    .iter()
                    .filter_map(|(event, partition)| (*event == "drop").then_some(*partition))
                    .collect::<Vec<_>>();
                assert_eq!(dropped, if refetch { vec![1] } else { vec![1, 2, 3] });
                assert!(!transport.events().contains(&"start4".to_owned()));
                assert_eq!(sink.batches, [vec![vec![Some("p0".to_owned())]]]);
                if passive {
                    assert_no_statement_mutation(&transport);
                } else {
                    assert_eq!(
                        *transport.cancels_after_local.borrow(),
                        [(fixture_handle(), CancelKind::User)]
                    );
                    assert_eq!(
                        *transport.local_cancel_auth.borrow(),
                        [if refetch { "cred_gen1" } else { "cred_gen0" }]
                    );
                    assert!(transport.orphan_cancels.borrow().is_empty());
                }
                assert!(transport.dropped_cancels.borrow().is_empty());
                assert!(transport.dropped_submits.borrow().is_empty());
            }
        }
    }

    #[test]
    fn partition_window_unauthorized_response_preserves_pending_siblings_and_row_order() {
        let transport = windowed_transport(1, &[1, 1, 1]);
        transport
            .partitions
            .borrow_mut()
            .insert(1, VecDeque::from([unauthorized(), partition_body(1, 1)]));
        transport.partitions.borrow_mut().remove(&3);
        transport.pending_partitions.borrow_mut().push(3);
        let cx = Cx::for_testing();
        let mut auth = FakeAuth::resigning();
        let (outcome, stats) = {
            let mut running = std::pin::pin!(run_statement_with_auth(
                &cx,
                &transport,
                &mut auth,
                SubmitStatementRequest::new("select 1"),
                SubmitQueryParams::default(),
                fast_poll_plan(5).with_partition_concurrency(3),
            ));
            assert!(poll_once(running.as_mut()).is_pending());
            assert_eq!(
                transport.events(),
                ["start1", "done1", "start2", "done2", "start3"]
            );
            transport.script_partition(3, partition_body(3, 1));
            let Poll::Ready(result) = poll_once(running) else {
                panic!("the released sibling and the single authentication retry both answered");
            };
            result
        };
        let SnowflakeOutcome::Ok(done) = outcome else {
            panic!("401 must remain recoverable: {outcome:?}");
        };
        assert_eq!(column_values(&done), ["p0", "p1", "p2", "p3"]);
        assert_eq!(stats.partitions_fetched, 4);
        assert_eq!(auth.resigns, 1);
        assert_eq!(
            transport.events(),
            [
                "start1", "done1", "start2", "done2", "start3", "done3", "start1", "done1"
            ]
        );
        assert!(transport.cancels_after_local.borrow().is_empty());
        assert!(transport.orphan_cancels.borrow().is_empty());
        assert!(transport.dropped_cancels.borrow().is_empty());
    }

    #[test]
    fn partition_concurrency_one_is_strictly_sequential() {
        asupersync::test_utils::run_test(|| async {
            let transport = windowed_transport(1, &[1, 1, 1]);
            transport.yield_once.set(true);
            let cx = Cx::for_testing();
            let (outcome, _) = run_statement_with_stats(
                &cx,
                &transport,
                fake_auth(),
                SubmitStatementRequest::new("select 1"),
                SubmitQueryParams::default(),
                fast_poll_plan(5).with_partition_concurrency(1),
            )
            .await;
            assert!(matches!(outcome, SnowflakeOutcome::Ok(_)), "{outcome:?}");
            assert_eq!(
                transport.events(),
                vec!["start1", "done1", "start2", "done2", "start3", "done3"]
            );
        });
    }

    #[test]
    fn row_cap_stops_fetching_early_and_reports_a_partial_prefix() {
        asupersync::test_utils::run_test(|| async {
            // 1 inline row + 5 partitions of 1 row; the caller wants 3 rows.
            let transport = windowed_transport(1, &[1, 1, 1, 1, 1]);
            let cx = Cx::for_testing();
            let (outcome, stats) = run_statement_with_stats(
                &cx,
                &transport,
                fake_auth(),
                SubmitStatementRequest::new("select 1"),
                SubmitQueryParams::default(),
                fast_poll_plan(5)
                    .with_partition_concurrency(1)
                    .with_row_cap(Some(3)),
            )
            .await;
            let done = match outcome {
                SnowflakeOutcome::Ok(done) => done,
                other => {
                    assert!(
                        matches!(other, SnowflakeOutcome::Ok(_)),
                        "expected completion, got {other:?}"
                    );
                    return;
                }
            };
            assert_eq!(column_values(&done), vec!["p0", "p1", "p2"]);
            assert!(done.is_partial());
            assert_eq!(done.fetched_partitions, 3);
            assert_eq!(done.total_partitions, 6);
            assert_eq!(done.result_set.result_set_meta_data.num_rows, 6);
            assert_eq!(
                stats.partitions_fetched, 2,
                "partitions 3..5 were never fetched"
            );
            assert_eq!(
                transport.events(),
                vec!["start1", "done1", "start2", "done2"]
            );
            assert!(transport.orphan_cancels.borrow().is_empty());
        });
    }

    #[test]
    fn row_cap_only_fetches_the_concurrent_prefix_needed() {
        asupersync::test_utils::run_test(|| async {
            // The cap falls inside partition 3, after an empty partition.
            // Partition 4 cannot contribute to the prefix and would fail.
            // The exact byte allowance also rules out processing extra bodies.
            let counts = [1, 0, 3, 1, 1];
            let transport = windowed_transport(1, &counts);
            transport.partitions.borrow_mut().remove(&4);
            transport.yield_once.set(true);
            let mut bytes = multi_partition_body(1, &counts).len() as u64;
            for (index, count) in counts.iter().take(3).enumerate() {
                let Scripted::Ok(_, body) = partition_body(index as u32 + 1, *count) else {
                    unreachable!("completed partition fixture")
                };
                bytes += body.len() as u64;
            }
            let (outcome, stats) = run_statement_with_stats(
                &Cx::for_testing(),
                &transport,
                fake_auth(),
                SubmitStatementRequest::new("select 1"),
                SubmitQueryParams::default(),
                fast_poll_plan(5)
                    .with_partition_concurrency(4)
                    .with_result_byte_cap(Some(bytes))
                    .with_row_cap(Some(3)),
            )
            .await;
            let SnowflakeOutcome::Ok(done) = outcome else {
                panic!("capped prefix should complete: {outcome:?}");
            };
            assert_eq!(column_values(&done), ["p0", "p1", "p3", "p3", "p3"]);
            assert!(done.is_partial());
            assert_eq!(done.fetched_partitions, 4);
            assert_eq!(stats.partitions_fetched, 3);
            assert_eq!(stats.result_bytes, bytes);
            assert_eq!(
                transport.events(),
                ["start1", "start2", "start3", "done1", "done2", "done3"]
            );
            assert!(transport.orphan_cancels.borrow().is_empty());
        });
    }

    #[test]
    fn row_cap_never_cuts_a_result_that_fits() {
        asupersync::test_utils::run_test(|| async {
            let transport = windowed_transport(1, &[1, 1]);
            let cx = Cx::for_testing();
            let (outcome, _) = run_statement_with_stats(
                &cx,
                &transport,
                fake_auth(),
                SubmitStatementRequest::new("select 1"),
                SubmitQueryParams::default(),
                fast_poll_plan(5).with_row_cap(Some(1_000)),
            )
            .await;
            let done = match outcome {
                SnowflakeOutcome::Ok(done) => done,
                other => {
                    assert!(
                        matches!(other, SnowflakeOutcome::Ok(_)),
                        "expected completion, got {other:?}"
                    );
                    return;
                }
            };
            assert!(!done.is_partial());
            assert_eq!(done.rows.len(), 3);
        });
    }

    #[test]
    fn window_401_resigns_once_and_refetches_every_rejected_partition() {
        asupersync::test_utils::run_test(|| async {
            let transport = FakeTransport::new(Scripted::Ok(
                StatusClass::Completed,
                multi_partition_body(1, &[1, 1, 1]),
            ));
            // Partitions 1 and 3 reject the stale bearer once; 2 accepts it.
            transport.script_partition(1, unauthorized());
            transport.script_partition(1, partition_body(1, 1));
            transport.script_partition(2, partition_body(2, 1));
            transport.script_partition(3, unauthorized());
            transport.script_partition(3, partition_body(3, 1));
            let mut auth = FakeAuth::resigning();
            let cx = Cx::for_testing();
            let (outcome, stats) = run_statement_with_auth(
                &cx,
                &transport,
                &mut auth,
                SubmitStatementRequest::new("select 1"),
                SubmitQueryParams::default(),
                fast_poll_plan(5).with_partition_concurrency(3),
            )
            .await;
            let done = match outcome {
                SnowflakeOutcome::Ok(done) => done,
                other => {
                    assert!(
                        matches!(other, SnowflakeOutcome::Ok(_)),
                        "expected completion, got {other:?}"
                    );
                    return;
                }
            };
            assert_eq!(column_values(&done), vec!["p0", "p1", "p2", "p3"]);
            assert_eq!(
                auth.resigns, 1,
                "one re-sign covers every rejection in the window"
            );
            assert_eq!(
                stats.partitions_fetched, 5,
                "3 window fetches + 2 refetches"
            );
            assert_eq!(
                *transport.auth_seen.borrow(),
                vec![
                    "cred_gen0",
                    "cred_gen0",
                    "cred_gen0",
                    "cred_gen0",
                    "cred_gen1",
                    "cred_gen1"
                ],
                "submit + window used gen0; both refetches used the re-signed gen1"
            );
            assert!(transport.orphan_cancels.borrow().is_empty());
        });
    }

    #[test]
    fn partition_rejected_again_after_the_resign_is_terminal_with_an_orphan_cancel() {
        asupersync::test_utils::run_test(|| async {
            let transport = FakeTransport::new(Scripted::Ok(
                StatusClass::Completed,
                multi_partition_body(1, &[1]),
            ));
            transport.script_partition(1, unauthorized());
            transport.script_partition(1, unauthorized());
            let mut auth = FakeAuth::resigning();
            let cx = Cx::for_testing();
            let (outcome, stats) = run_statement_with_auth(
                &cx,
                &transport,
                &mut auth,
                SubmitStatementRequest::new("select 1"),
                SubmitQueryParams::default(),
                fast_poll_plan(5),
            )
            .await;
            let error = match outcome {
                SnowflakeOutcome::Err(error) => error,
                other => {
                    assert!(
                        matches!(other, SnowflakeOutcome::Err(_)),
                        "expected a typed error, got {other:?}"
                    );
                    return;
                }
            };
            assert_eq!(error.code, SnowflakeErrorCode::CredentialExpired);
            assert_eq!(auth.resigns, 1);
            assert_eq!(stats.partitions_fetched, 2);
            assert_eq!(transport.orphan_cancels.borrow().len(), 1);
        });
    }

    #[test]
    fn one_failed_fetch_in_a_window_abandons_the_statement_after_the_window_settles() {
        asupersync::test_utils::run_test(|| async {
            let transport = windowed_transport(1, &[1, 1, 1]);
            transport.yield_once.set(true);
            // Partition 2's scripted body is replaced by a transport error.
            transport
                .partitions
                .borrow_mut()
                .insert(2, VecDeque::from([Scripted::Err]));
            let cx = Cx::for_testing();
            let (outcome, stats) = run_statement_with_stats(
                &cx,
                &transport,
                fake_auth(),
                SubmitStatementRequest::new("select 1"),
                SubmitQueryParams::default(),
                fast_poll_plan(5).with_partition_concurrency(3),
            )
            .await;
            assert!(matches!(outcome, SnowflakeOutcome::Err(_)), "{outcome:?}");
            // Every in-flight fetch of the window ran to completion (no abandoned
            // request), then the driver cancelled the orphaned handle once.
            assert_eq!(
                transport.events(),
                vec!["start1", "start2", "start3", "done1", "done2", "done3"]
            );
            assert_eq!(stats.partitions_fetched, 3);
            assert_eq!(transport.orphan_cancels.borrow().len(), 1);
        });
    }

    /// A provider whose descriptor fingerprint carries its generation, so the
    /// transport log shows exactly which requests used the re-signed token.
    struct FakeAuth {
        can_resign: bool,
        generation: u32,
        resigns: u32,
    }

    impl FakeAuth {
        fn resigning() -> Self {
            Self {
                can_resign: true,
                generation: 0,
                resigns: 0,
            }
        }

        fn frozen_lane() -> Self {
            Self {
                can_resign: false,
                generation: 0,
                resigns: 0,
            }
        }
    }

    impl AuthProvider for FakeAuth {
        fn descriptor(&mut self) -> Result<AuthorizationDescriptor, SnowflakeError> {
            Ok(AuthorizationDescriptor::bearer(
                SnowflakeAuthTokenType::KeypairJwt,
                format!("jwt-gen-{}", self.generation),
                format!("cred_gen{}", self.generation),
            ))
        }

        fn on_unauthorized(&mut self) -> Result<bool, SnowflakeError> {
            if !self.can_resign {
                return Ok(false);
            }
            self.generation += 1;
            self.resigns += 1;
            Ok(true)
        }
    }

    /// Models a rotating credential source: every derivation can yield a new
    /// bearer. The transport log therefore exposes unused, duplicate reads.
    #[derive(Default)]
    struct RotatingAuth {
        descriptors: u32,
        resigns: u32,
    }

    impl AuthProvider for RotatingAuth {
        fn descriptor(&mut self) -> Result<AuthorizationDescriptor, SnowflakeError> {
            self.descriptors += 1;
            Ok(AuthorizationDescriptor::bearer(
                SnowflakeAuthTokenType::KeypairJwt,
                format!("token-derived-{}", self.descriptors),
                format!("cred_derived{}", self.descriptors),
            ))
        }

        fn on_unauthorized(&mut self) -> Result<bool, SnowflakeError> {
            self.resigns += 1;
            Ok(true)
        }
    }

    #[test]
    fn automatic_cleanup_stops_after_a_second_401_or_a_nonrefreshing_lane() {
        for can_refresh in [false, true] {
            asupersync::test_utils::run_test(move || async move {
                let transport =
                    FakeTransport::new(Scripted::Ok(StatusClass::Running, RESP_202.to_vec()));
                transport.cleanup_replies.borrow_mut().extend([
                    unauthorized(),
                    unauthorized(),
                    Scripted::Ok(StatusClass::Completed, CANCEL_ACK.to_vec()),
                ]);
                let mut provider = FakeAuth::resigning();
                provider.can_resign = can_refresh;
                let (outcome, _) = run_statement_with_auth(
                    &Cx::for_testing(),
                    &transport,
                    &mut provider,
                    SubmitStatementRequest::new("select 1"),
                    SubmitQueryParams::default(),
                    fast_poll_plan(0),
                )
                .await;
                assert!(matches!(outcome, SnowflakeOutcome::Cancelled(reason)
                    if reason.kind == CancelKind::PollQuota));
                let expected_attempts = if can_refresh { 2 } else { 1 };
                assert_eq!(
                    transport.cancels_after_local.borrow().len(),
                    expected_attempts
                );
                assert_eq!(
                    transport.cleanup_replies.borrow().len(),
                    3 - expected_attempts
                );
                assert_eq!(provider.resigns, u32::from(can_refresh));
                assert!(transport.polls.borrow().is_empty());
                assert_eq!(transport.submit_queries.borrow().len(), 1);
                assert!(transport.dropped_cancels.borrow().is_empty());
                assert!(transport.dropped_submits.borrow().is_empty());
            });
        }
    }

    struct UnavailableCleanupAuth {
        fail_descriptor: bool,
        refreshes: u32,
    }

    impl AuthProvider for UnavailableCleanupAuth {
        fn descriptor(&mut self) -> Result<AuthorizationDescriptor, SnowflakeError> {
            if self.refreshes > 0 && self.fail_descriptor {
                Err(unauthorized_error(
                    "fixture",
                    "replacement credential unavailable",
                ))
            } else {
                Ok(fake_auth())
            }
        }

        fn on_unauthorized(&mut self) -> Result<bool, SnowflakeError> {
            self.refreshes += 1;
            if self.fail_descriptor {
                Ok(true)
            } else {
                Err(unauthorized_error(
                    "fixture",
                    "credential refresh unavailable",
                ))
            }
        }
    }

    #[test]
    fn automatic_cleanup_refresh_errors_do_not_replace_the_original_error() {
        for fail_descriptor in [false, true] {
            asupersync::test_utils::run_test(move || async move {
                let transport =
                    FakeTransport::new(Scripted::Ok(StatusClass::Running, RESP_202.to_vec()));
                transport.polls.borrow_mut().push(Scripted::Err);
                transport
                    .cleanup_replies
                    .borrow_mut()
                    .push_back(unauthorized());
                let mut provider = UnavailableCleanupAuth {
                    fail_descriptor,
                    refreshes: 0,
                };
                let (outcome, _) = run_statement_with_auth(
                    &Cx::for_testing(),
                    &transport,
                    &mut provider,
                    SubmitStatementRequest::new("select 1"),
                    SubmitQueryParams::default(),
                    fast_poll_plan(1),
                )
                .await;
                let SnowflakeOutcome::Err(error) = outcome else {
                    panic!("cleanup must preserve the original transport error");
                };
                let expected = FakeTransport::transport_error();
                assert_eq!(error.code, expected.code);
                assert_eq!(error.message, expected.message);
                assert_eq!(provider.refreshes, 1);
                assert_eq!(*transport.orphan_cancels.borrow(), [fixture_handle()]);
                assert!(transport.cancels_after_local.borrow().is_empty());
                assert!(transport.dropped_cancels.borrow().is_empty());
            });
        }
    }

    #[test]
    fn automatic_cleanup_does_not_refresh_or_cancel_passive_observations() {
        asupersync::test_utils::run_test(|| async {
            for fail_poll in [false, true] {
                let transport = passive_transport(if fail_poll {
                    vec![Scripted::Err]
                } else {
                    vec![]
                });
                transport
                    .cleanup_replies
                    .borrow_mut()
                    .push_back(unauthorized());
                let mut provider = FakeAuth::resigning();
                let (outcome, _) = fetch_statement_with_auth(
                    &Cx::for_testing(),
                    &transport,
                    &mut provider,
                    fixture_handle(),
                    fast_poll_plan(u32::from(fail_poll)),
                )
                .await;
                if fail_poll {
                    assert!(matches!(outcome, SnowflakeOutcome::Err(_)));
                } else {
                    assert!(matches!(outcome, SnowflakeOutcome::Cancelled(reason)
                        if reason.kind == CancelKind::PollQuota));
                }
                assert_eq!(provider.resigns, 0);
                assert_eq!(transport.cleanup_replies.borrow().len(), 1);
                assert_no_statement_mutation(&transport);
            }
        });
    }

    #[test]
    fn automatic_cleanup_validates_acknowledgements_without_replacing_poll_quota() {
        const CANARY: &str = "sfpat_cleanupAcknowledgementCanary0123456789";
        for (body, expected_acknowledgement) in [
            (CANCEL_ACK.to_vec(), true),
            (
                serde_json::json!({"code": "0", "statementHandle": fixture_handle()})
                    .to_string()
                    .into_bytes(),
                true,
            ),
            (Vec::new(), false),
            (CANARY.as_bytes().to_vec(), false),
            (
                serde_json::json!({"code": "090001", "message": CANARY})
                    .to_string()
                    .into_bytes(),
                false,
            ),
            (
                serde_json::json!({
                    "code": "000604",
                    "statementHandle": "a-different-statement",
                    "message": CANARY,
                })
                .to_string()
                .into_bytes(),
                false,
            ),
        ] {
            asupersync::test_utils::run_test(move || async move {
                let transport =
                    FakeTransport::new(Scripted::Ok(StatusClass::Running, RESP_202.to_vec()));
                transport
                    .cleanup_replies
                    .borrow_mut()
                    .push_back(Scripted::Ok(StatusClass::Completed, body));
                let cx = Cx::for_testing();
                let mut provider = RotatingAuth::default();
                let mut observer = CollectingObserver::default();
                let outcome = run_statement_hooked(
                    &cx,
                    &transport,
                    &mut provider,
                    SubmitStatementRequest::new("select 1"),
                    SubmitQueryParams::default(),
                    fast_poll_plan(0),
                    StatementHooks {
                        sink: None,
                        observer: Some(&mut observer),
                    },
                )
                .await
                .0;
                assert!(matches!(outcome, SnowflakeOutcome::Cancelled(reason)
                    if reason.kind == CancelKind::PollQuota));
                assert_eq!(
                    transport.cancels_after_local.borrow().as_slice(),
                    [(fixture_handle(), CancelKind::PollQuota)]
                );
                assert_eq!(provider.resigns, 0);
                assert!(transport.cleanup_replies.borrow().is_empty());
                assert!(transport.dropped_cancels.borrow().is_empty());
                let events = observer
                    .0
                    .iter()
                    .filter_map(|event| match event {
                        DriverEvent::RemoteCancel {
                            statement_handle,
                            acknowledged,
                            detail,
                        } => Some((statement_handle.as_str(), *acknowledged, detail.as_str())),
                        _ => None,
                    })
                    .collect::<Vec<_>>();
                assert_eq!(events.len(), 1);
                let (handle, acknowledged, detail) = events[0];
                assert_eq!(handle, fixture_handle().as_str());
                assert_eq!(acknowledged, expected_acknowledgement);
                if !acknowledged {
                    assert!(detail.contains("remote termination is unconfirmed"));
                }
                let evidence = format!("{:?}", observer.0);
                assert!(!evidence.contains(CANARY));
                assert!(!evidence.contains("a-different-statement"));
            });
        }
    }

    #[test]
    fn automatic_cleanup_refreshes_once_and_preserves_the_original_outcome() {
        fn without_value<R>(outcome: SnowflakeOutcome<R>) -> SnowflakeOutcome<()> {
            match outcome {
                SnowflakeOutcome::Ok(_) => SnowflakeOutcome::Ok(()),
                SnowflakeOutcome::Err(error) => SnowflakeOutcome::Err(error),
                SnowflakeOutcome::Cancelled(reason) => SnowflakeOutcome::Cancelled(reason),
                SnowflakeOutcome::Panicked(payload) => SnowflakeOutcome::Panicked(payload),
            }
        }

        for scenario in ["user", "quota", "network", "panic", "handoff"] {
            asupersync::test_utils::run_test(move || async move {
                let transport =
                    FakeTransport::new(Scripted::Ok(StatusClass::Running, RESP_202.to_vec()));
                transport
                    .cancel_with_submit_response
                    .set(matches!(scenario, "user" | "handoff"));
                match scenario {
                    "network" => transport.polls.borrow_mut().push(Scripted::Err),
                    "panic" => transport
                        .polls
                        .borrow_mut()
                        .push(Scripted::Panicked("original poll panic")),
                    _ => {}
                }
                transport.cleanup_replies.borrow_mut().extend([
                    Scripted::Ok(
                        StatusClass::Unauthorized,
                        br#"{"message":"Bearer cleanup-secret-canary"}"#.to_vec(),
                    ),
                    Scripted::Ok(StatusClass::Completed, CANCEL_ACK.to_vec()),
                ]);
                let cx = Cx::for_testing();
                let mut provider = RotatingAuth::default();
                let mut observer = CollectingObserver::default();
                let outcome = if scenario == "handoff" {
                    let transport_cx =
                        franken_snowflake_core::capabilities::narrow_to_transport(&cx);
                    without_value(
                        submit_read_statement_with_transport_cx(
                            &transport_cx,
                            &transport,
                            &mut provider,
                            handoff_request("select 1"),
                            idempotent_params(),
                            PollPlan::default(),
                            Some(&mut observer),
                        )
                        .await
                        .0,
                    )
                } else {
                    without_value(
                        run_statement_hooked(
                            &cx,
                            &transport,
                            &mut provider,
                            SubmitStatementRequest::new("select 1"),
                            SubmitQueryParams::default(),
                            fast_poll_plan(if scenario == "quota" { 0 } else { 5 }),
                            StatementHooks {
                                sink: None,
                                observer: Some(&mut observer),
                            },
                        )
                        .await
                        .0,
                    )
                };
                match (&outcome, scenario) {
                    (SnowflakeOutcome::Err(error), "network") => {
                        let expected = FakeTransport::transport_error();
                        assert_eq!(error.code, expected.code);
                        assert_eq!(error.message, expected.message);
                    }
                    (SnowflakeOutcome::Panicked(payload), "panic") => {
                        assert_eq!(payload.message(), "original poll panic");
                    }
                    (SnowflakeOutcome::Cancelled(reason), "user" | "quota" | "handoff") => {
                        assert_eq!(
                            reason.kind,
                            if scenario == "quota" {
                                CancelKind::PollQuota
                            } else {
                                CancelKind::User
                            }
                        );
                    }
                    _ => panic!("unexpected original outcome for {scenario}: {outcome:?}"),
                }
                assert_eq!(provider.resigns, 1);
                let generation = if matches!(scenario, "network" | "panic") {
                    2
                } else {
                    1
                };
                assert_eq!(provider.descriptors, generation + 1);
                let expected_auth = [
                    format!("cred_derived{generation}"),
                    format!("cred_derived{}", generation + 1),
                ];
                if matches!(scenario, "network" | "panic") {
                    assert_eq!(
                        *transport.orphan_cancels.borrow(),
                        [fixture_handle(), fixture_handle()]
                    );
                    assert_eq!(*transport.orphan_cancel_auth.borrow(), expected_auth);
                    assert!(transport.cancels_after_local.borrow().is_empty());
                } else {
                    let cancels = transport.cancels_after_local.borrow();
                    assert_eq!(cancels.len(), 2);
                    assert!(
                        cancels
                            .iter()
                            .all(|(handle, _)| handle == &fixture_handle())
                    );
                    assert_eq!(*transport.local_cancel_auth.borrow(), expected_auth);
                    assert!(transport.orphan_cancels.borrow().is_empty());
                }
                let events = observer
                    .0
                    .iter()
                    .filter_map(|event| match event {
                        DriverEvent::RemoteCancel {
                            acknowledged,
                            detail,
                            ..
                        } => Some((*acknowledged, detail.as_str())),
                        _ => None,
                    })
                    .collect::<Vec<_>>();
                assert_eq!(events, [(false, "unauthorized"), (true, "completed")]);
                assert!(!format!("{outcome:?} {:?}", observer.0).contains("cleanup-secret-canary"));
                assert!(transport.cleanup_replies.borrow().is_empty());
                assert!(transport.dropped_cancels.borrow().is_empty());
                assert!(transport.dropped_submits.borrow().is_empty());
            });
        }
    }

    #[test]
    fn dropping_a_refreshed_cleanup_retains_its_latest_credential() {
        let transport = FakeTransport::new(Scripted::Ok(
            StatusClass::Completed,
            multi_partition_body(1, &[1]),
        ));
        transport.script_partition(1, Scripted::Err);
        transport.cleanup_replies.borrow_mut().extend([
            unauthorized(),
            Scripted::Ok(StatusClass::Completed, CANCEL_ACK.to_vec()),
        ]);
        transport.yield_once.set(true);
        let cx = Cx::for_testing();
        let mut provider = FakeAuth::resigning();
        {
            let mut driver = std::pin::pin!(run_statement_with_auth(
                &cx,
                &transport,
                &mut provider,
                SubmitStatementRequest::new("select 1"),
                SubmitQueryParams::default(),
                fast_poll_plan(1),
            ));
            assert!(poll_once(driver.as_mut()).is_pending()); // partition fetch
            assert!(poll_once(driver.as_mut()).is_pending()); // first cancel
            assert!(poll_once(driver).is_pending()); // refreshed cancel
        }
        assert_eq!(provider.resigns, 1);
        assert_eq!(
            *transport.orphan_cancel_auth.borrow(),
            ["cred_gen0", "cred_gen1"]
        );
        assert_eq!(*transport.dropped_cancels.borrow(), [fixture_handle()]);
        assert_eq!(*transport.dropped_cancel_auth.borrow(), ["cred_gen1"]);
    }

    /// The production HTTP facade with only its socket exchange replaced.
    struct CleanupHttp {
        first_delay: Duration,
        second_delay: Option<Duration>,
        calls: std::sync::Arc<Mutex<Vec<(String, String)>>>,
    }

    impl RawHttp for CleanupHttp {
        async fn send(
            &self,
            cx: &Cx,
            method: asupersync::http::Method,
            url: String,
            headers: Vec<(String, String)>,
            _body: Vec<u8>,
            _timeout: Option<Duration>,
        ) -> Result<asupersync::http::Response, asupersync::http::ClientError> {
            assert_eq!(method, asupersync::http::Method::Post);
            assert!(
                url.ends_with("/cancel"),
                "cleanup must only cancel its owned handle"
            );
            let bearer = headers
                .iter()
                .find(|(name, _)| name.eq_ignore_ascii_case("authorization"))
                .map(|(_, value)| value.clone())
                .expect("authenticated request");
            let empty_bearer = bearer.trim() == "Bearer";
            let attempt = {
                let mut calls = self.calls.lock().expect("HTTP request log");
                calls.push((url, bearer));
                calls.len()
            };
            assert!(attempt <= 2, "automatic cleanup must not loop on 401");
            let delay = if attempt == 1 {
                Some(self.first_delay)
            } else {
                self.second_delay
            };
            match delay {
                Some(delay) if !delay.is_zero() => {
                    asupersync::time::sleep(cx.now_for_observability(), delay).await;
                }
                Some(_) => {}
                None => std::future::pending().await,
            }
            let unauthorized = attempt == 1 || empty_bearer;
            Ok(asupersync::http::Response::new(
                if unauthorized { 401 } else { 200 },
                "scripted cleanup",
                if unauthorized {
                    b"{}".to_vec()
                } else {
                    CANCEL_ACK.to_vec()
                },
            ))
        }
    }

    fn cleanup_http_config(limit: Duration) -> TransportConfig {
        let endpoint = SnowflakeEndpoint::parse("https://fixture.snowflakecomputing.com")
            .expect("fixture Snowflake endpoint");
        let mut config = TransportConfig::new(endpoint);
        config.cancel_attempt_timeout = Some(limit);
        config
    }

    #[test]
    fn automatic_cleanup_refresh_shares_one_production_http_deadline() {
        use std::sync::Arc;
        for limit in [Duration::from_secs(3), Duration::from_secs(10)] {
            for refresh in [false, true] {
                let mut lab = LabRuntime::new(LabConfig::new(0xca_401).max_steps(1_000));
                let region = lab.state.create_root_region(Budget::INFINITE);
                let calls = Arc::new(Mutex::new(Vec::new()));
                let first_delay = if refresh {
                    limit / 2
                } else {
                    limit + Duration::from_secs(1)
                };
                let client = SnowflakeHttpClient::new(
                    cleanup_http_config(limit),
                    CleanupHttp {
                        first_delay,
                        second_delay: None,
                        calls: Arc::clone(&calls),
                    },
                );
                let slot = Arc::new(Mutex::new(None));
                let filled = Arc::clone(&slot);
                let (task, _handle) = lab
                    .state
                    .create_task(region, Budget::INFINITE, async move {
                        let cx = Cx::current().expect("active lab task");
                        let recorder = CancelRecorder {
                            inner: &client,
                            cancels: Mutex::new(Vec::new()),
                            can_submit: true,
                            owns_statement: true,
                        };
                        let mut guard = DropGuard::new(&recorder, true);
                        let mut provider = FakeAuth::resigning();
                        let auth = provider.descriptor().expect("initial credential");
                        let handle = fixture_handle();
                        guard.arm(&cx, &auth, &Progress::PollAgain(handle.clone()));
                        cx.cancel_with(CancelKind::User, Some("original cancellation"));
                        let reason = cx.cancel_reason().expect("original reason");
                        let outcome = guard
                            .cancel_locally(&cx, &mut provider, &auth, &handle, reason)
                            .await;
                        guard.settle(&outcome);
                        let events = recorder.cancels.lock().expect("cancel events").clone();
                        *filled.lock().expect("outcome slot") = Some((
                            outcome,
                            provider.resigns,
                            cx.now_for_observability(),
                            events,
                        ));
                        let _ = cx.checkpoint();
                    })
                    .expect("spawn cleanup");
                lab.scheduler.lock().schedule(task, 0);
                lab.run_until_idle();
                assert_eq!(calls.lock().expect("HTTP request log").len(), 1);
                assert!(slot.lock().expect("outcome slot").is_none());
                let bound_nanos = u64::try_from(limit.as_nanos()).expect("test duration");
                let elapsed = if refresh {
                    let first_nanos = u64::try_from(first_delay.as_nanos()).expect("test duration");
                    advance_lab_and_run(&mut lab, first_nanos);
                    assert_eq!(calls.lock().expect("HTTP request log").len(), 2);
                    first_nanos
                } else {
                    0
                };
                advance_lab_and_run(&mut lab, bound_nanos - elapsed - 1);
                assert!(slot.lock().expect("outcome slot").is_none());
                lab.advance_time(1);
                lab.run_until_quiescent();
                let (outcome, refreshes, finished, events) = slot
                    .lock()
                    .expect("outcome slot")
                    .take()
                    .expect("cleanup ends at the original deadline");
                assert!(matches!(outcome, SnowflakeOutcome::Cancelled(reason)
                    if reason.kind == CancelKind::User));
                assert_eq!(finished, Time::from_nanos(bound_nanos));
                assert_eq!(refreshes, u32::from(refresh));
                let requests = calls.lock().expect("HTTP request log");
                assert_eq!(requests.len(), if refresh { 2 } else { 1 });
                assert_eq!(requests[0].1, "Bearer jwt-gen-0");
                if refresh {
                    assert_eq!(requests[0].0, requests[1].0, "same owned handle");
                    assert_eq!(requests[1].1, "Bearer jwt-gen-1");
                }
                assert_eq!(events.len(), requests.len());
                assert!(matches!(
                    events.last(),
                    Some(DriverEvent::RemoteCancel {
                        acknowledged: false,
                        ..
                    })
                ));
                if refresh {
                    assert!(
                        matches!(events.last(), Some(DriverEvent::RemoteCancel { detail, .. })
                        if detail == "the cancel request ended before acknowledgement")
                    );
                }
                assert!(lab.is_quiescent());
                assert!(lab.check_invariants().is_empty());
            }
        }
    }

    #[test]
    fn automatic_cleanup_refresh_survives_exhausted_ambient_query_budgets() {
        let runtime = asupersync::runtime::RuntimeBuilder::current_thread()
            .build()
            .expect("the runtime starts");
        runtime.block_on(async {
            for (budget, kind) in [
                (
                    Budget::new().with_deadline(Time::ZERO),
                    CancelKind::Deadline,
                ),
                (Budget::new().with_poll_quota(0), CancelKind::PollQuota),
                (Budget::new().with_cost_quota(0), CancelKind::CostBudget),
                (Budget::new(), CancelKind::User),
            ] {
                let cx = Cx::for_testing_with_budget(budget);
                cx.cancel_with(kind, Some("original cancellation"));
                let reason = cx.cancel_reason().expect("original reason");
                let calls = std::sync::Arc::new(Mutex::new(Vec::new()));
                let client = SnowflakeHttpClient::new(
                    cleanup_http_config(Duration::from_secs(1)),
                    CleanupHttp {
                        first_delay: Duration::from_millis(1),
                        second_delay: Some(Duration::from_millis(1)),
                        calls: std::sync::Arc::clone(&calls),
                    },
                );
                let recorder = CancelRecorder {
                    inner: &client,
                    cancels: Mutex::new(Vec::new()),
                    can_submit: true,
                    owns_statement: true,
                };
                let mut guard = DropGuard::new(&recorder, true);
                let mut provider = FakeAuth::resigning();
                let auth = provider.descriptor().expect("initial credential");
                let handle = fixture_handle();
                guard.arm(&cx, &auth, &Progress::PollAgain(handle.clone()));
                let outcome = {
                    let mut cleanup = std::pin::pin!(guard.cancel_locally(
                        &cx,
                        &mut provider,
                        &auth,
                        &handle,
                        reason.clone(),
                    ));
                    std::future::poll_fn(|task| {
                        // The timer must see this exhausted query as its
                        // ambient context, not the runtime's healthy root.
                        // HTTP reserves its own independent cleanup Cx.
                        let _ambient = cx.clone().set_current_restricted();
                        cleanup.as_mut().poll(task)
                    })
                    .await
                };
                guard.settle(&outcome);
                assert!(matches!(outcome, SnowflakeOutcome::Cancelled(ref actual)
                    if actual == &reason));
                assert_eq!(provider.resigns, 1);
                assert_eq!(calls.lock().expect("HTTP request log").len(), 2);
                assert_eq!(cx.budget(), budget, "cleanup must not renew execution");
                assert_eq!(cx.cancel_reason(), Some(reason));
                let events = recorder.cancels.lock().expect("cancel events");
                assert_eq!(events.len(), 2);
                assert!(matches!(
                    events.last(),
                    Some(DriverEvent::RemoteCancel {
                        acknowledged: true,
                        ..
                    })
                ));
            }
        });
    }

    #[test]
    fn automatic_cleanup_empty_replacement_does_not_repeat_credential_refresh() {
        struct EmptyReplacementAuth {
            refreshed: bool,
        }

        impl AuthProvider for EmptyReplacementAuth {
            fn descriptor(&mut self) -> Result<AuthorizationDescriptor, SnowflakeError> {
                Ok(if self.refreshed {
                    AuthorizationDescriptor::bearer(
                        SnowflakeAuthTokenType::ProgrammaticAccessToken,
                        "",
                        "cred_empty",
                    )
                } else {
                    fake_auth()
                })
            }

            fn on_unauthorized(&mut self) -> Result<bool, SnowflakeError> {
                assert!(!self.refreshed, "refresh must be attempted at most once");
                self.refreshed = true;
                Ok(true)
            }
        }

        let runtime = asupersync::runtime::RuntimeBuilder::current_thread()
            .build()
            .expect("the runtime starts");
        runtime.block_on(async {
            let cx = Cx::current().expect("active runtime task");
            let calls = std::sync::Arc::new(Mutex::new(Vec::new()));
            let client = SnowflakeHttpClient::new(
                cleanup_http_config(Duration::from_secs(1)),
                CleanupHttp {
                    first_delay: Duration::ZERO,
                    second_delay: Some(Duration::ZERO),
                    calls: std::sync::Arc::clone(&calls),
                },
            );
            let recorder = CancelRecorder {
                inner: &client,
                cancels: Mutex::new(Vec::new()),
                can_submit: true,
                owns_statement: true,
            };
            let mut provider = EmptyReplacementAuth { refreshed: false };
            let mut guard = DropGuard::new(&recorder, true);
            let auth = provider.descriptor().expect("initial credential");
            let handle = fixture_handle();
            guard.arm(&cx, &auth, &Progress::PollAgain(handle.clone()));
            cx.cancel_with(CancelKind::User, Some("original cancellation"));
            let reason = cx.cancel_reason().expect("original reason");
            let outcome = guard
                .cancel_locally(&cx, &mut provider, &auth, &handle, reason.clone())
                .await;
            guard.settle(&outcome);
            assert!(matches!(outcome, SnowflakeOutcome::Cancelled(ref actual)
                if actual == &reason));
            assert!(provider.refreshed);
            assert_eq!(calls.lock().expect("HTTP request log").len(), 2);
            let events = recorder.cancels.lock().expect("cancel events");
            assert_eq!(events.len(), 2);
            assert!(events.iter().all(|event| matches!(
                event,
                DriverEvent::RemoteCancel {
                    acknowledged: false,
                    ..
                }
            )));
            let _ = cx.checkpoint();
        });
    }

    fn unauthorized() -> Scripted {
        Scripted::Ok(
            StatusClass::Unauthorized,
            b"{\"message\":\"JWT token is invalid.\"}".to_vec(),
        )
    }

    #[test]
    fn poll_401_resigns_once_and_retries_with_the_new_token() {
        asupersync::test_utils::run_test(|| async {
            let transport =
                FakeTransport::new(Scripted::Ok(StatusClass::Running, RESP_202.to_vec()));
            transport.polls.borrow_mut().push(unauthorized());
            transport
                .polls
                .borrow_mut()
                .push(Scripted::Ok(StatusClass::Running, RESP_202.to_vec()));
            transport.polls.borrow_mut().push(Scripted::Ok(
                StatusClass::Completed,
                response_for_handle(RESP_200_SINGLE, &fixture_handle()),
            ));
            let mut auth = FakeAuth::resigning();
            let cx = Cx::for_testing();
            let (outcome, stats) = run_statement_with_auth(
                &cx,
                &transport,
                &mut auth,
                SubmitStatementRequest::new("select 1"),
                SubmitQueryParams::default(),
                fast_poll_plan(5),
            )
            .await;
            assert!(matches!(outcome, SnowflakeOutcome::Ok(_)), "{outcome:?}");
            assert_eq!(auth.resigns, 1);
            assert_eq!(stats.polls, 3, "the retried poll is a real GET");
            assert_eq!(
                *transport.auth_seen.borrow(),
                vec!["cred_gen0", "cred_gen0", "cred_gen1", "cred_gen1"],
                "submit + first poll used gen0; the retry and the next poll used the re-signed gen1"
            );
            assert!(transport.orphan_cancels.borrow().is_empty());
            assert!(transport.cancels_after_local.borrow().is_empty());
        });
    }

    #[test]
    fn poll_401_reuses_the_refresh_once_then_rotates_on_later_polls() {
        for quota in [1, 2, 3] {
            asupersync::test_utils::run_test(move || async move {
                let transport =
                    FakeTransport::new(Scripted::Ok(StatusClass::Running, RESP_202.to_vec()));
                *transport.polls.borrow_mut() = vec![
                    unauthorized(),
                    Scripted::Ok(StatusClass::Running, RESP_202.to_vec()),
                    Scripted::Ok(
                        StatusClass::Completed,
                        response_for_handle(RESP_200_SINGLE, &fixture_handle()),
                    ),
                ];
                let mut auth = RotatingAuth::default();
                let (outcome, stats) = run_statement_with_auth(
                    &Cx::for_testing(),
                    &transport,
                    &mut auth,
                    SubmitStatementRequest::new("select 1"),
                    SubmitQueryParams::default(),
                    fast_poll_plan(quota),
                )
                .await;
                if quota == 3 {
                    assert!(matches!(&outcome, SnowflakeOutcome::Ok(_)), "{outcome:?}");
                    assert!(transport.cancels_after_local.borrow().is_empty());
                } else {
                    assert!(
                        matches!(&outcome, SnowflakeOutcome::Cancelled(reason)
                            if reason.kind == CancelKind::PollQuota),
                        "{outcome:?}"
                    );
                    assert_eq!(
                        transport.cancels_after_local.borrow().as_slice(),
                        [(fixture_handle(), CancelKind::PollQuota)],
                    );
                }
                assert_eq!(auth.resigns, 1);
                assert_eq!(auth.descriptors, if quota == 3 { 4 } else { 3 });
                assert_eq!(stats.polls, quota);
                assert_eq!(stats.poll_quota, quota);
                assert_eq!(transport.polls.borrow().len(), (3 - quota) as usize);
                assert_eq!(
                    *transport.auth_seen.borrow(),
                    (1..=quota + 1)
                        .map(|index| format!("cred_derived{index}"))
                        .collect::<Vec<_>>(),
                    "the retry uses derived3; the next ordinary poll derives4"
                );
                assert!(transport.orphan_cancels.borrow().is_empty());
                assert!(transport.dropped_cancels.borrow().is_empty());
            });
        }
    }

    #[test]
    fn submit_401_resigns_and_resubmits_without_a_cancel() {
        asupersync::test_utils::run_test(|| async {
            let transport =
                FakeTransport::new(Scripted::Ok(StatusClass::Running, RESP_202.to_vec()));
            *transport.submit_first.borrow_mut() = Some(unauthorized());
            transport.polls.borrow_mut().push(Scripted::Ok(
                StatusClass::Completed,
                response_for_handle(RESP_200_SINGLE, &fixture_handle()),
            ));
            let mut auth = FakeAuth::resigning();
            let cx = Cx::for_testing();
            let (outcome, stats) = run_statement_with_auth(
                &cx,
                &transport,
                &mut auth,
                SubmitStatementRequest::new("select 1"),
                SubmitQueryParams::default(),
                fast_poll_plan(5),
            )
            .await;
            assert!(matches!(outcome, SnowflakeOutcome::Ok(_)), "{outcome:?}");
            assert_eq!(auth.resigns, 1);
            assert_eq!(stats.polls, 1);
            assert_eq!(
                *transport.auth_seen.borrow(),
                vec!["cred_gen0", "cred_gen1", "cred_gen1"]
            );
            assert!(transport.orphan_cancels.borrow().is_empty());
        });
    }

    #[test]
    fn poll_401_on_a_lane_that_cannot_resign_is_typed_and_cancels_the_orphan() {
        asupersync::test_utils::run_test(|| async {
            let transport =
                FakeTransport::new(Scripted::Ok(StatusClass::Running, RESP_202.to_vec()));
            transport.polls.borrow_mut().push(unauthorized());
            let mut auth = FakeAuth::frozen_lane();
            let cx = Cx::for_testing();
            let (outcome, _) = run_statement_with_auth(
                &cx,
                &transport,
                &mut auth,
                SubmitStatementRequest::new("select 1"),
                SubmitQueryParams::default(),
                fast_poll_plan(5),
            )
            .await;
            let error = match outcome {
                SnowflakeOutcome::Err(error) => error,
                other => {
                    assert!(
                        matches!(other, SnowflakeOutcome::Err(_)),
                        "expected a typed error, got {other:?}"
                    );
                    return;
                }
            };
            assert_eq!(error.code, SnowflakeErrorCode::CredentialExpired);
            assert!(error.message.contains("401"), "{}", error.message);
            assert_eq!(auth.resigns, 0);
            assert_eq!(transport.orphan_cancels.borrow().len(), 1);
        });
    }

    #[test]
    fn frozen_descriptor_entry_point_treats_401_as_terminal() {
        asupersync::test_utils::run_test(|| async {
            let transport =
                FakeTransport::new(Scripted::Ok(StatusClass::Running, RESP_202.to_vec()));
            transport.polls.borrow_mut().push(unauthorized());
            let cx = Cx::for_testing();
            let (outcome, _) = run_statement_with_stats(
                &cx,
                &transport,
                fake_auth(),
                SubmitStatementRequest::new("select 1"),
                SubmitQueryParams::default(),
                fast_poll_plan(5),
            )
            .await;
            let error = match outcome {
                SnowflakeOutcome::Err(error) => error,
                other => {
                    assert!(
                        matches!(other, SnowflakeOutcome::Err(_)),
                        "expected a typed error, got {other:?}"
                    );
                    return;
                }
            };
            assert_eq!(error.code, SnowflakeErrorCode::CredentialExpired);
            assert_eq!(transport.orphan_cancels.borrow().len(), 1);
        });
    }

    #[test]
    fn two_consecutive_401s_stop_after_exactly_one_resign() {
        asupersync::test_utils::run_test(|| async {
            let transport =
                FakeTransport::new(Scripted::Ok(StatusClass::Running, RESP_202.to_vec()));
            transport.polls.borrow_mut().push(unauthorized());
            transport.polls.borrow_mut().push(unauthorized());
            let mut auth = RotatingAuth::default();
            let cx = Cx::for_testing();
            let (outcome, stats) = run_statement_with_auth(
                &cx,
                &transport,
                &mut auth,
                SubmitStatementRequest::new("select 1"),
                SubmitQueryParams::default(),
                fast_poll_plan(5),
            )
            .await;
            let error = match outcome {
                SnowflakeOutcome::Err(error) => error,
                other => {
                    assert!(
                        matches!(other, SnowflakeOutcome::Err(_)),
                        "expected a typed error, got {other:?}"
                    );
                    return;
                }
            };
            assert_eq!(error.code, SnowflakeErrorCode::CredentialExpired);
            assert!(
                error.message.contains("rejected again"),
                "{}",
                error.message
            );
            assert_eq!(auth.resigns, 1, "exactly one re-sign, no loop");
            assert_eq!(auth.descriptors, 3, "no extra derivation before the retry");
            assert_eq!(stats.polls, 2);
            assert_eq!(transport.orphan_cancels.borrow().len(), 1);
            assert_eq!(
                *transport.orphan_cancel_auth.borrow(),
                ["cred_derived3"],
                "cleanup keeps the same refreshed credential"
            );
            assert!(transport.polls.borrow().is_empty());
        });
    }

    #[test]
    fn partition_401_resigns_once_and_refetches() {
        asupersync::test_utils::run_test(|| async {
            let transport =
                FakeTransport::new(Scripted::Ok(StatusClass::Running, RESP_202.to_vec()));
            transport.polls.borrow_mut().push(Scripted::Ok(
                StatusClass::Completed,
                response_for_handle(RESP_200_MULTI, &fixture_handle()),
            ));
            let multi: serde_json::Value =
                serde_json::from_slice(RESP_200_MULTI).unwrap_or_default();
            let partitions = multi["resultSetMetaData"]["partitionInfo"]
                .as_array()
                .cloned()
                .unwrap_or_default();
            let partition_count = partitions.len();
            // First non-inline partition answers 401 once, then every partition
            // is served in the live object form with the promised rowCount.
            transport.script_partition(1, unauthorized());
            for (index, info) in partitions.iter().enumerate().skip(1) {
                let rows = info["rowCount"].as_u64().unwrap_or(0);
                let body = format!(
                    r#"{{"data":[{}]}}"#,
                    (0..rows)
                        .map(|_| r#"["18263","ENTITY"]"#)
                        .collect::<Vec<_>>()
                        .join(",")
                );
                transport.script_partition(
                    u32::try_from(index).unwrap_or(u32::MAX),
                    Scripted::Ok(StatusClass::Completed, body.into_bytes()),
                );
            }
            let mut auth = FakeAuth::resigning();
            let cx = Cx::for_testing();
            let (outcome, stats) = run_statement_with_auth(
                &cx,
                &transport,
                &mut auth,
                SubmitStatementRequest::new("select 1"),
                SubmitQueryParams::default(),
                fast_poll_plan(5),
            )
            .await;
            assert!(matches!(outcome, SnowflakeOutcome::Ok(_)), "{outcome:?}");
            assert_eq!(auth.resigns, 1);
            assert_eq!(
                stats.partitions_fetched as usize, partition_count,
                "one extra fetch for the retry"
            );
            assert!(transport.orphan_cancels.borrow().is_empty());
        });
    }

    fn fast_poll_plan(max_polls: u32) -> PollPlan {
        PollPlan {
            max_polls,
            poll_interval: Duration::ZERO,
            ..PollPlan::default()
        }
    }

    fn fixture_handle() -> StatementHandle {
        StatementHandle::new("01b2c3d4-0000-0000-0000-000000000002")
    }

    #[test]
    fn poll_quota_stops_before_the_first_disallowed_get_and_cancels_the_handle() {
        for quota in [0, 1, 2] {
            asupersync::test_utils::run_test(move || async move {
                let transport =
                    FakeTransport::new(Scripted::Ok(StatusClass::Running, RESP_202.to_vec()));
                transport.polls.borrow_mut().extend(
                    (0..quota).map(|_| Scripted::Ok(StatusClass::Running, RESP_202.to_vec())),
                );
                // This result must remain unread. A terminal answer from an
                // extra GET cannot bypass a depleted poll budget.
                transport.polls.borrow_mut().push(Scripted::Ok(
                    StatusClass::Completed,
                    response_for_handle(RESP_200_SINGLE, &fixture_handle()),
                ));
                let (outcome, stats) = run_statement_with_stats(
                    &Cx::for_testing(),
                    &transport,
                    fake_auth(),
                    SubmitStatementRequest::new("select 1"),
                    SubmitQueryParams::default(),
                    fast_poll_plan(quota),
                )
                .await;
                assert!(
                    matches!(&outcome, SnowflakeOutcome::Cancelled(reason)
                        if reason.kind == CancelKind::PollQuota),
                    "{outcome:?}"
                );
                assert_eq!(stats.polls, quota);
                assert_eq!(stats.poll_quota, quota);
                assert_eq!(transport.polled.borrow().len(), quota as usize);
                assert_eq!(transport.polls.borrow().len(), 1);
                assert_eq!(
                    transport.cancels_after_local.borrow().as_slice(),
                    [(fixture_handle(), CancelKind::PollQuota)],
                );
                assert!(transport.orphan_cancels.borrow().is_empty());
                assert!(transport.dropped_cancels.borrow().is_empty());
            });
        }
    }

    /// Exercise the production retry loop underneath both driver entry points.
    /// Each transient response and the reauthenticated GET consume the same
    /// counter; only owned statements issue a cleanup POST on exhaustion.
    #[test]
    fn poll_quota_counts_http_sends_across_backoff_and_reauthentication() {
        use asupersync::http::{ClientError, Method, Response};
        use std::sync::Arc;
        use std::sync::atomic::{AtomicU32, Ordering};

        #[derive(Clone, Default)]
        struct PollHttp {
            gets: Arc<AtomicU32>,
            cancels: Arc<AtomicU32>,
        }

        impl RawHttp for PollHttp {
            async fn send(
                &self,
                _cx: &Cx,
                method: Method,
                url: String,
                _headers: Vec<(String, String)>,
                _body: Vec<u8>,
                _timeout: Option<Duration>,
            ) -> Result<Response, ClientError> {
                if method == Method::Post {
                    if url.ends_with("/cancel") {
                        self.cancels.fetch_add(1, Ordering::Relaxed);
                        return Ok(Response::new(200, "cancelled", CANCEL_ACK.to_vec()));
                    }
                    return Ok(Response::new(202, "accepted", RESP_202.to_vec()));
                }
                assert_eq!(method, Method::Get);
                assert!(url.ends_with(fixture_handle().as_str()));
                let n = self.gets.fetch_add(1, Ordering::Relaxed);
                let (status, body) = match n {
                    0 => (429, Vec::new()),
                    1 => (401, Vec::new()),
                    2 => (503, Vec::new()),
                    3 => return Err(ClientError::Io(std::io::Error::other("socket closed"))),
                    4 => (200, response_for_handle(RESP_200_SINGLE, &fixture_handle())),
                    _ => unreachable!("unexpected extra poll"),
                };
                Ok(Response::new(status, "poll", body))
            }
        }

        for passive in [false, true] {
            for limit in 0..=5 {
                asupersync::test_utils::run_test(move || async move {
                    let http = PollHttp::default();
                    let mut config = cleanup_http_config(Duration::from_secs(5));
                    config.retry.base_delay_ms = 0;
                    config.retry.deterministic_jitter = false;
                    config.retry.max_attempts = 5;
                    let client = SnowflakeHttpClient::new(config, http.clone());
                    let cx = Cx::for_testing();
                    let mut auth = FakeAuth::resigning();
                    let plan = fast_poll_plan(limit);
                    let (outcome, stats) = if passive {
                        let (result, stats) = check_statement_status_with_auth(
                            &cx,
                            &client,
                            &mut auth,
                            fixture_handle(),
                            plan,
                        )
                        .await;
                        (result.map(|_| ()), stats)
                    } else {
                        let (result, stats) = run_statement_with_auth(
                            &cx,
                            &client,
                            &mut auth,
                            SubmitStatementRequest::new("select 1"),
                            SubmitQueryParams::default(),
                            plan,
                        )
                        .await;
                        (result.map(|_| ()), stats)
                    };
                    assert_eq!(http.gets.load(Ordering::Relaxed), limit);
                    assert_eq!(stats.polls, limit);
                    if limit == 5 {
                        assert!(matches!(outcome, SnowflakeOutcome::Ok(())), "{outcome:?}");
                    } else {
                        assert!(
                            matches!(outcome, SnowflakeOutcome::Cancelled(ref reason)
                            if reason.kind == CancelKind::PollQuota),
                            "{outcome:?}"
                        );
                    }
                    assert_eq!(
                        http.cancels.load(Ordering::Relaxed),
                        u32::from(!passive && limit < 5)
                    );
                });
            }
        }
    }

    #[test]
    fn the_last_permitted_poll_can_complete_the_statement() {
        for quota in [1, 2] {
            asupersync::test_utils::run_test(move || async move {
                let transport =
                    FakeTransport::new(Scripted::Ok(StatusClass::Running, RESP_202.to_vec()));
                transport.polls.borrow_mut().extend(
                    (1..quota).map(|_| Scripted::Ok(StatusClass::Running, RESP_202.to_vec())),
                );
                transport.polls.borrow_mut().push(Scripted::Ok(
                    StatusClass::Completed,
                    response_for_handle(RESP_200_SINGLE, &fixture_handle()),
                ));
                let (outcome, stats) = run_statement_with_stats(
                    &Cx::for_testing(),
                    &transport,
                    fake_auth(),
                    SubmitStatementRequest::new("select 1"),
                    SubmitQueryParams::default(),
                    fast_poll_plan(quota),
                )
                .await;
                assert!(matches!(&outcome, SnowflakeOutcome::Ok(_)), "{outcome:?}");
                assert_eq!(stats.polls, quota);
                assert!(transport.polls.borrow().is_empty());
                assert!(transport.cancels_after_local.borrow().is_empty());
                assert!(transport.orphan_cancels.borrow().is_empty());
            });
        }
    }

    #[test]
    fn authentication_retries_consume_the_same_poll_quota() {
        asupersync::test_utils::run_test(|| async {
            let transport =
                FakeTransport::new(Scripted::Ok(StatusClass::Running, RESP_202.to_vec()));
            *transport.polls.borrow_mut() = vec![
                unauthorized(),
                Scripted::Ok(StatusClass::Running, RESP_202.to_vec()),
                unauthorized(),
                Scripted::Ok(
                    StatusClass::Completed,
                    response_for_handle(RESP_200_SINGLE, &fixture_handle()),
                ),
            ];
            let mut auth = FakeAuth::resigning();
            let (outcome, stats) = run_statement_with_auth(
                &Cx::for_testing(),
                &transport,
                &mut auth,
                SubmitStatementRequest::new("select 1"),
                SubmitQueryParams::default(),
                fast_poll_plan(3),
            )
            .await;
            assert!(
                matches!(&outcome, SnowflakeOutcome::Cancelled(reason)
                    if reason.kind == CancelKind::PollQuota),
                "{outcome:?}"
            );
            assert_eq!(stats.polls, 3);
            assert_eq!(transport.polled.borrow().len(), 3);
            assert_eq!(transport.polls.borrow().len(), 1);
            assert_eq!(
                transport.cancels_after_local.borrow().as_slice(),
                [(fixture_handle(), CancelKind::PollQuota)],
            );
            assert!(transport.orphan_cancels.borrow().is_empty());
        });
    }

    #[test]
    fn multi_statement_parent_and_children_share_one_poll_quota() {
        const PARENT: &str = "01b2c3d4-0000-0000-0000-0000000000a0";
        const FIRST: &str = "01b2c3d4-0000-0000-0000-0000000000a1";
        const SECOND: &str = "01b2c3d4-0000-0000-0000-0000000000a2";
        for quota in [2, 3] {
            asupersync::test_utils::run_test(move || async move {
                let transport = FakeTransport::new(Scripted::Ok(
                    StatusClass::Running,
                    response_for_handle(RESP_202, &StatementHandle::new(PARENT)),
                ));
                *transport.polls.borrow_mut() = vec![
                    Scripted::Ok(StatusClass::Completed, multi_parent(&[FIRST, SECOND])),
                    one_value_result(FIRST, "first"),
                    one_value_result(SECOND, "second"),
                ];
                let (outcome, stats) = run_multi_statement_hooked(
                    &Cx::for_testing(),
                    &transport,
                    &mut fake_auth(),
                    SubmitStatementRequest::new("select 'first'; select 'second'"),
                    SubmitQueryParams::default(),
                    fast_poll_plan(quota),
                    None,
                )
                .await;
                assert_eq!(stats.polls, quota);
                assert_eq!(stats.poll_quota, quota);
                if quota == 2 {
                    assert!(
                        matches!(&outcome, SnowflakeOutcome::Cancelled(reason)
                            if reason.kind == CancelKind::PollQuota),
                        "{outcome:?}"
                    );
                    assert_eq!(transport.polled.borrow().as_slice(), [PARENT, FIRST]);
                    assert_eq!(transport.polls.borrow().len(), 1);
                    assert_eq!(
                        transport.cancels_after_local.borrow().as_slice(),
                        [(StatementHandle::new(SECOND), CancelKind::PollQuota)],
                    );
                } else {
                    let SnowflakeOutcome::Ok(done) = outcome else {
                        panic!("the final permitted child GET must complete: {outcome:?}");
                    };
                    let values: Vec<_> = done.statements.iter().map(column_values).collect();
                    assert_eq!(values, [["first"], ["second"]]);
                    assert_eq!(
                        transport.polled.borrow().as_slice(),
                        [PARENT, FIRST, SECOND]
                    );
                    assert!(transport.polls.borrow().is_empty());
                    assert!(transport.cancels_after_local.borrow().is_empty());
                }
                assert!(transport.orphan_cancels.borrow().is_empty());
                assert!(transport.dropped_cancels.borrow().is_empty());
            });
        }
    }

    #[test]
    fn submit_panic_without_a_handle_does_not_attempt_cleanup() {
        asupersync::test_utils::run_test(|| async {
            let transport = FakeTransport::new(Scripted::Panicked("submit panic"));
            let cx = Cx::current().unwrap_or_else(Cx::for_testing);
            let (outcome, stats) = run_statement_with_stats(
                &cx,
                &transport,
                fake_auth(),
                SubmitStatementRequest::new("select 1"),
                SubmitQueryParams::default(),
                fast_poll_plan(5),
            )
            .await;
            let payload = match outcome {
                SnowflakeOutcome::Panicked(payload) => payload,
                other => {
                    assert!(
                        matches!(other, SnowflakeOutcome::Panicked(_)),
                        "expected the submit panic, got {other:?}"
                    );
                    return;
                }
            };
            assert_eq!(payload.message(), "submit panic");
            // No effort recorded; the stats still name the plan's bound.
            assert_eq!((stats.polls, stats.partitions_fetched), (0, 0));
            assert_eq!(stats.poll_quota, 5);
            assert!(transport.orphan_cancels.borrow().is_empty());
            assert!(transport.cancels_after_local.borrow().is_empty());
            assert!(!transport.orphan_cleanup_finished.get());
        });
    }

    #[test]
    fn poll_panic_awaits_cleanup_and_preserves_the_original_payload() {
        asupersync::test_utils::run_test(|| async {
            for cleanup in [
                Scripted::Ok(StatusClass::Completed, CANCEL_ACK.to_vec()),
                Scripted::Err,
                Scripted::Panicked("secondary cleanup panic"),
            ] {
                let mut transport =
                    FakeTransport::new(Scripted::Ok(StatusClass::Running, RESP_202.to_vec()));
                transport.orphan_cancel_result = cleanup;
                transport.yield_once.set(true);
                transport
                    .polls
                    .borrow_mut()
                    .push(Scripted::Panicked("poll panic"));
                let cx = Cx::current().unwrap_or_else(Cx::for_testing);
                let (outcome, stats) = run_statement_with_stats(
                    &cx,
                    &transport,
                    fake_auth(),
                    SubmitStatementRequest::new("select 1"),
                    SubmitQueryParams::default(),
                    fast_poll_plan(5),
                )
                .await;
                let payload = match outcome {
                    SnowflakeOutcome::Panicked(payload) => payload,
                    other => {
                        assert!(
                            matches!(other, SnowflakeOutcome::Panicked(_)),
                            "expected the original poll panic, got {other:?}"
                        );
                        continue;
                    }
                };
                assert_eq!(payload.message(), "poll panic");
                assert_eq!(stats.polls, 1);
                assert_eq!(
                    transport.orphan_cancels.borrow().as_slice(),
                    &[fixture_handle()]
                );
                assert_eq!(
                    transport.orphan_cancel_auth.borrow().as_slice(),
                    &["cred_test"]
                );
                assert!(transport.orphan_cleanup_finished.get());
                assert!(transport.cancels_after_local.borrow().is_empty());
            }
        });
    }

    #[test]
    fn partition_panic_settles_ready_siblings_and_awaits_yielding_cleanup() {
        let transport = windowed_transport(1, &[1, 1, 1]);
        transport.yield_once.set(true);
        transport
            .partitions
            .borrow_mut()
            .insert(2, VecDeque::from([Scripted::Panicked("partition panic")]));
        let cx = Cx::for_testing();
        let mut driver = std::pin::pin!(run_statement_with_stats(
            &cx,
            &transport,
            fake_auth(),
            SubmitStatementRequest::new("select 1"),
            SubmitQueryParams::default(),
            fast_poll_plan(5).with_partition_concurrency(3),
        ));
        let mut context = Context::from_waker(std::task::Waker::noop());

        assert!(driver.as_mut().poll(&mut context).is_pending());
        assert_eq!(transport.events(), vec!["start1", "start2", "start3"]);
        assert!(transport.orphan_cancels.borrow().is_empty());

        // Every sibling ready on this wake settles before cleanup, which
        // itself needs another poll. Unanswered siblings need not delay it.
        assert!(driver.as_mut().poll(&mut context).is_pending());
        assert_eq!(
            transport.events(),
            vec!["start1", "start2", "start3", "done1", "done2", "done3"]
        );
        assert_eq!(
            transport.orphan_cancels.borrow().as_slice(),
            &[fixture_handle()]
        );
        assert!(!transport.orphan_cleanup_finished.get());

        let poll_result = driver.as_mut().poll(&mut context);
        assert!(
            matches!(poll_result, Poll::Ready(_)),
            "driver did not return after cleanup completed"
        );
        let (outcome, stats) = match poll_result {
            Poll::Ready(ready) => ready,
            Poll::Pending => return,
        };
        let payload = match outcome {
            SnowflakeOutcome::Panicked(payload) => payload,
            other => {
                assert!(
                    matches!(other, SnowflakeOutcome::Panicked(_)),
                    "expected the partition panic, got {other:?}"
                );
                return;
            }
        };
        assert_eq!(payload.message(), "partition panic");
        assert_eq!(stats.partitions_fetched, 3);
        assert_eq!(transport.orphan_cancels.borrow().len(), 1);
        assert!(transport.orphan_cleanup_finished.get());
        assert!(transport.cancels_after_local.borrow().is_empty());
    }

    #[test]
    fn partition_retry_panic_cleans_up_with_the_refreshed_credential() {
        asupersync::test_utils::run_test(|| async {
            let transport = FakeTransport::new(Scripted::Ok(
                StatusClass::Completed,
                multi_partition_body(1, &[1]),
            ));
            transport.yield_once.set(true);
            transport.script_partition(1, unauthorized());
            transport.script_partition(1, Scripted::Panicked("retry panic"));
            let mut auth = FakeAuth::resigning();
            let cx = Cx::current().unwrap_or_else(Cx::for_testing);
            let (outcome, stats) = run_statement_with_auth(
                &cx,
                &transport,
                &mut auth,
                SubmitStatementRequest::new("select 1"),
                SubmitQueryParams::default(),
                fast_poll_plan(5),
            )
            .await;
            let payload = match outcome {
                SnowflakeOutcome::Panicked(payload) => payload,
                other => {
                    assert!(
                        matches!(other, SnowflakeOutcome::Panicked(_)),
                        "expected the retry panic, got {other:?}"
                    );
                    return;
                }
            };
            assert_eq!(payload.message(), "retry panic");
            assert_eq!(stats.partitions_fetched, 2);
            assert_eq!(auth.resigns, 1);
            assert_eq!(
                transport.orphan_cancels.borrow().as_slice(),
                &[fixture_handle()]
            );
            assert_eq!(
                transport.orphan_cancel_auth.borrow().as_slice(),
                &["cred_gen1"]
            );
            assert!(transport.orphan_cleanup_finished.get());
            assert!(transport.cancels_after_local.borrow().is_empty());
        });
    }

    #[test]
    fn poll_transport_error_after_submit_fires_an_orphan_cancel() {
        asupersync::test_utils::run_test(|| async {
            let transport =
                FakeTransport::new(Scripted::Ok(StatusClass::Running, RESP_202.to_vec()));
            transport.polls.borrow_mut().push(Scripted::Err);
            let cx = Cx::for_testing();
            let (outcome, stats) = run_statement_with_stats(
                &cx,
                &transport,
                fake_auth(),
                SubmitStatementRequest::new("select 1"),
                SubmitQueryParams::default(),
                fast_poll_plan(5),
            )
            .await;
            assert!(matches!(outcome, SnowflakeOutcome::Err(_)));
            assert_eq!(stats.polls, 1);
            assert_eq!(
                transport.orphan_cancels.borrow().as_slice(),
                &[fixture_handle()],
                "a transport error after the handle exists must cancel the orphaned statement"
            );
            assert!(transport.cancels_after_local.borrow().is_empty());
        });
    }

    #[test]
    fn undecodable_poll_body_after_submit_fires_an_orphan_cancel() {
        asupersync::test_utils::run_test(|| async {
            let transport =
                FakeTransport::new(Scripted::Ok(StatusClass::Running, RESP_202.to_vec()));
            transport
                .polls
                .borrow_mut()
                .push(Scripted::Ok(StatusClass::Completed, b"not json".to_vec()));
            let cx = Cx::for_testing();
            let (outcome, _) = run_statement_with_stats(
                &cx,
                &transport,
                fake_auth(),
                SubmitStatementRequest::new("select 1"),
                SubmitQueryParams::default(),
                fast_poll_plan(5),
            )
            .await;
            assert!(matches!(outcome, SnowflakeOutcome::Err(_)));
            assert_eq!(transport.orphan_cancels.borrow().len(), 1);
        });
    }

    /// Collects what a streaming run hands over, batch by batch.
    struct CollectingSink {
        batches: Vec<Vec<Vec<Option<String>>>>,
        refuse: bool,
    }

    impl RowSink for CollectingSink {
        fn accept(
            &mut self,
            _result_set: &ResultSet,
            rows: Vec<Vec<Option<String>>>,
        ) -> Result<(), SnowflakeError> {
            if self.refuse {
                return Err(SnowflakeError::new(
                    SnowflakeErrorCode::UsageError,
                    "the sink refused the rows",
                ));
            }
            self.batches.push(rows);
            Ok(())
        }
    }

    fn streaming_transport() -> FakeTransport {
        let transport = FakeTransport::new(Scripted::Ok(
            StatusClass::Completed,
            RESP_200_MULTI.to_vec(),
        ));
        transport.script_partition(
            1,
            Scripted::Ok(
                StatusClass::Completed,
                br#"{"data":[["p1a","x"],["p1b","x"]]}"#.to_vec(),
            ),
        );
        transport.script_partition(
            2,
            Scripted::Ok(
                StatusClass::Completed,
                br#"{"data":[["p2a","x"]]}"#.to_vec(),
            ),
        );
        transport
    }

    /// Reality-check bead E5: rows reach the sink in partition order, one
    /// window at a time (never the whole result), and the completed statement
    /// keeps only metadata.
    #[test]
    fn streaming_hands_rows_to_the_sink_one_window_at_a_time() {
        asupersync::test_utils::run_test(|| async {
            let transport = streaming_transport();
            let mut sink = CollectingSink {
                batches: Vec::new(),
                refuse: false,
            };
            let mut auth = fake_auth();
            let cx = Cx::for_testing();
            let (outcome, _) = run_statement_streaming(
                &cx,
                &transport,
                &mut auth,
                SubmitStatementRequest::new("select 1"),
                SubmitQueryParams::default(),
                fast_poll_plan(5).with_partition_concurrency(1),
                &mut sink,
            )
            .await;
            let SnowflakeOutcome::Ok(done) = outcome else {
                panic!("streaming run failed: {outcome:?}");
            };
            assert!(done.rows.is_empty(), "every row went to the sink");
            assert_eq!(done.fetched_partitions, 3);
            let firsts: Vec<String> = sink
                .batches
                .iter()
                .flatten()
                .map(|row| row.first().cloned().flatten().unwrap_or_default())
                .collect();
            assert_eq!(firsts.len(), 5, "inline 2 + 2 + 1");
            assert_eq!(&firsts[2..], ["p1a", "p1b", "p2a"]);
            assert_eq!(
                sink.batches.len(),
                3,
                "one batch per partition with window 1"
            );
            assert!(
                sink.batches.iter().all(|batch| batch.len() <= 2),
                "no batch holds more than one partition"
            );
            assert!(transport.orphan_cancels.borrow().is_empty());
        });
    }

    /// A raw consumer that uses serde as an independent row oracle, and can
    /// decline a window to exercise the lazy decoded fallback.
    #[derive(Default)]
    struct RawCollectingSink {
        rows: Vec<Vec<Option<String>>>,
        raw_counts: Vec<usize>,
        decoded_counts: Vec<usize>,
        decline_raw: bool,
        refuse: bool,
    }

    impl RowSink for RawCollectingSink {
        fn prefers_raw_partitions(&self) -> bool {
            true
        }

        fn accept(
            &mut self,
            result_set: &ResultSet,
            mut rows: Vec<Vec<Option<String>>>,
        ) -> Result<(), SnowflakeError> {
            assert!(result_set.data.is_empty(), "inline cells must stay raw");
            self.decoded_counts.push(rows.len());
            self.rows.append(&mut rows);
            Ok(())
        }

        fn accept_raw_partitions(
            &mut self,
            result_set: &ResultSet,
            raw_partitions: &[Vec<u8>],
            row_count: usize,
        ) -> Option<Result<(), SnowflakeError>> {
            assert!(result_set.data.is_empty(), "inline cells must stay raw");
            self.raw_counts.push(row_count);
            if self.decline_raw {
                return None;
            }
            if self.refuse {
                return Some(Err(SnowflakeError::new(
                    SnowflakeErrorCode::UsageError,
                    "the raw sink refused the rows",
                )));
            }
            let before = self.rows.len();
            for raw in raw_partitions {
                let mut rows: Vec<Vec<Option<String>>> =
                    serde_json::from_slice(raw).expect("a validated raw row array");
                self.rows.append(&mut rows);
            }
            assert_eq!(self.rows.len() - before, row_count);
            Some(Ok(()))
        }
    }

    #[test]
    fn raw_streaming_preserves_rows_and_lazily_decodes_only_declined_windows() {
        for concurrency in [1, 3] {
            for decline_raw in [false, true] {
                asupersync::test_utils::run_test(move || async move {
                    let mut inline: serde_json::Value =
                        serde_json::from_slice(RESP_200_MULTI).expect("fixture");
                    inline["data"] = serde_json::json!([["18262", "雪"], ["18263", null]]);
                    let transport = FakeTransport::new(Scripted::Ok(
                        StatusClass::Completed,
                        serde_json::to_vec(&inline).expect("inline result"),
                    ));
                    transport.script_partition(
                        1,
                        Scripted::Ok(
                            StatusClass::Completed,
                            br#"{"data":[["18264","a\"b"],["18265","line\nfeed"]]}"#.to_vec(),
                        ),
                    );
                    transport.script_partition(
                        2,
                        Scripted::Ok(
                            StatusClass::Completed,
                            br#"[["18266","\uD834\uDD1E"]]"#.to_vec(),
                        ),
                    );
                    let mut sink = RawCollectingSink {
                        decline_raw,
                        ..RawCollectingSink::default()
                    };
                    let mut observer = CollectingObserver::default();
                    let (outcome, stats) = run_statement_hooked(
                        &Cx::for_testing(),
                        &transport,
                        &mut fake_auth(),
                        SubmitStatementRequest::new("select 1"),
                        SubmitQueryParams::default(),
                        fast_poll_plan(5).with_partition_concurrency(concurrency),
                        StatementHooks {
                            sink: Some(&mut sink),
                            observer: Some(&mut observer),
                        },
                    )
                    .await;
                    let SnowflakeOutcome::Ok(done) = outcome else {
                        panic!("raw streaming failed: {outcome:?}");
                    };
                    let expected = serde_json::json!([
                        ["18262", "雪"],
                        ["18263", null],
                        ["18264", "a\"b"],
                        ["18265", "line\nfeed"],
                        ["18266", "𝄞"],
                    ]);
                    assert_eq!(serde_json::to_value(&sink.rows).expect("rows"), expected);
                    assert_eq!(sink.raw_counts.iter().sum::<usize>(), 5);
                    assert_eq!(
                        sink.decoded_counts.iter().sum::<usize>(),
                        if decline_raw { 5 } else { 0 }
                    );
                    assert!(done.rows.is_empty());
                    assert!(done.result_set.data.is_empty());
                    assert!(done.raw_partitions.is_empty());
                    assert!(!done.is_partial());
                    assert_eq!(done.fetched_partitions, 3);
                    assert_eq!(stats.partitions_fetched, 2);
                    assert!(observer.0.iter().any(|event| matches!(
                        event,
                        DriverEvent::PartitionFetched {
                            index: 0,
                            rows: 2,
                            ..
                        }
                    )));
                    assert!(transport.orphan_cancels.borrow().is_empty());
                });
            }
        }
    }

    #[test]
    fn raw_streaming_row_caps_use_received_counts_and_refusals_stop_fetching() {
        for refuse in [false, true] {
            asupersync::test_utils::run_test(move || async move {
                let transport = streaming_transport();
                let mut sink = RawCollectingSink {
                    refuse,
                    ..RawCollectingSink::default()
                };
                let (outcome, stats) = run_statement_streaming(
                    &Cx::for_testing(),
                    &transport,
                    &mut fake_auth(),
                    SubmitStatementRequest::new("select 1"),
                    SubmitQueryParams::default(),
                    fast_poll_plan(5).with_row_cap(Some(2)),
                    &mut sink,
                )
                .await;
                assert_eq!(stats.partitions_fetched, 0);
                assert!(transport.events().is_empty());
                assert_eq!(sink.raw_counts, [2]);
                if refuse {
                    assert!(matches!(outcome, SnowflakeOutcome::Err(_)));
                    assert!(sink.rows.is_empty());
                    // Once inline rows satisfy the row cap, execution is already
                    // complete server-side; the final sink boundary needs no cancel.
                    assert!(transport.orphan_cancels.borrow().is_empty());
                } else {
                    let SnowflakeOutcome::Ok(done) = outcome else {
                        panic!("raw row cap did not complete: {outcome:?}");
                    };
                    assert!(done.is_partial());
                    assert_eq!(done.fetched_partitions, 1);
                    assert_eq!(done.total_partitions, 3);
                    assert_eq!(sink.rows.len(), 2);
                    assert!(done.rows.is_empty());
                    assert!(done.result_set.data.is_empty());
                    assert!(transport.orphan_cancels.borrow().is_empty());
                }
            });
        }
    }

    #[test]
    fn raw_streaming_delivers_empty_results_and_zero_column_rows() {
        for rows in [serde_json::json!([]), serde_json::json!([[], []])] {
            for partitioned in [false, true] {
                let row_count = rows.as_array().expect("rows").len();
                let rows = rows.clone();
                asupersync::test_utils::run_test(move || async move {
                    let mut body = serde_json::json!({
                        "resultSetMetaData": {
                            "numRows": row_count,
                            "format": "jsonv2",
                            "rowType": [],
                            "partitionInfo": [{ "rowCount": row_count }],
                        },
                        "data": rows,
                        "code": "090001",
                        "statementHandle": "empty-columns",
                    });
                    if partitioned {
                        body["resultSetMetaData"]["partitionInfo"] =
                            serde_json::json!([{ "rowCount": row_count }, { "rowCount": 0 }]);
                    }
                    let transport = FakeTransport::new(Scripted::Ok(
                        StatusClass::Completed,
                        serde_json::to_vec(&body).expect("inline result"),
                    ));
                    if partitioned {
                        transport.script_partition(
                            1,
                            Scripted::Ok(StatusClass::Completed, b"[]".to_vec()),
                        );
                    }
                    let mut sink = RawCollectingSink::default();
                    let (outcome, _) = run_statement_streaming(
                        &Cx::for_testing(),
                        &transport,
                        &mut fake_auth(),
                        SubmitStatementRequest::new("select 1"),
                        SubmitQueryParams::default(),
                        fast_poll_plan(5),
                        &mut sink,
                    )
                    .await;
                    let SnowflakeOutcome::Ok(done) = outcome else {
                        panic!("empty/raw result failed: {outcome:?}");
                    };
                    assert!(!done.is_partial());
                    assert_eq!(sink.rows.len(), row_count);
                    assert_eq!(sink.raw_counts.iter().sum::<usize>(), row_count);
                    assert!(
                        !sink.raw_counts.is_empty(),
                        "an empty sink still needs metadata"
                    );
                    assert!(sink.decoded_counts.is_empty());
                    assert!(done.result_set.data.is_empty());
                });
            }
        }
    }

    /// Collects progress events.
    #[derive(Default)]
    struct CollectingObserver(Vec<DriverEvent>);

    /// Bead o2o: over a `Sync` transport (the production client here) and with
    /// both hooks set, the driver future is `Send`, so a statement can be
    /// driven from a spawned task, as the lab runtime's DPOR explorer does.
    /// A `RefCell` or a non-`Send` trait object held across an await in the
    /// driver would fail to compile here.
    #[test]
    fn the_driver_future_is_send_over_the_production_client() {
        fn assert_send<F: Future + Send>(_: &F) {}
        let endpoint = SnowflakeEndpoint::parse("https://xy12345.us-east-1.snowflakecomputing.com")
            .expect("a valid account endpoint");
        let client = SnowflakeHttpClient::for_runtime(TransportConfig::new(endpoint))
            .expect("the native-roots client builds");
        let cx = Cx::for_testing();
        let mut auth = fake_auth();
        let mut sink = CollectingSink {
            batches: Vec::new(),
            refuse: false,
        };
        let mut observer = CollectingObserver::default();
        let single = run_statement_hooked(
            &cx,
            &client,
            &mut auth,
            SubmitStatementRequest::new("select 1"),
            SubmitQueryParams::default(),
            PollPlan::default(),
            StatementHooks {
                sink: Some(&mut sink),
                observer: Some(&mut observer),
            },
        );
        assert_send(&single);
        drop(single);
        let multi = run_multi_statement_hooked(
            &cx,
            &client,
            &mut auth,
            SubmitStatementRequest::new("select 1; select 2"),
            SubmitQueryParams::default(),
            PollPlan::default(),
            Some(&mut observer),
        );
        assert_send(&multi);
    }

    impl DriverObserver for CollectingObserver {
        fn event(&mut self, event: DriverEvent) {
            self.0.push(event);
        }
    }

    /// Reality-check bead E1: every remote cancel reaches the observer with
    /// Snowflake's answer, acknowledged or not; a clean run sends none.
    #[test]
    fn the_observer_sees_each_remote_cancel_and_its_answer() {
        asupersync::test_utils::run_test(|| async {
            let run = |transport: FakeTransport| async move {
                let mut observer = CollectingObserver::default();
                let mut auth = fake_auth();
                let cx = Cx::for_testing();
                let hooks = StatementHooks {
                    sink: None,
                    observer: Some(&mut observer),
                };
                let (outcome, _) = run_statement_hooked(
                    &cx,
                    &transport,
                    &mut auth,
                    SubmitStatementRequest::new("select 1"),
                    SubmitQueryParams::default(),
                    fast_poll_plan(5),
                    hooks,
                )
                .await;
                (outcome, observer.0)
            };
            let cancels = |events: &[DriverEvent]| {
                events
                    .iter()
                    .filter_map(|event| match event {
                        DriverEvent::RemoteCancel {
                            statement_handle,
                            acknowledged,
                            detail,
                        } => Some((statement_handle.clone(), *acknowledged, detail.clone())),
                        _ => None,
                    })
                    .collect::<Vec<_>>()
            };

            // A poll error after the handle exists: the orphan cancel is
            // answered 200.
            let acknowledged =
                FakeTransport::new(Scripted::Ok(StatusClass::Running, RESP_202.to_vec()));
            acknowledged.polls.borrow_mut().push(Scripted::Err);
            let (outcome, events) = run(acknowledged).await;
            assert!(matches!(outcome, SnowflakeOutcome::Err(_)), "{outcome:?}");
            assert_eq!(
                cancels(&events),
                vec![(
                    fixture_handle().as_str().to_owned(),
                    true,
                    "completed".to_owned()
                )],
                "{events:?}"
            );

            // The same, but the cancel itself fails: recorded, not hidden.
            let mut refused =
                FakeTransport::new(Scripted::Ok(StatusClass::Running, RESP_202.to_vec()));
            refused.polls.borrow_mut().push(Scripted::Err);
            refused.orphan_cancel_result = Scripted::Err;
            let (_, events) = run(refused).await;
            let recorded = cancels(&events);
            assert_eq!(recorded.len(), 1, "{events:?}");
            assert!(!recorded[0].1, "{recorded:?}");

            // Negative: a completed statement sends no cancel.
            let (outcome, events) = run(streaming_transport()).await;
            assert!(matches!(outcome, SnowflakeOutcome::Ok(_)), "{outcome:?}");
            assert!(cancels(&events).is_empty(), "{events:?}");
        });
    }

    /// Reality-check bead E5: the observer sees the submit, the inline
    /// partition, each later fetched partition, and completion, in order.
    #[test]
    fn the_observer_sees_submit_partitions_and_completion() {
        asupersync::test_utils::run_test(|| async {
            let transport = streaming_transport();
            let mut observer = CollectingObserver::default();
            let mut auth = fake_auth();
            let cx = Cx::for_testing();
            let hooks = StatementHooks {
                sink: None,
                observer: Some(&mut observer),
            };
            let (outcome, _) = run_statement_hooked(
                &cx,
                &transport,
                &mut auth,
                SubmitStatementRequest::new("select 1"),
                SubmitQueryParams::default(),
                fast_poll_plan(5).with_partition_concurrency(1),
                hooks,
            )
            .await;
            assert!(matches!(outcome, SnowflakeOutcome::Ok(_)), "{outcome:?}");
            let events = observer.0;
            assert!(
                matches!(
                    &events[0],
                    DriverEvent::Submitted {
                        running: false,
                        statement_handle: Some(_)
                    }
                ),
                "{events:?}"
            );
            assert_eq!(
                events[1],
                DriverEvent::PartitionFetched {
                    index: 0,
                    rows: 2,
                    bytes: u64::try_from(RESP_200_MULTI.len()).unwrap_or(0),
                }
            );
            assert_eq!(
                events[2],
                DriverEvent::PartitionFetched {
                    index: 1,
                    rows: 2,
                    bytes: u64::try_from(br#"{"data":[["p1a","x"],["p1b","x"]]}"#.len())
                        .unwrap_or(0),
                }
            );
            assert!(
                matches!(
                    events[3],
                    DriverEvent::PartitionFetched {
                        index: 2,
                        rows: 1,
                        ..
                    }
                ),
                "{events:?}"
            );
            assert_eq!(
                events[4],
                DriverEvent::Completed {
                    rows: 5,
                    partitions: 3
                }
            );
            assert_eq!(events.len(), 5, "{events:?}");
        });
    }

    #[test]
    fn inline_progress_covers_synchronous_polled_and_empty_results() {
        asupersync::test_utils::run_test(|| async {
            for polled in [false, true] {
                for rows in [0, 2] {
                    let body = multi_partition_body(rows, &[]);
                    let body_bytes = u64::try_from(body.len()).unwrap_or(0);
                    let transport = if polled {
                        let transport = FakeTransport::new(Scripted::Ok(
                            StatusClass::Running,
                            RESP_202.to_vec(),
                        ));
                        // The running poll must not report any inline rows.
                        transport
                            .polls
                            .borrow_mut()
                            .push(Scripted::Ok(StatusClass::Running, RESP_202.to_vec()));
                        transport
                            .polls
                            .borrow_mut()
                            .push(Scripted::Ok(StatusClass::Completed, body));
                        transport
                    } else {
                        FakeTransport::new(Scripted::Ok(StatusClass::Completed, body))
                    };
                    let cx = Cx::for_testing();
                    let mut auth = fake_auth();
                    let mut observer = CollectingObserver::default();
                    let (outcome, stats) = run_statement_hooked(
                        &cx,
                        &transport,
                        &mut auth,
                        SubmitStatementRequest::new("select 1"),
                        SubmitQueryParams::default(),
                        fast_poll_plan(5),
                        StatementHooks {
                            sink: None,
                            observer: Some(&mut observer),
                        },
                    )
                    .await;
                    assert!(matches!(outcome, SnowflakeOutcome::Ok(_)), "{outcome:?}");
                    let events = observer.0;
                    let inline_index = if polled { 3 } else { 1 };
                    assert_eq!(events.len(), inline_index + 2, "{events:?}");
                    if polled {
                        assert_eq!(events[1], DriverEvent::Polled { polls: 1 });
                        assert_eq!(events[2], DriverEvent::Polled { polls: 2 });
                    }
                    assert_eq!(
                        events[inline_index],
                        DriverEvent::PartitionFetched {
                            index: 0,
                            rows: u64::try_from(rows).unwrap_or(0),
                            bytes: body_bytes,
                        }
                    );
                    assert_eq!(
                        events[inline_index + 1],
                        DriverEvent::Completed {
                            rows: i64::try_from(rows).unwrap_or(0),
                            partitions: 1,
                        }
                    );
                    assert_eq!(stats.partitions_fetched, 0, "no extra GET was made");
                }
            }
        });
    }

    #[test]
    fn inline_progress_counts_received_rows_before_streaming_and_row_cap_stops() {
        asupersync::test_utils::run_test(|| async {
            for streaming in [false, true] {
                for (cap, expected_rows, expected_partitions) in [(1, 2, 1), (3, 4, 2)] {
                    let transport = streaming_transport();
                    let cx = Cx::for_testing();
                    let mut auth = fake_auth();
                    let mut observer = CollectingObserver::default();
                    let mut sink = CollectingSink {
                        batches: Vec::new(),
                        refuse: false,
                    };
                    let (outcome, _) = run_statement_hooked(
                        &cx,
                        &transport,
                        &mut auth,
                        SubmitStatementRequest::new("select 1"),
                        SubmitQueryParams::default(),
                        fast_poll_plan(5)
                            .with_partition_concurrency(1)
                            .with_row_cap(Some(cap)),
                        StatementHooks {
                            sink: if streaming { Some(&mut sink) } else { None },
                            observer: Some(&mut observer),
                        },
                    )
                    .await;
                    assert!(
                        matches!(&outcome, SnowflakeOutcome::Ok(done) if done.is_partial()),
                        "row-capped run did not return a partial result: {outcome:?}"
                    );
                    let received: Vec<(u32, u64)> = observer
                        .0
                        .iter()
                        .filter_map(|event| match event {
                            DriverEvent::PartitionFetched { index, rows, .. } => {
                                Some((*index, *rows))
                            }
                            _ => None,
                        })
                        .collect();
                    assert_eq!(received.first(), Some(&(0, 2)));
                    assert_eq!(received.len(), expected_partitions);
                    assert_eq!(
                        received.iter().map(|(_, rows)| rows).sum::<u64>(),
                        expected_rows
                    );
                    assert!(
                        expected_rows < 5,
                        "do not count the server's unfetched rows"
                    );
                    assert_eq!(
                        observer.0.last(),
                        Some(&DriverEvent::Completed {
                            rows: 5,
                            partitions: u32::try_from(expected_partitions).unwrap_or(0),
                        }),
                        "completion retains the existing server-total semantics"
                    );
                    if streaming {
                        assert_eq!(
                            sink.batches.iter().map(Vec::len).sum::<usize>(),
                            usize::try_from(expected_rows).unwrap_or(0)
                        );
                    }
                }
            }
        });
    }

    #[test]
    fn rejected_inline_rows_emit_no_partition_progress() {
        asupersync::test_utils::run_test(|| async {
            for polled in [false, true] {
                // The declared inline count disagrees with the actual data.
                let mut body: serde_json::Value =
                    serde_json::from_slice(&multi_partition_body(2, &[])).unwrap_or_default();
                body["data"] = serde_json::json!([["p0"]]);
                let body = serde_json::to_vec(&body).unwrap_or_default();
                let transport = if polled {
                    let transport =
                        FakeTransport::new(Scripted::Ok(StatusClass::Running, RESP_202.to_vec()));
                    transport
                        .polls
                        .borrow_mut()
                        .push(Scripted::Ok(StatusClass::Completed, body));
                    transport
                } else {
                    FakeTransport::new(Scripted::Ok(StatusClass::Completed, body))
                };
                let cx = Cx::for_testing();
                let mut auth = fake_auth();
                let mut observer = CollectingObserver::default();
                let (outcome, _) = run_statement_hooked(
                    &cx,
                    &transport,
                    &mut auth,
                    SubmitStatementRequest::new("select 1"),
                    SubmitQueryParams::default(),
                    fast_poll_plan(5),
                    StatementHooks {
                        sink: None,
                        observer: Some(&mut observer),
                    },
                )
                .await;
                assert!(matches!(outcome, SnowflakeOutcome::Err(_)), "{outcome:?}");
                assert!(
                    observer.0.iter().all(|event| !matches!(
                        event,
                        DriverEvent::PartitionFetched { .. } | DriverEvent::Completed { .. }
                    )),
                    "invalid data must not appear as received rows: {:?}",
                    observer.0
                );
            }
        });
    }

    #[test]
    fn mismatched_poll_handles_never_retarget_fetches_or_publish_rows() {
        asupersync::test_utils::run_test(|| async {
            let wrong = StatementHandle::new("private-other-statement");
            let failure = serde_json::json!({
                "code": "001003",
                "message": "private-other-query-error",
                "statementHandle": wrong.as_str(),
            });
            let failure = serde_json::to_vec(&failure).expect("failure fixture");
            for (status, body) in [
                (StatusClass::Running, response_for_handle(RESP_202, &wrong)),
                (
                    StatusClass::Completed,
                    response_for_handle(RESP_200_SINGLE, &wrong),
                ),
                (
                    StatusClass::Completed,
                    response_for_handle(RESP_200_MULTI, &wrong),
                ),
                (StatusClass::StatementTimeout, failure.clone()),
                (StatusClass::QueryFailure, failure),
            ] {
                for raw in [false, true] {
                    let transport =
                        FakeTransport::new(Scripted::Ok(StatusClass::Running, RESP_202.to_vec()));
                    transport
                        .polls
                        .borrow_mut()
                        .push(Scripted::Ok(status, body.clone()));
                    let mut sink = IntegritySink {
                        batches: Vec::new(),
                        raw,
                    };
                    let mut observer = CollectingObserver::default();
                    let plan = fast_poll_plan(5).with_row_cap(Some(1));
                    let (outcome, stats) = run_statement_hooked(
                        &Cx::for_testing(),
                        &transport,
                        &mut fake_auth(),
                        SubmitStatementRequest::new("select 1"),
                        SubmitQueryParams::default(),
                        plan,
                        StatementHooks {
                            sink: Some(&mut sink),
                            observer: Some(&mut observer),
                        },
                    )
                    .await;
                    let error = match outcome {
                        SnowflakeOutcome::Err(error) => error,
                        other => panic!("expected a response identity error, got {other:?}"),
                    };
                    assert_eq!(error.code, SnowflakeErrorCode::UpstreamError);
                    assert!(error.message.contains("does not match"));
                    assert!(!error.message.contains("private-other"));
                    assert_eq!(
                        transport.polled.borrow().as_slice(),
                        [fixture_handle().as_str()]
                    );
                    assert_eq!(
                        transport.orphan_cancels.borrow().as_slice(),
                        [fixture_handle()]
                    );
                    assert!(
                        transport.orphan_cleanup_finished.get(),
                        "cleanup was awaited"
                    );
                    assert!(transport.dropped_cancels.borrow().is_empty());
                    assert!(
                        transport.events().is_empty(),
                        "no partition from another query"
                    );
                    assert!(
                        sink.batches.is_empty(),
                        "neither decoded nor raw rows may escape"
                    );
                    assert_eq!(stats.polls, 1);
                    assert_eq!(stats.partitions_fetched, 0);
                    assert!(observer.0.iter().all(|event| !matches!(
                        event,
                        DriverEvent::PartitionFetched { .. } | DriverEvent::Completed { .. }
                    )));
                }
            }
        });
    }

    /// Counts what reaches both the decoded and zero-copy streaming paths.
    struct IntegritySink {
        batches: Vec<usize>,
        raw: bool,
    }

    impl RowSink for IntegritySink {
        fn prefers_raw_partitions(&self) -> bool {
            self.raw
        }

        fn accept(
            &mut self,
            _result_set: &ResultSet,
            rows: Vec<Vec<Option<String>>>,
        ) -> Result<(), SnowflakeError> {
            self.batches.push(rows.len());
            Ok(())
        }

        fn accept_raw_partitions(
            &mut self,
            _result_set: &ResultSet,
            _raw_partitions: &[Vec<u8>],
            row_count: usize,
        ) -> Option<Result<(), SnowflakeError>> {
            if self.raw {
                self.batches.push(row_count);
                Some(Ok(()))
            } else {
                None
            }
        }
    }

    #[test]
    fn result_byte_limit_rejects_inline_data_before_either_sink_sees_rows() {
        asupersync::test_utils::run_test(|| async {
            for polled in [false, true] {
                for raw in [false, true] {
                    let body = response_for_handle(RESP_200_SINGLE, &fixture_handle());
                    let cap = body.len() as u64 - 1;
                    let transport = if polled {
                        let transport = FakeTransport::new(Scripted::Ok(
                            StatusClass::Running,
                            RESP_202.to_vec(),
                        ));
                        transport
                            .polls
                            .borrow_mut()
                            .push(Scripted::Ok(StatusClass::Completed, body));
                        transport
                    } else {
                        FakeTransport::new(Scripted::Ok(StatusClass::Completed, body))
                    };
                    transport.yield_once.set(true);
                    let mut sink = IntegritySink {
                        batches: Vec::new(),
                        raw,
                    };
                    let mut observer = CollectingObserver::default();
                    let (outcome, stats) = run_statement_hooked(
                        &Cx::for_testing(),
                        &transport,
                        &mut fake_auth(),
                        SubmitStatementRequest::new("select 1"),
                        SubmitQueryParams::default(),
                        fast_poll_plan(5).with_result_byte_cap(Some(cap)),
                        StatementHooks {
                            sink: Some(&mut sink),
                            observer: Some(&mut observer),
                        },
                    )
                    .await;
                    assert!(
                        matches!(&outcome, SnowflakeOutcome::Err(error)
                        if error.code == SnowflakeErrorCode::SafetyLimitExceeded),
                        "polled={polled}, raw={raw}: {outcome:?}"
                    );
                    assert_eq!(stats.result_bytes, 0);
                    assert_eq!(stats.result_byte_cap, Some(cap));
                    assert!(sink.batches.is_empty());
                    assert!(transport.events().is_empty());
                    assert!(observer.0.iter().all(|event| !matches!(
                        event,
                        DriverEvent::PartitionFetched { .. } | DriverEvent::Completed { .. }
                    )));
                    if polled {
                        assert_eq!(
                            transport.orphan_cancels.borrow().as_slice(),
                            [fixture_handle()]
                        );
                        assert!(
                            transport.orphan_cleanup_finished.get(),
                            "cleanup was awaited"
                        );
                    } else {
                        assert!(transport.orphan_cancels.borrow().is_empty());
                    }
                    assert!(transport.dropped_cancels.borrow().is_empty());
                }
            }
        });
    }

    #[test]
    fn result_byte_limit_is_cumulative_across_streaming_windows() {
        asupersync::test_utils::run_test(|| async {
            for raw in [false, true] {
                for concurrency in [1, 3] {
                    let inline_bytes = multi_partition_body(1, &[1, 1, 1]).len() as u64;
                    let Scripted::Ok(_, partition) = partition_body(1, 1) else {
                        unreachable!("fixture is a completed partition")
                    };
                    let partition_bytes = partition.len() as u64;
                    let cap = inline_bytes + 2 * partition_bytes - 1;
                    let transport = windowed_transport(1, &[1, 1, 1]);
                    transport.yield_once.set(true);
                    let mut sink = IntegritySink {
                        batches: Vec::new(),
                        raw,
                    };
                    let mut observer = CollectingObserver::default();
                    let (outcome, stats) = run_statement_hooked(
                        &Cx::for_testing(),
                        &transport,
                        &mut fake_auth(),
                        SubmitStatementRequest::new("select p from large_table"),
                        SubmitQueryParams::default(),
                        fast_poll_plan(5)
                            .with_partition_concurrency(concurrency)
                            .with_result_byte_cap(Some(cap)),
                        StatementHooks {
                            sink: Some(&mut sink),
                            observer: Some(&mut observer),
                        },
                    )
                    .await;
                    assert!(
                        matches!(&outcome, SnowflakeOutcome::Err(error)
                        if error.code == SnowflakeErrorCode::SafetyLimitExceeded),
                        "concurrency={concurrency}, raw={raw}: {outcome:?}"
                    );
                    assert_eq!(stats.result_bytes, inline_bytes + partition_bytes);
                    assert_eq!(stats.result_byte_cap, Some(cap));
                    if concurrency == 1 {
                        assert_eq!(
                            sink.batches,
                            [1, 1],
                            "earlier windows are already delivered"
                        );
                        assert_eq!(transport.events(), ["start1", "done1", "start2", "done2"]);
                    } else {
                        assert_eq!(sink.batches, [1], "an over-limit window must not escape");
                        assert_eq!(stats.partitions_fetched, 3);
                    }
                    assert_eq!(
                        transport.orphan_cancels.borrow().as_slice(),
                        [fixture_handle()]
                    );
                    assert!(
                        transport.orphan_cleanup_finished.get(),
                        "cleanup was awaited"
                    );
                    assert!(transport.dropped_cancels.borrow().is_empty());
                    assert!(observer.0.iter().all(|event| !matches!(
                        event,
                        DriverEvent::PartitionFetched { index: 2 | 3, .. }
                            | DriverEvent::Completed { .. }
                    )));
                }
            }
        });
    }

    #[test]
    fn result_byte_limit_accepts_exact_totals_with_raw_and_decoded_fallback_sinks() {
        asupersync::test_utils::run_test(|| async {
            let inline_bytes = multi_partition_body(1, &[1, 1]).len() as u64;
            let Scripted::Ok(_, partition) = partition_body(1, 1) else {
                unreachable!("fixture is a completed partition")
            };
            let total = inline_bytes + 2 * partition.len() as u64;
            for cap in [Some(total), None] {
                for decline_raw in [false, true] {
                    let transport = windowed_transport(1, &[1, 1]);
                    let mut sink = RawCollectingSink {
                        decline_raw,
                        ..Default::default()
                    };
                    let (outcome, stats) = run_statement_streaming(
                        &Cx::for_testing(),
                        &transport,
                        &mut fake_auth(),
                        SubmitStatementRequest::new("select p from small_table"),
                        SubmitQueryParams::default(),
                        fast_poll_plan(5)
                            .with_partition_concurrency(1)
                            .with_result_byte_cap(cap),
                        &mut sink,
                    )
                    .await;
                    let SnowflakeOutcome::Ok(done) = outcome else {
                        panic!("cap={cap:?}, decline_raw={decline_raw}: {outcome:?}");
                    };
                    assert!(!done.is_partial());
                    assert_eq!(stats.result_bytes, total);
                    assert_eq!(stats.result_byte_cap, cap);
                    assert_eq!(
                        sink.rows,
                        [
                            vec![Some("p0".to_owned())],
                            vec![Some("p1".to_owned())],
                            vec![Some("p2".to_owned())],
                        ]
                    );
                    assert_eq!(sink.raw_counts, [1, 1, 1]);
                    assert_eq!(sink.decoded_counts.is_empty(), !decline_raw);
                    assert!(transport.orphan_cancels.borrow().is_empty());
                }
            }
        });
    }

    #[test]
    fn an_exhausted_result_byte_limit_prevents_the_next_window_but_preserves_row_caps() {
        asupersync::test_utils::run_test(|| async {
            for row_cap in [None, Some(1)] {
                let cap = multi_partition_body(1, &[1]).len() as u64;
                let transport = windowed_transport(1, &[1]);
                let (outcome, stats) = run_statement_with_stats(
                    &Cx::for_testing(),
                    &transport,
                    fake_auth(),
                    SubmitStatementRequest::new("select p from large_table"),
                    SubmitQueryParams::default(),
                    fast_poll_plan(5)
                        .with_row_cap(row_cap)
                        .with_result_byte_cap(Some(cap)),
                )
                .await;
                assert_eq!(stats.result_bytes, cap);
                assert_eq!(stats.partitions_fetched, 0);
                assert!(transport.events().is_empty());
                if row_cap.is_some() {
                    let SnowflakeOutcome::Ok(done) = outcome else {
                        panic!("row cap already satisfied: {outcome:?}");
                    };
                    assert!(done.is_partial());
                    assert_eq!(column_values(&done), ["p0"]);
                    assert!(transport.orphan_cancels.borrow().is_empty());
                } else {
                    assert!(
                        matches!(&outcome, SnowflakeOutcome::Err(error)
                        if error.code == SnowflakeErrorCode::SafetyLimitExceeded),
                        "{outcome:?}"
                    );
                    assert_eq!(
                        transport.orphan_cancels.borrow().as_slice(),
                        [fixture_handle()]
                    );
                }
            }
        });
    }

    #[test]
    fn result_byte_accounting_excludes_running_and_unauthorized_responses() {
        asupersync::test_utils::run_test(|| async {
            let body = response_for_handle(RESP_200_SINGLE, &fixture_handle());
            let cap = body.len() as u64;
            let transport =
                FakeTransport::new(Scripted::Ok(StatusClass::Running, RESP_202.to_vec()));
            *transport.polls.borrow_mut() = vec![
                unauthorized(),
                Scripted::Ok(StatusClass::Running, RESP_202.to_vec()),
                Scripted::Ok(StatusClass::Completed, body),
            ];
            let mut auth = FakeAuth::resigning();
            let (outcome, stats) = run_statement_with_auth(
                &Cx::for_testing(),
                &transport,
                &mut auth,
                SubmitStatementRequest::new("select 1"),
                SubmitQueryParams::default(),
                fast_poll_plan(3).with_result_byte_cap(Some(cap)),
            )
            .await;
            assert!(matches!(&outcome, SnowflakeOutcome::Ok(_)), "{outcome:?}");
            assert_eq!(stats.result_bytes, cap);
            assert_eq!(stats.polls, 3);
            assert_eq!(auth.resigns, 1);
            assert!(transport.orphan_cancels.borrow().is_empty());
        });
    }

    #[test]
    fn multi_statement_parent_and_children_share_one_result_byte_limit() {
        const FIRST: &str = "01b2c3d4-0000-0000-0000-0000000000a1";
        const SECOND: &str = "01b2c3d4-0000-0000-0000-0000000000a2";
        asupersync::test_utils::run_test(|| async {
            let parent = multi_parent(&[FIRST, SECOND]);
            let first = one_value_result(FIRST, "first");
            let second = one_value_result(SECOND, "second");
            let Scripted::Ok(_, ref first_body) = first else {
                unreachable!("fixture is completed")
            };
            let Scripted::Ok(_, ref second_body) = second else {
                unreachable!("fixture is completed")
            };
            let accepted = (parent.len() + first_body.len()) as u64;
            let total = accepted + second_body.len() as u64;
            for cap in [accepted, total - 1, total] {
                let transport =
                    FakeTransport::new(Scripted::Ok(StatusClass::Completed, parent.clone()));
                *transport.polls.borrow_mut() = vec![first.clone(), second.clone()];
                transport.yield_once.set(true);
                let (outcome, stats) = run_multi_statement_hooked(
                    &Cx::for_testing(),
                    &transport,
                    &mut fake_auth(),
                    SubmitStatementRequest::new("select 'first'; select 'second'"),
                    SubmitQueryParams::default(),
                    fast_poll_plan(5).with_result_byte_cap(Some(cap)),
                    None,
                )
                .await;
                assert_eq!(stats.result_byte_cap, Some(cap));
                if cap == total {
                    let SnowflakeOutcome::Ok(done) = outcome else {
                        panic!("exact aggregate allowance must complete: {outcome:?}");
                    };
                    let values: Vec<_> = done.statements.iter().map(column_values).collect();
                    assert_eq!(values, [["first"], ["second"]]);
                    assert_eq!(stats.result_bytes, total);
                    assert_eq!(stats.polls, 2);
                    assert!(transport.orphan_cancels.borrow().is_empty());
                } else {
                    assert!(
                        matches!(&outcome, SnowflakeOutcome::Err(error)
                        if error.code == SnowflakeErrorCode::SafetyLimitExceeded),
                        "cap={cap}: {outcome:?}"
                    );
                    assert_eq!(stats.result_bytes, accepted);
                    assert_eq!(stats.polls, if cap == accepted { 1 } else { 2 });
                    assert_eq!(
                        transport.orphan_cancels.borrow().as_slice(),
                        [StatementHandle::new(SECOND)]
                    );
                    assert!(
                        transport.orphan_cleanup_finished.get(),
                        "child cleanup was awaited"
                    );
                }
                assert!(transport.dropped_cancels.borrow().is_empty());
            }
        });
    }

    #[test]
    fn caller_cancellation_wins_over_an_oversized_partition_response() {
        asupersync::test_utils::run_test(|| async {
            let transport = windowed_transport(1, &[1]);
            let inline_bytes = multi_partition_body(1, &[1]).len() as u64;
            transport.cancel_with_partition_response.set(Some(1));
            let mut sink = IntegritySink {
                batches: Vec::new(),
                raw: true,
            };
            let (outcome, stats) = run_statement_streaming(
                &Cx::for_testing(),
                &transport,
                &mut fake_auth(),
                SubmitStatementRequest::new("select p from large_table"),
                SubmitQueryParams::default(),
                fast_poll_plan(5).with_result_byte_cap(Some(inline_bytes + 1)),
                &mut sink,
            )
            .await;
            assert!(
                matches!(&outcome, SnowflakeOutcome::Cancelled(reason)
                if reason.kind == CancelKind::User),
                "{outcome:?}"
            );
            assert_eq!(stats.result_bytes, inline_bytes);
            assert_eq!(sink.batches, [1]);
            assert_eq!(
                transport.cancels_after_local.borrow().as_slice(),
                [(fixture_handle(), CancelKind::User)]
            );
            assert!(transport.orphan_cancels.borrow().is_empty());
        });
    }

    #[test]
    fn malformed_inline_results_cannot_escape_via_row_caps_or_streaming() {
        asupersync::test_utils::run_test(|| async {
            for invalid in [
                "negative total",
                "inconsistent total",
                "negative later count",
                "overflowing total",
                "short row",
                "long row",
                "missing columns",
            ] {
                for polled in [false, true] {
                    for raw in [false, true] {
                        let mut body: serde_json::Value =
                            serde_json::from_slice(&multi_partition_body(1, &[1]))
                                .unwrap_or_default();
                        match invalid {
                            "negative total" => {
                                body["resultSetMetaData"]["numRows"] = serde_json::json!(-1);
                            }
                            "inconsistent total" => {
                                body["resultSetMetaData"]["numRows"] = serde_json::json!(99);
                            }
                            "negative later count" => {
                                body["resultSetMetaData"]["numRows"] = serde_json::json!(0);
                                body["resultSetMetaData"]["partitionInfo"][1]["rowCount"] =
                                    serde_json::json!(-1);
                            }
                            "overflowing total" => {
                                body["resultSetMetaData"]["numRows"] = serde_json::json!(i64::MAX);
                                body["resultSetMetaData"]["partitionInfo"][1]["rowCount"] =
                                    serde_json::json!(i64::MAX);
                            }
                            "short row" => body["data"] = serde_json::json!([[]]),
                            "long row" => {
                                body["data"] = serde_json::json!([["first", "private-cell"]]);
                            }
                            "missing columns" => {
                                body["resultSetMetaData"]["rowType"] = serde_json::json!([]);
                            }
                            _ => unreachable!("all cases are listed above"),
                        }
                        let body = serde_json::to_vec(&body).unwrap_or_default();
                        let transport = if polled {
                            let transport = FakeTransport::new(Scripted::Ok(
                                StatusClass::Running,
                                RESP_202.to_vec(),
                            ));
                            transport
                                .polls
                                .borrow_mut()
                                .push(Scripted::Ok(StatusClass::Completed, body));
                            transport
                        } else {
                            FakeTransport::new(Scripted::Ok(StatusClass::Completed, body))
                        };
                        let cx = Cx::for_testing();
                        let mut auth = fake_auth();
                        let mut sink = IntegritySink {
                            batches: Vec::new(),
                            raw,
                        };
                        let mut observer = CollectingObserver::default();
                        let (outcome, stats) = run_statement_hooked(
                            &cx,
                            &transport,
                            &mut auth,
                            SubmitStatementRequest::new("select 1"),
                            SubmitQueryParams::default(),
                            fast_poll_plan(5).with_row_cap(Some(1)),
                            StatementHooks {
                                sink: Some(&mut sink),
                                observer: Some(&mut observer),
                            },
                        )
                        .await;
                        assert!(
                            matches!(&outcome, SnowflakeOutcome::Err(error)
                                if error.code == SnowflakeErrorCode::UpstreamError),
                            "{invalid}, polled={polled}, raw={raw}: {outcome:?}"
                        );
                        assert!(sink.batches.is_empty(), "{invalid}: {:?}", sink.batches);
                        assert_eq!(stats.partitions_fetched, 0);
                        assert!(transport.events().is_empty());
                        assert!(
                            observer.0.iter().all(|event| !matches!(
                                event,
                                DriverEvent::PartitionFetched { .. }
                                    | DriverEvent::Completed { .. }
                            )),
                            "invalid inline data must never be reported as delivered: {:?}",
                            observer.0
                        );
                    }
                }
            }
        });
    }

    #[test]
    fn malformed_fetched_rows_never_reach_either_streaming_path() {
        asupersync::test_utils::run_test(|| async {
            for rows in [
                serde_json::json!([["valid-prefix"], []]),
                serde_json::json!([["valid-prefix"], ["first", "private-cell"]]),
            ] {
                for raw in [false, true] {
                    let transport = FakeTransport::new(Scripted::Ok(
                        StatusClass::Completed,
                        multi_partition_body(1, &[2, 1]),
                    ));
                    transport.script_partition(
                        1,
                        Scripted::Ok(
                            StatusClass::Completed,
                            serde_json::to_vec(&serde_json::json!({ "data": rows.clone() }))
                                .unwrap_or_default(),
                        ),
                    );
                    let cx = Cx::for_testing();
                    let mut auth = fake_auth();
                    let mut sink = IntegritySink {
                        batches: Vec::new(),
                        raw,
                    };
                    let mut observer = CollectingObserver::default();
                    let (outcome, stats) = run_statement_hooked(
                        &cx,
                        &transport,
                        &mut auth,
                        SubmitStatementRequest::new("select 1"),
                        SubmitQueryParams::default(),
                        fast_poll_plan(5)
                            .with_partition_concurrency(1)
                            .with_row_cap(Some(2)),
                        StatementHooks {
                            sink: Some(&mut sink),
                            observer: Some(&mut observer),
                        },
                    )
                    .await;
                    assert!(
                        matches!(&outcome, SnowflakeOutcome::Err(error)
                            if error.code == SnowflakeErrorCode::UpstreamError),
                        "raw={raw}: {outcome:?}"
                    );
                    assert_eq!(
                        sink.batches,
                        vec![1],
                        "only the validated inline partition may reach the sink"
                    );
                    assert_eq!(stats.partitions_fetched, 1);
                    assert_eq!(transport.events(), vec!["start1", "done1"]);
                    assert_eq!(transport.orphan_cancels.borrow().len(), 1);
                    assert!(
                        observer.0.iter().all(|event| !matches!(
                            event,
                            DriverEvent::PartitionFetched { index: 1.., .. }
                                | DriverEvent::Completed { .. }
                        )),
                        "malformed fetched rows must never be reported as delivered: {:?}",
                        observer.0
                    );
                }
            }
        });
    }

    #[test]
    fn contradictory_partition_envelopes_never_reach_streaming_sinks() {
        asupersync::test_utils::run_test(|| async {
            for invalid in [
                "identity",
                "schema",
                "partition",
                "incomplete",
                "incomplete without data",
                "batch",
            ] {
                for passive in [false, true] {
                    for raw in [false, true] {
                        let initial = multi_partition_body(1, &[1, 1]);
                        let transport = FakeTransport::new(Scripted::Ok(
                            StatusClass::Completed,
                            initial.clone(),
                        ));
                        if passive {
                            transport
                                .polls
                                .borrow_mut()
                                .push(Scripted::Ok(StatusClass::Completed, initial));
                        }
                        let mut response = serde_json::json!({"data":[["private-cell"]]});
                        match invalid {
                            "identity" => {
                                response["statementHandle"] = serde_json::json!("private-other")
                            }
                            "schema" => {
                                response["resultSetMetaData"] = serde_json::json!({
                                    "rowType": [{"name":"P", "type":"FIXED", "nullable":false}]
                                })
                            }
                            "incomplete" => response["code"] = serde_json::json!("391908"),
                            "incomplete without data" => {
                                response = serde_json::json!({"code":"391908"})
                            }
                            "partition" => {
                                response["resultSetMetaData"] = serde_json::json!({"partition":2})
                            }
                            "batch" => {
                                response["statementHandles"] = serde_json::json!(["private-child"])
                            }
                            _ => unreachable!("all cases are listed above"),
                        }
                        transport.script_partition(
                            1,
                            Scripted::Ok(
                                StatusClass::Completed,
                                serde_json::to_vec(&response).expect("partition fixture"),
                            ),
                        );
                        let cx = Cx::for_testing();
                        let mut auth = fake_auth();
                        let mut sink = IntegritySink {
                            batches: Vec::new(),
                            raw,
                        };
                        let mut observer = CollectingObserver::default();
                        let plan = fast_poll_plan(5)
                            .with_partition_concurrency(1)
                            .with_row_cap(Some(2));
                        let hooks = StatementHooks {
                            sink: Some(&mut sink),
                            observer: Some(&mut observer),
                        };
                        let (outcome, stats) = if passive {
                            fetch_statement_hooked(
                                &cx,
                                &transport,
                                &mut auth,
                                fixture_handle(),
                                plan,
                                hooks,
                            )
                            .await
                        } else {
                            run_statement_hooked(
                                &cx,
                                &transport,
                                &mut auth,
                                SubmitStatementRequest::new("select 1"),
                                SubmitQueryParams::default(),
                                plan,
                                hooks,
                            )
                            .await
                        };
                        let SnowflakeOutcome::Err(error) = outcome else {
                            panic!("{invalid}, passive={passive}, raw={raw}: {outcome:?}");
                        };
                        assert_eq!(error.code, SnowflakeErrorCode::UpstreamError);
                        assert!(!error.message.contains("private-"));
                        assert_eq!(
                            sink.batches,
                            vec![1],
                            "only validated inline rows may be delivered"
                        );
                        assert_eq!(stats.partitions_fetched, 1);
                        assert_eq!(transport.events(), vec!["start1", "done1"]);
                        assert!(transport.cancels_after_local.borrow().is_empty());
                        assert_eq!(
                            transport.orphan_cancels.borrow().len(),
                            usize::from(!passive)
                        );
                        assert!(transport.dropped_cancels.borrow().is_empty());
                        assert!(observer.0.iter().all(|event| !matches!(
                            event,
                            DriverEvent::PartitionFetched { index: 1.., .. }
                                | DriverEvent::Completed { .. }
                        )));
                    }
                }
            }
        });
    }

    /// Negative: a sink that fails stops the fetch and cancels the statement.
    #[test]
    fn a_failing_sink_cancels_the_statement() {
        asupersync::test_utils::run_test(|| async {
            let transport = streaming_transport();
            let mut sink = CollectingSink {
                batches: Vec::new(),
                refuse: true,
            };
            let mut auth = fake_auth();
            let cx = Cx::for_testing();
            let (outcome, stats) = run_statement_streaming(
                &cx,
                &transport,
                &mut auth,
                SubmitStatementRequest::new("select 1"),
                SubmitQueryParams::default(),
                fast_poll_plan(5).with_partition_concurrency(1),
                &mut sink,
            )
            .await;
            assert!(matches!(outcome, SnowflakeOutcome::Err(_)), "{outcome:?}");
            assert_eq!(stats.partitions_fetched, 0, "stopped before any fetch");
            assert_eq!(transport.orphan_cancels.borrow().len(), 1);
        });
    }

    #[test]
    fn partition_fetch_error_fires_an_orphan_cancel() {
        asupersync::test_utils::run_test(|| async {
            let transport = FakeTransport::new(Scripted::Ok(
                StatusClass::Completed,
                RESP_200_MULTI.to_vec(),
            ));
            transport.script_partition(1, Scripted::Err);
            let cx = Cx::for_testing();
            let (outcome, stats) = run_statement_with_stats(
                &cx,
                &transport,
                fake_auth(),
                SubmitStatementRequest::new("select 1"),
                SubmitQueryParams::default(),
                fast_poll_plan(5).with_partition_concurrency(1),
            )
            .await;
            assert!(matches!(outcome, SnowflakeOutcome::Err(_)));
            assert_eq!(stats.partitions_fetched, 1);
            assert_eq!(transport.orphan_cancels.borrow().len(), 1);
        });
    }

    #[test]
    fn the_execution_timeout_cancels_a_statement_that_keeps_running() {
        asupersync::test_utils::run_test(|| async {
            let transport =
                FakeTransport::new(Scripted::Ok(StatusClass::Running, RESP_202.to_vec()));
            for _ in 0..200 {
                transport
                    .polls
                    .borrow_mut()
                    .push(Scripted::Ok(StatusClass::Running, RESP_202.to_vec()));
            }
            // No budget on the Cx: only the plan bounds execution. Unenforced,
            // the loop would run into the poll quota instead.
            let cx = Cx::for_testing();
            let (outcome, stats) = run_statement_with_stats(
                &cx,
                &transport,
                fake_auth(),
                SubmitStatementRequest::new("select 1"),
                SubmitQueryParams::default(),
                PollPlan {
                    max_polls: 200,
                    poll_interval: Duration::from_millis(5),
                    ..PollPlan::default()
                }
                .with_execution_timeout(Some(Duration::from_millis(40))),
            )
            .await;
            assert!(
                matches!(&outcome, SnowflakeOutcome::Cancelled(reason) if reason.is_kind(CancelKind::Deadline)),
                "{outcome:?}"
            );
            let cancels = transport.cancels_after_local.borrow();
            assert_eq!(cancels.len(), 1);
            assert_eq!(cancels[0].0, fixture_handle());
            assert_eq!(cancels[0].1, CancelKind::Deadline);
            assert!(stats.polls < 200, "{stats:?}");
            // The stats name the bounds the statement ran under.
            assert_eq!(stats.poll_quota, 200);
            assert_eq!(stats.execution_timeout, Some(Duration::from_millis(40)));
        });
    }

    /// Exchanges that can remain pending forever, driven by Lab time rather
    /// than a transport timeout. This catches a bound checked only between
    /// HTTP calls: such a driver never wakes and never produces an outcome.
    struct ExecutionBoundTransport {
        submit_delay: Option<Duration>,
        submit_answer: Scripted,
        recovery_delay: Option<Duration>,
        recovery_answer: Scripted,
        poll_delay: Option<Duration>,
        poll_body_override: Option<Vec<u8>>,
        poll_bodies: BTreeMap<String, Vec<u8>>,
        partition_delay: Duration,
        submits: Mutex<Vec<SubmitHttpRequest>>,
        polls: Mutex<Vec<StatementHandle>>,
        cancels: Mutex<Vec<(StatementHandle, CancelKind)>>,
        recoveries: Mutex<Vec<SubmitHttpRequest>>,
    }

    impl ExecutionBoundTransport {
        fn new(submit_delay: Option<Duration>, submit_answer: Scripted) -> Self {
            Self {
                submit_delay,
                submit_answer,
                recovery_delay: Some(Duration::ZERO),
                recovery_answer: Scripted::Ok(StatusClass::Running, RESP_202.to_vec()),
                poll_delay: None,
                poll_body_override: None,
                poll_bodies: BTreeMap::new(),
                partition_delay: Duration::ZERO,
                submits: Mutex::new(Vec::new()),
                polls: Mutex::new(Vec::new()),
                cancels: Mutex::new(Vec::new()),
                recoveries: Mutex::new(Vec::new()),
            }
        }

        async fn wait(cx: &Cx, delay: Option<Duration>) {
            match delay {
                Some(delay) if !delay.is_zero() => {
                    asupersync::time::sleep(cx.now_for_observability(), delay).await;
                }
                Some(_) => {}
                None => std::future::pending().await,
            }
        }
    }

    impl StatementTransport for ExecutionBoundTransport {
        async fn submit_statement(
            &self,
            cx: &Cx,
            request: SubmitHttpRequest,
        ) -> TransportOutcome<SubmitHttpResponse> {
            let first = {
                let mut submits = self.submits.lock().expect("submit log");
                submits.push(request);
                submits.len() == 1
            };
            let answer = if first {
                Self::wait(cx, self.submit_delay).await;
                self.submit_answer.clone()
            } else {
                Self::wait(cx, self.recovery_delay).await;
                self.recovery_answer.clone()
            };
            match answer {
                Scripted::Ok(status, body) => {
                    TransportOutcome::ok(SubmitHttpResponse { status, body })
                }
                Scripted::Err => TransportOutcome::err(FakeTransport::transport_error()),
                Scripted::Cancelled(reason) => TransportOutcome::cancelled(reason),
                Scripted::Panicked(message) => {
                    TransportOutcome::panicked(PanicPayload::new(message))
                }
            }
        }

        async fn poll_statement(
            &self,
            cx: &Cx,
            request: PollHttpRequest,
        ) -> TransportOutcome<PollHttpResponse> {
            let body = self
                .poll_bodies
                .get(request.statement_handle.as_str())
                .cloned()
                .or_else(|| self.poll_body_override.clone())
                .unwrap_or_else(|| response_for_handle(RESP_200_SINGLE, &request.statement_handle));
            self.polls
                .lock()
                .expect("poll log")
                .push(request.statement_handle);
            Self::wait(cx, self.poll_delay).await;
            TransportOutcome::ok(PollHttpResponse {
                status: StatusClass::Completed,
                body,
            })
        }

        async fn fetch_partition(
            &self,
            cx: &Cx,
            _request: PartitionHttpRequest,
        ) -> TransportOutcome<PartitionBody> {
            Self::wait(cx, Some(self.partition_delay)).await;
            let body = br#"[["p1"]]"#.to_vec();
            TransportOutcome::ok(PartitionBody {
                status: StatusClass::Completed,
                compression: CompressionEvidence {
                    content_encoding: ContentEncoding::Identity,
                    compressed_bytes: body.len() as u64,
                    uncompressed_bytes: body.len() as u64,
                },
                body,
            })
        }

        async fn cancel_after_local_cancel(
            &self,
            _cx: &Cx,
            _auth: AuthorizationDescriptor,
            handle: StatementHandle,
            reason: CancelReason,
        ) -> TransportOutcome<CancelHttpResponse> {
            self.cancels
                .lock()
                .expect("cancel log")
                .push((handle, reason.kind));
            TransportOutcome::ok(CancelHttpResponse {
                status: StatusClass::Completed,
                body: CANCEL_ACK.to_vec(),
            })
        }

        async fn cancel_orphaned_statement(
            &self,
            _cx: &Cx,
            _auth: AuthorizationDescriptor,
            _handle: StatementHandle,
        ) -> TransportOutcome<CancelHttpResponse> {
            panic!("execution exhaustion must use the policy-routed cancel");
        }

        fn cancel_pending_submit_on_drop(&self, request: SubmitHttpRequest) {
            self.recoveries.lock().expect("recovery log").push(request);
        }
    }

    type BoundOutcome = std::sync::Arc<Mutex<Option<(StatementOutcome, DriverStats, Time)>>>;

    fn execution_bound_plan(kind: CancelKind) -> PollPlan {
        let plan = PollPlan::with_max_polls(20).with_poll_interval(MIN_POLL_INTERVAL);
        match kind {
            CancelKind::CostBudget => plan
                .with_execution_timeout(Some(Duration::from_secs(10)))
                .with_cost_quota(Some(CostQuota {
                    microcredits_per_hour: 3_600_000,
                    max_microcredits: 2_000,
                    resumes_warehouse: false,
                })),
            _ => plan.with_execution_timeout(Some(Duration::from_secs(2))),
        }
    }

    fn start_bounded_statement(
        transport: &std::sync::Arc<ExecutionBoundTransport>,
        sql: &str,
        params: SubmitQueryParams,
        plan: PollPlan,
    ) -> (LabRuntime, BoundOutcome) {
        let mut lab = LabRuntime::new(LabConfig::new(0x0002_b00d).max_steps(1_000));
        let region = lab.state.create_root_region(Budget::INFINITE);
        let transport = std::sync::Arc::clone(transport);
        let slot = std::sync::Arc::new(Mutex::new(None));
        let filled = std::sync::Arc::clone(&slot);
        let request = SubmitStatementRequest::new(sql);
        let (task, _handle) = lab
            .state
            .create_task(region, Budget::INFINITE, async move {
                let cx = Cx::current().expect("active lab task");
                let (outcome, stats) = Box::pin(run_statement_with_stats(
                    &cx,
                    transport.as_ref(),
                    fake_auth(),
                    request,
                    params,
                    plan,
                ))
                .await;
                *filled.lock().expect("outcome slot") =
                    Some((outcome, stats, cx.now_for_observability()));
            })
            .expect("spawn bounded statement");
        lab.scheduler.lock().schedule(task, 0);
        lab.run_until_idle();
        (lab, slot)
    }

    #[test]
    fn passive_status_and_fetch_interrupt_an_unanswered_get_at_the_wait_bound() {
        for status_only in [false, true] {
            let mut lab = LabRuntime::new(LabConfig::new(0xfe7c4).max_steps(1_000));
            let region = lab.state.create_root_region(Budget::INFINITE);
            let transport = std::sync::Arc::new(ExecutionBoundTransport::new(None, Scripted::Err));
            let used = std::sync::Arc::clone(&transport);
            let slot = std::sync::Arc::new(Mutex::new(None));
            let filled = std::sync::Arc::clone(&slot);
            let (task, _handle) = lab
                .state
                .create_task(region, Budget::INFINITE, async move {
                    let cx = Cx::current().expect("active lab task");
                    let plan =
                        fast_poll_plan(20).with_execution_timeout(Some(Duration::from_secs(2)));
                    let (reason, stats) = if status_only {
                        let (outcome, stats) = Box::pin(check_statement_status_with_auth(
                            &cx,
                            used.as_ref(),
                            &mut fake_auth(),
                            fixture_handle(),
                            plan,
                        ))
                        .await;
                        let SnowflakeOutcome::Cancelled(reason) = outcome else {
                            panic!("{outcome:?}")
                        };
                        (reason, stats)
                    } else {
                        let (outcome, stats) = Box::pin(fetch_statement_with_auth(
                            &cx,
                            used.as_ref(),
                            &mut fake_auth(),
                            fixture_handle(),
                            plan,
                        ))
                        .await;
                        let SnowflakeOutcome::Cancelled(reason) = outcome else {
                            panic!("{outcome:?}")
                        };
                        (reason, stats)
                    };
                    *filled.lock().expect("observation slot") =
                        Some((reason, stats, cx.now_for_observability()));
                })
                .expect("spawn observation");
            lab.scheduler.lock().schedule(task, 0);
            lab.run_until_idle();
            assert!(slot.lock().expect("observation slot").is_none());
            advance_lab_and_run(&mut lab, 1_999_999_999);
            assert!(slot.lock().expect("observation slot").is_none());
            lab.advance_time(1);
            lab.run_until_quiescent();
            let (reason, stats, ended_at) = slot
                .lock()
                .expect("observation slot")
                .take()
                .expect("bounded lookup ended");
            assert_eq!(reason.kind, CancelKind::Deadline);
            assert_eq!(stats.polls, 1);
            assert_eq!(stats.result_bytes, 0);
            assert_eq!(stats.execution, Some(Duration::from_secs(2)));
            assert_eq!(ended_at, Time::from_secs(2));
            assert!(transport.submits.lock().expect("submit log").is_empty());
            assert!(transport.cancels.lock().expect("cancel log").is_empty());
            assert!(
                transport
                    .recoveries
                    .lock()
                    .expect("recovery log")
                    .is_empty()
            );
        }
    }

    #[test]
    fn one_passive_deadline_spans_batch_children_and_partition_downloads() {
        const PARENT: &str = "01b2c3d4-0000-0000-0000-0000000000a0";
        const FIRST: &str = "01b2c3d4-0000-0000-0000-0000000000a1";
        const SECOND: &str = "01b2c3d4-0000-0000-0000-0000000000a2";
        for batch in [false, true] {
            let mut lab = LabRuntime::new(LabConfig::new(0xfe7c5).max_steps(1_000));
            let region = lab.state.create_root_region(Budget::INFINITE);
            let mut transport = ExecutionBoundTransport::new(None, Scripted::Err);
            transport.poll_delay = Some(Duration::from_secs(1));
            transport.partition_delay = Duration::from_secs(5);
            let handle = if batch {
                StatementHandle::new(PARENT)
            } else {
                fixture_handle()
            };
            transport.poll_bodies.insert(
                handle.as_str().to_owned(),
                if batch {
                    multi_parent(&[FIRST, SECOND])
                } else {
                    multi_partition_body(1, &[1])
                },
            );
            let transport = std::sync::Arc::new(transport);
            let used = std::sync::Arc::clone(&transport);
            let slot = std::sync::Arc::new(Mutex::new(None));
            let filled = std::sync::Arc::clone(&slot);
            let (task, _handle) = lab
                .state
                .create_task(region, Budget::INFINITE, async move {
                    let cx = Cx::current().expect("active lab task");
                    let plan = fast_poll_plan(10)
                        .with_execution_timeout(Some(Duration::from_millis(2500)));
                    let (reason, stats) = if batch {
                        let (outcome, stats) = Box::pin(fetch_statement_results_hooked(
                            &cx,
                            used.as_ref(),
                            &mut fake_auth(),
                            handle,
                            plan,
                            None,
                        ))
                        .await;
                        let SnowflakeOutcome::Cancelled(reason) = outcome else {
                            panic!("{outcome:?}")
                        };
                        (reason, stats)
                    } else {
                        let (outcome, stats) = Box::pin(fetch_statement_with_auth(
                            &cx,
                            used.as_ref(),
                            &mut fake_auth(),
                            handle,
                            plan,
                        ))
                        .await;
                        let SnowflakeOutcome::Cancelled(reason) = outcome else {
                            panic!("{outcome:?}")
                        };
                        (reason, stats)
                    };
                    *filled.lock().expect("observation slot") = Some((reason, stats));
                })
                .expect("spawn observation");
            lab.scheduler.lock().schedule(task, 0);
            lab.run_until_idle();
            for elapsed in [1_000_000_000, 1_000_000_000] {
                advance_lab_and_run(&mut lab, elapsed);
                assert!(slot.lock().expect("observation slot").is_none());
            }
            lab.advance_time(500_000_000);
            lab.run_until_quiescent();
            let (reason, stats) = slot
                .lock()
                .expect("observation slot")
                .take()
                .expect("whole observation ended");
            assert_eq!(reason.kind, CancelKind::Deadline);
            assert_eq!(stats.polls, if batch { 3 } else { 1 });
            assert!(
                stats.result_bytes > 0,
                "accepted metadata remains accounted after timeout"
            );
            assert_eq!(stats.execution, Some(Duration::from_millis(2500)));
            assert!(transport.submits.lock().expect("submit log").is_empty());
            assert!(transport.cancels.lock().expect("cancel log").is_empty());
            assert!(
                transport
                    .recoveries
                    .lock()
                    .expect("recovery log")
                    .is_empty()
            );
        }
    }

    #[test]
    fn a_partition_ready_at_the_observation_deadline_cannot_reach_either_sink() {
        for raw in [false, true] {
            let mut lab = LabRuntime::new(LabConfig::new(0xfe7c6).max_steps(1_000));
            let region = lab.state.create_root_region(Budget::INFINITE);
            let mut transport = ExecutionBoundTransport::new(None, Scripted::Err);
            transport.poll_delay = Some(Duration::ZERO);
            transport.poll_body_override = Some(multi_partition_body(1, &[1]));
            transport.partition_delay = Duration::from_secs(2);
            let transport = std::sync::Arc::new(transport);
            let used = std::sync::Arc::clone(&transport);
            let slot = std::sync::Arc::new(Mutex::new(None));
            let filled = std::sync::Arc::clone(&slot);
            let (task, _handle) = lab
                .state
                .create_task(region, Budget::INFINITE, async move {
                    let cx = Cx::current().expect("active lab task");
                    let mut sink = IntegritySink {
                        batches: Vec::new(),
                        raw,
                    };
                    let mut observer = CollectingObserver::default();
                    let (outcome, stats) = Box::pin(fetch_statement_hooked(
                        &cx,
                        used.as_ref(),
                        &mut fake_auth(),
                        fixture_handle(),
                        fast_poll_plan(5).with_execution_timeout(Some(Duration::from_secs(2))),
                        StatementHooks {
                            sink: Some(&mut sink),
                            observer: Some(&mut observer),
                        },
                    ))
                    .await;
                    *filled.lock().expect("observation slot") =
                        Some((outcome, stats, sink.batches, observer.0));
                })
                .expect("spawn observation");
            lab.scheduler.lock().schedule(task, 0);
            lab.run_until_idle();
            lab.advance_time(2_000_000_000);
            lab.run_until_quiescent();
            let (outcome, stats, batches, events) = slot
                .lock()
                .expect("observation slot")
                .take()
                .expect("bounded fetch ended");
            assert!(
                matches!(outcome, SnowflakeOutcome::Cancelled(reason) if reason.kind == CancelKind::Deadline)
            );
            assert_eq!(batches, [1], "only the earlier inline rows can escape");
            assert!(stats.result_bytes > 0);
            assert!(events.iter().all(|event| !matches!(
                event,
                DriverEvent::Completed { .. }
                    | DriverEvent::Submitted { .. }
                    | DriverEvent::RemoteCancel { .. }
            )));
            assert!(transport.submits.lock().expect("submit log").is_empty());
            assert!(transport.cancels.lock().expect("cancel log").is_empty());
        }
    }

    #[test]
    fn batch_execution_time_excludes_child_result_retrieval() {
        const FIRST: &str = "01b2c3d4-0000-0000-0000-0000000000a1";
        const SECOND: &str = "01b2c3d4-0000-0000-0000-0000000000a2";
        let mut lab = LabRuntime::new(LabConfig::new(0xba7c4).max_steps(1_000));
        let region = lab.state.create_root_region(Budget::INFINITE);
        let slot = std::sync::Arc::new(Mutex::new(None));
        let filled = std::sync::Arc::clone(&slot);
        let (task, _handle) = lab
            .state
            .create_task(region, Budget::INFINITE, async move {
                let cx = Cx::current().expect("active lab task");
                let mut transport = ExecutionBoundTransport::new(
                    Some(Duration::from_secs(3)),
                    Scripted::Ok(StatusClass::Completed, multi_parent(&[FIRST, SECOND])),
                );
                transport.poll_delay = Some(Duration::from_secs(1));
                let (outcome, stats) = Box::pin(run_multi_statement_hooked(
                    &cx,
                    &transport,
                    &mut fake_auth(),
                    SubmitStatementRequest::new("select 1; select 2"),
                    SubmitQueryParams::default(),
                    PollPlan::default(),
                    None,
                ))
                .await;
                assert!(matches!(outcome, SnowflakeOutcome::Ok(_)));
                *filled.lock().expect("batch stats") = Some(stats);
            })
            .expect("spawn batch");
        lab.scheduler.lock().schedule(task, 0);
        lab.run_until_idle();
        for elapsed in [3_000_000_000, 1_000_000_000, 1_000_000_000] {
            advance_lab_and_run(&mut lab, elapsed);
        }
        let stats = slot.lock().expect("batch stats").take().expect("completed");
        assert_eq!(stats.polls, 2);
        assert_eq!(stats.execution, Some(Duration::from_secs(3)));
    }

    #[test]
    fn completed_batch_result_reads_do_not_restart_execution_or_credit_budgets() {
        const FIRST: &str = "01b2c3d4-0000-0000-0000-0000000000a1";
        const SECOND: &str = "01b2c3d4-0000-0000-0000-0000000000a2";
        for kind in [CancelKind::Deadline, CancelKind::CostBudget] {
            let mut lab = LabRuntime::new(LabConfig::new(0xba7c5).max_steps(1_000));
            let region = lab.state.create_root_region(Budget::INFINITE);
            let plan = execution_bound_plan(kind);
            let mut transport = ExecutionBoundTransport::new(
                Some(Duration::from_secs(1)),
                Scripted::Ok(StatusClass::Completed, multi_parent(&[FIRST, SECOND])),
            );
            transport.poll_delay = Some(Duration::from_secs(3));
            let transport = std::sync::Arc::new(transport);
            let used = std::sync::Arc::clone(&transport);
            let slot = std::sync::Arc::new(Mutex::new(None));
            let filled = std::sync::Arc::clone(&slot);
            let (task, _handle) = lab
                .state
                .create_task(region, Budget::INFINITE, async move {
                    let cx = Cx::current().expect("active lab task");
                    let (outcome, stats) = Box::pin(run_multi_statement_hooked(
                        &cx,
                        used.as_ref(),
                        &mut fake_auth(),
                        SubmitStatementRequest::new("select 1; select 2"),
                        SubmitQueryParams::default(),
                        plan,
                        None,
                    ))
                    .await;
                    *filled.lock().expect("batch outcome") =
                        Some((outcome, stats, cx.now_for_observability()));
                })
                .expect("spawn batch");
            lab.scheduler.lock().schedule(task, 0);
            lab.run_until_idle();
            // Parent completes at t=1, inside its two-second execution/credit
            // bound. Each child transfer takes three seconds, so a restarted
            // timer would incorrectly cancel it at t=3 or t=6.
            for elapsed in [1_000_000_000, 2_000_000_000, 1_000_000_000, 2_000_000_000] {
                advance_lab_and_run(&mut lab, elapsed);
                assert!(
                    slot.lock().expect("batch outcome").is_none(),
                    "completed result transfer must not consume the execution bound"
                );
            }
            lab.advance_time(1_000_000_000);
            lab.run_until_quiescent();
            let (outcome, stats, ended_at) = slot
                .lock()
                .expect("batch outcome")
                .take()
                .expect("both child results arrived");
            let SnowflakeOutcome::Ok(done) = outcome else {
                panic!("completed child results must remain retrievable: {outcome:?}");
            };
            assert_eq!(ended_at, Time::from_secs(7));
            assert_eq!(done.statements.len(), 2);
            assert_eq!(
                transport.polls.lock().expect("poll log").as_slice(),
                [StatementHandle::new(FIRST), StatementHandle::new(SECOND)]
            );
            assert_eq!(stats.polls, 2);
            assert_eq!(stats.execution, Some(Duration::from_secs(1)));
            assert_eq!(stats.execution_timeout, plan.execution_timeout);
            assert_eq!(stats.cost_quota, plan.cost_quota);
            assert!(transport.cancels.lock().expect("cancel log").is_empty());
            assert!(
                transport
                    .recoveries
                    .lock()
                    .expect("recovery log")
                    .is_empty()
            );
            assert!(lab.check_invariants().is_empty());
        }
    }

    #[test]
    fn execution_bounds_interrupt_unanswered_read_submits_and_cancel_recovered_handle() {
        for kind in [CancelKind::Deadline, CancelKind::CostBudget] {
            for asynchronous in [false, true] {
                let transport = std::sync::Arc::new(ExecutionBoundTransport::new(
                    None,
                    Scripted::Ok(StatusClass::Completed, RESP_200_SINGLE.to_vec()),
                ));
                let params = SubmitQueryParams {
                    asynchronous,
                    ..idempotent_params()
                };
                let (mut lab, slot) = start_bounded_statement(
                    &transport,
                    "select 1",
                    params.clone(),
                    execution_bound_plan(kind),
                );
                assert_eq!(transport.submits.lock().expect("submit log").len(), 1);
                advance_lab_and_run(&mut lab, 1_999_999_999);
                assert!(slot.lock().expect("outcome slot").is_none());
                lab.advance_time(1);
                lab.run_until_quiescent();
                let (outcome, stats, ended_at) = slot
                    .lock()
                    .expect("outcome slot")
                    .take()
                    .expect("the pending exchange wakes at the execution bound");
                assert!(
                    matches!(&outcome, SnowflakeOutcome::Cancelled(reason) if reason.kind == kind),
                    "{outcome:?}"
                );
                assert_eq!(ended_at, Time::from_secs(2));
                assert_eq!(stats.execution, Some(Duration::from_secs(2)));
                let submits = transport.submits.lock().expect("submit log");
                assert_eq!(submits.len(), 2);
                assert_eq!(submits[0].body, submits[1].body);
                assert_eq!(
                    submits[1].route,
                    submit_route(&SubmitQueryParams {
                        asynchronous: true,
                        ..params
                    })
                );
                assert!(submits[1].retry_resubmit);
                assert_eq!(
                    *transport.cancels.lock().expect("cancel log"),
                    [(fixture_handle(), kind)]
                );
                assert!(transport.polls.lock().expect("poll log").is_empty());
                assert!(
                    transport
                        .recoveries
                        .lock()
                        .expect("recovery log")
                        .is_empty()
                );
                assert!(lab.is_quiescent());
                assert!(lab.check_invariants().is_empty());
            }
        }
    }

    #[test]
    fn execution_bounds_interrupt_unanswered_poll_exchanges() {
        for kind in [CancelKind::Deadline, CancelKind::CostBudget] {
            let transport = std::sync::Arc::new(ExecutionBoundTransport::new(
                Some(Duration::ZERO),
                Scripted::Ok(StatusClass::Running, RESP_202.to_vec()),
            ));
            let (mut lab, slot) = start_bounded_statement(
                &transport,
                "select 1",
                idempotent_params(),
                execution_bound_plan(kind),
            );
            advance_lab_and_run(&mut lab, 50_000_000);
            assert_eq!(
                *transport.polls.lock().expect("poll log"),
                [fixture_handle()]
            );
            lab.advance_time(1_950_000_000);
            lab.run_until_quiescent();
            let (outcome, stats, ended_at) = slot
                .lock()
                .expect("outcome slot")
                .take()
                .expect("a pending poll cannot evade the execution bound");
            assert!(
                matches!(&outcome, SnowflakeOutcome::Cancelled(reason) if reason.kind == kind),
                "{outcome:?}"
            );
            assert_eq!(ended_at, Time::from_secs(2));
            assert_eq!(stats.polls, 1);
            assert_eq!(stats.execution, Some(Duration::from_secs(2)));
            assert_eq!(
                *transport.cancels.lock().expect("cancel log"),
                [(fixture_handle(), kind)]
            );
            assert!(lab.is_quiescent());
            assert!(lab.check_invariants().is_empty());
        }
    }

    #[test]
    fn terminal_poll_at_the_execution_boundary_preserves_cancellation() {
        for kind in [CancelKind::Deadline, CancelKind::CostBudget] {
            for arrives_before_bound in [true, false] {
                let mut transport = ExecutionBoundTransport::new(
                    Some(Duration::ZERO),
                    Scripted::Ok(StatusClass::Running, RESP_202.to_vec()),
                );
                let delay_ms = if arrives_before_bound { 1_949 } else { 1_950 };
                transport.poll_delay = Some(Duration::from_millis(delay_ms));
                let transport = std::sync::Arc::new(transport);
                let (mut lab, slot) = start_bounded_statement(
                    &transport,
                    "select 1",
                    idempotent_params(),
                    execution_bound_plan(kind),
                );
                advance_lab_and_run(&mut lab, 50_000_000);
                lab.advance_time(delay_ms * 1_000_000);
                lab.run_until_quiescent();
                let (outcome, _, _) = slot
                    .lock()
                    .expect("outcome slot")
                    .take()
                    .expect("the terminal poll is answered");
                if arrives_before_bound {
                    assert!(matches!(outcome, SnowflakeOutcome::Ok(_)), "{outcome:?}");
                } else {
                    assert!(
                        matches!(&outcome, SnowflakeOutcome::Cancelled(reason) if reason.kind == kind),
                        "{outcome:?}"
                    );
                }
                assert!(
                    transport.cancels.lock().expect("cancel log").is_empty(),
                    "execution already ended"
                );
                assert!(lab.check_invariants().is_empty());
            }
        }
    }

    #[test]
    fn mismatched_terminal_at_execution_bound_cancels_original_handle() {
        for kind in [CancelKind::Deadline, CancelKind::CostBudget] {
            let mut transport = ExecutionBoundTransport::new(
                Some(Duration::ZERO),
                Scripted::Ok(StatusClass::Running, RESP_202.to_vec()),
            );
            transport.poll_delay = Some(Duration::from_millis(1_950));
            transport.poll_body_override = Some(response_for_handle(
                RESP_200_SINGLE,
                &StatementHandle::new("another-statement"),
            ));
            let transport = std::sync::Arc::new(transport);
            let (mut lab, slot) = start_bounded_statement(
                &transport,
                "select 1",
                idempotent_params(),
                execution_bound_plan(kind),
            );
            advance_lab_and_run(&mut lab, 50_000_000);
            lab.advance_time(1_950_000_000);
            lab.run_until_quiescent();
            let (outcome, stats, _) = slot.lock().expect("outcome slot").take().expect("finished");
            assert!(
                matches!(&outcome, SnowflakeOutcome::Cancelled(reason) if reason.kind == kind),
                "{outcome:?}"
            );
            assert_eq!(
                *transport.cancels.lock().expect("cancel log"),
                [(fixture_handle(), kind)],
                "a terminal response for another query cannot discharge our live handle"
            );
            assert_eq!(stats.partitions_fetched, 0);
            assert!(lab.check_invariants().is_empty());
        }
    }

    #[test]
    fn failed_budget_handle_recovery_preserves_bound_and_pending_obligation() {
        for kind in [CancelKind::Deadline, CancelKind::CostBudget] {
            for recovery_answer in [
                Scripted::Err,
                Scripted::Ok(StatusClass::Unauthorized, Vec::new()),
                Scripted::Ok(StatusClass::Running, b"{}".to_vec()),
            ] {
                let mut transport = ExecutionBoundTransport::new(None, Scripted::Err);
                transport.recovery_answer = recovery_answer;
                let transport = std::sync::Arc::new(transport);
                let (mut lab, slot) = start_bounded_statement(
                    &transport,
                    "select 1",
                    idempotent_params(),
                    execution_bound_plan(kind),
                );
                lab.advance_time(2_000_000_000);
                lab.run_until_quiescent();
                let (outcome, _, _) = slot
                    .lock()
                    .expect("outcome slot")
                    .take()
                    .expect("terminal outcome");
                assert!(
                    matches!(&outcome, SnowflakeOutcome::Cancelled(reason) if reason.kind == kind),
                    "{outcome:?}"
                );
                assert!(transport.cancels.lock().expect("cancel log").is_empty());
                let submits = transport.submits.lock().expect("submit log");
                let recoveries = transport.recoveries.lock().expect("recovery log");
                assert_eq!(submits.len(), 2);
                assert_eq!(recoveries.len(), 1, "acceptance is still uncertain");
                assert_eq!(recoveries[0].route, submits[1].route);
                assert_eq!(recoveries[0].body, submits[0].body);
                assert!(lab.check_invariants().is_empty());
            }
        }
    }

    #[test]
    fn execution_bound_recovery_does_not_publish_late_completed_rows() {
        let mut transport = ExecutionBoundTransport::new(None, Scripted::Err);
        transport.recovery_answer = Scripted::Ok(StatusClass::Completed, RESP_200_SINGLE.to_vec());
        let transport = std::sync::Arc::new(transport);
        let (mut lab, slot) = start_bounded_statement(
            &transport,
            "select 1",
            idempotent_params(),
            execution_bound_plan(CancelKind::Deadline),
        );
        lab.advance_time(2_000_000_000);
        lab.run_until_quiescent();
        let (outcome, _, _) = slot
            .lock()
            .expect("outcome slot")
            .take()
            .expect("terminal outcome");
        assert!(
            matches!(outcome, SnowflakeOutcome::Cancelled(reason) if reason.kind == CancelKind::Deadline)
        );
        assert!(
            transport.cancels.lock().expect("cancel log").is_empty(),
            "execution already ended"
        );
        assert!(
            transport
                .recoveries
                .lock()
                .expect("recovery log")
                .is_empty()
        );
        assert!(lab.check_invariants().is_empty());
    }

    #[test]
    fn execution_bound_handle_recovery_retains_its_separate_cleanup_limit() {
        for kind in [CancelKind::Deadline, CancelKind::CostBudget] {
            let mut transport = ExecutionBoundTransport::new(None, Scripted::Err);
            transport.recovery_delay = None;
            let transport = std::sync::Arc::new(transport);
            let (mut lab, slot) = start_bounded_statement(
                &transport,
                "select 1",
                idempotent_params(),
                execution_bound_plan(kind),
            );
            advance_lab_and_run(&mut lab, 2_000_000_000);
            assert_eq!(transport.submits.lock().expect("submit log").len(), 2);
            assert!(slot.lock().expect("outcome slot").is_none());
            advance_lab_and_run(&mut lab, 9_999_999_999);
            assert!(slot.lock().expect("outcome slot").is_none());
            lab.advance_time(1);
            lab.run_until_quiescent();
            let (outcome, _, ended_at) = slot
                .lock()
                .expect("outcome slot")
                .take()
                .expect("the handle recovery cannot run indefinitely");
            assert!(matches!(outcome, SnowflakeOutcome::Cancelled(reason) if reason.kind == kind));
            assert_eq!(ended_at, Time::from_secs(12));
            assert!(transport.cancels.lock().expect("cancel log").is_empty());
            assert_eq!(transport.recoveries.lock().expect("recovery log").len(), 1);
            assert!(lab.check_invariants().is_empty());
        }
    }

    #[test]
    fn non_replayable_submits_retain_their_response_obligation_past_execution_bound() {
        for (sql, params) in [
            ("insert into t values (1)", idempotent_params()),
            ("select 1", SubmitQueryParams::default()),
        ] {
            let transport = std::sync::Arc::new(ExecutionBoundTransport::new(
                Some(Duration::from_secs(3)),
                Scripted::Ok(StatusClass::Running, RESP_202.to_vec()),
            ));
            let (mut lab, slot) = start_bounded_statement(
                &transport,
                sql,
                params.clone(),
                execution_bound_plan(CancelKind::Deadline),
            );
            assert_eq!(
                transport.submits.lock().expect("submit log")[0].route,
                submit_route(&SubmitQueryParams {
                    asynchronous: true,
                    ..params
                }),
                "ask for the original handle immediately, keeping the replay contract intact"
            );
            advance_lab_and_run(&mut lab, 2_000_000_000);
            assert!(slot.lock().expect("outcome slot").is_none());
            assert_eq!(transport.submits.lock().expect("submit log").len(), 1);
            lab.advance_time(1_000_000_000);
            lab.run_until_quiescent();
            let (outcome, _, _) = slot
                .lock()
                .expect("outcome slot")
                .take()
                .expect("terminal outcome");
            assert!(
                matches!(outcome, SnowflakeOutcome::Cancelled(reason) if reason.kind == CancelKind::Deadline)
            );
            assert_eq!(
                *transport.cancels.lock().expect("cancel log"),
                [(fixture_handle(), CancelKind::Deadline)]
            );
            assert_eq!(
                transport.submits.lock().expect("submit log").len(),
                1,
                "an uncertain write cannot be replayed"
            );
            assert!(
                transport
                    .recoveries
                    .lock()
                    .expect("recovery log")
                    .is_empty()
            );
            assert!(lab.check_invariants().is_empty());
        }
    }

    #[test]
    fn completed_result_downloads_are_outside_execution_bounds() {
        let mut transport = ExecutionBoundTransport::new(
            Some(Duration::ZERO),
            Scripted::Ok(StatusClass::Completed, multi_partition_body(1, &[1])),
        );
        transport.partition_delay = Duration::from_secs(3);
        let transport = std::sync::Arc::new(transport);
        let (mut lab, slot) = start_bounded_statement(
            &transport,
            "select 1",
            idempotent_params(),
            execution_bound_plan(CancelKind::Deadline),
        );
        advance_lab_and_run(&mut lab, 2_000_000_000);
        assert!(slot.lock().expect("outcome slot").is_none());
        lab.advance_time(1_000_000_000);
        lab.run_until_quiescent();
        let (outcome, stats, _) = slot
            .lock()
            .expect("outcome slot")
            .take()
            .expect("terminal outcome");
        let SnowflakeOutcome::Ok(done) = outcome else {
            panic!("{outcome:?}");
        };
        assert_eq!(column_values(&done), ["p0", "p1"]);
        assert_eq!(stats.execution, Some(Duration::ZERO));
        assert!(transport.cancels.lock().expect("cancel log").is_empty());
        assert!(lab.check_invariants().is_empty());
    }

    #[test]
    fn exhausted_execution_bounds_submit_nothing() {
        for plan in [
            PollPlan::default().with_execution_timeout(Some(Duration::ZERO)),
            PollPlan::default().with_cost_quota(Some(CostQuota {
                microcredits_per_hour: 3_600_000,
                max_microcredits: 0,
                resumes_warehouse: false,
            })),
        ] {
            let transport = std::sync::Arc::new(ExecutionBoundTransport::new(None, Scripted::Err));
            let (mut lab, slot) =
                start_bounded_statement(&transport, "select 1", idempotent_params(), plan);
            lab.run_until_quiescent();
            let (outcome, _, _) = slot
                .lock()
                .expect("outcome slot")
                .take()
                .expect("terminal outcome");
            assert!(matches!(outcome, SnowflakeOutcome::Cancelled(_)));
            assert!(transport.submits.lock().expect("submit log").is_empty());
            assert!(
                transport
                    .recoveries
                    .lock()
                    .expect("recovery log")
                    .is_empty()
            );
            assert!(lab.check_invariants().is_empty());
        }
    }

    #[test]
    fn dropping_the_driver_mid_poll_cancels_the_statement() {
        asupersync::test_utils::run_test(|| async {
            let transport =
                FakeTransport::new(Scripted::Ok(StatusClass::Running, RESP_202.to_vec()));
            let cx = Cx::for_testing();
            {
                let mut running = std::pin::pin!(run_statement_with_stats(
                    &cx,
                    &transport,
                    fake_auth(),
                    SubmitStatementRequest::new("select 1"),
                    SubmitQueryParams::default(),
                    PollPlan::default(),
                ));
                // One poll: submitted, now waiting to poll the running statement.
                let first = std::future::poll_fn(|task| {
                    Poll::Ready(running.as_mut().poll(task).is_pending())
                })
                .await;
                assert!(first, "the statement is still running");
                assert!(transport.dropped_cancels.borrow().is_empty());
            } // the driver future is dropped here, mid-flight
            assert_eq!(*transport.dropped_cancels.borrow(), vec![fixture_handle()]);
            assert!(transport.cancels_after_local.borrow().is_empty());
        });
    }

    #[test]
    fn a_statement_driven_to_its_end_is_not_cancelled_on_drop() {
        asupersync::test_utils::run_test(|| async {
            // Completed, failed in a poll, and never accepted: nothing to cancel.
            let completed =
                FakeTransport::new(Scripted::Ok(StatusClass::Running, RESP_202.to_vec()));
            completed.polls.borrow_mut().push(Scripted::Ok(
                StatusClass::Completed,
                response_for_handle(RESP_200_SINGLE, &fixture_handle()),
            ));
            let failed = FakeTransport::new(Scripted::Ok(StatusClass::Running, RESP_202.to_vec()));
            failed.polls.borrow_mut().push(Scripted::Err);
            let refused = FakeTransport::new(Scripted::Err);
            for transport in [&completed, &failed, &refused] {
                let _ = run_statement_with_stats(
                    &Cx::for_testing(),
                    transport,
                    fake_auth(),
                    SubmitStatementRequest::new("select 1"),
                    SubmitQueryParams::default(),
                    fast_poll_plan(5),
                )
                .await;
                assert!(transport.dropped_cancels.borrow().is_empty());
            }
        });
    }

    /// What the lab runtime saw of one task's statement leases.
    #[derive(Debug)]
    struct LabRun {
        /// The runtime's invariant violations (the obligation-leak oracle
        /// among them).
        violations: Vec<InvariantViolation>,
        /// Leases reserved.
        reserved: usize,
        /// Each resolution in trace order: the event and, for an abort, why.
        resolved: Vec<(TraceEventKind, Option<ObligationAbortReason>)>,
        /// Nothing left to run and no obligation pending.
        quiescent: bool,
        /// Obligations the runtime itself marked leaked.
        leaks: u64,
        /// The run report's oracle failures.
        oracle_failures: Vec<String>,
    }

    /// Run `body` as a scheduled task of a lab runtime that collects obligation
    /// leaks instead of panicking, then return its result and what the runtime
    /// saw. `body` drives the statement future by hand, inside the task, so
    /// the task is the lease's real holder. A pending lease keeps the lab from
    /// quiescing, so the run is bounded. The result travels through a slot:
    /// a task whose own `Cx` was cancelled joins as cancelled.
    fn in_lab_task<R: Send + 'static>(body: impl FnOnce(&Cx) -> R + Send + 'static) -> (R, LabRun) {
        let mut lab = LabRuntime::new(LabConfig::new(0x0045).panic_on_leak(false).max_steps(1_000));
        let root = lab.state.create_root_region(Budget::INFINITE);
        let slot = std::sync::Arc::new(std::sync::Mutex::new(None));
        let filled = std::sync::Arc::clone(&slot);
        let (task, _handle) = lab
            .state
            .create_task(root, Budget::INFINITE, async move {
                let cx = Cx::current().expect("a lab task has a runtime context");
                let result = body(&cx);
                *filled.lock().expect("the slot is not poisoned") = Some(result);
            })
            .expect("the lab admits the task");
        lab.scheduler.lock().schedule(task, 0);
        let report = lab.run_until_quiescent_with_report();
        let quiescent = lab.is_quiescent();
        let result = slot
            .lock()
            .expect("the slot is not poisoned")
            .take()
            .expect("the task ran to its end");
        let violations = lab.check_invariants();
        let mut reserved = 0;
        let mut resolved = Vec::new();
        for event in lab.trace().snapshot() {
            if let TraceData::Obligation {
                kind: ObligationKind::Lease,
                abort_reason,
                ..
            } = event.data
            {
                if event.kind == TraceEventKind::ObligationReserve {
                    reserved += 1;
                } else {
                    resolved.push((event.kind, abort_reason));
                }
            }
        }
        let run = LabRun {
            violations,
            reserved,
            resolved,
            quiescent,
            leaks: lab.state.leak_count(),
            oracle_failures: report
                .oracle_report
                .failures()
                .iter()
                .map(|failure| format!("{}: {:?}", failure.invariant, failure.violation))
                .collect(),
        };
        (result, run)
    }

    /// No leak, nothing pending, and the leases resolved exactly as `resolved`.
    fn assert_resolved(run: &LabRun, resolved: &[(TraceEventKind, Option<ObligationAbortReason>)]) {
        assert!(run.violations.is_empty(), "{run:?}");
        assert!(run.oracle_failures.is_empty(), "{run:?}");
        assert_eq!(run.leaks, 0, "{run:?}");
        assert!(run.quiescent, "{run:?}");
        assert_eq!(run.reserved, resolved.len(), "{run:?}");
        assert_eq!(run.resolved, resolved, "{run:?}");
    }

    /// Poll `future` once, by hand (the driver future is not `Send`, so a lab
    /// task cannot hold it across an await).
    fn poll_once<F: Future>(future: Pin<&mut F>) -> Poll<F::Output> {
        future.poll(&mut Context::from_waker(std::task::Waker::noop()))
    }

    fn submit_observer_unwind(
        status: StatusClass,
        body: &'static [u8],
        inline_partition: bool,
    ) -> (Vec<StatementHandle>, LabRun) {
        struct PanicOnProgress {
            inline_partition: bool,
            events: usize,
        }

        impl DriverObserver for PanicOnProgress {
            fn event(&mut self, event: DriverEvent) {
                self.events += 1;
                let fail = if self.inline_partition {
                    matches!(event, DriverEvent::PartitionFetched { index: 0, .. })
                } else {
                    matches!(event, DriverEvent::Submitted { .. })
                };
                assert!(!fail, "progress hook failed after acceptance");
            }
        }

        in_lab_task(move |cx| {
            let transport = FakeTransport::new(Scripted::Ok(
                status,
                response_for_handle(body, &fixture_handle()),
            ));
            let mut auth = fake_auth();
            let mut observer = PanicOnProgress {
                inline_partition,
                events: 0,
            };
            let panic = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                let transport_cx = franken_snowflake_core::capabilities::narrow_to_transport(cx);
                let running = std::pin::pin!(run_read_statement_with_transport_cx(
                    &transport_cx,
                    &transport,
                    &mut auth,
                    SubmitStatementRequest::new("select 1"),
                    idempotent_params(),
                    PollPlan::default(),
                    StatementHooks {
                        sink: None,
                        observer: Some(&mut observer),
                    },
                ));
                let _ = poll_once(running);
            }))
            .expect_err("the accepted response must reach the failing progress hook");
            assert_eq!(
                panic.downcast_ref::<&str>().copied(),
                Some("progress hook failed after acceptance")
            );
            assert_eq!(observer.events, if inline_partition { 2 } else { 1 });
            assert_eq!(transport.submit_queries.borrow().len(), 1);
            assert!(transport.dropped_submits.borrow().is_empty());
            assert!(transport.cancels_after_local.borrow().is_empty());
            assert!(transport.orphan_cancels.borrow().is_empty());
            assert!(transport.polled.borrow().is_empty());
            assert!(transport.partition_events.borrow().is_empty());
            transport.dropped_cancels.take()
        })
    }

    #[test]
    fn submitted_observer_unwind_cancels_the_accepted_statement() {
        let (cancelled, run) = submit_observer_unwind(StatusClass::Running, RESP_202, false);
        assert_eq!(cancelled, [fixture_handle()]);
        assert_resolved(
            &run,
            &[(
                TraceEventKind::ObligationAbort,
                Some(ObligationAbortReason::Cancel),
            )],
        );
    }

    #[test]
    fn inline_partition_observer_unwind_preserves_the_cleanup_obligation() {
        let (cancelled, run) = submit_observer_unwind(StatusClass::Completed, RESP_200_MULTI, true);
        assert_eq!(cancelled, [fixture_handle()]);
        assert_resolved(
            &run,
            &[(
                TraceEventKind::ObligationAbort,
                Some(ObligationAbortReason::Cancel),
            )],
        );
    }

    #[test]
    fn terminal_submission_observer_unwinds_do_not_cancel() {
        for inline_partition in [false, true] {
            let (cancelled, run) =
                submit_observer_unwind(StatusClass::Completed, RESP_200_SINGLE, inline_partition);
            assert!(cancelled.is_empty());
            assert_resolved(&run, &[]);
        }
    }

    /// Cancels the ambient `Cx` as soon as the statement is accepted.
    struct CancelOnSubmit(Cx);

    impl DriverObserver for CancelOnSubmit {
        fn event(&mut self, event: DriverEvent) {
            if matches!(event, DriverEvent::Submitted { running: true, .. }) {
                self.0
                    .cancel_with(CancelKind::User, Some("the caller gave up"));
            }
        }
    }

    /// Bead oj0.45: a running statement is an Asupersync lease its driving task
    /// holds, and the lab runtime sees every one resolved: dropped mid-flight it
    /// is aborted as cancelled while the remote cancel goes out; driven to its
    /// end it is committed; abandoned after a transport error it is aborted as
    /// an error; cancelled locally it is aborted as cancelled. The leak oracle
    /// finds nothing in any of them.
    #[test]
    fn every_statement_lease_is_resolved_under_the_lab_obligation_oracle() {
        use ObligationAbortReason::{Cancel, Error};
        use TraceEventKind::{ObligationAbort, ObligationCommit};
        const FIRST: &str = "01b2c3d4-0000-0000-0000-0000000000a1";
        const SECOND: &str = "01b2c3d4-0000-0000-0000-0000000000a2";

        let (dropped, run) = in_lab_task(|cx| {
            let transport =
                FakeTransport::new(Scripted::Ok(StatusClass::Running, RESP_202.to_vec()));
            {
                let running = std::pin::pin!(run_statement_with_stats(
                    cx,
                    &transport,
                    fake_auth(),
                    SubmitStatementRequest::new("select 1"),
                    SubmitQueryParams::default(),
                    PollPlan::default(),
                ));
                assert!(poll_once(running).is_pending(), "the statement runs");
            } // dropped here, mid-flight
            transport.dropped_cancels.take()
        });
        assert_eq!(dropped, [fixture_handle()]);
        assert_resolved(&run, &[(ObligationAbort, Some(Cancel))]);

        let (polled, run) = in_lab_task(|cx| {
            let transport = FakeTransport::new(Scripted::Ok(
                StatusClass::Completed,
                multi_parent(&[FIRST, SECOND]),
            ));
            *transport.polls.borrow_mut() = vec![
                one_value_result(FIRST, "first"),
                one_value_result(SECOND, "second"),
            ];
            let mut auth = fake_auth();
            let running = std::pin::pin!(run_multi_statement_hooked(
                cx,
                &transport,
                &mut auth,
                SubmitStatementRequest::new("select 'first'; select 'second'"),
                SubmitQueryParams::default(),
                fast_poll_plan(5),
                None,
            ));
            let Poll::Ready((outcome, _)) = poll_once(running) else {
                panic!("both statements were already complete");
            };
            assert!(matches!(outcome, SnowflakeOutcome::Ok(_)), "{outcome:?}");
            assert!(transport.dropped_cancels.borrow().is_empty());
            transport.polled.take()
        });
        assert_eq!(polled, [FIRST, SECOND]);
        assert_resolved(&run, &[(ObligationCommit, None), (ObligationCommit, None)]);

        let (abandoned, run) = in_lab_task(|cx| {
            let transport =
                FakeTransport::new(Scripted::Ok(StatusClass::Completed, multi_parent(&[FIRST])));
            *transport.polls.borrow_mut() = vec![Scripted::Err];
            let mut auth = fake_auth();
            let running = std::pin::pin!(run_multi_statement_hooked(
                cx,
                &transport,
                &mut auth,
                SubmitStatementRequest::new("select 'first'; select 'second'"),
                SubmitQueryParams::default(),
                fast_poll_plan(5),
                None,
            ));
            let Poll::Ready((outcome, _)) = poll_once(running) else {
                panic!("the failed poll ends the request");
            };
            assert!(matches!(outcome, SnowflakeOutcome::Err(_)), "{outcome:?}");
            transport.orphan_cancels.take()
        });
        assert_eq!(abandoned, [StatementHandle::new(FIRST)]);
        assert_resolved(&run, &[(ObligationAbort, Some(Error))]);

        let (cancelled, run) = in_lab_task(|cx| {
            let transport =
                FakeTransport::new(Scripted::Ok(StatusClass::Running, RESP_202.to_vec()));
            let mut auth = fake_auth();
            let mut observer = CancelOnSubmit(cx.clone());
            let running = std::pin::pin!(run_statement_hooked(
                cx,
                &transport,
                &mut auth,
                SubmitStatementRequest::new("select 1"),
                SubmitQueryParams::default(),
                PollPlan::default(),
                StatementHooks {
                    sink: None,
                    observer: Some(&mut observer),
                },
            ));
            let Poll::Ready((outcome, _)) = poll_once(running) else {
                panic!("a cancelled statement ends at its next checkpoint");
            };
            assert!(
                matches!(outcome, SnowflakeOutcome::Cancelled(_)),
                "{outcome:?}"
            );
            transport.cancels_after_local.take()
        });
        assert_eq!(cancelled, [(fixture_handle(), CancelKind::User)]);
        assert_resolved(&run, &[(ObligationAbort, Some(Cancel))]);
    }

    /// The oracle has teeth: a driver future that is never dropped (so its
    /// guard never runs) leaves its statement's lease unresolved when the
    /// holding task ends, and the runtime reports exactly that lease leaked.
    #[test]
    fn a_statement_whose_driver_is_leaked_is_reported_as_a_leaked_lease() {
        let (dropped, run) = in_lab_task(|cx| {
            let transport =
                FakeTransport::new(Scripted::Ok(StatusClass::Running, RESP_202.to_vec()));
            let mut running = Box::pin(run_statement_with_stats(
                cx,
                &transport,
                fake_auth(),
                SubmitStatementRequest::new("select 1"),
                SubmitQueryParams::default(),
                PollPlan::default(),
            ));
            assert!(
                poll_once(running.as_mut()).is_pending(),
                "the statement runs"
            );
            std::mem::forget(running);
            transport.dropped_cancels.take()
        });
        assert!(dropped.is_empty(), "the guard never ran");
        assert_eq!(run.reserved, 1, "{run:?}");
        assert_eq!(
            run.resolved,
            [(TraceEventKind::ObligationLeak, None)],
            "{run:?}"
        );
        assert_eq!(run.leaks, 1, "{run:?}");
        assert_eq!(run.oracle_failures.len(), 1, "{run:?}");
    }

    /// The CLI drives statements from `block_on` on a current-thread runtime,
    /// whose root task holds real leases: a dropped driver resolves its lease,
    /// and a leaked one trips the runtime's production leak response (panic).
    #[test]
    fn the_cli_runtime_flavor_tracks_statement_leases() {
        fn drive(leak: bool) -> Vec<StatementHandle> {
            let runtime = asupersync::runtime::RuntimeBuilder::current_thread()
                .build()
                .expect("the runtime starts");
            runtime.block_on(async move {
                let cx = Cx::current().expect("block_on installs a context");
                let transport =
                    FakeTransport::new(Scripted::Ok(StatusClass::Running, RESP_202.to_vec()));
                let mut running = Box::pin(run_statement_with_stats(
                    &cx,
                    &transport,
                    fake_auth(),
                    SubmitStatementRequest::new("select 1"),
                    SubmitQueryParams::default(),
                    PollPlan::default(),
                ));
                assert!(
                    poll_once(running.as_mut()).is_pending(),
                    "the statement runs"
                );
                if leak {
                    std::mem::forget(running);
                } else {
                    drop(running);
                }
                transport.dropped_cancels.take()
            })
        }
        assert_eq!(drive(false), [fixture_handle()]);
        let payload = std::panic::catch_unwind(|| drive(true))
            .expect_err("the runtime refuses to retire a task holding a lease");
        let message = payload
            .downcast_ref::<String>()
            .map(String::as_str)
            .or_else(|| payload.downcast_ref::<&str>().copied())
            .unwrap_or_default();
        assert!(
            message.starts_with("obligation leak:") && message.contains(" Lease holder="),
            "{message}"
        );
    }

    #[test]
    fn a_credit_cap_cancels_before_the_deadline_with_the_cost_kind() {
        asupersync::test_utils::run_test(|| async {
            let transport =
                FakeTransport::new(Scripted::Ok(StatusClass::Running, RESP_202.to_vec()));
            for _ in 0..200 {
                transport
                    .polls
                    .borrow_mut()
                    .push(Scripted::Ok(StatusClass::Running, RESP_202.to_vec()));
            }
            // 3.6 credits/hour and a 40-millionth cap: a 40 ms bound, well
            // inside the 10 s deadline.
            let quota = CostQuota {
                microcredits_per_hour: 3_600_000,
                max_microcredits: 40,
                resumes_warehouse: false,
            };
            let (outcome, stats) = run_statement_with_stats(
                &Cx::for_testing(),
                &transport,
                fake_auth(),
                SubmitStatementRequest::new("select 1"),
                SubmitQueryParams::default(),
                PollPlan {
                    max_polls: 200,
                    poll_interval: Duration::from_millis(5),
                    ..PollPlan::default()
                }
                .with_execution_timeout(Some(Duration::from_secs(10)))
                .with_cost_quota(Some(quota)),
            )
            .await;
            assert!(
                matches!(&outcome, SnowflakeOutcome::Cancelled(reason) if reason.is_kind(CancelKind::CostBudget)),
                "{outcome:?}"
            );
            let cancels = transport.cancels_after_local.borrow();
            assert_eq!(cancels.len(), 1);
            assert_eq!(cancels[0].1, CancelKind::CostBudget);
            assert_eq!(stats.cost_quota, Some(quota));
            let execution = stats.execution.unwrap_or_default();
            assert!(
                execution >= Duration::from_millis(40) && execution < Duration::from_secs(10),
                "{stats:?}"
            );
        });
    }

    #[test]
    fn a_credit_cap_below_the_resume_minimum_submits_nothing() {
        asupersync::test_utils::run_test(|| async {
            let transport =
                FakeTransport::new(Scripted::Ok(StatusClass::Running, RESP_202.to_vec()));
            // Resuming an X-Small warehouse bills ~16667 millionths at least.
            let quota = CostQuota {
                microcredits_per_hour: 1_000_000,
                max_microcredits: 16_666,
                resumes_warehouse: true,
            };
            let (outcome, _) = run_statement_with_stats(
                &Cx::for_testing(),
                &transport,
                fake_auth(),
                SubmitStatementRequest::new("select 1"),
                SubmitQueryParams::default(),
                PollPlan::default().with_cost_quota(Some(quota)),
            )
            .await;
            assert!(
                matches!(&outcome, SnowflakeOutcome::Err(error) if error.code == SnowflakeErrorCode::SafetyLimitExceeded
                    && error.message.contains("16667")),
                "{outcome:?}"
            );
            assert!(transport.auth_seen.borrow().is_empty(), "nothing was sent");
            assert!(transport.cancels_after_local.borrow().is_empty());
        });
    }

    #[test]
    fn deadline_during_poll_routes_through_the_policy_cancel_with_deadline_kind() {
        asupersync::test_utils::run_test(|| async {
            let transport =
                FakeTransport::new(Scripted::Ok(StatusClass::Running, RESP_202.to_vec()));
            // Keep answering "running" so the deadline is what ends the loop.
            for _ in 0..10 {
                transport
                    .polls
                    .borrow_mut()
                    .push(Scripted::Ok(StatusClass::Running, RESP_202.to_vec()));
            }
            // The deadline falls after the submit, while the statement is polled
            // (an already expired one submits nothing: see the test below).
            let deadline = asupersync::time::wall_now() + Duration::from_millis(25);
            let cx = Cx::for_testing_with_budget(Budget::new().with_deadline(deadline));
            let (outcome, _) = run_statement_with_stats(
                &cx,
                &transport,
                fake_auth(),
                SubmitStatementRequest::new("select 1"),
                SubmitQueryParams::default(),
                PollPlan {
                    max_polls: 50,
                    poll_interval: Duration::from_millis(5),
                    ..PollPlan::default()
                },
            )
            .await;
            assert!(matches!(outcome, SnowflakeOutcome::Cancelled(_)));
            let cancels = transport.cancels_after_local.borrow();
            assert_eq!(cancels.len(), 1);
            assert_eq!(cancels[0].0, fixture_handle());
            assert_eq!(cancels[0].1, CancelKind::Deadline);
            assert!(transport.orphan_cancels.borrow().is_empty());
        });
    }

    /// Bead o2o: the submit runs under the cancellation mask, so the driver
    /// checks first: a caller whose deadline has already passed sends nothing,
    /// and there is nothing to cancel.
    #[test]
    fn an_already_expired_deadline_submits_nothing() {
        asupersync::test_utils::run_test(|| async {
            let transport =
                FakeTransport::new(Scripted::Ok(StatusClass::Running, RESP_202.to_vec()));
            let cx = Cx::for_testing_with_budget(Budget::new().with_deadline(Time::from_millis(1)));
            let (outcome, _) = run_statement_with_stats(
                &cx,
                &transport,
                fake_auth(),
                SubmitStatementRequest::new("select 1"),
                SubmitQueryParams::default(),
                PollPlan::default(),
            )
            .await;
            assert!(
                matches!(&outcome, SnowflakeOutcome::Cancelled(reason) if reason.is_kind(CancelKind::Deadline)),
                "{outcome:?}"
            );
            assert!(
                transport.auth_seen.borrow().is_empty(),
                "no request was sent"
            );
            assert!(transport.cancels_after_local.borrow().is_empty());
            assert!(transport.orphan_cancels.borrow().is_empty());
        });
    }

    fn idempotent_params() -> SubmitQueryParams {
        SubmitQueryParams {
            request_id: Some("0b5e7a9c-0000-4000-8000-000000000b5e".to_owned()),
            retry: true,
            ..SubmitQueryParams::default()
        }
    }

    fn handoff_request(sql: &str) -> SubmitStatementRequest {
        let mut request = SubmitStatementRequest::new(sql);
        request.timeout = Some(60);
        request
    }

    #[test]
    fn async_handoff_returns_running_handle_without_polling_and_releases_its_lease() {
        let (stats, run) = in_lab_task(|cx| {
            let transport =
                FakeTransport::new(Scripted::Ok(StatusClass::Running, RESP_202.to_vec()));
            let mut auth = fake_auth();
            let mut observer = CollectingObserver::default();
            let transport_cx = franken_snowflake_core::capabilities::narrow_to_transport(cx);
            let params = SubmitQueryParams {
                nullable: Some(true),
                ..idempotent_params()
            };
            let (outcome, stats) = {
                let pending = std::pin::pin!(submit_read_statement_with_transport_cx(
                    &transport_cx,
                    &transport,
                    &mut auth,
                    handoff_request("select 42"),
                    params.clone(),
                    PollPlan::default(),
                    Some(&mut observer),
                ));
                let Poll::Ready(result) = poll_once(pending) else {
                    panic!("an accepted async statement must not begin a poll wait");
                };
                result
            };
            let SnowflakeOutcome::Ok(accepted) = outcome else {
                panic!("expected an accepted handle, got {outcome:?}");
            };
            assert!(accepted.is_running());
            assert_eq!(accepted.statement_handle(), &fixture_handle());
            drop(accepted);
            assert_eq!(
                *transport.submit_queries.borrow(),
                [SubmitQueryParams {
                    asynchronous: true,
                    ..params
                }
                .to_query_pairs()],
            );
            assert_eq!(
                observer.0,
                [DriverEvent::Submitted {
                    statement_handle: Some(fixture_handle().as_str().to_owned()),
                    running: true,
                }],
            );
            assert!(transport.polled.borrow().is_empty());
            assert!(transport.partition_events.borrow().is_empty());
            assert!(transport.cancels_after_local.borrow().is_empty());
            assert!(transport.orphan_cancels.borrow().is_empty());
            assert!(transport.dropped_cancels.borrow().is_empty());
            assert!(transport.dropped_submits.borrow().is_empty());
            stats
        });
        assert_eq!(stats.polls, 0);
        assert_eq!(stats.poll_quota, 0);
        assert_eq!(stats.partitions_fetched, 0);
        assert_eq!(stats.result_bytes, 0);
        assert_resolved(&run, &[(TraceEventKind::ObligationCommit, None)]);
    }

    #[test]
    fn async_handoff_retains_completed_metadata_but_never_returns_or_fetches_rows() {
        asupersync::test_utils::run_test(|| async {
            for body in [RESP_200_SINGLE, RESP_200_MULTI] {
                let transport =
                    FakeTransport::new(Scripted::Ok(StatusClass::Completed, body.to_vec()));
                let mut auth = fake_auth();
                let cx = Cx::for_testing();
                let transport_cx = franken_snowflake_core::capabilities::narrow_to_transport(&cx);
                let (outcome, stats) = submit_read_statement_with_transport_cx(
                    &transport_cx,
                    &transport,
                    &mut auth,
                    handoff_request("select * from example"),
                    idempotent_params(),
                    PollPlan {
                        max_polls: 0,
                        ..PollPlan::default()
                    },
                    None,
                )
                .await;
                let SnowflakeOutcome::Ok(StatementSubmission::Completed(result)) = outcome else {
                    panic!("expected completed metadata, got {outcome:?}");
                };
                assert!(result.data.is_empty());
                assert!(result.total_rows() > 0);
                assert!(!result.result_set_meta_data.row_type.is_empty());
                assert_eq!(stats.result_bytes, body.len() as u64);
                assert_eq!(stats.polls, 0);
                assert_eq!(stats.partitions_fetched, 0);
                assert!(transport.polled.borrow().is_empty());
                assert!(transport.partition_events.borrow().is_empty());
                assert!(transport.cancels_after_local.borrow().is_empty());
                assert!(transport.orphan_cancels.borrow().is_empty());
                assert!(transport.dropped_cancels.borrow().is_empty());
                assert!(transport.dropped_submits.borrow().is_empty());
            }
        });
    }

    #[test]
    fn async_batch_handoff_validates_children_and_never_downloads_them() {
        asupersync::test_utils::run_test(|| async {
            let first = "01b2c3d4-0000-0000-0000-0000000000a1";
            let second = "01b2c3d4-0000-0000-0000-0000000000a2";
            for handles in [vec![first, second], vec![first], vec![first, first], vec![]] {
                let transport = FakeTransport::new(Scripted::Ok(
                    StatusClass::Completed,
                    if handles.is_empty() {
                        RESP_200_SINGLE.to_vec()
                    } else {
                        multi_parent(&handles)
                    },
                ));
                let mut auth = fake_auth();
                let cx = Cx::for_testing();
                let transport_cx = franken_snowflake_core::capabilities::narrow_to_transport(&cx);
                let mut request = handoff_request("select ';'; select 2");
                request.parameters = Some(BTreeMap::from([(
                    "MULTI_STATEMENT_COUNT".to_owned(),
                    "2".to_owned(),
                )]));
                let (outcome, stats) = submit_read_statement_with_transport_cx(
                    &transport_cx,
                    &transport,
                    &mut auth,
                    request,
                    idempotent_params(),
                    PollPlan::default(),
                    None,
                )
                .await;
                if handles == [first, second] {
                    let SnowflakeOutcome::Ok(StatementSubmission::Completed(parent)) = outcome
                    else {
                        panic!("expected batch parent, got {outcome:?}");
                    };
                    assert_eq!(
                        parent.statement_handles.unwrap(),
                        [StatementHandle::new(first), StatementHandle::new(second)]
                    );
                    assert!(parent.data.is_empty());
                } else {
                    assert!(
                        matches!(outcome, SnowflakeOutcome::Err(error) if error.code == SnowflakeErrorCode::UpstreamError)
                    );
                }
                assert_eq!(stats.polls, 0);
                assert!(transport.partition_events.borrow().is_empty());
                assert!(transport.polled.borrow().is_empty());
            }
        });
    }

    #[test]
    fn async_handoff_still_enforces_result_bytes_and_inline_integrity() {
        asupersync::test_utils::run_test(|| async {
            let mut malformed: serde_json::Value =
                serde_json::from_slice(RESP_200_SINGLE).expect("result fixture");
            malformed["data"] = serde_json::json!([]);
            for (body, byte_cap, expected) in [
                (
                    RESP_200_SINGLE.to_vec(),
                    Some(1),
                    SnowflakeErrorCode::SafetyLimitExceeded,
                ),
                (
                    serde_json::to_vec(&malformed).expect("malformed rows"),
                    None,
                    SnowflakeErrorCode::UpstreamError,
                ),
            ] {
                let transport = FakeTransport::new(Scripted::Ok(StatusClass::Completed, body));
                let mut auth = fake_auth();
                let cx = Cx::for_testing();
                let transport_cx = franken_snowflake_core::capabilities::narrow_to_transport(&cx);
                let (outcome, _) = submit_read_statement_with_transport_cx(
                    &transport_cx,
                    &transport,
                    &mut auth,
                    handoff_request("select 1"),
                    idempotent_params(),
                    PollPlan::default().with_result_byte_cap(byte_cap),
                    None,
                )
                .await;
                assert!(matches!(outcome, SnowflakeOutcome::Err(error) if error.code == expected));
                assert!(transport.polled.borrow().is_empty());
                assert!(transport.partition_events.borrow().is_empty());
                assert!(transport.dropped_submits.borrow().is_empty());
                assert!(transport.dropped_cancels.borrow().is_empty());
            }
        });
    }

    #[test]
    fn async_handoff_rejects_unsafe_or_unbounded_requests_before_transport() {
        asupersync::test_utils::run_test(|| async {
            let cases = [
                (
                    "delete from example",
                    Some(60),
                    idempotent_params(),
                    None,
                    None,
                ),
                (
                    "select example.nextval",
                    Some(60),
                    idempotent_params(),
                    None,
                    None,
                ),
                (
                    "select 1; select 2",
                    Some(60),
                    idempotent_params(),
                    None,
                    None,
                ),
                ("select 1;;", Some(60), idempotent_params(), None, None),
                ("select 1", None, idempotent_params(), None, None),
                ("select 1", Some(0), idempotent_params(), None, None),
                (
                    "select 1",
                    Some(60),
                    SubmitQueryParams::default(),
                    None,
                    None,
                ),
                (
                    "select 1",
                    Some(60),
                    SubmitQueryParams {
                        retry: false,
                        ..idempotent_params()
                    },
                    None,
                    None,
                ),
                ("select 1", Some(60), idempotent_params(), Some("0"), None),
                ("select 1", Some(60), idempotent_params(), Some("2"), None),
                (
                    "select 1",
                    Some(60),
                    idempotent_params(),
                    None,
                    Some(CostQuota {
                        microcredits_per_hour: 3_600_000,
                        max_microcredits: 60_000,
                        resumes_warehouse: false,
                    }),
                ),
            ];
            for (sql, timeout, params, count, cost) in cases {
                let transport =
                    FakeTransport::new(Scripted::Ok(StatusClass::Running, RESP_202.to_vec()));
                let mut request = handoff_request(sql);
                request.timeout = timeout;
                request.parameters = count.map(|count| {
                    BTreeMap::from([("MULTI_STATEMENT_COUNT".to_owned(), count.to_owned())])
                });
                let mut auth = fake_auth();
                let cx = Cx::for_testing();
                let transport_cx = franken_snowflake_core::capabilities::narrow_to_transport(&cx);
                let (outcome, _) = submit_read_statement_with_transport_cx(
                    &transport_cx,
                    &transport,
                    &mut auth,
                    request,
                    params,
                    PollPlan::default().with_cost_quota(cost),
                    None,
                )
                .await;
                assert!(
                    matches!(outcome, SnowflakeOutcome::Err(_)),
                    "{sql}: {outcome:?}"
                );
                assert!(transport.submit_queries.borrow().is_empty(), "{sql}");
                assert!(transport.dropped_submits.borrow().is_empty(), "{sql}");
            }
        });
    }

    #[test]
    fn async_handoff_reauthenticates_once_and_preserves_idempotent_async_route() {
        asupersync::test_utils::run_test(|| async {
            let transport =
                FakeTransport::new(Scripted::Ok(StatusClass::Running, RESP_202.to_vec()));
            *transport.submit_first.borrow_mut() = Some(unauthorized());
            let mut auth = FakeAuth::resigning();
            let cx = Cx::for_testing();
            let transport_cx = franken_snowflake_core::capabilities::narrow_to_transport(&cx);
            let (outcome, stats) = submit_read_statement_with_transport_cx(
                &transport_cx,
                &transport,
                &mut auth,
                handoff_request("select 1"),
                idempotent_params(),
                PollPlan::default(),
                None,
            )
            .await;
            assert!(matches!(
                outcome,
                SnowflakeOutcome::Ok(StatementSubmission::Running(_))
            ));
            assert_eq!(auth.resigns, 1);
            assert_eq!(*transport.auth_seen.borrow(), ["cred_gen0", "cred_gen1"]);
            let routes = transport.submit_queries.borrow();
            assert_eq!(routes.len(), 2);
            assert_eq!(routes[0], routes[1]);
            assert!(routes[0].contains(&("async", "true".to_owned())));
            assert_eq!(stats.polls, 0);
            assert!(transport.cancels_after_local.borrow().is_empty());
            assert!(transport.dropped_submits.borrow().is_empty());
        });
    }

    #[test]
    fn async_handoff_cancel_racing_acceptance_never_transfers_ownership() {
        asupersync::test_utils::run_test(|| async {
            for (status, body, should_cancel) in [
                (StatusClass::Running, RESP_202, true),
                (StatusClass::Completed, RESP_200_SINGLE, false),
            ] {
                let transport = FakeTransport::new(Scripted::Ok(status, body.to_vec()));
                transport.cancel_with_submit_response.set(true);
                if should_cancel {
                    transport
                        .cleanup_replies
                        .borrow_mut()
                        .push_back(Scripted::Ok(StatusClass::Completed, CANCEL_ACK.to_vec()));
                }
                let mut auth = fake_auth();
                let mut observer = CollectingObserver::default();
                let cx = Cx::for_testing();
                let transport_cx = franken_snowflake_core::capabilities::narrow_to_transport(&cx);
                let (outcome, _) = submit_read_statement_with_transport_cx(
                    &transport_cx,
                    &transport,
                    &mut auth,
                    handoff_request("select 1"),
                    idempotent_params(),
                    PollPlan::default(),
                    Some(&mut observer),
                )
                .await;
                assert!(
                    matches!(outcome, SnowflakeOutcome::Cancelled(reason) if reason.kind == CancelKind::User)
                );
                assert_eq!(transport.submit_queries.borrow().len(), 1);
                assert_eq!(
                    transport.cancels_after_local.borrow().len(),
                    usize::from(should_cancel)
                );
                assert_eq!(
                    observer
                        .0
                        .iter()
                        .filter(|event| matches!(
                            event,
                            DriverEvent::RemoteCancel {
                                acknowledged: true,
                                ..
                            }
                        ))
                        .count(),
                    usize::from(should_cancel)
                );
                assert!(transport.polled.borrow().is_empty());
                assert!(transport.partition_events.borrow().is_empty());
                assert!(transport.dropped_cancels.borrow().is_empty());
                assert!(transport.dropped_submits.borrow().is_empty());
            }
        });
    }

    #[test]
    fn async_handoff_observer_cancellation_aborts_the_lease_before_transfer() {
        let (cancels, run) = in_lab_task(|cx| {
            let transport =
                FakeTransport::new(Scripted::Ok(StatusClass::Running, RESP_202.to_vec()));
            let mut auth = fake_auth();
            let mut observer = CancelOnSubmit(cx.clone());
            let transport_cx = franken_snowflake_core::capabilities::narrow_to_transport(cx);
            let (outcome, _) = {
                let pending = std::pin::pin!(submit_read_statement_with_transport_cx(
                    &transport_cx,
                    &transport,
                    &mut auth,
                    handoff_request("select 1"),
                    idempotent_params(),
                    PollPlan::default(),
                    Some(&mut observer),
                ));
                let Poll::Ready(result) = poll_once(pending) else {
                    panic!("the scripted cancel answers immediately");
                };
                result
            };
            assert!(
                matches!(outcome, SnowflakeOutcome::Cancelled(reason) if reason.kind == CancelKind::User)
            );
            assert!(transport.polled.borrow().is_empty());
            assert!(transport.dropped_cancels.borrow().is_empty());
            transport.cancels_after_local.take()
        });
        assert_eq!(cancels, [(fixture_handle(), CancelKind::User)]);
        assert_resolved(
            &run,
            &[(
                TraceEventKind::ObligationAbort,
                Some(ObligationAbortReason::Cancel),
            )],
        );
    }

    #[test]
    fn async_handoff_ambiguous_failures_keep_pending_cleanup_and_original_outcome() {
        asupersync::test_utils::run_test(|| async {
            for scripted in [
                Scripted::Err,
                Scripted::Cancelled(CancelReason::deadline()),
                Scripted::Panicked("submission interrupted"),
                Scripted::Ok(
                    StatusClass::Running,
                    br#"{"code":"333334","statementHandle":"../bad"}"#.to_vec(),
                ),
                Scripted::Ok(StatusClass::Running, br#"{"code":"333334"}"#.to_vec()),
            ] {
                let transport = FakeTransport::new(scripted.clone());
                let mut auth = fake_auth();
                let cx = Cx::for_testing();
                let transport_cx = franken_snowflake_core::capabilities::narrow_to_transport(&cx);
                let request = handoff_request("select ?");
                let body = serde_json::to_vec(&request).expect("request serialization");
                let (outcome, _) = submit_read_statement_with_transport_cx(
                    &transport_cx,
                    &transport,
                    &mut auth,
                    request,
                    idempotent_params(),
                    PollPlan::default(),
                    None,
                )
                .await;
                match scripted {
                    Scripted::Cancelled(_) => assert!(
                        matches!(outcome, SnowflakeOutcome::Cancelled(reason) if reason.kind == CancelKind::Deadline)
                    ),
                    Scripted::Panicked(_) => {
                        assert!(matches!(outcome, SnowflakeOutcome::Panicked(_)))
                    }
                    _ => assert!(matches!(outcome, SnowflakeOutcome::Err(_)), "{outcome:?}"),
                }
                let recovery = transport.dropped_submits.borrow();
                assert_eq!(recovery.len(), 1);
                assert_eq!(recovery[0].body, body);
                assert_eq!(
                    recovery[0].route,
                    submit_route(&SubmitQueryParams {
                        asynchronous: true,
                        ..idempotent_params()
                    })
                );
                assert!(transport.dropped_cancels.borrow().is_empty());
                assert!(transport.polled.borrow().is_empty());
            }
        });
    }

    #[test]
    fn async_handoff_terminal_failures_and_malformed_completed_results_are_not_successes() {
        asupersync::test_utils::run_test(|| async {
            let failure =
                br#"{"code":"000630","message":"execution failed","statementHandle":"terminal"}"#;
            for (status, body, expected) in [
                (
                    StatusClass::StatementTimeout,
                    failure.as_slice(),
                    SnowflakeErrorCode::StatementTimeout,
                ),
                (
                    StatusClass::QueryFailure,
                    failure.as_slice(),
                    SnowflakeErrorCode::StatementFailed,
                ),
                (
                    StatusClass::Completed,
                    b"{}".as_slice(),
                    SnowflakeErrorCode::UpstreamError,
                ),
            ] {
                let transport = FakeTransport::new(Scripted::Ok(status, body.to_vec()));
                let mut auth = fake_auth();
                let cx = Cx::for_testing();
                let transport_cx = franken_snowflake_core::capabilities::narrow_to_transport(&cx);
                let (outcome, _) = submit_read_statement_with_transport_cx(
                    &transport_cx,
                    &transport,
                    &mut auth,
                    handoff_request("select 1"),
                    idempotent_params(),
                    PollPlan::default(),
                    None,
                )
                .await;
                assert!(matches!(outcome, SnowflakeOutcome::Err(error) if error.code == expected));
                assert!(transport.dropped_submits.borrow().is_empty());
                assert!(transport.dropped_cancels.borrow().is_empty());
                assert!(transport.cancels_after_local.borrow().is_empty());
                assert!(transport.polled.borrow().is_empty());
            }
        });
    }

    #[test]
    fn async_handoff_drop_before_acceptance_preserves_exact_recovery_request() {
        let transport = FakeTransport::new(Scripted::Ok(StatusClass::Running, RESP_202.to_vec()));
        transport.yield_submit_once.set(true);
        let mut auth = fake_auth();
        let cx = Cx::for_testing();
        let transport_cx = franken_snowflake_core::capabilities::narrow_to_transport(&cx);
        let mut request = handoff_request("select ?");
        request.bindings = Some(BTreeMap::from([(
            "1".to_owned(),
            crate::request::Binding::new("TEXT", "unchanged"),
        )]));
        let expected_body = serde_json::to_vec(&request).expect("request serialization");
        {
            let pending = std::pin::pin!(submit_read_statement_with_transport_cx(
                &transport_cx,
                &transport,
                &mut auth,
                request,
                idempotent_params(),
                PollPlan::default(),
                None,
            ));
            assert!(poll_once(pending).is_pending());
        }
        let recovery = transport.dropped_submits.borrow();
        assert_eq!(recovery.len(), 1);
        assert_eq!(recovery[0].body, expected_body);
        assert_eq!(recovery[0].auth, fake_auth());
        assert!(recovery[0].retry_resubmit);
        assert!(transport.dropped_cancels.borrow().is_empty());
    }

    #[test]
    fn async_handoff_acceptance_deadline_recovers_and_cancels_without_polling() {
        let transport = std::sync::Arc::new(ExecutionBoundTransport::new(
            None,
            Scripted::Ok(StatusClass::Running, RESP_202.to_vec()),
        ));
        let mut lab = LabRuntime::new(LabConfig::new(0xa5_1c).max_steps(1_000));
        let root = lab.state.create_root_region(Budget::INFINITE);
        let slot = std::sync::Arc::new(Mutex::new(None));
        let filled = std::sync::Arc::clone(&slot);
        let runner = std::sync::Arc::clone(&transport);
        let (task, _handle) = lab
            .state
            .create_task(root, Budget::INFINITE, async move {
                let cx = Cx::current().expect("lab task");
                let transport_cx = franken_snowflake_core::capabilities::narrow_to_transport(&cx);
                let mut auth = fake_auth();
                let result = Box::pin(submit_read_statement_with_transport_cx(
                    &transport_cx,
                    runner.as_ref(),
                    &mut auth,
                    handoff_request("select 1"),
                    idempotent_params(),
                    PollPlan::default().with_execution_timeout(Some(Duration::from_secs(2))),
                    None,
                ))
                .await;
                *filled.lock().expect("outcome slot") = Some((result, cx.now_for_observability()));
            })
            .expect("create task");
        lab.scheduler.lock().schedule(task, 0);
        lab.run_until_idle();
        assert!(slot.lock().expect("outcome slot").is_none());
        lab.advance_time(2_000_000_000);
        lab.run_until_quiescent();
        let ((outcome, stats), ended_at) = slot
            .lock()
            .expect("outcome slot")
            .take()
            .expect("deadline outcome");
        assert!(
            matches!(outcome, SnowflakeOutcome::Cancelled(reason) if reason.kind == CancelKind::Deadline)
        );
        assert_eq!(ended_at, Time::from_secs(2));
        assert_eq!(stats.execution, Some(Duration::from_secs(2)));
        assert_eq!(stats.polls, 0);
        let submits = transport.submits.lock().expect("submissions");
        assert_eq!(submits.len(), 2);
        assert_eq!(submits[0].body, submits[1].body);
        assert_eq!(submits[0].route, submits[1].route);
        assert_eq!(
            *transport.cancels.lock().expect("cancellations"),
            [(fixture_handle(), CancelKind::Deadline)]
        );
        assert!(transport.polls.lock().expect("polls").is_empty());
        assert!(transport.recoveries.lock().expect("recoveries").is_empty());
        assert!(lab.check_invariants().is_empty());
    }

    #[test]
    fn async_handoff_checkpoints_an_ambient_deadline_before_transferring_the_handle() {
        use std::sync::atomic::{AtomicBool, Ordering};

        let mut lab = LabRuntime::new(LabConfig::new(0xa5_d1).max_steps(1_000));
        let root = lab.state.create_root_region(Budget::INFINITE);
        let context = std::sync::Arc::new(Mutex::new(None));
        let saved = std::sync::Arc::clone(&context);
        let released = std::sync::Arc::new(AtomicBool::new(false));
        let finished = std::sync::Arc::clone(&released);
        // Keep the owning task alive, but manually poll its submission so we
        // can advance the clock between the POST and its response without
        // first running the scheduler's cancellation/deadline monitor.
        let (task, _handle) = lab
            .state
            .create_task(
                root,
                Budget::INFINITE.with_deadline(Time::from_secs(2)),
                async move {
                    *saved.lock().expect("context slot") = Cx::current();
                    std::future::poll_fn(|_| {
                        if finished.load(Ordering::Acquire) {
                            Poll::Ready(())
                        } else {
                            Poll::Pending
                        }
                    })
                    .await;
                },
            )
            .expect("create task");
        lab.scheduler.lock().schedule(task, 0);
        lab.run_until_idle();
        let cx = context
            .lock()
            .expect("context slot")
            .take()
            .expect("owning task context");
        let transport_cx = franken_snowflake_core::capabilities::narrow_to_transport(&cx);
        let transport = FakeTransport::new(Scripted::Ok(StatusClass::Running, RESP_202.to_vec()));
        transport.yield_submit_once.set(true);
        let mut auth = fake_auth();
        let outcome = {
            let mut pending = std::pin::pin!(submit_read_statement_with_transport_cx(
                &transport_cx,
                &transport,
                &mut auth,
                handoff_request("select 1"),
                idempotent_params(),
                PollPlan::default(),
                None,
            ));
            assert!(poll_once(pending.as_mut()).is_pending());
            lab.advance_time(2_000_000_000);
            assert!(
                !cx.is_cancel_requested(),
                "no checkpoint has observed expiration yet"
            );
            let Poll::Ready((outcome, _)) = poll_once(pending) else {
                panic!("the accepted response and its cleanup answer immediately");
            };
            outcome
        };
        assert!(
            matches!(outcome, SnowflakeOutcome::Cancelled(reason) if reason.kind == CancelKind::Deadline)
        );
        assert_eq!(transport.submit_queries.borrow().len(), 1);
        assert_eq!(
            *transport.cancels_after_local.borrow(),
            [(fixture_handle(), CancelKind::Deadline)]
        );
        assert!(transport.polled.borrow().is_empty());
        assert!(transport.dropped_submits.borrow().is_empty());
        assert!(transport.dropped_cancels.borrow().is_empty());
        released.store(true, Ordering::Release);
        lab.scheduler.lock().schedule(task, 0);
        lab.run_until_quiescent();
        assert!(lab.check_invariants().is_empty());
    }

    #[test]
    fn dropping_an_unanswered_read_submit_recovers_the_exact_request()
    -> Result<(), serde_json::Error> {
        for asynchronous in [false, true] {
            let transport =
                FakeTransport::new(Scripted::Ok(StatusClass::Running, RESP_202.to_vec()));
            transport.yield_submit_once.set(true);
            let cx = Cx::for_testing();
            let request = SubmitStatementRequest::new("select 42");
            let body = serde_json::to_vec(&request)?;
            let params = SubmitQueryParams {
                asynchronous,
                nullable: Some(true),
                ..idempotent_params()
            };
            {
                let running = std::pin::pin!(run_statement_with_stats(
                    &cx,
                    &transport,
                    fake_auth(),
                    request,
                    params.clone(),
                    PollPlan::default(),
                ));
                assert!(poll_once(running).is_pending());
                assert!(!cx.is_cancel_requested());
                assert_eq!(transport.submit_queries.borrow().len(), 1);
            }
            let pending = transport.dropped_submits.borrow();
            assert_eq!(pending.len(), 1);
            assert_eq!(pending[0].body, body);
            assert_eq!(pending[0].auth, fake_auth());
            assert!(pending[0].retry_resubmit);
            assert_eq!(
                pending[0].route,
                submit_route(&SubmitQueryParams {
                    asynchronous: true,
                    ..params
                })
            );
            assert!(transport.dropped_cancels.borrow().is_empty());
        }
        Ok(())
    }

    #[test]
    fn dropping_a_write_or_non_idempotent_submit_never_replays_it() {
        for (sql, params) in [
            ("insert into t values (1)", idempotent_params()),
            ("select 1; delete from t", idempotent_params()),
            ("select 1", SubmitQueryParams::default()),
            (
                "select 1",
                SubmitQueryParams {
                    retry: false,
                    ..idempotent_params()
                },
            ),
            (
                "select 1",
                SubmitQueryParams {
                    request_id: Some(String::new()),
                    ..idempotent_params()
                },
            ),
        ] {
            let transport =
                FakeTransport::new(Scripted::Ok(StatusClass::Running, RESP_202.to_vec()));
            transport.yield_submit_once.set(true);
            let cx = Cx::for_testing();
            {
                let running = std::pin::pin!(run_statement_with_stats(
                    &cx,
                    &transport,
                    fake_auth(),
                    SubmitStatementRequest::new(sql),
                    params,
                    PollPlan::default(),
                ));
                assert!(poll_once(running).is_pending());
            }
            assert_eq!(transport.submit_queries.borrow().len(), 1);
            assert!(transport.dropped_submits.borrow().is_empty(), "{sql}");
            assert!(transport.dropped_cancels.borrow().is_empty(), "{sql}");
        }
    }

    #[test]
    fn a_submit_never_polled_or_already_cancelled_never_schedules_recovery() {
        let transport = FakeTransport::new(Scripted::Ok(StatusClass::Running, RESP_202.to_vec()));
        let cx = Cx::for_testing();
        drop(run_statement_with_stats(
            &cx,
            &transport,
            fake_auth(),
            SubmitStatementRequest::new("select 1"),
            idempotent_params(),
            PollPlan::default(),
        ));
        cx.cancel_with(CancelKind::User, Some("cancelled before submission"));
        let running = std::pin::pin!(run_statement_with_stats(
            &cx,
            &transport,
            fake_auth(),
            SubmitStatementRequest::new("select 1"),
            idempotent_params(),
            PollPlan::default(),
        ));
        assert!(matches!(
            poll_once(running),
            Poll::Ready((SnowflakeOutcome::Cancelled(_), _))
        ));
        assert!(transport.submit_queries.borrow().is_empty());
        assert!(transport.dropped_submits.borrow().is_empty());
    }

    #[test]
    fn dropped_submit_recovery_cancels_only_a_valid_running_handle() -> Result<(), serde_json::Error>
    {
        let body = serde_json::to_vec(&SubmitStatementRequest::new("select 1"))?;
        for (answer, should_cancel) in [
            (Scripted::Ok(StatusClass::Running, RESP_202.to_vec()), true),
            (Scripted::Ok(StatusClass::Running, b"{}".to_vec()), false),
            (
                Scripted::Ok(
                    StatusClass::Running,
                    br#"{"code":"333334","statementHandle":""}"#.to_vec(),
                ),
                false,
            ),
            (
                Scripted::Ok(
                    StatusClass::Running,
                    br#"{"code":"333334","statementHandle":".."}"#.to_vec(),
                ),
                false,
            ),
            (
                Scripted::Ok(
                    StatusClass::Running,
                    br#"{"code":"333334","statementHandle":"other/handle"}"#.to_vec(),
                ),
                false,
            ),
            (
                Scripted::Ok(
                    StatusClass::Running,
                    br#"{"code":"333334","statementHandle":"invalid\nhandle"}"#.to_vec(),
                ),
                false,
            ),
            (
                Scripted::Ok(StatusClass::Completed, RESP_200_SINGLE.to_vec()),
                false,
            ),
            (Scripted::Ok(StatusClass::Unauthorized, Vec::new()), false),
            (Scripted::Err, false),
        ] {
            let body = body.clone();
            asupersync::test_utils::run_test(move || async move {
                let transport = FakeTransport::new(answer);
                let request = SubmitHttpRequest {
                    route: submit_route(&SubmitQueryParams {
                        asynchronous: true,
                        ..idempotent_params()
                    }),
                    auth: fake_auth(),
                    body,
                    retry_resubmit: true,
                };
                recover_dropped_submit(&Cx::for_testing(), &transport, request).await;
                assert_eq!(transport.submit_queries.borrow().len(), 1);
                assert_eq!(
                    transport.orphan_cancels.borrow().len(),
                    usize::from(should_cancel)
                );
                if should_cancel {
                    assert_eq!(*transport.orphan_cancels.borrow(), [fixture_handle()]);
                    assert_eq!(*transport.orphan_cancel_auth.borrow(), ["cred_test"]);
                }
                assert!(transport.dropped_submits.borrow().is_empty());
                assert!(transport.polled.borrow().is_empty());
            });
        }
        Ok(())
    }

    /// Run `sql` with the caller's cancel landing mid synchronous submit.
    fn cancel_mid_submit(
        sql: &str,
        params: SubmitQueryParams,
    ) -> (StatementOutcome, FakeTransport) {
        let transport = FakeTransport::new(Scripted::Ok(StatusClass::Running, RESP_202.to_vec()));
        transport.cancel_mid_sync_submit.set(true);
        let mut slot = None;
        let (fake, ended) = (&transport, &mut slot);
        asupersync::test_utils::run_test(move || async move {
            let cx = Cx::for_testing();
            let (outcome, _) = run_statement_with_stats(
                &cx,
                fake,
                fake_auth(),
                SubmitStatementRequest::new(sql),
                params,
                PollPlan::default(),
            )
            .await;
            *ended = Some(outcome);
        });
        let outcome = slot.expect("the statement ran to an outcome");
        (outcome, transport)
    }

    /// Bead bsrp: a read cancelled while its synchronous submit is unanswered
    /// does not wait up to 45 s for that answer. It abandons the POST, asks
    /// for the handle with the same requestId (`retry=true`, `async=true`),
    /// and cancels the statement that names.
    #[test]
    fn a_read_cancelled_mid_submit_learns_its_handle_at_once() {
        let (outcome, transport) = cancel_mid_submit("select system$wait(60)", idempotent_params());
        assert!(
            matches!(outcome, SnowflakeOutcome::Cancelled(_)),
            "{outcome:?}"
        );
        assert!(
            !transport.sync_submit_answered.get(),
            "the synchronous answer was not waited for"
        );
        let request_id = (
            "requestId",
            idempotent_params().request_id.unwrap_or_default(),
        );
        assert_eq!(
            *transport.submit_queries.borrow(),
            vec![
                vec![request_id.clone(), ("retry", "true".to_owned())],
                vec![
                    request_id,
                    ("retry", "true".to_owned()),
                    ("async", "true".to_owned())
                ],
            ]
        );
        let cancels = transport.cancels_after_local.borrow();
        assert_eq!(cancels.len(), 1);
        assert_eq!(cancels[0].0, fixture_handle());
        assert!(transport.orphan_cancels.borrow().is_empty());
        assert!(transport.dropped_submits.borrow().is_empty());
    }

    /// A read whose original response and later handle lookup never arrive.
    /// An optional delayed 401 exercises the same cleanup phase across reauth.
    struct StalledSubmitRecovery {
        submits: Mutex<Vec<SubmitHttpRequest>>,
        recoveries: Mutex<Vec<SubmitHttpRequest>>,
        reauth_delay: Option<Duration>,
    }

    impl StatementTransport for StalledSubmitRecovery {
        async fn submit_statement(
            &self,
            cx: &Cx,
            request: SubmitHttpRequest,
        ) -> TransportOutcome<SubmitHttpResponse> {
            let asynchronous = matches!(
                &request.route,
                TransportRoute::SubmitWithQuery { query }
                    if query.iter().any(|(key, value)| *key == "async" && value == "true")
            );
            let attempt = {
                let mut submits = self.submits.lock().expect("submit log");
                submits.push(request);
                submits.len()
            };
            if !asynchronous {
                cx.cancel_with(CancelKind::User, Some("the caller gave up"));
            } else if attempt == 2
                && let Some(delay) = self.reauth_delay
            {
                asupersync::time::sleep(cx.now_for_observability(), delay).await;
                return TransportOutcome::ok(SubmitHttpResponse {
                    status: StatusClass::Unauthorized,
                    body: Vec::new(),
                });
            }
            std::future::pending().await
        }

        async fn poll_statement(
            &self,
            _cx: &Cx,
            _request: PollHttpRequest,
        ) -> TransportOutcome<PollHttpResponse> {
            TransportOutcome::err(FakeTransport::transport_error())
        }

        async fn fetch_partition(
            &self,
            _cx: &Cx,
            _request: PartitionHttpRequest,
        ) -> TransportOutcome<PartitionBody> {
            TransportOutcome::err(FakeTransport::transport_error())
        }

        async fn cancel_after_local_cancel(
            &self,
            _cx: &Cx,
            _auth: AuthorizationDescriptor,
            _handle: StatementHandle,
            _reason: CancelReason,
        ) -> TransportOutcome<CancelHttpResponse> {
            TransportOutcome::err(FakeTransport::transport_error())
        }

        async fn cancel_orphaned_statement(
            &self,
            _cx: &Cx,
            _auth: AuthorizationDescriptor,
            _handle: StatementHandle,
        ) -> TransportOutcome<CancelHttpResponse> {
            TransportOutcome::err(FakeTransport::transport_error())
        }

        fn cancel_pending_submit_on_drop(&self, request: SubmitHttpRequest) {
            self.recoveries.lock().expect("recovery log").push(request);
        }
    }

    #[test]
    fn cancelled_read_handle_recovery_has_one_total_bound_across_reauth() {
        use std::sync::Arc;

        for reauth_delay in [None, Some(Duration::from_secs(8))] {
            let mut lab = LabRuntime::new(LabConfig::new(0x10_401).max_steps(1_000));
            let region = lab.state.create_root_region(Budget::INFINITE);
            let transport = Arc::new(StalledSubmitRecovery {
                submits: Mutex::new(Vec::new()),
                recoveries: Mutex::new(Vec::new()),
                reauth_delay,
            });
            let runner = Arc::clone(&transport);
            let slot = Arc::new(Mutex::new(None));
            let filled = Arc::clone(&slot);
            let mut request = SubmitStatementRequest::new("select ?");
            request.timeout = Some(60);
            request.bindings = Some(BTreeMap::from([(
                "1".to_owned(),
                crate::request::Binding::new("TEXT", "original binding"),
            )]));
            let expected_body = serde_json::to_vec(&request).expect("serialize request");
            let params = SubmitQueryParams {
                nullable: Some(true),
                ..idempotent_params()
            };
            let expected_route = submit_route(&SubmitQueryParams {
                asynchronous: true,
                ..params.clone()
            });
            let (task, _handle) = lab
                .state
                .create_task(region, Budget::INFINITE, async move {
                    let cx = Cx::current().expect("active lab task");
                    let mut provider = FakeAuth::resigning();
                    let (outcome, _) = Box::pin(run_statement_with_auth(
                        &cx,
                        runner.as_ref(),
                        &mut provider,
                        request,
                        params,
                        PollPlan::default(),
                    ))
                    .await;
                    *filled.lock().expect("outcome slot") =
                        Some((outcome, provider.resigns, cx.now_for_observability()));
                    // Acknowledge the task's own cancellation after the driver
                    // has settled its separate pending-submit obligation.
                    let _ = cx.checkpoint();
                })
                .expect("spawn cancelled read");
            lab.scheduler.lock().schedule(task, 0);
            lab.run_until_idle();
            assert!(slot.lock().expect("outcome slot").is_none());
            assert_eq!(transport.submits.lock().expect("submit log").len(), 2);
            assert!(
                transport
                    .recoveries
                    .lock()
                    .expect("recovery log")
                    .is_empty()
            );

            let elapsed = if let Some(delay) = reauth_delay {
                let nanos = u64::try_from(delay.as_nanos()).expect("test duration");
                advance_lab_and_run(&mut lab, nanos);
                assert_eq!(transport.submits.lock().expect("submit log").len(), 3);
                nanos
            } else {
                0
            };
            let bound =
                u64::try_from(SUBMIT_HANDLE_RECOVERY_TIMEOUT.as_nanos()).expect("test duration");
            advance_lab_and_run(&mut lab, bound - elapsed - 1);
            assert!(slot.lock().expect("outcome slot").is_none());
            assert!(
                transport
                    .recoveries
                    .lock()
                    .expect("recovery log")
                    .is_empty()
            );

            lab.advance_time(1);
            lab.run_until_quiescent();
            let (outcome, resigns, ended_at) = slot
                .lock()
                .expect("outcome slot")
                .take()
                .expect("recovery ends at its original deadline");
            assert!(
                matches!(&outcome, SnowflakeOutcome::Cancelled(reason)
                    if reason.kind == CancelKind::User),
                "{outcome:?}",
            );
            assert_eq!(ended_at, asupersync::Time::from_nanos(bound));
            assert_eq!(resigns, u32::from(reauth_delay.is_some()));
            let submits = transport.submits.lock().expect("submit log");
            for request in submits.iter().skip(1) {
                assert_eq!(request.route, expected_route);
                assert_eq!(request.body, expected_body);
                assert!(request.retry_resubmit);
            }
            let recoveries = transport.recoveries.lock().expect("recovery log");
            assert_eq!(recoveries.len(), 1, "keep the accepted-query obligation");
            assert_eq!(recoveries[0].route, expected_route);
            assert_eq!(recoveries[0].body, expected_body);
            assert!(recoveries[0].retry_resubmit);
            assert_eq!(
                recoveries[0].auth.redacted_fingerprint(),
                if reauth_delay.is_some() {
                    "cred_gen1"
                } else {
                    "cred_gen0"
                },
            );
            assert!(lab.is_quiescent());
            assert!(lab.check_invariants().is_empty());
        }
    }

    #[test]
    fn failed_handle_recovery_preserves_the_callers_cancel_outcome() {
        for (scripted, still_pending) in [
            (Scripted::Err, true),
            (Scripted::Cancelled(CancelReason::deadline()), true),
            (Scripted::Panicked("recovery failed"), true),
            (Scripted::Ok(StatusClass::Unauthorized, Vec::new()), true),
            (Scripted::Ok(StatusClass::Running, b"{}".to_vec()), true),
            (Scripted::Ok(StatusClass::Completed, b"{}".to_vec()), false),
        ] {
            asupersync::test_utils::run_test(move || async move {
                let transport = FakeTransport::new(scripted);
                transport.cancel_mid_sync_submit.set(true);
                let cx = Cx::for_testing();
                let (outcome, _) = run_statement_with_stats(
                    &cx,
                    &transport,
                    fake_auth(),
                    SubmitStatementRequest::new("select 1"),
                    idempotent_params(),
                    PollPlan::default(),
                )
                .await;
                assert!(
                    matches!(&outcome, SnowflakeOutcome::Cancelled(reason) if reason.kind == CancelKind::User),
                    "{outcome:?}"
                );
                assert!(!transport.sync_submit_answered.get());
                let queries = transport.submit_queries.borrow();
                assert_eq!(queries.len(), 2);
                assert_eq!(queries[0][0], queries[1][0]);
                assert!(queries[1].contains(&("retry", "true".to_owned())));
                assert!(queries[1].contains(&("async", "true".to_owned())));
                assert!(transport.cancels_after_local.borrow().is_empty());
                assert!(transport.orphan_cancels.borrow().is_empty());
                assert!(transport.dropped_cancels.borrow().is_empty());
                assert_eq!(
                    transport.dropped_submits.borrow().len(),
                    usize::from(still_pending),
                    "only a terminal answer resolves the pending submission"
                );
                assert!(transport.polled.borrow().is_empty());
            });
        }
    }

    #[test]
    fn an_ambiguous_submit_failure_recovers_once_and_preserves_the_failure() {
        for asynchronous in [false, true] {
            for scripted in [
                Scripted::Err,
                Scripted::Cancelled(CancelReason::deadline()),
                Scripted::Panicked("submit failed"),
                Scripted::Ok(StatusClass::Unauthorized, Vec::new()),
                Scripted::Ok(StatusClass::Running, b"{}".to_vec()),
                Scripted::Ok(StatusClass::ServerErrorRetryable, Vec::new()),
            ] {
                asupersync::test_utils::run_test(move || async move {
                    let transport = FakeTransport::new(scripted.clone());
                    let params = SubmitQueryParams {
                        asynchronous,
                        nullable: Some(true),
                        ..idempotent_params()
                    };
                    let mut request = SubmitStatementRequest::new("select ?");
                    request.timeout = Some(60);
                    request.bindings = Some(BTreeMap::from([(
                        "1".to_owned(),
                        crate::request::Binding::new("TEXT", "the original value"),
                    )]));
                    let body = serde_json::to_vec(&request).expect("serialize original request");
                    let (outcome, _) = run_statement_with_stats(
                        &Cx::for_testing(),
                        &transport,
                        fake_auth(),
                        request,
                        params.clone(),
                        PollPlan::default(),
                    )
                    .await;
                    let attempted = if matches!(scripted, Scripted::Cancelled(_)) {
                        2
                    } else {
                        1
                    };
                    match scripted {
                        Scripted::Panicked(message) => assert!(
                            matches!(&outcome, SnowflakeOutcome::Panicked(payload) if payload.message() == message),
                            "{outcome:?}"
                        ),
                        Scripted::Cancelled(expected) => assert!(
                            matches!(&outcome, SnowflakeOutcome::Cancelled(reason) if reason.kind == expected.kind),
                            "{outcome:?}"
                        ),
                        Scripted::Err => assert!(
                            matches!(&outcome, SnowflakeOutcome::Err(error)
                                if error.code == FakeTransport::transport_error().code
                                    && error.message == FakeTransport::transport_error().message),
                            "{outcome:?}"
                        ),
                        Scripted::Ok(_, _) => {
                            assert!(matches!(&outcome, SnowflakeOutcome::Err(_)), "{outcome:?}")
                        }
                    }
                    // A transport cancellation now gets one awaited lookup
                    // before the unresolved acceptance falls back to the
                    // detached guard; other ambiguous failures keep that guard.
                    assert_eq!(transport.submit_queries.borrow().len(), attempted);
                    let pending = transport.dropped_submits.borrow();
                    assert_eq!(pending.len(), 1, "recover the unresolved submission once");
                    assert_eq!(pending[0].body, body);
                    assert_eq!(pending[0].auth, fake_auth());
                    assert!(pending[0].retry_resubmit);
                    assert_eq!(
                        pending[0].route,
                        submit_route(&SubmitQueryParams {
                            asynchronous: true,
                            ..params
                        })
                    );
                    assert!(transport.cancels_after_local.borrow().is_empty());
                    assert!(transport.orphan_cancels.borrow().is_empty());
                    assert!(transport.dropped_cancels.borrow().is_empty());
                });
            }
        }
    }

    #[test]
    fn transport_cancelled_reads_await_handle_recovery_before_returning() {
        for reason in [
            CancelReason::deadline(),
            CancelReason::cost_budget(),
            CancelReason::poll_quota(),
            CancelReason::user("caller cancelled"),
        ] {
            for asynchronous in [false, true] {
                asupersync::test_utils::run_test(|| async {
                    let transport =
                        FakeTransport::new(Scripted::Ok(StatusClass::Running, RESP_202.to_vec()));
                    *transport.submit_first.borrow_mut() =
                        Some(Scripted::Cancelled(reason.clone()));
                    let (outcome, stats) = run_statement_with_stats(
                        &Cx::for_testing(),
                        &transport,
                        fake_auth(),
                        SubmitStatementRequest::new("select 1"),
                        SubmitQueryParams {
                            asynchronous,
                            ..idempotent_params()
                        },
                        PollPlan::default(),
                    )
                    .await;
                    assert!(
                        matches!(outcome, SnowflakeOutcome::Cancelled(ref actual) if actual.kind == reason.kind)
                    );
                    let queries = transport.submit_queries.borrow();
                    assert_eq!(queries.len(), 2);
                    assert_eq!(queries[0][0], queries[1][0], "the request ID is unchanged");
                    assert!(queries[1].contains(&("retry", "true".to_owned())));
                    assert!(queries[1].contains(&("async", "true".to_owned())));
                    assert_eq!(
                        *transport.cancels_after_local.borrow(),
                        [(fixture_handle(), reason.kind)]
                    );
                    assert!(transport.dropped_submits.borrow().is_empty());
                    assert!(transport.dropped_cancels.borrow().is_empty());
                    assert_eq!(stats.polls, 0);
                    assert_eq!(stats.partitions_fetched, 0);
                });
            }
        }
    }

    #[test]
    fn a_terminal_submit_answer_never_schedules_recovery_even_if_its_body_is_invalid() {
        for status in [
            StatusClass::Completed,
            StatusClass::StatementTimeout,
            StatusClass::QueryFailure,
        ] {
            asupersync::test_utils::run_test(move || async move {
                let transport = FakeTransport::new(Scripted::Ok(status, b"{}".to_vec()));
                let (outcome, _) = run_statement_with_stats(
                    &Cx::for_testing(),
                    &transport,
                    fake_auth(),
                    SubmitStatementRequest::new("select 1"),
                    idempotent_params(),
                    PollPlan::default(),
                )
                .await;
                assert!(matches!(outcome, SnowflakeOutcome::Err(_)), "{outcome:?}");
                assert_eq!(transport.submit_queries.borrow().len(), 1);
                assert!(transport.dropped_submits.borrow().is_empty());
                assert!(transport.dropped_cancels.borrow().is_empty());
            });
        }
    }

    #[test]
    fn failed_write_and_non_idempotent_submits_never_schedule_recovery() {
        for (sql, params) in [
            ("insert into t values (1)", idempotent_params()),
            ("select 1; delete from t", idempotent_params()),
            ("select 1", SubmitQueryParams::default()),
            (
                "select 1",
                SubmitQueryParams {
                    retry: false,
                    ..idempotent_params()
                },
            ),
            (
                "select 1",
                SubmitQueryParams {
                    request_id: Some(String::new()),
                    ..idempotent_params()
                },
            ),
        ] {
            for scripted in [
                Scripted::Err,
                Scripted::Cancelled(CancelReason::deadline()),
                Scripted::Panicked("submit failed"),
                Scripted::Ok(StatusClass::Running, b"{}".to_vec()),
            ] {
                let params = params.clone();
                asupersync::test_utils::run_test(move || async move {
                    let transport = FakeTransport::new(scripted);
                    let (outcome, _) = run_statement_with_stats(
                        &Cx::for_testing(),
                        &transport,
                        fake_auth(),
                        SubmitStatementRequest::new(sql),
                        params,
                        PollPlan::default(),
                    )
                    .await;
                    assert!(!matches!(outcome, SnowflakeOutcome::Ok(_)), "{outcome:?}");
                    assert_eq!(transport.submit_queries.borrow().len(), 1);
                    assert!(transport.dropped_submits.borrow().is_empty(), "{sql}");
                    assert!(transport.dropped_cancels.borrow().is_empty(), "{sql}");
                });
            }
        }
    }

    #[test]
    fn failed_submit_recovery_keeps_the_latest_authorization() {
        asupersync::test_utils::run_test(|| async {
            let transport = FakeTransport::new(Scripted::Err);
            *transport.submit_first.borrow_mut() = Some(unauthorized());
            let mut auth = FakeAuth::resigning();
            let (outcome, _) = run_statement_with_auth(
                &Cx::for_testing(),
                &transport,
                &mut auth,
                SubmitStatementRequest::new("select 1"),
                idempotent_params(),
                PollPlan::default(),
            )
            .await;
            assert!(
                matches!(&outcome, SnowflakeOutcome::Err(error)
                    if error.code == FakeTransport::transport_error().code
                        && error.message == FakeTransport::transport_error().message),
                "{outcome:?}"
            );
            assert_eq!(auth.resigns, 1);
            assert_eq!(*transport.auth_seen.borrow(), ["cred_gen0", "cred_gen1"]);
            let pending = transport.dropped_submits.borrow();
            assert_eq!(pending.len(), 1);
            assert_eq!(pending[0].auth.redacted_fingerprint(), "cred_gen1");
        });
    }

    #[test]
    fn failed_handle_lookup_keeps_the_original_cancel_reason() {
        let original = CancelReason::user("the caller gave up");
        let outcome = failed_submit_outcome::<()>(
            Some(&original),
            SnowflakeOutcome::cancelled(CancelReason::deadline()),
        );
        assert!(
            matches!(outcome, SnowflakeOutcome::Cancelled(reason) if reason.kind == CancelKind::User)
        );
        let outcome = failed_submit_outcome::<()>(
            None,
            SnowflakeOutcome::cancelled(CancelReason::deadline()),
        );
        assert!(
            matches!(outcome, SnowflakeOutcome::Cancelled(reason) if reason.kind == CancelKind::Deadline)
        );
    }

    /// The negative side of bead bsrp: a write, and a read without the
    /// idempotency contract, keep waiting for the synchronous answer and then
    /// cancel; nothing is resubmitted.
    #[test]
    fn a_write_or_a_non_idempotent_read_keeps_waiting_for_the_answer() {
        for (sql, params) in [
            ("insert into t values (1)", idempotent_params()),
            ("select 1; delete from t", idempotent_params()),
            ("select 1", SubmitQueryParams::default()),
        ] {
            let (outcome, transport) = cancel_mid_submit(sql, params);
            assert!(
                matches!(outcome, SnowflakeOutcome::Cancelled(_)),
                "{sql}: {outcome:?}"
            );
            assert!(transport.sync_submit_answered.get(), "{sql}");
            assert_eq!(transport.submit_queries.borrow().len(), 1, "{sql}");
            let cancels = transport.cancels_after_local.borrow();
            assert_eq!(cancels.len(), 1, "{sql}");
            assert_eq!(cancels[0].0, fixture_handle(), "{sql}");
        }
    }

    #[test]
    fn cancel_arriving_with_poll_response_cancels_only_a_still_running_handle() {
        for (status, body) in [
            (StatusClass::Completed, RESP_200_SINGLE),
            (StatusClass::Running, RESP_202),
        ] {
            asupersync::test_utils::run_test(move || async move {
                let transport =
                    FakeTransport::new(Scripted::Ok(StatusClass::Running, RESP_202.to_vec()));
                transport.cancel_with_poll_response.set(true);
                transport.polls.borrow_mut().push(Scripted::Ok(
                    status,
                    response_for_handle(body, &fixture_handle()),
                ));
                let (outcome, _) = run_statement_with_stats(
                    &Cx::for_testing(),
                    &transport,
                    fake_auth(),
                    SubmitStatementRequest::new("select 1"),
                    idempotent_params(),
                    fast_poll_plan(3),
                )
                .await;
                assert!(
                    matches!(outcome, SnowflakeOutcome::Cancelled(reason) if reason.kind == CancelKind::User)
                );
                assert_eq!(
                    transport.cancels_after_local.borrow().len(),
                    usize::from(status == StatusClass::Running)
                );
                assert!(transport.dropped_cancels.borrow().is_empty());
                assert!(transport.partition_events.borrow().is_empty());
            });
        }
    }

    #[test]
    fn cancelled_non_replayable_submit_does_not_deliver_a_late_result() {
        for body in [RESP_200_SINGLE, RESP_200_MULTI] {
            asupersync::test_utils::run_test(move || async move {
                let transport =
                    FakeTransport::new(Scripted::Ok(StatusClass::Completed, body.to_vec()));
                transport.cancel_mid_sync_submit.set(true);
                let mut observer = CollectingObserver::default();
                let (outcome, _) = run_statement_hooked(
                    &Cx::for_testing(),
                    &transport,
                    &mut fake_auth(),
                    SubmitStatementRequest::new("select 1"),
                    SubmitQueryParams::default(),
                    PollPlan::default(),
                    StatementHooks {
                        sink: None,
                        observer: Some(&mut observer),
                    },
                )
                .await;
                assert!(
                    matches!(outcome, SnowflakeOutcome::Cancelled(reason) if reason.kind == CancelKind::User)
                );
                assert!(transport.sync_submit_answered.get());
                assert_eq!(transport.submit_queries.borrow().len(), 1);
                assert!(transport.cancels_after_local.borrow().is_empty());
                assert!(transport.dropped_cancels.borrow().is_empty());
                assert!(transport.partition_events.borrow().is_empty());
                assert!(matches!(
                    observer.0.as_slice(),
                    [DriverEvent::Submitted { running: false, .. }]
                ));
            });
        }
    }

    #[test]
    fn completion_callbacks_cannot_publish_cancelled_rows_or_success() {
        struct CompletionObserver {
            cx: Cx,
            cancel: bool,
            completed: usize,
        }
        impl DriverObserver for CompletionObserver {
            fn event(&mut self, event: DriverEvent) {
                if matches!(event, DriverEvent::Completed { .. }) {
                    self.completed += 1;
                    if self.cancel {
                        self.cx
                            .cancel_with(CancelKind::User, Some("stop before delivery"));
                    }
                }
            }
        }

        for mode in [0, 1, 2] {
            for cap in [None, Some(1)] {
                for cancel in [false, true] {
                    asupersync::test_utils::run_test(move || async move {
                        let transport = windowed_transport(1, &[1, 1]);
                        let cx = Cx::for_testing();
                        let mut observer = CompletionObserver {
                            cx: cx.clone(),
                            cancel,
                            completed: 0,
                        };
                        let mut sink = IntegritySink {
                            batches: Vec::new(),
                            raw: mode == 2,
                        };
                        let (outcome, stats) = run_statement_hooked(
                            &cx,
                            &transport,
                            &mut fake_auth(),
                            SubmitStatementRequest::new("select p from events"),
                            SubmitQueryParams::default(),
                            fast_poll_plan(5)
                                .with_partition_concurrency(1)
                                .with_row_cap(cap),
                            StatementHooks {
                                sink: (mode != 0).then_some(&mut sink as &mut dyn RowSink),
                                observer: Some(&mut observer),
                            },
                        )
                        .await;
                        assert_eq!(observer.completed, 1);
                        assert_eq!(stats.partitions_fetched, if cap.is_some() { 0 } else { 2 });
                        if cancel {
                            assert!(
                                matches!(&outcome, SnowflakeOutcome::Cancelled(reason)
                                if reason.kind == CancelKind::User),
                                "{outcome:?}"
                            );
                        } else {
                            assert!(matches!(outcome, SnowflakeOutcome::Ok(_)), "{outcome:?}");
                        }
                        if mode != 0 {
                            let expected = if cap.is_some() { 1 } else { 3 };
                            assert_eq!(
                                sink.batches.iter().sum::<usize>(),
                                expected - usize::from(cancel)
                            );
                        } else {
                            assert!(sink.batches.is_empty());
                        }
                        assert!(transport.cancels_after_local.borrow().is_empty());
                        assert!(transport.orphan_cancels.borrow().is_empty());
                        assert!(transport.dropped_cancels.borrow().is_empty());
                    });
                }
            }
        }
    }

    #[test]
    fn sink_callbacks_stop_before_another_fetch_or_success() {
        struct CancellingSink {
            cx: Cx,
            mode: u8,
            cancel: bool,
            raw_calls: usize,
            rows: usize,
        }
        impl RowSink for CancellingSink {
            fn prefers_raw_partitions(&self) -> bool {
                self.mode != 0
            }

            fn accept(
                &mut self,
                _result_set: &ResultSet,
                rows: Vec<Vec<Option<String>>>,
            ) -> Result<(), SnowflakeError> {
                self.rows += rows.len();
                if self.cancel {
                    self.cx.cancel_with(CancelKind::User, Some("sink stopped"));
                }
                Ok(())
            }

            fn accept_raw_partitions(
                &mut self,
                _result_set: &ResultSet,
                _partitions: &[Vec<u8>],
                row_count: usize,
            ) -> Option<Result<(), SnowflakeError>> {
                if self.mode == 0 {
                    return None;
                }
                self.raw_calls += 1;
                if self.cancel {
                    self.cx
                        .cancel_with(CancelKind::User, Some("raw sink stopped"));
                }
                if self.mode == 2 {
                    // Declining the raw fast path must not permit decoded
                    // delivery after this callback cancelled the operation.
                    return None;
                }
                self.rows += row_count;
                Some(Ok(()))
            }
        }

        for mode in [0, 1, 2] {
            for partitions in [0, 2] {
                for cap in [None, Some(1)] {
                    for cancel in [false, true] {
                        asupersync::test_utils::run_test(move || async move {
                            let transport = windowed_transport(1, &vec![1; partitions]);
                            let cx = Cx::for_testing();
                            let mut sink = CancellingSink {
                                cx: cx.clone(),
                                mode,
                                cancel,
                                raw_calls: 0,
                                rows: 0,
                            };
                            let (outcome, stats) = run_statement_streaming(
                                &cx,
                                &transport,
                                &mut fake_auth(),
                                SubmitStatementRequest::new("select p from events"),
                                SubmitQueryParams::default(),
                                fast_poll_plan(5)
                                    .with_partition_concurrency(1)
                                    .with_row_cap(cap),
                                &mut sink,
                            )
                            .await;
                            if cancel {
                                assert!(
                                    matches!(&outcome, SnowflakeOutcome::Cancelled(reason)
                                    if reason.kind == CancelKind::User),
                                    "{outcome:?}"
                                );
                                assert_eq!(stats.partitions_fetched, 0);
                                assert!(transport.partition_events.borrow().is_empty());
                                assert_eq!(sink.rows, usize::from(mode != 2));
                                assert_eq!(sink.raw_calls, usize::from(mode != 0));
                                assert_eq!(
                                    transport.cancels_after_local.borrow().len(),
                                    usize::from(partitions > 0 && cap.is_none())
                                );
                            } else {
                                assert!(matches!(outcome, SnowflakeOutcome::Ok(_)), "{outcome:?}");
                                let fetched = if cap.is_some() { 0 } else { partitions };
                                assert_eq!(stats.partitions_fetched as usize, fetched);
                                assert_eq!(sink.rows, 1 + fetched);
                                assert!(transport.cancels_after_local.borrow().is_empty());
                            }
                            assert!(transport.orphan_cancels.borrow().is_empty());
                            assert!(transport.dropped_cancels.borrow().is_empty());
                        });
                    }
                }
            }
        }
    }

    #[test]
    fn partition_observer_cancellation_blocks_authentication_refetch() {
        struct CancelOnPartition(Cx);
        impl DriverObserver for CancelOnPartition {
            fn event(&mut self, event: DriverEvent) {
                if matches!(event, DriverEvent::PartitionFetched { index: 1, .. }) {
                    self.0
                        .cancel_with(CancelKind::User, Some("stop the window"));
                }
            }
        }

        for passive in [false, true] {
            asupersync::test_utils::run_test(move || async move {
                let transport = windowed_transport(1, &[1, 1]);
                transport
                    .partitions
                    .borrow_mut()
                    .insert(2, VecDeque::from([unauthorized(), partition_body(2, 1)]));
                if passive {
                    transport.polls.borrow_mut().push(Scripted::Ok(
                        StatusClass::Completed,
                        multi_partition_body(1, &[1, 1]),
                    ));
                }
                let cx = Cx::for_testing();
                let mut auth = FakeAuth::resigning();
                let mut observer = CancelOnPartition(cx.clone());
                let hooks = StatementHooks {
                    sink: None,
                    observer: Some(&mut observer),
                };
                let plan = fast_poll_plan(5).with_partition_concurrency(2);
                let (outcome, stats) = if passive {
                    fetch_statement_hooked(
                        &cx,
                        &transport,
                        &mut auth,
                        fixture_handle(),
                        plan,
                        hooks,
                    )
                    .await
                } else {
                    run_statement_hooked(
                        &cx,
                        &transport,
                        &mut auth,
                        SubmitStatementRequest::new("select p from events"),
                        SubmitQueryParams::default(),
                        plan,
                        hooks,
                    )
                    .await
                };
                assert!(matches!(outcome, SnowflakeOutcome::Cancelled(reason)
                    if reason.kind == CancelKind::User));
                assert_eq!(auth.resigns, 0);
                assert_eq!(stats.partitions_fetched, 2);
                assert_eq!(
                    transport
                        .partition_events
                        .borrow()
                        .iter()
                        .filter(|(event, index)| *event == "start" && *index == 2)
                        .count(),
                    1
                );
                assert_eq!(
                    transport.cancels_after_local.borrow().len(),
                    usize::from(!passive)
                );
                assert!(transport.orphan_cancels.borrow().is_empty());
                assert!(transport.dropped_cancels.borrow().is_empty());
            });
        }
    }

    #[test]
    fn cancellation_with_the_final_partition_cannot_deliver_success_or_stream_more_rows() {
        for concurrency in [1, 3] {
            // Cover buffered results, decoded streaming, and raw streaming.
            for mode in [0, 1, 2] {
                for cancel in [false, true] {
                    asupersync::test_utils::run_test(move || async move {
                        let transport = windowed_transport(1, &[1, 1, 1]);
                        transport.yield_once.set(true);
                        transport
                            .cancel_with_partition_response
                            .set(cancel.then_some(3));
                        let mut sink = IntegritySink {
                            batches: Vec::new(),
                            raw: mode == 2,
                        };
                        let mut observer = CollectingObserver::default();
                        let (outcome, stats) = run_statement_hooked(
                            &Cx::for_testing(),
                            &transport,
                            &mut fake_auth(),
                            SubmitStatementRequest::new("select 1"),
                            SubmitQueryParams::default(),
                            fast_poll_plan(5).with_partition_concurrency(concurrency),
                            StatementHooks {
                                sink: if mode == 0 { None } else { Some(&mut sink) },
                                observer: Some(&mut observer),
                            },
                        )
                        .await;
                        assert_eq!(stats.partitions_fetched, 3);
                        let completed = observer
                            .0
                            .iter()
                            .filter(|event| matches!(event, DriverEvent::Completed { .. }))
                            .count();
                        if cancel {
                            assert!(
                                matches!(&outcome, SnowflakeOutcome::Cancelled(reason)
                                    if reason.kind == CancelKind::User),
                                "{outcome:?}"
                            );
                            assert_eq!(completed, 0);
                            if mode != 0 {
                                assert_eq!(
                                    sink.batches.iter().sum::<usize>(),
                                    4 - concurrency,
                                    "only batches delivered before the final fetch survive"
                                );
                            }
                        } else {
                            let SnowflakeOutcome::Ok(done) = outcome else {
                                panic!("uncancelled result must complete: {outcome:?}");
                            };
                            assert_eq!(completed, 1);
                            if mode == 0 {
                                assert_eq!(done.rows.len(), 4);
                            } else {
                                assert!(done.rows.is_empty());
                                assert_eq!(sink.batches.iter().sum::<usize>(), 4);
                            }
                        }
                        if mode == 0 {
                            assert!(sink.batches.is_empty());
                        }
                        // The result was already complete on the server. Drain
                        // the local obligation without fabricating a remote cancel.
                        assert!(transport.cancels_after_local.borrow().is_empty());
                        assert!(transport.orphan_cancels.borrow().is_empty());
                        assert!(transport.dropped_cancels.borrow().is_empty());
                    });
                }
            }
        }
    }

    #[test]
    fn happy_path_reports_polls_and_partitions_without_any_cancel() {
        asupersync::test_utils::run_test(|| async {
            let transport =
                FakeTransport::new(Scripted::Ok(StatusClass::Running, RESP_202.to_vec()));
            transport
                .polls
                .borrow_mut()
                .push(Scripted::Ok(StatusClass::Running, RESP_202.to_vec()));
            transport.polls.borrow_mut().push(Scripted::Ok(
                StatusClass::Completed,
                response_for_handle(RESP_200_MULTI, &fixture_handle()),
            ));
            let multi: serde_json::Value =
                serde_json::from_slice(RESP_200_MULTI).unwrap_or_default();
            let partitions = multi["resultSetMetaData"]["partitionInfo"]
                .as_array()
                .cloned()
                .unwrap_or_default();
            let partition_count = partitions.len();
            // Each fetched partition must carry exactly the rowCount the metadata
            // promised; the machine refuses mismatches (integrity check). Bodies
            // use the live `{"data":[...]}` object form, not the bare array.
            for (index, info) in partitions.iter().enumerate().skip(1) {
                let rows = info["rowCount"].as_u64().unwrap_or(0);
                let body = format!(
                    r#"{{"data":[{}]}}"#,
                    (0..rows)
                        .map(|_| r#"["18263","ENTITY"]"#)
                        .collect::<Vec<_>>()
                        .join(",")
                );
                transport.script_partition(
                    u32::try_from(index).unwrap_or(u32::MAX),
                    Scripted::Ok(StatusClass::Completed, body.into_bytes()),
                );
            }
            let cx = Cx::for_testing();
            let (outcome, stats) = run_statement_with_stats(
                &cx,
                &transport,
                fake_auth(),
                SubmitStatementRequest::new("select 1"),
                SubmitQueryParams::default(),
                fast_poll_plan(5),
            )
            .await;
            assert!(matches!(outcome, SnowflakeOutcome::Ok(_)), "{outcome:?}");
            assert_eq!(stats.polls, 2);
            assert_eq!(stats.partitions_fetched as usize, partition_count - 1);
            assert!(transport.orphan_cancels.borrow().is_empty());
            assert!(transport.cancels_after_local.borrow().is_empty());
        });
    }

    #[test]
    fn response_class_maps_each_transport_status() {
        assert_eq!(
            response_class(StatusClass::Completed),
            ResponseClass::Completed
        );
        assert_eq!(response_class(StatusClass::Running), ResponseClass::Running);
        assert_eq!(
            response_class(StatusClass::StatementTimeout),
            ResponseClass::StatementTimeout
        );
        // 422 query failure maps to the machine's StatementFailed, never conflated
        // with a 408 timeout.
        assert_eq!(
            response_class(StatusClass::QueryFailure),
            ResponseClass::StatementFailed
        );
        assert_eq!(
            response_class(StatusClass::RateLimited),
            ResponseClass::RateLimited
        );
    }

    #[test]
    fn submit_route_requires_request_id_and_retry_for_resubmit() {
        let plain = SubmitQueryParams::default();
        assert!(matches!(submit_route(&plain), TransportRoute::Submit));

        let resubmit = SubmitQueryParams {
            request_id: Some("req-1".to_owned()),
            retry: true,
            ..SubmitQueryParams::default()
        };
        assert!(submit_route(&resubmit).has_retry_contract());

        // retry=true without a requestId cannot use the idempotent contract.
        let no_id = SubmitQueryParams {
            retry: true,
            ..SubmitQueryParams::default()
        };
        assert!(!submit_route(&no_id).has_retry_contract());
    }

    #[test]
    fn submit_route_golden_preserves_async_and_nullable_query_params() {
        let params = SubmitQueryParams {
            request_id: Some("req-async-nullable".to_owned()),
            retry: true,
            asynchronous: true,
            nullable: Some(false),
        };
        let expected_pairs = params.to_query_pairs();

        let route = submit_route(&params);
        assert!(matches!(
            &route,
            TransportRoute::SubmitWithQuery { query } if query == &expected_pairs
        ));
        assert!(route.has_retry_contract());
        assert_eq!(
            route.path_and_query(),
            "/api/v2/statements?requestId=req-async-nullable&retry=true&async=true&nullable=false"
        );
    }

    #[test]
    fn wait_poll_interval_preserves_deadline_attribution() {
        asupersync::test_utils::run_test(|| async {
            let cx = Cx::for_testing_with_budget(Budget::new().with_deadline(Time::from_millis(1)));

            let reason = wait_poll_interval(&cx, Duration::from_millis(10))
                .await
                .expect_err("deadline should expire during poll wait");

            assert_eq!(reason.kind, CancelKind::Deadline);
        });
    }

    #[test]
    fn terminal_statement_failures_keep_precise_error_projection() {
        let timeout = QueryFailureStatus {
            code: "000630".to_owned(),
            sql_state: Some("57014".to_owned()),
            message: "Statement reached its statement timeout and was canceled.".to_owned(),
            statement_handle: Some(StatementHandle::new("timeout-handle")),
        };
        let timeout_error =
            terminal_failure_error(SnowflakeErrorCode::StatementTimeout, timeout, None);
        let timeout_outcome: StatementOutcome = SnowflakeOutcome::err(timeout_error.clone());
        assert_eq!(timeout_error.code, SnowflakeErrorCode::StatementTimeout);
        assert_eq!(timeout_outcome.outcome_kind(), OutcomeKind::Timeout);

        let failure = QueryFailureStatus {
            code: "001003".to_owned(),
            sql_state: Some("42000".to_owned()),
            message: "SQL compilation error.".to_owned(),
            statement_handle: Some(StatementHandle::new("failed-handle")),
        };
        let failure_error =
            terminal_failure_error(SnowflakeErrorCode::StatementFailed, failure, None);
        let failure_outcome: StatementOutcome = SnowflakeOutcome::err(failure_error.clone());
        assert_eq!(failure_error.code, SnowflakeErrorCode::StatementFailed);
        assert_eq!(failure_outcome.outcome_kind(), OutcomeKind::Error);
    }

    #[test]
    fn terminal_statement_failures_redact_secret_shaped_upstream_messages() {
        let raw_token = "sfpat_driverFailureEcho001";
        let failure = QueryFailureStatus {
            code: "001003".to_owned(),
            sql_state: Some("42000".to_owned()),
            message: format!("SQL compilation error near literal '{raw_token}'"),
            statement_handle: Some(StatementHandle::new("failed-handle")),
        };

        let error = terminal_failure_error(SnowflakeErrorCode::StatementFailed, failure, None);

        assert_eq!(error.code, SnowflakeErrorCode::StatementFailed);
        let details = error.provider_failure.as_ref().unwrap();
        assert_eq!(details.status.as_str(), "failed");
        assert_eq!(details.provider_code.as_deref(), Some("001003"));
        assert_eq!(details.sql_state.as_deref(), Some("42000"));
        assert_eq!(details.status_for_handle("failed-handle"), Some("failed"));
        assert_eq!(details.status_for_handle("other-handle"), None);
        assert!(error.message.contains("[REDACTED]"));
        assert!(!error.message.contains(raw_token));
    }

    #[test]
    fn provider_failure_uses_checked_route_and_discards_invalid_identifiers() {
        let handle = StatementHandle::new("observed-query");
        let failure = QueryFailureStatus {
            code: "sfpat_private_wrong_field".to_owned(),
            sql_state: Some("unexpected details".to_owned()),
            message: "Timed out".to_owned(),
            statement_handle: None,
        };
        let error =
            terminal_failure_error(SnowflakeErrorCode::StatementTimeout, failure, Some(&handle));
        let details = error.provider_failure.unwrap();
        assert_eq!(
            details.status_for_handle("observed-query"),
            Some("timed_out")
        );
        assert!(details.provider_code.is_none());
        assert!(details.sql_state.is_none());
    }

    #[test]
    fn mismatched_terminal_failure_never_claims_either_handle() {
        let failure = QueryFailureStatus {
            code: "001003".to_owned(),
            sql_state: Some("42000".to_owned()),
            message: "other statement".to_owned(),
            statement_handle: Some(StatementHandle::new("other")),
        };
        let error = terminal_failure_error(
            SnowflakeErrorCode::StatementFailed,
            failure,
            Some(&StatementHandle::new("requested")),
        );
        assert_eq!(error.code, SnowflakeErrorCode::UpstreamError);
        assert!(error.provider_failure.is_none());
    }

    #[test]
    fn read_statement_with_transport_cx_executes_select_and_refuses_mutation() {
        asupersync::test_utils::run_test(|| async {
            let cx = Cx::for_testing();
            let transport_cx = franken_snowflake_core::capabilities::narrow_to_transport(&cx);
            let client = FakeTransport::new(Scripted::Ok(
                StatusClass::Completed,
                RESP_200_SINGLE.to_vec(),
            ));
            let mut auth = fake_auth();

            let (read_outcome, _) = run_read_statement_with_transport_cx(
                &transport_cx,
                &client,
                &mut auth,
                SubmitStatementRequest::new("SELECT 1"),
                SubmitQueryParams::default(),
                PollPlan::default(),
                StatementHooks::default(),
            )
            .await;
            assert!(matches!(read_outcome, SnowflakeOutcome::Ok(_)));

            let (mutating_outcome, _) = run_read_statement_with_transport_cx(
                &transport_cx,
                &client,
                &mut auth,
                SubmitStatementRequest::new("DELETE FROM analytics.public.orders"),
                SubmitQueryParams::default(),
                PollPlan::default(),
                StatementHooks::default(),
            )
            .await;
            match mutating_outcome {
                SnowflakeOutcome::Err(err) => {
                    assert_eq!(err.code, SnowflakeErrorCode::MutationRefused);
                }
                other => panic!("expected MutationRefused, got {other:?}"),
            }
        });
    }

    #[test]
    fn write_statement_with_write_cx_enforces_grant_coverage() {
        use franken_snowflake_core::ids::RequestId;
        use franken_snowflake_core::write_intent::{
            AppendOnlyAuditIntent, ConfirmationToken, StatementAllowlistEntry, WriteIntentDecision,
            WriteIntentMode, WriteIntentPolicy, WriteIntentRequest, WriteStatementKind,
            evaluate_write_intent,
        };

        asupersync::test_utils::run_test(|| async {
            let cx = Cx::for_testing();
            let request_id = RequestId::new("01960f9c-7f7c-7d22-8f62-75d6d6e61001");
            let sql = "INSERT INTO analytics.public.events VALUES ('ghp_original000000000000000000000000000000')";
            let changed = "INSERT INTO analytics.public.events VALUES ('ghp_modified000000000000000000000000000000')";
            assert_eq!(
                redact(sql),
                redact(changed),
                "the previews deliberately collide"
            );
            let token = ConfirmationToken::for_request(&request_id, WriteStatementKind::Insert);
            let mut intent = WriteIntentRequest::new(WriteIntentMode::PrepareExecution, sql);
            intent.dry_run = true;
            intent.allowlist_id = Some("events_insert".to_owned());
            intent.request_id = Some(request_id);
            intent.confirmation_token = Some(token);
            intent.audit_intent = Some(AppendOnlyAuditIntent::append_only("local.write_audit"));
            let decision = evaluate_write_intent(
                &intent,
                &WriteIntentPolicy {
                    enabled: true,
                    allow_ddl: false,
                    require_dry_run: true,
                    require_exact_confirmation: true,
                    require_idempotency_request_id: true,
                    require_append_only_audit: true,
                    statement_allowlist: vec![StatementAllowlistEntry::new(
                        "events_insert",
                        WriteStatementKind::Insert,
                    )],
                    allow_procedures: false,
                    allow_external_unload: false,
                    allowed_kinds: None,
                },
            );
            let WriteIntentDecision::ExecutionAuthorized { grant } = decision else {
                panic!("expected ExecutionAuthorized, got {decision:?}");
            };

            let write_cx = grant.enter_write_cx(&cx);
            let client = FakeTransport::new(Scripted::Ok(
                StatusClass::Completed,
                RESP_200_SINGLE.to_vec(),
            ));
            let mut auth = fake_auth();

            let (covered, _) = run_write_statement_with_write_cx(
                &write_cx,
                &grant,
                &client,
                &mut auth,
                SubmitStatementRequest::new(sql),
                SubmitQueryParams {
                    request_id: Some(grant.plan().receipt.request_id.as_str().to_owned()),
                    ..SubmitQueryParams::default()
                },
                PollPlan::default(),
                StatementHooks::default(),
            )
            .await;
            assert!(matches!(covered, SnowflakeOutcome::Ok(_)));

            for uncovered_sql in ["DELETE FROM analytics.public.events", changed] {
                let (uncovered, _) = run_write_statement_with_write_cx(
                    &write_cx,
                    &grant,
                    &client,
                    &mut auth,
                    SubmitStatementRequest::new(uncovered_sql),
                    SubmitQueryParams::default(),
                    PollPlan::default(),
                    StatementHooks::default(),
                )
                .await;
                match uncovered {
                    SnowflakeOutcome::Err(err) => {
                        assert_eq!(err.code, SnowflakeErrorCode::MutationRefused);
                    }
                    other => panic!("expected MutationRefused, got {other:?}"),
                }
            }
            let mut added_bindings = SubmitStatementRequest::new(sql);
            added_bindings.bindings = Some(BTreeMap::from([(
                "1".to_owned(),
                crate::request::Binding::new("TEXT", "unapproved value"),
            )]));
            let (uncovered, _) = run_write_statement_with_write_cx(
                &write_cx,
                &grant,
                &client,
                &mut auth,
                added_bindings,
                SubmitQueryParams::default(),
                PollPlan::default(),
                StatementHooks::default(),
            )
            .await;
            assert!(matches!(
                uncovered,
                SnowflakeOutcome::Err(SnowflakeError {
                    code: SnowflakeErrorCode::MutationRefused,
                    ..
                })
            ));
            // Only the exact statement authorized above reached the transport;
            // changing a secret literal or adding bindings cannot reuse it.
            assert_eq!(client.submit_queries.borrow().len(), 1);
            assert_eq!(client.auth_seen.borrow().len(), 1);
        });
    }

    #[test]
    fn write_statement_with_write_cx_enforces_exact_typed_bindings_before_io() {
        use crate::request::Binding;
        use franken_snowflake_core::ids::RequestId;
        use franken_snowflake_core::write_intent::{
            StatementAllowlistEntry, WriteIntentDecision, WriteIntentMode, WriteIntentPolicy,
            WriteIntentRequest, WriteStatementKind, evaluate_write_intent,
        };

        asupersync::test_utils::run_test(|| async {
            let sql = "INSERT INTO analytics.public.events VALUES (?, ?)";
            let original = BTreeMap::from([
                (
                    "1".to_owned(),
                    Binding::new("TEXT", "private customer value"),
                ),
                ("2".to_owned(), Binding::new("FIXED", "42")),
            ]);
            let mut intent = WriteIntentRequest::new(WriteIntentMode::PrepareExecution, sql)
                .with_bindings(original.iter().rev().map(|(position, binding)| {
                    (
                        position.as_str(),
                        binding.value_type.as_str(),
                        binding.value.as_str(),
                    )
                }));
            intent.allowlist_id = Some("events_insert".to_owned());
            intent.request_id = Some(RequestId::new("01960f9c-7f7c-7d22-8f62-75d6d6e61002"));
            let decision = evaluate_write_intent(
                &intent,
                &WriteIntentPolicy {
                    enabled: true,
                    require_dry_run: false,
                    require_exact_confirmation: false,
                    require_append_only_audit: false,
                    statement_allowlist: vec![StatementAllowlistEntry::new(
                        "events_insert",
                        WriteStatementKind::Insert,
                    )],
                    ..WriteIntentPolicy::default()
                },
            );
            let WriteIntentDecision::ExecutionAuthorized { grant } = decision else {
                panic!("expected ExecutionAuthorized, got {decision:?}");
            };

            let mut changed_value = original.clone();
            changed_value.insert("1".to_owned(), Binding::new("TEXT", "another customer"));
            let mut changed_type = original.clone();
            changed_type.insert("2".to_owned(), Binding::new("TEXT", "42"));
            let mut changed_position = original.clone();
            changed_position.remove("2");
            changed_position.insert("3".to_owned(), Binding::new("FIXED", "42"));
            let mut missing = original.clone();
            missing.remove("2");
            let mut added = original.clone();
            added.insert("3".to_owned(), Binding::new("BOOLEAN", "true"));

            let cx = Cx::for_testing();
            let write_cx = grant.enter_write_cx(&cx);
            let refused_client = FakeTransport::new(Scripted::Panicked(
                "an unapproved binding set reached the transport",
            ));
            let mut auth = RotatingAuth::default();
            for bindings in [
                None,
                Some(BTreeMap::new()),
                Some(changed_value),
                Some(changed_type),
                Some(changed_position),
                Some(missing),
                Some(added),
            ] {
                let mut request = SubmitStatementRequest::new(sql);
                request.bindings = bindings;
                let (outcome, _) = run_write_statement_with_write_cx(
                    &write_cx,
                    &grant,
                    &refused_client,
                    &mut auth,
                    request,
                    SubmitQueryParams::default(),
                    PollPlan::default(),
                    StatementHooks::default(),
                )
                .await;
                assert!(matches!(
                    outcome,
                    SnowflakeOutcome::Err(SnowflakeError {
                        code: SnowflakeErrorCode::MutationRefused,
                        ..
                    })
                ));
            }
            assert_eq!(auth.descriptors, 0);
            assert_eq!(auth.resigns, 0);
            assert_no_statement_mutation(&refused_client);
            assert!(refused_client.auth_seen.borrow().is_empty());

            let accepted_client = FakeTransport::new(Scripted::Ok(
                StatusClass::Completed,
                RESP_200_SINGLE.to_vec(),
            ));
            let mut request = SubmitStatementRequest::new(sql);
            request.bindings = Some(original);
            let (outcome, _) = run_write_statement_with_write_cx(
                &write_cx,
                &grant,
                &accepted_client,
                &mut auth,
                request,
                SubmitQueryParams {
                    request_id: Some(grant.plan().receipt.request_id.as_str().to_owned()),
                    ..SubmitQueryParams::default()
                },
                PollPlan::default(),
                StatementHooks::default(),
            )
            .await;
            assert!(matches!(outcome, SnowflakeOutcome::Ok(_)));
            assert_eq!(accepted_client.submit_queries.borrow().len(), 1);
            assert_eq!(auth.descriptors, 1);
        });
    }

    #[test]
    fn write_statement_with_write_cx_requires_approved_request_id_before_io() {
        use franken_snowflake_core::ids::RequestId;
        use franken_snowflake_core::write_intent::{
            StatementAllowlistEntry, WriteIntentDecision, WriteIntentMode, WriteIntentPolicy,
            WriteIntentRequest, WriteStatementKind, evaluate_write_intent,
        };

        asupersync::test_utils::run_test(|| async {
            const SQL: &str = "INSERT INTO analytics.public.events VALUES (1)";
            const APPROVED: &str = "01960f9c-7f7c-7d22-8f62-75d6d6e61003";
            for approved in [APPROVED, "", " \t"] {
                let mut intent = WriteIntentRequest::new(WriteIntentMode::PrepareExecution, SQL);
                intent.allowlist_id = Some("events_insert".to_owned());
                intent.request_id = Some(RequestId::new(approved));
                let decision = evaluate_write_intent(
                    &intent,
                    &WriteIntentPolicy {
                        enabled: true,
                        require_dry_run: false,
                        require_exact_confirmation: false,
                        require_append_only_audit: false,
                        statement_allowlist: vec![StatementAllowlistEntry::new(
                            "events_insert",
                            WriteStatementKind::Insert,
                        )],
                        ..WriteIntentPolicy::default()
                    },
                );
                let WriteIntentDecision::ExecutionAuthorized { grant } = decision else {
                    panic!("expected ExecutionAuthorized, got {decision:?}");
                };
                let cx = Cx::for_testing();
                let write_cx = grant.enter_write_cx(&cx);
                let refused = FakeTransport::new(Scripted::Panicked(
                    "an unapproved write request ID reached the transport",
                ));
                let mut auth = RotatingAuth::default();
                for supplied in [
                    None,
                    Some(""),
                    Some(" \t"),
                    Some("01960f9c-7f7c-7d22-8f62-75d6d6e61004"),
                    Some(" 01960f9c-7f7c-7d22-8f62-75d6d6e61003"),
                ] {
                    for retry in [false, true] {
                        let (outcome, stats) = run_write_statement_with_write_cx(
                            &write_cx,
                            &grant,
                            &refused,
                            &mut auth,
                            SubmitStatementRequest::new(SQL),
                            SubmitQueryParams {
                                request_id: supplied.map(str::to_owned),
                                retry,
                                ..SubmitQueryParams::default()
                            },
                            PollPlan::default(),
                            StatementHooks::default(),
                        )
                        .await;
                        let SnowflakeOutcome::Err(error) = outcome else {
                            panic!("unapproved request ID was accepted: {outcome:?}");
                        };
                        assert_eq!(error.code, SnowflakeErrorCode::MutationRefused);
                        assert!(error.message.contains("requestId"));
                        assert!(!error.message.contains(APPROVED));
                        assert_eq!(stats, DriverStats::default());
                    }
                }
                assert_eq!(auth.descriptors, 0);
                assert_eq!(auth.resigns, 0);
                assert!(refused.submit_queries.borrow().is_empty());
                assert!(refused.polled.borrow().is_empty());
                assert!(refused.partition_events.borrow().is_empty());
                assert!(refused.auth_seen.borrow().is_empty());
                assert_no_statement_mutation(&refused);

                if approved != APPROVED {
                    continue;
                }
                // A first submission may omit retry=true. A resubmission and
                // a 401 refresh keep the same approved requestId; neither
                // creates a new operation identity behind the receipt.
                for retry in [false, true] {
                    for reauthenticate in [false, true] {
                        let client = FakeTransport::new(Scripted::Ok(
                            StatusClass::Completed,
                            RESP_200_SINGLE.to_vec(),
                        ));
                        if reauthenticate {
                            *client.submit_first.borrow_mut() = Some(unauthorized());
                        }
                        let mut auth = RotatingAuth::default();
                        let params = SubmitQueryParams {
                            request_id: Some(APPROVED.to_owned()),
                            retry,
                            ..SubmitQueryParams::default()
                        };
                        let expected_query = params.to_query_pairs();
                        let (outcome, _) = run_write_statement_with_write_cx(
                            &write_cx,
                            &grant,
                            &client,
                            &mut auth,
                            SubmitStatementRequest::new(SQL),
                            params,
                            PollPlan::default(),
                            StatementHooks::default(),
                        )
                        .await;
                        assert!(matches!(outcome, SnowflakeOutcome::Ok(_)), "{outcome:?}");
                        assert_eq!(
                            *client.submit_queries.borrow(),
                            vec![expected_query; 1 + usize::from(reauthenticate)],
                        );
                        assert_eq!(auth.resigns, u32::from(reauthenticate));
                        assert!(client.polled.borrow().is_empty());
                        assert!(client.cancels_after_local.borrow().is_empty());
                        assert!(client.orphan_cancels.borrow().is_empty());
                        assert!(client.dropped_cancels.borrow().is_empty());
                        assert!(client.dropped_submits.borrow().is_empty());
                    }
                }
            }
        });
    }

    #[test]
    fn poll_plan_to_query_budget_wires_cost_quota_into_execution_bounds() {
        let plan = PollPlan::with_max_polls(25).with_cost_quota(Some(CostQuota {
            microcredits_per_hour: 3_600_000,
            max_microcredits: 500,
            resumes_warehouse: false,
        }));
        let budget = plan.to_query_budget(Some(Time::from_secs(30)));
        assert_eq!(budget.poll_quota, 25);
        assert_eq!(budget.cost_quota, Some(500));
        assert_eq!(budget.deadline, Some(Time::from_secs(30)));
    }
}
