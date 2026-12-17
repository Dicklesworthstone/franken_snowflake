//! `franken-snowflake-http` -- Asupersync-native HTTPS transport API draft.
//!
//! This crate owns the transport boundary for Snowflake SQL API calls:
//! endpoint validation, TLS/root policy configuration, redacted header
//! construction, request/response body limits, deterministic retry planning,
//! attempt-log vocabulary, partition streaming plans, and the live Asupersync
//! HTTP client seam. It deliberately does not own SQL API schemas, credential
//! lookup/signing, receipts, CLI envelopes, or local cache state.
//!
//! The live transport path is shaped around Asupersync's explicit `&Cx` API and
//! high-level pooled HTTP/1.1 client. The no-account code in this first slice is
//! intentionally useful without live Snowflake credentials.

use std::fmt;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::time::Duration;

use asupersync::http::compress::{
    DecompressionLimit, Decompressor, GzipDecompressor, IdentityDecompressor,
};
use asupersync::http::h1::Http1Client;
use asupersync::http::{
    Client as AsupersyncHttpClient, ClientError as AsupersyncClientError, Method, ParsedUrl,
    Request, Response, Scheme, StatusCode,
};
use asupersync::net::TcpStream;
use asupersync::tls::{Certificate, TlsConnector, TlsConnectorBuilder};
use asupersync::{CancelKind, Cx, Time};
use franken_snowflake_core::budget::Budget;
use franken_snowflake_core::cancel::{CancelPolicy, CancelReason, cancel_policy};
use franken_snowflake_core::ids::{RequestId, StatementHandle};
use franken_snowflake_core::redact::{REDACTION_PLACEHOLDER, redact};
use serde::{Deserialize, Serialize, Serializer, ser::SerializeStruct};

pub mod capture;

/// Crate version string.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

const SQL_API_STATEMENTS_PATH: &str = "/api/v2/statements";
const HEADER_AUTHORIZATION: &str = "Authorization";
const HEADER_TOKEN_TYPE: &str = "X-Snowflake-Authorization-Token-Type";
const HEADER_CONTENT_TYPE: &str = "Content-Type";
const HEADER_ACCEPT: &str = "Accept";
const HEADER_ACCEPT_ENCODING: &str = "Accept-Encoding";
const HEADER_USER_AGENT: &str = "User-Agent";
/// The `User-Agent` every request carries. The SQL API reference lists the
/// header as required ("the name and version of your application", RFC 7231
/// product syntax; "Request headers for all operations", consulted 2026-09-26:
/// <https://docs.snowflake.com/en/developer-guide/sql-api/reference>). Without
/// it, the CA-bundle transport sent none and the pooled client sent its own
/// `asupersync/<version>`.
pub const USER_AGENT: &str = concat!("franken-snowflake/", env!("CARGO_PKG_VERSION"));
const HEADER_CONTENT_ENCODING: &str = "Content-Encoding";
const JSON_MEDIA_TYPE: &str = "application/json";
const PARTITION_ACCEPT_ENCODING: &str = "gzip, identity";
/// Official Snowflake SQL API resubmit contract consulted 2026-06-25.
pub const SNOWFLAKE_SQL_API_RESUBMIT_DOC_URL: &str = "https://docs.snowflake.com/en/developer-guide/sql-api/submitting-requests#resubmitting-a-request-to-execute-sql-statements";
/// Date the Snowflake SQL API resubmit contract above was consulted.
pub const SNOWFLAKE_SQL_API_RESUBMIT_DOC_CONSULTED: &str = "2026-06-25";

/// Transport APIs preserve the connector's in-process outcome carrier.
pub type TransportOutcome<T> = franken_snowflake_core::outcome::SnowflakeOutcome<T>;

/// Asupersync capability marker for this crate's effectful transport boundary.
///
/// Public APIs accept `&Cx` directly for now because the upstream capability
/// aliases are still settling, but this marker documents the intended authority:
/// IO + TIME + SPAWN, never REMOTE.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct TransportCaps;

/// Asupersync-native Snowflake SQL API HTTP client facade.
#[derive(Clone)]
pub struct SnowflakeHttpClient<H = LiveHttp> {
    config: TransportConfig,
    client: H,
}

/// The one network call the transport makes: a single HTTP exchange.
///
/// The Asupersync pooled client is the production implementation. Tests
/// inject a scripted transport so that `execute`'s retry, backoff,
/// idempotent-resubmit, and cancellation paths are provable without a socket
/// or an account.
pub trait RawHttp {
    /// Send one request; `timeout` is the remaining attempt budget when bounded.
    fn send(
        &self,
        cx: &Cx,
        method: Method,
        url: String,
        headers: Vec<(String, String)>,
        body: Vec<u8>,
        timeout: Option<Duration>,
    ) -> impl Future<Output = Result<Response, AsupersyncClientError>>;
}

impl RawHttp for AsupersyncHttpClient {
    async fn send(
        &self,
        cx: &Cx,
        method: Method,
        url: String,
        headers: Vec<(String, String)>,
        body: Vec<u8>,
        timeout: Option<Duration>,
    ) -> Result<Response, AsupersyncClientError> {
        let mut builder = self
            .request_builder(method, url)
            .headers(
                headers
                    .iter()
                    .map(|(name, value)| (name.as_str(), value.as_str())),
            )
            .body(body);
        if let Some(timeout) = timeout {
            builder = builder.timeout(timeout);
        }
        builder.send(cx).await
    }
}

/// A single HTTPS exchange whose server certificate must chain to a
/// caller-provided PEM bundle ([`TlsRootPolicy::ExplicitPemBundle`]): the CA of
/// a TLS-intercepting corporate proxy, or a private test CA. Each request opens
/// a fresh connection (no pool): the SQL API call rate is bounded by polling,
/// so a handshake per call is small next to statement latency.
#[derive(Clone)]
pub struct PemBundleHttp {
    connector: TlsConnector,
    max_body_bytes: usize,
}

impl PemBundleHttp {
    /// Load the roots from `path`. A missing or unreadable file, or one without
    /// a certificate, is refused: the OS trust store is never used as a
    /// fallback, so a typo cannot silently widen trust.
    pub fn from_pem_file(path: &Path, limits: &BodyLimits) -> Result<Self, TransportError> {
        let refused =
            |reason: String| TransportError::new(TransportErrorCode::TlsRootPolicyRefused, reason);
        let roots = Certificate::from_pem_file(path).map_err(|error| {
            refused(format!(
                "cannot read the CA bundle {}: {error}",
                path.display()
            ))
        })?;
        if roots.is_empty() {
            return Err(refused(format!(
                "the CA bundle {} holds no PEM certificate",
                path.display()
            )));
        }
        let connector = TlsConnectorBuilder::new()
            .add_root_certificates(roots)
            .alpn_protocols(vec![b"http/1.1".to_vec()])
            .build()
            .map_err(|error| {
                refused(format!(
                    "the CA bundle {} is unusable: {error}",
                    path.display()
                ))
            })?;
        Ok(Self {
            connector,
            max_body_bytes: max_response_body_bytes(limits),
        })
    }
}

/// The largest response body any route may carry under `limits`. Both live
/// transports read up to this much, so the per-route limits (enforced after
/// the read) are the ones that bind; Asupersync's own default is 16 MiB, below
/// the 64 MiB compressed-partition limit.
fn max_response_body_bytes(limits: &BodyLimits) -> usize {
    [
        limits.max_submit_response_bytes,
        limits.max_poll_response_bytes,
        limits.max_partition_compressed_bytes,
    ]
    .into_iter()
    .max()
    .and_then(|bytes| usize::try_from(bytes).ok())
    .unwrap_or(usize::MAX)
}

impl RawHttp for PemBundleHttp {
    async fn send(
        &self,
        cx: &Cx,
        method: Method,
        url: String,
        headers: Vec<(String, String)>,
        body: Vec<u8>,
        timeout: Option<Duration>,
    ) -> Result<Response, AsupersyncClientError> {
        let parsed = ParsedUrl::parse(&url)?;
        if parsed.scheme != Scheme::Https {
            return Err(AsupersyncClientError::InvalidUrl(format!(
                "{url}: a CA bundle applies to https endpoints only"
            )));
        }
        let exchange = async {
            if cx.checkpoint().is_err() {
                return Err(AsupersyncClientError::Cancelled);
            }
            let tcp = TcpStream::connect(format!("{}:{}", parsed.host, parsed.port))
                .await
                .map_err(AsupersyncClientError::ConnectError)?;
            let domain = parsed.host.trim_start_matches('[').trim_end_matches(']');
            let tls = self
                .connector
                .connect(domain, tcp)
                .await
                .map_err(|error| AsupersyncClientError::TlsError(error.to_string()))?;
            if cx.checkpoint().is_err() {
                return Err(AsupersyncClientError::Cancelled);
            }
            let request = Request::builder(method, parsed.path.clone())
                .header("Host", parsed.authority())
                .headers(
                    headers
                        .into_iter()
                        .filter(|(name, _)| !name.eq_ignore_ascii_case("host")),
                )
                .body(body)
                .build();
            // The third value says whether the body was withheld (the
            // connection must not be reused); each exchange opens its own.
            let (response, _connection, _body_withheld) =
                Http1Client::request_with_io_and_max_body_size(tls, request, self.max_body_bytes)
                    .await?;
            Ok(response)
        };
        let Some(limit) = timeout else {
            return exchange.await;
        };
        match asupersync::time::timeout(
            asupersync::time::wall_now(),
            limit,
            std::pin::pin!(exchange),
        )
        .await
        {
            Ok(result) => result,
            Err(_elapsed) => Err(AsupersyncClientError::DeadlineExceeded),
        }
    }
}

/// The production transport, chosen by [`TransportConfig::tls_roots`].
#[derive(Clone)]
pub enum LiveHttp {
    /// A pooled client over the OS trust store.
    NativeRoots(AsupersyncHttpClient),
    /// Fresh connections verified against a caller-provided PEM bundle.
    PemBundle(PemBundleHttp),
    /// Either of the above, with every exchange written as a redacted
    /// transcript ([`SnowflakeHttpClient::capturing`], bead oj0.21).
    Capturing(Box<LiveHttp>, std::sync::Arc<capture::TranscriptRecorder>),
}

impl RawHttp for LiveHttp {
    async fn send(
        &self,
        cx: &Cx,
        method: Method,
        url: String,
        headers: Vec<(String, String)>,
        body: Vec<u8>,
        timeout: Option<Duration>,
    ) -> Result<Response, AsupersyncClientError> {
        match self {
            Self::NativeRoots(client) => {
                Box::pin(client.send(cx, method, url, headers, body, timeout)).await
            }
            Self::PemBundle(client) => {
                Box::pin(client.send(cx, method, url, headers, body, timeout)).await
            }
            Self::Capturing(inner, recorder) => {
                let request = (
                    method.as_str().to_owned(),
                    url.clone(),
                    headers.clone(),
                    body.clone(),
                );
                let result = Box::pin(inner.send(cx, method, url, headers, body, timeout)).await;
                if let Ok(response) = &result {
                    recorder.record(&request.0, &request.1, &request.2, &request.3, response);
                }
                result
            }
        }
    }
}

impl<H> fmt::Debug for SnowflakeHttpClient<H> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SnowflakeHttpClient")
            .field("config", &self.config)
            .field("client", &"<asupersync-http-client>")
            .finish()
    }
}

impl SnowflakeHttpClient {
    /// The production client for `config`: a pooled Asupersync client over the
    /// OS trust store, or fresh connections verified against the configured PEM
    /// bundle; both read bodies up to the configured limits. The test-only
    /// insecure marker is refused.
    pub fn for_runtime(config: TransportConfig) -> Result<Self, TransportError> {
        let client = match &config.tls_roots {
            TlsRootPolicy::NativeRoots => LiveHttp::NativeRoots(
                AsupersyncHttpClient::builder()
                    // RawHttp::send represents one exchange. Retries (including
                    // stale pooled connections) must pass our quota and backoff
                    // checks; redirects would issue an unaccounted request too.
                    .no_retries()
                    .no_redirects()
                    .max_body_size(max_response_body_bytes(&config.limits))
                    .build(),
            ),
            TlsRootPolicy::ExplicitPemBundle(path) => {
                LiveHttp::PemBundle(PemBundleHttp::from_pem_file(path, &config.limits)?)
            }
            TlsRootPolicy::TestOnlyInsecureDisabledByDefault => {
                return Err(TransportError::new(
                    TransportErrorCode::TlsRootPolicyRefused,
                    "certificate verification cannot be disabled for a live transport",
                ));
            }
        };
        Ok(Self { config, client })
    }

    /// Write every exchange this client makes as a redacted transcript
    /// (see [`capture`]); the requests themselves are unchanged.
    #[must_use]
    pub fn capturing(self, recorder: std::sync::Arc<capture::TranscriptRecorder>) -> Self {
        Self {
            config: self.config,
            client: LiveHttp::Capturing(Box::new(self.client), recorder),
        }
    }
}

impl<H: RawHttp> SnowflakeHttpClient<H> {
    /// Build a client from an explicit configuration and raw HTTP transport
    /// (the Asupersync client in production, a scripted transport in tests).
    #[must_use]
    pub fn new(config: TransportConfig, client: H) -> Self {
        Self { config, client }
    }

    /// Access the immutable transport configuration.
    #[must_use]
    pub const fn config(&self) -> &TransportConfig {
        &self.config
    }

    /// Build a submit request plan without performing network I/O.
    pub fn submit_plan(&self, request: &SubmitHttpRequest) -> Result<WireRequest, TransportError> {
        self.wire_request(
            TransportRouteKind::Submit,
            request.route.clone(),
            request.body.clone(),
            &request.auth,
            request.retry_resubmit,
        )
    }

    /// Build a poll request plan without performing network I/O.
    pub fn poll_plan(&self, request: &PollHttpRequest) -> Result<WireRequest, TransportError> {
        let route = TransportRoute::Poll {
            handle: request.statement_handle.clone(),
        };
        self.wire_request(
            TransportRouteKind::Poll,
            route,
            Vec::new(),
            &request.auth,
            false,
        )
    }

    /// Build a partition request plan without performing network I/O.
    pub fn partition_plan(
        &self,
        request: &PartitionHttpRequest,
    ) -> Result<WireRequest, TransportError> {
        let route = TransportRoute::Partition {
            handle: request.statement_handle.clone(),
            partition: request.partition,
        };
        self.wire_request(
            TransportRouteKind::Partition,
            route,
            Vec::new(),
            &request.auth,
            false,
        )
    }

    /// Build a cancel request plan without performing network I/O.
    pub fn cancel_plan(&self, request: &CancelHttpRequest) -> Result<WireRequest, TransportError> {
        let route = TransportRoute::Cancel {
            handle: request.statement_handle.clone(),
        };
        self.wire_request(
            TransportRouteKind::Cancel,
            route,
            Vec::new(),
            &request.auth,
            false,
        )
    }

    /// Submit a SQL API statement over the live Asupersync HTTPS transport.
    pub async fn submit_statement(
        &self,
        cx: &Cx,
        request: SubmitHttpRequest,
    ) -> TransportOutcome<SubmitHttpResponse> {
        self.execute(cx, request, TransportRouteKind::Submit, None)
            .await
    }

    /// Recover the handle of an interrupted read using its original request ID
    /// and body with `retry=true&async=true`. This is cleanup of a potentially
    /// accepted submission, so an exhausted query budget must not block it.
    /// The separate reserve is bounded and preserves the caller's capabilities
    /// and explicit cleanup limits. It never authorizes a mutating statement.
    pub async fn recover_read_submission(
        &self,
        cx: &Cx,
        request: SubmitHttpRequest,
    ) -> TransportOutcome<SubmitHttpResponse> {
        if let Err(error) = self
            .config
            .limits
            .enforce(TransportRouteKind::Submit, request.body.len())
        {
            return TransportOutcome::err(error.into_snowflake_error());
        }
        if !is_read_recovery_request(&request) {
            return TransportOutcome::err(
                TransportError::new(
                    TransportErrorCode::NonIdempotentSubmitRetryRefused,
                    "submission cleanup requires side-effect-free read SQL and an unambiguous requestId, retry=true, and async=true",
                )
                .into_snowflake_error(),
            );
        }
        let limit = self
            .config
            .attempt_timeout_for(TransportRouteKind::Submit)
            .unwrap_or(DEFAULT_SUBMIT_RECOVERY_TIMEOUT)
            .min(DEFAULT_SUBMIT_RECOVERY_TIMEOUT);
        self.execute_with_cleanup_budget(cx, request, TransportRouteKind::Submit, limit)
            .await
    }

    /// Poll a submitted statement handle.
    pub async fn poll_statement(
        &self,
        cx: &Cx,
        request: PollHttpRequest,
    ) -> TransportOutcome<PollHttpResponse> {
        self.execute(cx, request, TransportRouteKind::Poll, None)
            .await
    }

    /// Poll under a shared statement request ceiling, charging each send,
    /// including retries of a transient HTTP status or network failure.
    pub async fn poll_statement_with_quota(
        &self,
        cx: &Cx,
        request: PollHttpRequest,
        quota: PollRequestQuota<'_>,
    ) -> TransportOutcome<PollHttpResponse> {
        self.execute(cx, request, TransportRouteKind::Poll, Some(quota))
            .await
    }

    /// Fetch and decode a result partition.
    pub async fn fetch_partition(
        &self,
        cx: &Cx,
        request: PartitionHttpRequest,
    ) -> TransportOutcome<PartitionBody> {
        self.execute(cx, request, TransportRouteKind::Partition, None)
            .await
    }

    /// Cancel a statement handle.
    pub async fn cancel_statement(
        &self,
        cx: &Cx,
        request: CancelHttpRequest,
    ) -> TransportOutcome<CancelHttpResponse> {
        self.execute(cx, request, TransportRouteKind::Cancel, None)
            .await
    }

    /// Send a remote cancel during a bounded cleanup phase after local
    /// cancellation. Cleanup uses a separate reserve on the active runtime:
    /// the query's exhausted deadline or quota must not suppress its cancel.
    ///
    /// Every policy except quiet drain attempts the remote cancel
    /// (`docs/transport_design.md`): a deadline/poll-quota/cost-budget
    /// cancellation used to skip it, which orphaned the statement server-side
    /// until `STATEMENT_TIMEOUT` even though the local caller had given up.
    pub async fn cancel_after_local_cancel(
        &self,
        cx: &Cx,
        auth: AuthorizationDescriptor,
        statement_handle: StatementHandle,
        reason: CancelReason,
    ) -> TransportOutcome<CancelHttpResponse> {
        let policy = cancel_policy(reason.kind);
        if !franken_snowflake_core::cancel::attempts_remote_cancel(policy) {
            return TransportOutcome::cancelled(reason);
        }
        debug_assert!(matches!(
            policy,
            CancelPolicy::RemoteCancelAndReceipt
                | CancelPolicy::BoundedDrain
                | CancelPolicy::RetryOrDegrade
        ));
        self.cancel_with_cleanup_budget(
            cx,
            CancelHttpRequest {
                auth,
                statement_handle,
                reason_kind: reason.kind,
            },
        )
        .await
    }

    /// Best-effort remote cancel of a statement the driver is abandoning because
    /// of a local error (transport failure, undecodable response) after the
    /// handle was issued. Uses the same bounded cleanup reserve as local
    /// cancellation, even when the query's budget is already exhausted.
    pub async fn cancel_orphaned_statement(
        &self,
        cx: &Cx,
        auth: AuthorizationDescriptor,
        statement_handle: StatementHandle,
    ) -> TransportOutcome<CancelHttpResponse> {
        self.cancel_with_cleanup_budget(
            cx,
            CancelHttpRequest {
                auth,
                statement_handle,
                reason_kind: CancelKind::FailFast,
            },
        )
        .await
    }

    /// One bound covers the entire cleanup, including every retry and backoff.
    /// A disabled or long exchange timeout cannot make cleanup unbounded.
    async fn cancel_with_cleanup_budget(
        &self,
        cx: &Cx,
        request: CancelHttpRequest,
    ) -> TransportOutcome<CancelHttpResponse> {
        let limit = self
            .config
            .attempt_timeout_for(TransportRouteKind::Cancel)
            .unwrap_or(DEFAULT_CANCEL_ATTEMPT_TIMEOUT)
            .min(DEFAULT_CANCEL_ATTEMPT_TIMEOUT);
        self.execute_with_cleanup_budget(cx, request, TransportRouteKind::Cancel, limit)
            .await
    }

    /// Only cancellation and validated read-handle recovery may use a fresh
    /// cleanup reserve. Normal submission/polling stays on the query budget.
    async fn execute_with_cleanup_budget<R, T>(
        &self,
        cx: &Cx,
        request: R,
        route_kind: TransportRouteKind,
        limit: Duration,
    ) -> TransportOutcome<T>
    where
        R: Into<PlannedTransportRequest>,
        T: FromResponseBody,
    {
        let (cleanup_cx, cleanup_budget) = match bounded_cleanup_context(cx, limit) {
            Ok(context) => context,
            Err(error) => return TransportOutcome::err(error.into_snowflake_error()),
        };
        let now = cleanup_cx.now_for_observability();
        let limit = budget_timeout_at(cleanup_budget, now)
            .unwrap_or(limit)
            .min(limit);
        let mut planned = request.into();
        planned.budget = cleanup_budget;
        let exchange = std::pin::pin!(self.execute(&cleanup_cx, planned, route_kind, None));
        let mut bounded = std::pin::pin!(asupersync::time::timeout(now, limit, exchange));
        let result = std::future::poll_fn(|task| {
            // Install the narrowed context only for this poll. Keeping the
            // thread-local guard across await would leak authority to other work
            // and make this future !Send.
            let _ambient = cleanup_cx.clone().set_current_restricted();
            cleanup_cx.masked(|| bounded.as_mut().poll(task))
        })
        .await;
        match result {
            Ok(outcome) => outcome,
            Err(_elapsed) => TransportOutcome::cancelled(CancelReason::deadline()),
        }
    }

    /// Fetch completed partitions in order and stream them into the caller's
    /// sink. Non-200 responses are typed failures, never partition data. A
    /// cancellation at any await boundary honors the request's cleanup policy
    /// before preserving the original cancellation reason. The child deadline
    /// covers the entire stream, including inline seeds and sink delivery;
    /// cleanup retains its independent bounded reserve.
    pub async fn stream_partitions<S>(
        &self,
        cx: &Cx,
        request: PartitionStreamRequest,
        sink: &mut S,
    ) -> TransportOutcome<PartitionStreamSummary>
    where
        S: PartitionSink,
    {
        let summary = match request.plan() {
            Ok(summary) => summary,
            Err(error) => return TransportOutcome::err(error.into_snowflake_error()),
        };
        if let Some(reason) = partition_stream_interruption(cx, request.child_budget) {
            return self
                .cancel_stream_after_local_cancel(cx, &request, reason)
                .await;
        }

        // An exchange or sink may remain pending without observing the child
        // budget. Bound the whole operation, then release its future before
        // starting cleanup. Unlike a submit, this GET-only operation cannot
        // lose an as-yet-unknown statement handle when it is interrupted.
        let streaming = self.stream_partitions_with_budget(cx, &request, sink);
        let outcome = match cx.budget().meet(request.child_budget).deadline {
            Some(deadline) => match asupersync::time::timeout_at(deadline, streaming).await {
                Ok(outcome) => outcome,
                Err(_elapsed) => {
                    TransportOutcome::cancelled(cancel_reason_or(cx, CancelReason::deadline))
                }
            },
            None => streaming.await,
        };
        match outcome {
            TransportOutcome::Ok(()) => TransportOutcome::ok(summary),
            TransportOutcome::Err(error) => TransportOutcome::err(error),
            TransportOutcome::Cancelled(reason) => {
                self.cancel_stream_after_local_cancel(cx, &request, reason)
                    .await
            }
            TransportOutcome::Panicked(payload) => TransportOutcome::panicked(payload),
        }
    }

    async fn stream_partitions_with_budget<S>(
        &self,
        cx: &Cx,
        request: &PartitionStreamRequest,
        sink: &mut S,
    ) -> TransportOutcome<()>
    where
        S: PartitionSink,
    {
        for partition in request.seed_partitions.iter().cloned() {
            if let Some(reason) = partition_stream_interruption(cx, request.child_budget) {
                return TransportOutcome::cancelled(reason);
            }
            let accepted = sink.accept(cx, partition).await;
            if let Some(reason) = partition_stream_interruption(cx, request.child_budget) {
                return TransportOutcome::cancelled(reason);
            }
            if let Err(error) = accepted {
                return TransportOutcome::err(error.into_snowflake_error());
            }
        }

        for partition in request.first_partition..request.end_partition_exclusive {
            if let Some(reason) = partition_stream_interruption(cx, request.child_budget) {
                return TransportOutcome::cancelled(reason);
            }
            let fetched: TransportOutcome<PartitionBody> = self
                .execute(
                    cx,
                    PlannedTransportRequest::partition(
                        request.auth.clone(),
                        request.statement_handle.clone(),
                        partition,
                        request.child_budget,
                    ),
                    TransportRouteKind::Partition,
                    None,
                )
                .await;
            // A successful exchange can become ready on the same wake as a
            // local cancel or the child deadline. Check before handing its
            // bytes to a side-effecting sink, and do not let a transport error
            // hide that cancellation. timeout_at prefers ready work, so this
            // check is also necessary at the exact deadline.
            let reason = match &fetched {
                TransportOutcome::Cancelled(reason) => Some(reason.clone()),
                TransportOutcome::Ok(_) | TransportOutcome::Err(_) => {
                    partition_stream_interruption(cx, request.child_budget)
                }
                _ => None,
            };
            if let Some(reason) = reason {
                return TransportOutcome::cancelled(reason);
            }
            let body = match fetched {
                TransportOutcome::Ok(body) => body,
                TransportOutcome::Err(error) => return TransportOutcome::err(error),
                TransportOutcome::Cancelled(reason) => return TransportOutcome::cancelled(reason),
                TransportOutcome::Panicked(payload) => return TransportOutcome::panicked(payload),
            };
            if let Some(error) = partition_stream_status_error(body.status, partition) {
                return TransportOutcome::err(error);
            }
            let decoded = DecodedPartition {
                partition,
                body: body.body,
                compression: body.compression,
            };
            let accepted = sink.accept(cx, decoded).await;
            if let Some(reason) = partition_stream_interruption(cx, request.child_budget) {
                return TransportOutcome::cancelled(reason);
            }
            if let Err(error) = accepted {
                return TransportOutcome::err(error.into_snowflake_error());
            }
        }

        match partition_stream_interruption(cx, request.child_budget) {
            Some(reason) => TransportOutcome::cancelled(reason),
            None => TransportOutcome::ok(()),
        }
    }

    async fn cancel_stream_after_local_cancel(
        &self,
        cx: &Cx,
        request: &PartitionStreamRequest,
        reason: CancelReason,
    ) -> TransportOutcome<PartitionStreamSummary> {
        if request.remote_cancel_on_local_cancel {
            let cleanup = self
                .cancel_after_local_cancel(
                    cx,
                    request.auth.clone(),
                    request.statement_handle.clone(),
                    reason.clone(),
                )
                .await;
            stream_cancel_cleanup_outcome(cleanup, reason)
        } else {
            TransportOutcome::cancelled(reason)
        }
    }
}

/// The low-level fetch API retains status and body so the SQL API driver can
/// refresh credentials or parse failure details. A streaming sink has no such
/// status channel: only completed partition bytes may cross that boundary.
fn partition_stream_status_error(
    status: StatusClass,
    partition: u32,
) -> Option<franken_snowflake_core::error::SnowflakeError> {
    use franken_snowflake_core::error::{SnowflakeError, SnowflakeErrorCode};

    let (code, detail) = match status {
        StatusClass::Completed => return None,
        StatusClass::Unauthorized => (
            SnowflakeErrorCode::CredentialExpired,
            "the bearer credential was rejected (HTTP 401)",
        ),
        StatusClass::StatementTimeout => (
            SnowflakeErrorCode::StatementTimeout,
            "the statement timed out (HTTP 408)",
        ),
        StatusClass::QueryFailure => (
            SnowflakeErrorCode::StatementFailed,
            "the statement failed (HTTP 422)",
        ),
        StatusClass::RateLimited => (
            SnowflakeErrorCode::RateLimited,
            "the server rate-limited the request (HTTP 429)",
        ),
        StatusClass::Running => (
            SnowflakeErrorCode::UpstreamError,
            "the statement is still running (HTTP 202)",
        ),
        StatusClass::ServerErrorRetryable | StatusClass::Unexpected => (
            SnowflakeErrorCode::UpstreamError,
            "the server returned an unexpected HTTP status",
        ),
    };
    // Upstream response bodies can contain SQL, values, and credentials. This
    // transport layer deliberately reports only the partition and status class.
    Some(SnowflakeError::new(
        code,
        format!("partition {partition} was not completed: {detail}"),
    ))
}

fn stream_cancel_cleanup_outcome<T>(
    cleanup: TransportOutcome<T>,
    reason: CancelReason,
) -> TransportOutcome<PartitionStreamSummary> {
    match cleanup {
        TransportOutcome::Panicked(payload) => TransportOutcome::panicked(payload),
        TransportOutcome::Ok(_) | TransportOutcome::Err(_) | TransportOutcome::Cancelled(_) => {
            TransportOutcome::cancelled(reason)
        }
    }
}

impl<H: RawHttp> SnowflakeHttpClient<H> {
    async fn execute<R, T>(
        &self,
        cx: &Cx,
        request: R,
        route_kind: TransportRouteKind,
        poll_quota: Option<PollRequestQuota<'_>>,
    ) -> TransportOutcome<T>
    where
        R: Into<PlannedTransportRequest>,
        T: FromResponseBody,
    {
        Box::pin(self.execute_inner(cx, request, route_kind, poll_quota)).await
    }

    async fn execute_inner<R, T>(
        &self,
        cx: &Cx,
        request: R,
        route_kind: TransportRouteKind,
        mut poll_quota: Option<PollRequestQuota<'_>>,
    ) -> TransportOutcome<T>
    where
        R: Into<PlannedTransportRequest>,
        T: FromResponseBody,
    {
        let mut retry_spent_ms = 0_u64;
        let planned = request.into();
        let wire = match self.wire_request(
            route_kind,
            planned.route.clone(),
            planned.body.clone(),
            &planned.auth,
            planned.retry_resubmit,
        ) {
            Ok(wire) => wire,
            Err(error) => return TransportOutcome::err(error.into_snowflake_error()),
        };

        let mut attempt = 1_u32;
        loop {
            if cx.checkpoint().is_err() {
                return TransportOutcome::cancelled(cancel_reason_or(
                    cx,
                    CancelReason::parent_cancelled,
                ));
            }

            let attempt_budget =
                self.config
                    .retry
                    .attempt_budget(cx.budget(), planned.budget, attempt);
            let budget_now = cx.now_for_observability();
            if let Some(reason) = budget_exhaustion_reason_at(attempt_budget, budget_now) {
                return TransportOutcome::cancelled(reason);
            }
            if let Some(quota) = poll_quota.as_mut()
                && !quota.try_consume()
            {
                return TransportOutcome::cancelled(CancelReason::poll_quota());
            }
            let result = self
                .client
                .send(
                    cx,
                    route_kind.method(),
                    wire.url.clone(),
                    wire.headers
                        .iter()
                        .map(|h| (h.name.clone(), h.value.clone()))
                        .collect(),
                    wire.body.clone(),
                    sooner(
                        budget_timeout_at(attempt_budget, budget_now),
                        self.config.attempt_timeout_for(route_kind),
                    ),
                )
                .await;

            match result {
                Ok(response) => {
                    let retry_after_ms = retry_after_ms(response.headers.as_slice());
                    let retryable = is_retryable_status(response.status);
                    if retryable {
                        if !route_allows_automatic_retry(&wire.route) {
                            return TransportOutcome::err(
                                TransportError::new(
                                    TransportErrorCode::NonIdempotentSubmitRetryRefused,
                                    format!(
                                        "{} returned retryable HTTP status {}, but automatic retry requires requestId plus retry=true",
                                        route_kind.as_str(),
                                        response.status
                                    ),
                                )
                                .into_snowflake_error(),
                            );
                        }
                        if let Some(retry) = self.config.retry.next_retry(
                            planned.request_id.as_ref(),
                            route_kind,
                            attempt,
                            retry_after_ms,
                            retry_spent_ms,
                        ) {
                            if let Err(reason) = wait_retry_delay(
                                cx,
                                retry.delay,
                                attempt_budget,
                                poll_quota.as_ref(),
                            )
                            .await
                            {
                                return TransportOutcome::cancelled(reason);
                            }
                            attempt = attempt.saturating_add(1);
                            retry_spent_ms = retry.spent_after_ms;
                            continue;
                        }
                        return TransportOutcome::err(
                            TransportError::new(
                                TransportErrorCode::RetryBudgetExhausted,
                                format!(
                                    "{} exhausted retry budget after {attempt} attempts",
                                    route_kind.as_str()
                                ),
                            )
                            .into_snowflake_error(),
                        );
                    }
                    return match T::from_response(response, self.config.limits, planned.partition) {
                        Ok(value) => TransportOutcome::ok(value),
                        Err(error) => TransportOutcome::err(error.into_snowflake_error()),
                    };
                }
                Err(error) if error.is_cancelled() => {
                    return TransportOutcome::cancelled(cancel_reason_or(
                        cx,
                        CancelReason::parent_cancelled,
                    ));
                }
                Err(AsupersyncClientError::DeadlineExceeded) => {
                    return TransportOutcome::cancelled(cancel_reason_or(
                        cx,
                        CancelReason::deadline,
                    ));
                }
                Err(error) => {
                    if route_allows_automatic_retry(&wire.route)
                        && let Some(retry) = self.config.retry.next_retry(
                            planned.request_id.as_ref(),
                            route_kind,
                            attempt,
                            None,
                            retry_spent_ms,
                        )
                    {
                        if let Err(reason) =
                            wait_retry_delay(cx, retry.delay, attempt_budget, poll_quota.as_ref())
                                .await
                        {
                            return TransportOutcome::cancelled(reason);
                        }
                        attempt = attempt.saturating_add(1);
                        retry_spent_ms = retry.spent_after_ms;
                        continue;
                    }
                    return TransportOutcome::err(
                        TransportError::new(
                            TransportErrorCode::NetworkError,
                            format!("Asupersync HTTP client error: {error}"),
                        )
                        .into_snowflake_error(),
                    );
                }
            }
        }
    }

    fn wire_request(
        &self,
        route_kind: TransportRouteKind,
        route: TransportRoute,
        body: Vec<u8>,
        auth: &AuthorizationDescriptor,
        retry_resubmit: bool,
    ) -> Result<WireRequest, TransportError> {
        if route.kind() != route_kind {
            return Err(TransportError::new(
                TransportErrorCode::InvalidRequestRoute,
                format!(
                    "{} request cannot use the {} route",
                    route_kind.as_str(),
                    route.kind().as_str()
                ),
            ));
        }
        let method = route_kind.method();
        self.config.limits.enforce(route_kind, body.len())?;
        if matches!(route_kind, TransportRouteKind::Submit)
            && retry_resubmit
            && !route.has_retry_contract()
        {
            return Err(TransportError::new(
                TransportErrorCode::NonIdempotentSubmitRetryRefused,
                "submit retry requires requestId plus retry=true",
            ));
        }

        let mut headers = auth.wire_headers()?;
        headers.push(Header::new(HEADER_ACCEPT, JSON_MEDIA_TYPE)?);
        headers.push(Header::new(HEADER_USER_AGENT, USER_AGENT)?);
        if matches!(route_kind, TransportRouteKind::Partition) {
            headers.push(Header::new(
                HEADER_ACCEPT_ENCODING,
                PARTITION_ACCEPT_ENCODING,
            )?);
        }
        if matches!(method, Method::Post) {
            headers.push(Header::new(HEADER_CONTENT_TYPE, JSON_MEDIA_TYPE)?);
        }
        Ok(WireRequest {
            method,
            url: self.config.endpoint.route_url(&route),
            route,
            headers,
            body,
        })
    }
}

/// Default bound on one HTTP exchange (connect, TLS, request, response). The
/// SQL API holds a synchronous submit for up to about 45 s before answering
/// `202`, and a result partition is a bounded download, so five minutes only
/// ever cuts a stalled connection.
pub const DEFAULT_ATTEMPT_TIMEOUT: Duration = Duration::from_secs(300);

/// Longest one remote-cancel exchange may take (reality-check bead E3: the
/// cancel runs under a short, masked bound). A cancel is a small POST Snowflake
/// answers at once; a stalled one must not hold a command that is already
/// ending (Ctrl-C, a deadline, a credit cap) for the full exchange bound.
pub const DEFAULT_CANCEL_ATTEMPT_TIMEOUT: Duration = Duration::from_secs(10);

/// Longest cleanup lookup for an interrupted idempotent read may take,
/// including retries and backoff. The driver also shares this bound across
/// authentication refreshes before cancelling any recovered running handle.
pub const DEFAULT_SUBMIT_RECOVERY_TIMEOUT: Duration = Duration::from_secs(10);

/// Immutable transport configuration.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TransportConfig {
    /// Canonical Snowflake SQL API endpoint.
    pub endpoint: SnowflakeEndpoint,
    /// TLS root policy.
    pub tls_roots: TlsRootPolicy,
    /// Connection-pool constraints.
    pub pool: PoolConfig,
    /// Body-size limits.
    pub limits: BodyLimits,
    /// Retry/backoff behavior.
    pub retry: RetryPolicy,
    /// Attempt-log behavior.
    pub log: AttemptLogPolicy,
    /// Longest one exchange may take before it is cancelled with a deadline
    /// (reality-check bead E3: without it a stalled connection hangs the
    /// command, since the HTTP client imposes no timeout of its own). The
    /// ambient budget's deadline still applies when it is sooner.
    pub attempt_timeout: Option<Duration>,
    /// Longest one remote-cancel exchange may take (the sooner of this and
    /// `attempt_timeout` applies to a cancel). Automatic cleanup additionally
    /// caps the entire retry sequence at `DEFAULT_CANCEL_ATTEMPT_TIMEOUT`.
    pub cancel_attempt_timeout: Option<Duration>,
}

impl TransportConfig {
    /// Create a config with conservative defaults.
    #[must_use]
    pub fn new(endpoint: SnowflakeEndpoint) -> Self {
        Self {
            endpoint,
            tls_roots: TlsRootPolicy::NativeRoots,
            pool: PoolConfig::default(),
            limits: BodyLimits::default(),
            retry: RetryPolicy::default(),
            log: AttemptLogPolicy::default(),
            attempt_timeout: Some(DEFAULT_ATTEMPT_TIMEOUT),
            cancel_attempt_timeout: Some(DEFAULT_CANCEL_ATTEMPT_TIMEOUT),
        }
    }

    /// The bound on one exchange of `route_kind`: the sooner of the cancel
    /// bound and the exchange bound for a remote cancel, the exchange bound
    /// otherwise.
    #[must_use]
    pub fn attempt_timeout_for(&self, route_kind: TransportRouteKind) -> Option<Duration> {
        match route_kind {
            TransportRouteKind::Cancel => sooner(self.attempt_timeout, self.cancel_attempt_timeout),
            TransportRouteKind::Submit
            | TransportRouteKind::Poll
            | TransportRouteKind::Partition => self.attempt_timeout,
        }
    }
}

/// The sooner of two optional bounds.
fn sooner(left: Option<Duration>, right: Option<Duration>) -> Option<Duration> {
    match (left, right) {
        (Some(left), Some(right)) => Some(left.min(right)),
        (left, None) => left,
        (None, right) => right,
    }
}

/// Validated HTTPS endpoint for a Snowflake account host.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct SnowflakeEndpoint {
    base_url: String,
    host: String,
}

impl SnowflakeEndpoint {
    /// Validate and canonicalize a Snowflake SQL API base endpoint.
    ///
    /// The rule lives in `franken_snowflake_core::endpoint` so offline
    /// `profile validate` refuses exactly what this transport refuses.
    pub fn parse(raw: impl AsRef<str>) -> Result<Self, TransportError> {
        let (base_url, host) = franken_snowflake_core::endpoint::validate_endpoint(raw.as_ref())
            .map_err(|reason| {
                TransportError::new(TransportErrorCode::InvalidSnowflakeHost, reason)
            })?;
        Ok(Self { base_url, host })
    }

    /// Canonical base URL without a trailing slash.
    #[must_use]
    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    /// Canonical host portion.
    #[must_use]
    pub fn host(&self) -> &str {
        &self.host
    }

    /// A loopback `https://127.0.0.1:<port>` (or `localhost`) endpoint for the
    /// hermetic socket e2e (reality-check bead F1). Compiled only with the
    /// `testkit-endpoint` feature, which no release build enables; anything but
    /// a loopback https host with an explicit port is refused.
    #[cfg(feature = "testkit-endpoint")]
    pub fn parse_testkit_loopback(raw: &str) -> Result<Self, TransportError> {
        let refused = || {
            TransportError::new(
                TransportErrorCode::InvalidSnowflakeHost,
                "a testkit endpoint must be https://127.0.0.1:<port> or https://localhost:<port>",
            )
        };
        let authority = raw
            .strip_prefix("https://")
            .map(|rest| rest.strip_suffix('/').unwrap_or(rest))
            .ok_or_else(refused)?;
        let (host, port) = authority.rsplit_once(':').ok_or_else(refused)?;
        let port_ok = port.parse::<u16>().is_ok_and(|port| port != 0);
        if !matches!(host, "127.0.0.1" | "localhost") || !port_ok {
            return Err(refused());
        }
        Ok(Self {
            base_url: format!("https://{host}:{port}"),
            host: host.to_owned(),
        })
    }

    /// Build an absolute URL for a SQL API route.
    #[must_use]
    pub fn route_url(&self, route: &TransportRoute) -> String {
        format!("{}{}", self.base_url, route.path_and_query())
    }
}

/// TLS root source for live HTTPS.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum TlsRootPolicy {
    /// Use the OS trust store through Asupersync/rustls native roots.
    NativeRoots,
    /// Use a caller-provided PEM bundle.
    ExplicitPemBundle(PathBuf),
    /// Test-only marker. Refused unless a testkit path explicitly consumes it.
    TestOnlyInsecureDisabledByDefault,
}

/// Connection-pool policy. This mirrors the plan-level contract without exposing
/// unstable internals from Asupersync's pool.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct PoolConfig {
    /// Maximum idle connections retained per endpoint.
    pub max_idle_per_endpoint: usize,
    /// Maximum in-flight requests per endpoint.
    pub max_in_flight_per_endpoint: usize,
}

impl Default for PoolConfig {
    fn default() -> Self {
        Self {
            max_idle_per_endpoint: 8,
            max_in_flight_per_endpoint: 16,
        }
    }
}

// Only completed queries carry a potentially large inline result partition.
// Keep running statuses, cancellations and errors under the control-body limit.
const CONTROL_RESPONSE_BYTES: u64 = 8 * 1024 * 1024;
const RESULT_RESPONSE_BYTES: u64 = 64 * 1024 * 1024;

/// Response/request body limits enforced before decode.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct BodyLimits {
    /// Maximum submit response bytes, including result metadata and inline rows.
    pub max_submit_response_bytes: u64,
    /// Maximum poll response bytes, including result metadata and inline rows.
    pub max_poll_response_bytes: u64,
    /// Maximum compressed partition bytes.
    pub max_partition_compressed_bytes: u64,
    /// Maximum uncompressed partition bytes.
    pub max_partition_uncompressed_bytes: u64,
    /// Maximum submit request body bytes.
    pub max_submit_request_bytes: u64,
}

impl BodyLimits {
    /// Enforce request body limits for a route.
    pub fn enforce(self, route: TransportRouteKind, body_len: usize) -> Result<(), TransportError> {
        let max = match route {
            TransportRouteKind::Submit => self.max_submit_request_bytes,
            TransportRouteKind::Poll
            | TransportRouteKind::Partition
            | TransportRouteKind::Cancel => u64::MAX,
        };
        if body_len as u64 > max {
            Err(TransportError::new(
                TransportErrorCode::BodyLimitExceeded,
                format!("request body has {body_len} bytes, limit is {max}"),
            ))
        } else {
            Ok(())
        }
    }

    /// Enforce partition compressed/uncompressed limits.
    pub fn enforce_partition_sizes(
        self,
        compressed: u64,
        uncompressed: u64,
    ) -> Result<(), TransportError> {
        if compressed > self.max_partition_compressed_bytes {
            return Err(TransportError::new(
                TransportErrorCode::BodyLimitExceeded,
                format!(
                    "compressed partition has {compressed} bytes, limit is {}",
                    self.max_partition_compressed_bytes
                ),
            ));
        }
        if uncompressed > self.max_partition_uncompressed_bytes {
            return Err(TransportError::new(
                TransportErrorCode::BodyLimitExceeded,
                format!(
                    "uncompressed partition has {uncompressed} bytes, limit is {}",
                    self.max_partition_uncompressed_bytes
                ),
            ));
        }
        Ok(())
    }

    /// Enforce non-partition response body limits.
    pub fn enforce_response_size(
        self,
        route: TransportRouteKind,
        body_len: usize,
    ) -> Result<(), TransportError> {
        self.enforce_http_response_size(route, 200, body_len)
    }

    fn enforce_http_response_size(
        self,
        route: TransportRouteKind,
        status: u16,
        body_len: usize,
    ) -> Result<(), TransportError> {
        let max = match route {
            TransportRouteKind::Submit => self.max_submit_response_bytes,
            TransportRouteKind::Poll => self.max_poll_response_bytes,
            TransportRouteKind::Cancel => self.max_poll_response_bytes,
            TransportRouteKind::Partition => self.max_partition_compressed_bytes,
        };
        let max = if route == TransportRouteKind::Cancel
            || (status != 200
                && matches!(route, TransportRouteKind::Submit | TransportRouteKind::Poll))
        {
            max.min(CONTROL_RESPONSE_BYTES)
        } else {
            max
        };
        if body_len as u64 > max {
            Err(TransportError::new(
                TransportErrorCode::BodyLimitExceeded,
                format!("response body has {body_len} bytes, limit is {max}"),
            ))
        } else {
            Ok(())
        }
    }
}

impl Default for BodyLimits {
    fn default() -> Self {
        Self {
            // The SQL API's documented multipart example returns 14,384,873
            // bytes of inline rows before the metadata envelope. A successful
            // submit or poll must be able to carry this first partition too.
            max_submit_response_bytes: RESULT_RESPONSE_BYTES,
            max_poll_response_bytes: RESULT_RESPONSE_BYTES,
            max_partition_compressed_bytes: RESULT_RESPONSE_BYTES,
            max_partition_uncompressed_bytes: 512 * 1024 * 1024,
            max_submit_request_bytes: 2 * 1024 * 1024,
        }
    }
}

/// Retry/backoff policy for transport calls.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct RetryPolicy {
    /// Maximum number of attempts including the first try.
    pub max_attempts: u32,
    /// Base exponential delay.
    pub base_delay_ms: u64,
    /// Maximum delay after exponentiation.
    pub max_delay_ms: u64,
    /// Total retry sleep budget.
    pub total_budget_ms: u64,
    /// Whether to honor `Retry-After` when present.
    pub respect_retry_after: bool,
    /// Whether deterministic jitter is applied.
    pub deterministic_jitter: bool,
}

impl RetryPolicy {
    /// Compute the next retry delay.
    #[must_use]
    pub fn delay_for(
        self,
        request_id: Option<&RequestId>,
        route: TransportRouteKind,
        attempt: u32,
        retry_after_ms: Option<u64>,
        spent_ms: u64,
    ) -> Option<Duration> {
        if attempt == 0 || attempt >= self.max_attempts || spent_ms >= self.total_budget_ms {
            return None;
        }
        let from_header = retry_after_ms.filter(|_| self.respect_retry_after);
        let exponential = self
            .base_delay_ms
            .saturating_mul(2_u64.saturating_pow(attempt.saturating_sub(1)))
            .min(self.max_delay_ms);
        let mut delay = from_header.unwrap_or(exponential);
        if from_header.is_none() && self.deterministic_jitter {
            delay = delay.saturating_add(deterministic_jitter_ms(request_id, route, attempt));
        }
        let remaining = self.total_budget_ms.saturating_sub(spent_ms);
        if delay > remaining {
            None
        } else {
            Some(Duration::from_millis(delay))
        }
    }

    fn next_retry(
        self,
        request_id: Option<&RequestId>,
        route: TransportRouteKind,
        attempt: u32,
        retry_after_ms: Option<u64>,
        spent_ms: u64,
    ) -> Option<RetryDecision> {
        let delay = self.delay_for(request_id, route, attempt, retry_after_ms, spent_ms)?;
        Some(RetryDecision {
            delay,
            spent_after_ms: spent_ms.saturating_add(duration_millis_saturating(delay)),
        })
    }

    /// Budget slice for one transport attempt, meet-composed with the caller's
    /// ambient budget and any route-specific child budget.
    #[must_use]
    pub fn attempt_budget(self, ambient: Budget, route_budget: Budget, attempt: u32) -> Budget {
        let remaining_attempts = self
            .max_attempts
            .saturating_sub(attempt.saturating_sub(1))
            .max(1);
        // `.with_priority(0)`: `meet`/`combine` takes the *max* priority, and a
        // bare `Budget::new()` defaults priority to 128. Without this, the
        // poll-quota constraint would silently raise every retry's scheduling
        // priority to 128, discarding the configured ambient/route priority.
        // Priority 0 is the identity element for the max-combine, so this budget
        // constrains poll-quota only.
        ambient.meet(route_budget).meet(
            Budget::new()
                .with_poll_quota(remaining_attempts)
                .with_priority(0),
        )
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct RetryDecision {
    delay: Duration,
    spent_after_ms: u64,
}

fn duration_millis_saturating(duration: Duration) -> u64 {
    u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
}

fn budget_timeout_at(budget: Budget, now: Time) -> Option<Duration> {
    budget
        .deadline
        .map(|deadline| Duration::from_nanos(deadline.duration_since(now)))
}

fn budget_exhaustion_reason_at(budget: Budget, now: Time) -> Option<CancelReason> {
    if budget_timeout_at(budget, now).is_some_and(|timeout| timeout.is_zero()) {
        return Some(CancelReason::deadline());
    }
    if budget.poll_quota == 0 {
        return Some(CancelReason::poll_quota());
    }
    if matches!(budget.cost_quota, Some(0)) {
        return Some(CancelReason::cost_budget());
    }
    None
}

impl Default for RetryPolicy {
    fn default() -> Self {
        Self {
            max_attempts: 4,
            base_delay_ms: 100,
            max_delay_ms: 2_000,
            total_budget_ms: 10_000,
            respect_retry_after: true,
            deterministic_jitter: true,
        }
    }
}

fn deterministic_jitter_ms(
    request_id: Option<&RequestId>,
    route: TransportRouteKind,
    attempt: u32,
) -> u64 {
    let mut hash = 0xcbf2_9ce4_8422_2325_u64;
    for byte in request_id
        .map_or("no-request-id", RequestId::as_str)
        .bytes()
        .chain(route.as_str().bytes())
        .chain(attempt.to_le_bytes())
    {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash % 31
}

/// Attempt-log controls.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct AttemptLogPolicy {
    /// Emit per-attempt events.
    pub enabled: bool,
    /// Hash statement handles in logs.
    pub hash_statement_handles: bool,
    /// Redact account/host identifiers.
    pub redact_account_identifiers: bool,
}

impl Default for AttemptLogPolicy {
    fn default() -> Self {
        Self {
            enabled: true,
            hash_statement_handles: true,
            redact_account_identifiers: true,
        }
    }
}

/// Snowflake auth token class for the SQL API token-type header.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum SnowflakeAuthTokenType {
    /// Programmatic access token.
    ProgrammaticAccessToken,
    /// Key-pair JWT.
    KeypairJwt,
    /// OAuth bearer token.
    OAuth,
    /// Direct provider attestation for Snowflake workload identity federation.
    WorkloadIdentityFederation,
}

impl SnowflakeAuthTokenType {
    /// Wire value for `X-Snowflake-Authorization-Token-Type`.
    #[must_use]
    pub const fn as_header_value(self) -> &'static str {
        match self {
            Self::ProgrammaticAccessToken => "PROGRAMMATIC_ACCESS_TOKEN",
            Self::KeypairJwt => "KEYPAIR_JWT",
            Self::OAuth => "OAUTH",
            Self::WorkloadIdentityFederation => "WORKLOAD_IDENTITY_FEDERATION",
        }
    }
}

/// Redacted authorization descriptor supplied by the auth crate.
#[derive(Clone, PartialEq, Eq)]
pub struct AuthorizationDescriptor {
    token_type: SnowflakeAuthTokenType,
    bearer_token: String,
    redacted_fingerprint: String,
}

impl AuthorizationDescriptor {
    /// Create a descriptor from an already-resolved bearer token.
    ///
    /// The token is intentionally not exposed through `Debug`, `Display`, or
    /// serde. The auth crate owns secret-source resolution.
    #[must_use]
    pub fn bearer(
        token_type: SnowflakeAuthTokenType,
        bearer_token: impl Into<String>,
        redacted_fingerprint: impl Into<String>,
    ) -> Self {
        Self {
            token_type,
            bearer_token: bearer_token.into(),
            redacted_fingerprint: redacted_fingerprint.into(),
        }
    }

    /// Redacted fingerprint for logs.
    #[must_use]
    pub fn redacted_fingerprint(&self) -> &str {
        &self.redacted_fingerprint
    }

    fn wire_headers(&self) -> Result<Vec<Header>, TransportError> {
        Ok(vec![
            Header::new(
                HEADER_AUTHORIZATION,
                format!("Bearer {}", self.bearer_token),
            )?,
            Header::new(HEADER_TOKEN_TYPE, self.token_type.as_header_value())?,
        ])
    }
}

impl fmt::Debug for AuthorizationDescriptor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuthorizationDescriptor")
            .field("token_type", &self.token_type)
            .field("redacted_fingerprint", &self.redacted_fingerprint)
            .finish_non_exhaustive()
    }
}

/// HTTP header pair.
#[derive(Clone, PartialEq, Eq, Hash, Deserialize)]
pub struct Header {
    /// Header name.
    pub name: String,
    /// Header value.
    pub value: String,
}

impl fmt::Debug for Header {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Header")
            .field("name", &self.name)
            .field("value", &redacted_header_value(&self.name, &self.value))
            .finish()
    }
}

impl Serialize for Header {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let mut state = serializer.serialize_struct("Header", 2)?;
        state.serialize_field("name", &self.name)?;
        state.serialize_field("value", &redacted_header_value(&self.name, &self.value))?;
        state.end()
    }
}

impl Header {
    /// Validate and construct a header.
    pub fn new(name: impl Into<String>, value: impl Into<String>) -> Result<Self, TransportError> {
        let name = name.into();
        let value = value.into();
        if !is_header_name(&name) || !is_header_value(&value) {
            return Err(TransportError::new(
                TransportErrorCode::HeaderRejected,
                "header contains invalid characters",
            ));
        }
        Ok(Self { name, value })
    }
}

fn redacted_header_value(name: &str, value: &str) -> String {
    let value = redact(value).into_owned();
    if !name.eq_ignore_ascii_case(HEADER_AUTHORIZATION) {
        return value;
    }
    if value.contains(REDACTION_PLACEHOLDER) {
        return value;
    }
    let mut words = value.split_whitespace();
    match (words.next(), words.next()) {
        (Some(scheme), Some(_)) => format!("{scheme} {REDACTION_PLACEHOLDER}"),
        _ => REDACTION_PLACEHOLDER.to_owned(),
    }
}

fn is_header_name(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-'))
}

fn is_header_value(value: &str) -> bool {
    value.bytes().all(|b| matches!(b, b'\t' | b' '..=b'~'))
}

/// SQL API transport route.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum TransportRoute {
    /// `POST /api/v2/statements`.
    Submit,
    /// `POST /api/v2/statements?<query pairs>`.
    SubmitWithQuery {
        /// Stable, caller-rendered submit query parameters in wire order.
        query: Vec<(&'static str, String)>,
    },
    /// `POST /api/v2/statements?requestId=...&retry=true`.
    SubmitRetry {
        /// Stable idempotency request id.
        request_id: RequestId,
    },
    /// `GET /api/v2/statements/{statementHandle}`.
    Poll {
        /// Statement handle.
        handle: StatementHandle,
    },
    /// `GET /api/v2/statements/{statementHandle}?partition=<n>`.
    Partition {
        /// Statement handle.
        handle: StatementHandle,
        /// Partition number.
        partition: u32,
    },
    /// `POST /api/v2/statements/{statementHandle}/cancel`.
    Cancel {
        /// Statement handle.
        handle: StatementHandle,
    },
}

impl TransportRoute {
    /// Coarse route kind.
    #[must_use]
    pub const fn kind(&self) -> TransportRouteKind {
        match self {
            Self::Submit | Self::SubmitWithQuery { .. } | Self::SubmitRetry { .. } => {
                TransportRouteKind::Submit
            }
            Self::Poll { .. } => TransportRouteKind::Poll,
            Self::Partition { .. } => TransportRouteKind::Partition,
            Self::Cancel { .. } => TransportRouteKind::Cancel,
        }
    }

    /// Whether this submit has the Snowflake idempotent resubmit contract.
    #[must_use]
    pub fn has_retry_contract(&self) -> bool {
        match self {
            Self::SubmitRetry { request_id } => !request_id.as_str().trim().is_empty(),
            Self::SubmitWithQuery { query } => submit_query_has_retry_contract(query),
            Self::Submit | Self::Poll { .. } | Self::Partition { .. } | Self::Cancel { .. } => {
                false
            }
        }
    }

    /// Path and query for the SQL API route.
    #[must_use]
    pub fn path_and_query(&self) -> String {
        match self {
            Self::Submit => SQL_API_STATEMENTS_PATH.to_owned(),
            Self::SubmitWithQuery { query } => render_submit_query(query),
            Self::SubmitRetry { request_id } => {
                format!(
                    "{SQL_API_STATEMENTS_PATH}?requestId={}&retry=true",
                    percent_encode_query_component(request_id.as_str())
                )
            }
            Self::Poll { handle } => {
                format!(
                    "{SQL_API_STATEMENTS_PATH}/{}",
                    percent_encode_path_segment(handle.as_str())
                )
            }
            Self::Partition { handle, partition } => {
                format!(
                    "{SQL_API_STATEMENTS_PATH}/{}?partition={partition}",
                    percent_encode_path_segment(handle.as_str())
                )
            }
            Self::Cancel { handle } => {
                format!(
                    "{SQL_API_STATEMENTS_PATH}/{}/cancel",
                    percent_encode_path_segment(handle.as_str())
                )
            }
        }
    }
}

fn render_submit_query(query: &[(&'static str, String)]) -> String {
    if query.is_empty() {
        return SQL_API_STATEMENTS_PATH.to_owned();
    }

    let mut rendered = String::from(SQL_API_STATEMENTS_PATH);
    for (index, (key, value)) in query.iter().enumerate() {
        rendered.push(if index == 0 { '?' } else { '&' });
        rendered.push_str(&percent_encode_query_component(key));
        rendered.push('=');
        rendered.push_str(&percent_encode_query_component(value));
    }
    rendered
}

fn percent_encode_query_component(value: &str) -> String {
    let mut encoded = String::new();
    for byte in value.bytes() {
        if is_query_unreserved(byte) {
            encoded.push(char::from(byte));
        } else {
            encoded.push('%');
            encoded.push(hex_digit(byte >> 4));
            encoded.push(hex_digit(byte & 0x0f));
        }
    }
    encoded
}

fn percent_encode_path_segment(value: &str) -> String {
    percent_encode_query_component(value)
}

const fn is_query_unreserved(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~')
}

const fn hex_digit(nibble: u8) -> char {
    match nibble {
        0..=9 => (b'0' + nibble) as char,
        _ => (b'A' + (nibble - 10)) as char,
    }
}

fn submit_query_has_retry_contract(query: &[(&'static str, String)]) -> bool {
    unique_query_value(query, "requestId").is_some_and(|id| !id.trim().is_empty())
        && unique_query_value(query, "retry") == Some("true")
}

/// A replay must have one canonical spelling and value for each control.
/// Reject aliases as well as duplicates so a server choosing a different
/// occurrence cannot interpret the replay as a fresh submission.
fn unique_query_value<'a>(query: &'a [(&str, String)], name: &str) -> Option<&'a str> {
    let mut matches = query
        .iter()
        .filter(|(key, _)| key.eq_ignore_ascii_case(name));
    let (key, value) = matches.next()?;
    (*key == name && matches.next().is_none()).then_some(value.as_str())
}

/// Recovery can run after the query budget ends, so validate that this narrow
/// path cannot be used to submit writes, omit idempotency, or provide conflicting
/// query parameters. Deserialize only the SQL field; the SQL API crate retains
/// ownership of the full submission schema and the original bytes are replayed.
fn is_read_recovery_request(request: &SubmitHttpRequest) -> bool {
    #[derive(Deserialize)]
    struct ReadSubmission {
        statement: String,
    }

    let TransportRoute::SubmitWithQuery { query } = &request.route else {
        return false;
    };
    request.retry_resubmit
        && submit_query_has_retry_contract(query)
        && unique_query_value(query, "async") == Some("true")
        && serde_json::from_slice::<ReadSubmission>(&request.body).is_ok_and(|body| {
            franken_snowflake_core::sql_lexer::is_side_effect_free_read(&body.statement)
        })
}

/// Coarse transport route kind.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TransportRouteKind {
    /// Submit statement.
    Submit,
    /// Poll statement handle.
    Poll,
    /// Fetch result partition.
    Partition,
    /// Cancel statement handle.
    Cancel,
}

impl TransportRouteKind {
    /// Stable string for logs and jitter seeds.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Submit => "submit",
            Self::Poll => "poll",
            Self::Partition => "partition",
            Self::Cancel => "cancel",
        }
    }

    /// HTTP method for this route kind.
    #[must_use]
    pub const fn method(self) -> Method {
        match self {
            Self::Submit | Self::Cancel => Method::Post,
            Self::Poll | Self::Partition => Method::Get,
        }
    }
}

/// Fully planned wire request.
#[derive(Clone, PartialEq, Eq)]
pub struct WireRequest {
    /// HTTP method.
    pub method: Method,
    /// Absolute URL.
    pub url: String,
    /// SQL API route.
    pub route: TransportRoute,
    /// Wire headers.
    pub headers: Vec<Header>,
    /// Request body bytes.
    pub body: Vec<u8>,
}

impl fmt::Debug for WireRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WireRequest")
            .field("method", &self.method)
            .field("url", &self.url)
            .field("route", &self.route)
            .field("headers", &self.headers)
            .field("body_len", &self.body.len())
            .finish()
    }
}

/// Status classification for Snowflake SQL API responses.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StatusClass {
    /// 200 completed.
    Completed,
    /// 202 accepted/still running.
    Running,
    /// 408 server statement timeout.
    StatementTimeout,
    /// 422 SQL/query failure.
    QueryFailure,
    /// 429 rate limited.
    RateLimited,
    /// Retryable 5xx.
    ServerErrorRetryable,
    /// 401: the bearer token was rejected (expired JWT, revoked key, bad PAT).
    /// The driver may re-sign once for the key-pair JWT lane and retry.
    Unauthorized,
    /// Any other unexpected status.
    Unexpected,
}

/// Classify Snowflake SQL API status codes without conflating 202 and 429.
#[must_use]
pub fn classify_status(status: StatusCode) -> StatusClass {
    match status.as_u16() {
        200 => StatusClass::Completed,
        202 => StatusClass::Running,
        401 => StatusClass::Unauthorized,
        408 => StatusClass::StatementTimeout,
        422 => StatusClass::QueryFailure,
        429 => StatusClass::RateLimited,
        500..=599 => StatusClass::ServerErrorRetryable,
        _ => StatusClass::Unexpected,
    }
}

/// Attempt-log event target schema.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttemptLogEvent {
    /// Schema id.
    pub schema: &'static str,
    /// Redacted or generated trace id.
    pub trace_id: String,
    /// Route kind.
    pub route: TransportRouteKind,
    /// HTTP method.
    pub method: String,
    /// 1-based attempt number.
    pub attempt: u32,
    /// Redacted request fingerprint.
    pub request_fingerprint: String,
    /// Optional hashed statement handle.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub statement_handle_hash: Option<String>,
    /// Optional partition index.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub partition: Option<u32>,
    /// HTTP status if a response was received.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status: Option<u16>,
    /// Whether the outcome is retryable.
    pub retryable: bool,
    /// Retry-After value in milliseconds.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub retry_after_ms: Option<u64>,
    /// Elapsed milliseconds.
    pub elapsed_ms: u64,
    /// Compressed bytes observed.
    pub compressed_bytes: u64,
    /// Uncompressed bytes observed.
    pub uncompressed_bytes: u64,
    /// `ok`, `error`, or `cancelled`.
    pub outcome: AttemptOutcome,
    /// Stable transport error code if applicable.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error_code: Option<TransportErrorCode>,
}

impl AttemptLogEvent {
    /// Schema identifier.
    pub const SCHEMA: &'static str = "franken_snowflake.transport_attempt.v1";
}

/// Attempt outcome.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AttemptOutcome {
    /// Request completed successfully.
    Ok,
    /// Request failed with a typed error.
    Error,
    /// Request was cancelled.
    Cancelled,
}

/// Compression metadata and decoded body.
#[derive(Clone, PartialEq, Eq)]
pub struct DecodedPartition {
    /// Partition index.
    pub partition: u32,
    /// Raw decoded bytes.
    pub body: Vec<u8>,
    /// Compression metadata.
    pub compression: CompressionEvidence,
}

impl fmt::Debug for DecodedPartition {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DecodedPartition")
            .field("partition", &self.partition)
            .field("body_len", &self.body.len())
            .field("compression", &self.compression)
            .finish()
    }
}

/// Compression metadata captured for evidence.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct CompressionEvidence {
    /// Original content encoding.
    pub content_encoding: ContentEncoding,
    /// Compressed bytes observed.
    pub compressed_bytes: u64,
    /// Uncompressed bytes observed.
    pub uncompressed_bytes: u64,
}

/// Supported content encodings.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ContentEncoding {
    /// No content encoding header.
    Identity,
    /// Gzip-compressed response.
    Gzip,
}

impl ContentEncoding {
    /// Parse a content-encoding header.
    pub fn parse(raw: Option<&str>) -> Result<Self, TransportError> {
        match raw.map(str::trim).filter(|value| !value.is_empty()) {
            None => Ok(Self::Identity),
            Some(value) if value.eq_ignore_ascii_case("identity") => Ok(Self::Identity),
            Some(value) if value.eq_ignore_ascii_case("gzip") => Ok(Self::Gzip),
            Some(_) => Err(TransportError::new(
                TransportErrorCode::UnsupportedContentEncoding,
                "unsupported partition content-encoding",
            )),
        }
    }
}

struct DecodedPartitionResponse {
    status: StatusClass,
    body: Vec<u8>,
    compression: CompressionEvidence,
}

fn decode_partition_response(
    response: Response,
    limits: BodyLimits,
    partition: u32,
) -> Result<DecodedPartitionResponse, TransportError> {
    let encoding = ContentEncoding::parse(response_header(
        response.headers.as_slice(),
        HEADER_CONTENT_ENCODING,
    ))?;
    let compressed_bytes = response.body.len() as u64;
    limits.enforce_partition_sizes(compressed_bytes, 0)?;
    let max_uncompressed =
        usize::try_from(limits.max_partition_uncompressed_bytes).map_err(|_| {
            TransportError::new(
                TransportErrorCode::BodyLimitExceeded,
                "partition uncompressed limit exceeds local addressable memory",
            )
        })?;
    let mut decoded = Vec::new();
    let decode_result = match encoding {
        ContentEncoding::Identity => {
            let mut decompressor = IdentityDecompressor::new(Some(max_uncompressed));
            decompressor
                .decompress(response.body.as_slice(), &mut decoded)
                .and_then(|()| decompressor.finish(&mut decoded))
        }
        ContentEncoding::Gzip => {
            let mut decompressor = GzipDecompressor::new(DecompressionLimit::new(max_uncompressed));
            decompressor
                .decompress(response.body.as_slice(), &mut decoded)
                .and_then(|()| decompressor.finish(&mut decoded))
        }
    };
    if let Err(error) = decode_result {
        let message = error.to_string();
        let code = match encoding {
            ContentEncoding::Identity => TransportErrorCode::BodyLimitExceeded,
            // Pinned asupersync 0.5.0 exposes quota exhaustion and corrupt
            // gzip as the same io::ErrorKind::InvalidData. Its private
            // limit_error/update_decompressed_total use this exact literal;
            // match both rather than misclassifying every invalid gzip body
            // as a safety refusal. Recheck this adapter on dependency updates.
            ContentEncoding::Gzip
                if error.kind() == std::io::ErrorKind::InvalidData
                    && message == "decompressed size exceeds limit" =>
            {
                TransportErrorCode::BodyLimitExceeded
            }
            ContentEncoding::Gzip => TransportErrorCode::GzipDecodeFailed,
        };
        return Err(TransportError::new(
            code,
            format!("partition {partition} decode failed: {message}"),
        ));
    }
    let uncompressed_bytes = decoded.len() as u64;
    limits.enforce_partition_sizes(compressed_bytes, uncompressed_bytes)?;
    Ok(DecodedPartitionResponse {
        status: classify_status(StatusCode(response.status)),
        body: decoded,
        compression: CompressionEvidence {
            content_encoding: encoding,
            compressed_bytes,
            uncompressed_bytes,
        },
    })
}

fn response_header<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(header_name, _)| header_name.eq_ignore_ascii_case(name))
        .map(|(_, value)| value.as_str())
}

fn retry_after_ms(headers: &[(String, String)]) -> Option<u64> {
    let raw = response_header(headers, "Retry-After")?.trim();
    raw.parse::<u64>()
        .ok()
        .and_then(|seconds| seconds.checked_mul(1_000))
        .or_else(|| retry_after_http_date_ms(raw))
}

/// Convert an HTTP-date form `Retry-After` (RFC 7231) into a delay in
/// milliseconds.
///
/// The header names an absolute calendar instant, so the delay is
/// `target - now` measured on the real wall clock. `asupersync::time::wall_now()`
/// is **process-relative** (elapsed since process start), not Unix-epoch, so it
/// must not be used here: subtracting a tiny process uptime from an absolute
/// Unix instant yields a decades-long bogus delay that exceeds the retry budget
/// and aborts retries on the first attempt. `std::time::SystemTime` (std — not a
/// forbidden async-runtime dependency) is the correct absolute clock source.
fn retry_after_http_date_ms(raw: &str) -> Option<u64> {
    let target_seconds = parse_http_date_unix_seconds(raw)?;
    let now_unix_seconds = i64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .ok()?
            .as_secs(),
    )
    .ok()?;
    let delta_seconds = target_seconds.saturating_sub(now_unix_seconds);
    if delta_seconds <= 0 {
        return Some(0);
    }
    Some((delta_seconds as u64).saturating_mul(1_000))
}

fn parse_http_date_unix_seconds(raw: &str) -> Option<i64> {
    parse_imf_fixdate(raw)
        .or_else(|| parse_rfc850_date(raw))
        .or_else(|| parse_asctime_date(raw))
}

fn parse_imf_fixdate(raw: &str) -> Option<i64> {
    let (_, rest) = raw.split_once(", ")?;
    let mut parts = rest.split_ascii_whitespace();
    let day = parts.next()?.parse::<u32>().ok()?;
    let month = parse_http_month(parts.next()?)?;
    let year = parts.next()?.parse::<i32>().ok()?;
    let (hour, minute, second) = parse_http_time(parts.next()?)?;
    if parts.next()? != "GMT" || parts.next().is_some() {
        return None;
    }
    unix_seconds_utc(year, month, day, hour, minute, second)
}

fn parse_rfc850_date(raw: &str) -> Option<i64> {
    let (_, rest) = raw.split_once(", ")?;
    let mut parts = rest.split_ascii_whitespace();
    let date = parts.next()?;
    let mut date_parts = date.split('-');
    let day = date_parts.next()?.parse::<u32>().ok()?;
    let month = parse_http_month(date_parts.next()?)?;
    let year_two_digits = date_parts.next()?.parse::<u32>().ok()?;
    if date_parts.next().is_some() {
        return None;
    }
    let year = if year_two_digits >= 70 {
        1900 + i32::try_from(year_two_digits).ok()?
    } else {
        2000 + i32::try_from(year_two_digits).ok()?
    };
    let (hour, minute, second) = parse_http_time(parts.next()?)?;
    if parts.next()? != "GMT" || parts.next().is_some() {
        return None;
    }
    unix_seconds_utc(year, month, day, hour, minute, second)
}

fn parse_asctime_date(raw: &str) -> Option<i64> {
    let mut parts = raw.split_ascii_whitespace();
    let _weekday = parts.next()?;
    let month = parse_http_month(parts.next()?)?;
    let day = parts.next()?.parse::<u32>().ok()?;
    let (hour, minute, second) = parse_http_time(parts.next()?)?;
    let year = parts.next()?.parse::<i32>().ok()?;
    if parts.next().is_some() {
        return None;
    }
    unix_seconds_utc(year, month, day, hour, minute, second)
}

fn parse_http_month(month: &str) -> Option<u32> {
    match month {
        "Jan" => Some(1),
        "Feb" => Some(2),
        "Mar" => Some(3),
        "Apr" => Some(4),
        "May" => Some(5),
        "Jun" => Some(6),
        "Jul" => Some(7),
        "Aug" => Some(8),
        "Sep" => Some(9),
        "Oct" => Some(10),
        "Nov" => Some(11),
        "Dec" => Some(12),
        _ => None,
    }
}

fn parse_http_time(time: &str) -> Option<(u32, u32, u32)> {
    let mut parts = time.split(':');
    let hour = parts.next()?.parse::<u32>().ok()?;
    let minute = parts.next()?.parse::<u32>().ok()?;
    let second = parts.next()?.parse::<u32>().ok()?;
    if parts.next().is_some() || hour > 23 || minute > 59 || second > 60 {
        return None;
    }
    Some((hour, minute, second))
}

fn unix_seconds_utc(
    year: i32,
    month: u32,
    day: u32,
    hour: u32,
    minute: u32,
    second: u32,
) -> Option<i64> {
    if !(1..=12).contains(&month)
        || day == 0
        || day > days_in_month(year, month)
        || hour > 23
        || minute > 59
        || second > 60
    {
        return None;
    }
    let second = second.min(59);
    days_from_civil(year, month, day)
        .checked_mul(86_400)?
        .checked_add(i64::from(hour) * 3_600 + i64::from(minute) * 60 + i64::from(second))
}

fn days_in_month(year: i32, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if is_leap_year(year) => 29,
        2 => 28,
        _ => 0,
    }
}

fn is_leap_year(year: i32) -> bool {
    (year % 4 == 0 && year % 100 != 0) || year % 400 == 0
}

fn days_from_civil(year: i32, month: u32, day: u32) -> i64 {
    let mut year = i64::from(year);
    let month = i64::from(month);
    let day = i64::from(day);
    year -= i64::from(month <= 2);
    let era = if year >= 0 { year } else { year - 399 } / 400;
    let year_of_era = year - era * 400;
    let month_prime = month + if month > 2 { -3 } else { 9 };
    let day_of_year = (153 * month_prime + 2) / 5 + day - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    era * 146_097 + day_of_era - 719_468
}

fn is_retryable_status(status: u16) -> bool {
    // A 408 StatementTimeout is terminal: the statement already exceeded its
    // server-side STATEMENT_TIMEOUT_IN_SECONDS, so retrying re-runs a query that
    // will time out again and burns the retry budget for nothing. Only transient
    // conditions (429 overload, 5xx) are retried. This matches the authoritative
    // `ResponseClass::is_retryable` in franken-snowflake-sqlapi.
    matches!(
        classify_status(StatusCode(status)),
        StatusClass::RateLimited | StatusClass::ServerErrorRetryable
    )
}

fn route_allows_automatic_retry(route: &TransportRoute) -> bool {
    // Snowflake warns that ambiguous resubmission of a statement can execute
    // the SQL twice. Plain submit retry is allowed only when the URL carries
    // the documented requestId + retry=true contract recorded above. Poll,
    // partition, and cancel are idempotent transport follow-ups.
    route.has_retry_contract()
        || matches!(
            route,
            TransportRoute::Poll { .. }
                | TransportRoute::Partition { .. }
                | TransportRoute::Cancel { .. }
        )
}

fn cancel_reason_or(cx: &Cx, fallback: fn() -> CancelReason) -> CancelReason {
    cx.cancel_reason().unwrap_or_else(fallback)
}

/// A child budget constrains delivery as well as transport. Checking the
/// caller first preserves explicit cancellation without cancelling the parent
/// when only this stream's deadline or quota is exhausted.
fn partition_stream_interruption(cx: &Cx, child_budget: Budget) -> Option<CancelReason> {
    if cx.checkpoint().is_err() {
        return Some(cancel_reason_or(cx, CancelReason::parent_cancelled));
    }
    budget_exhaustion_reason_at(cx.budget().meet(child_budget), cx.now_for_observability())
}

/// Backoff is query work too: a partition's tighter child deadline must bound
/// both the exchange and its retry delay. Sleeping against only the ambient
/// context can keep a cancelled child waiting for a long `Retry-After` before
/// the next attempt notices its exhausted budget.
async fn wait_retry_delay(
    cx: &Cx,
    delay: Duration,
    budget: Budget,
    poll_quota: Option<&PollRequestQuota<'_>>,
) -> Result<(), CancelReason> {
    if cx.checkpoint().is_err() {
        return Err(cancel_reason_or(cx, CancelReason::parent_cancelled));
    }
    let now = cx.now_for_observability();
    if let Some(reason) = budget_exhaustion_reason_at(budget, now) {
        return Err(reason);
    }
    // No Retry-After sleep for a request we cannot send.
    if poll_quota.is_some_and(PollRequestQuota::exhausted) {
        return Err(CancelReason::poll_quota());
    }
    let delay = budget_timeout_at(budget, now).map_or(delay, |remaining| delay.min(remaining));
    if asupersync::time::budget_sleep(cx, delay, now)
        .await
        .is_err()
    {
        return Err(cancel_reason_or(cx, CancelReason::deadline));
    }
    if cx.checkpoint().is_err() {
        return Err(cancel_reason_or(cx, CancelReason::parent_cancelled));
    }
    if let Some(reason) = budget_exhaustion_reason_at(budget, cx.now_for_observability()) {
        return Err(reason);
    }
    Ok(())
}

/// Drive `future` with `cx`'s cancellation masked: its checkpoints and I/O do
/// not observe a cancel requested meanwhile (deadlines still apply). Used for
/// requests that must finish once started: the cleanup cancel, and the submit
/// whose answer names the statement to cancel.
pub async fn run_with_cancellation_mask<T>(cx: &Cx, future: impl Future<Output = T>) -> T {
    let mut future = Box::pin(future);
    std::future::poll_fn(|task| cx.masked(|| future.as_mut().poll(task))).await
}

/// Derive a cleanup-only context using the active executor, never manufacture a
/// detached context. Masking the query context is insufficient: both this transport
/// and Asupersync's pooled HTTP client independently enforce its expired budget.
/// The reserve renews time only for cancellation and read-handle recovery;
/// explicit resource/cleanup limits and diagnostic correlation are preserved.
///
/// Executors such as LabRuntime provide an active Cx and timer without a
/// RuntimeHandle. They retain that exact context and its existing budget. If
/// that budget is exhausted, there is no safe public API to reserve more, so
/// cleanup is refused rather than creating a runtime or widening authority.
fn bounded_cleanup_context(cx: &Cx, limit: Duration) -> Result<(Cx, Budget), TransportError> {
    use asupersync::CapabilityBudgetRequirements;
    use asupersync::cx::cap::CapSet;
    use asupersync::runtime::Runtime;

    let refused =
        |message| TransportError::new(TransportErrorCode::CancelAfterSubmitFailed, message);
    let capabilities = cx.capabilities();
    if !capabilities.io || !capabilities.time {
        return Err(refused(
            "statement cleanup requires the caller's IO and TIME capabilities",
        ));
    }
    let active = Cx::current();
    let now = active
        .as_ref()
        .map_or_else(|| cx.now_for_observability(), Cx::now_for_observability);
    let resources = cx.capability_budget();
    let requirements = CapabilityBudgetRequirements {
        memory_bytes: resources.memory_bytes.is_some(),
        cpu_units: resources.cpu_units.is_some(),
        io_bytes: resources.io_bytes.is_some(),
        cleanup: resources.cleanup_budget.is_some(),
        artifact_bytes: false,
    };
    cx.plan_child_capability_budget(resources, requirements)
        .map_err(|_| {
            refused("statement cleanup exceeds the caller's resource or cleanup limits")
        })?;
    let reserve = Budget::new()
        .with_deadline(now + limit)
        .with_priority(cx.budget().priority);
    let mut budget = resources
        .cleanup_budget
        .map_or(reserve, |budget| reserve.meet(budget));
    let cleanup = if let Some(runtime) = Runtime::current_handle() {
        let cleanup = runtime
            .try_request_cx_with_budget(budget)
            .map_err(|_| refused("runtime unavailable while reserving statement cleanup"))?;
        cleanup
            .apply_child_capability_budget(resources, requirements)
            .map_err(|_| {
                refused("statement cleanup exceeds the caller's resource or cleanup limits")
            })?;
        cleanup.set_diagnostic_context(
            cx.diagnostic_context()
                .fork()
                .with_task_id(cleanup.task_id())
                .with_region_id(cleanup.region_id()),
        );
        cleanup
    } else {
        if !active.as_ref().is_some_and(|active| {
            active.task_id() == cx.task_id() && active.region_id() == cx.region_id()
        }) || cx.timer_driver().is_none()
        {
            return Err(refused(
                "statement cleanup requires the caller's active task and timer driver",
            ));
        }
        budget = budget.meet(cx.budget());
        if budget_exhaustion_reason_at(budget, now).is_some() {
            return Err(refused(
                "statement cleanup cannot reserve a fresh budget on this executor",
            ));
        }
        cx.clone()
    };
    // Cleanup needs only IO + TIME, even when the original query was granted
    // SPAWN, RANDOM or REMOTE. Retain that mask in the returned owned Cx.
    let _restricted = cleanup
        .restrict::<CapSet<false, true, false, true, false>>()
        .set_current_restricted();
    let cleanup = Cx::current().ok_or_else(|| refused("statement cleanup context unavailable"))?;
    Ok((cleanup, budget))
}

/// Async partition sink.
pub trait PartitionSink {
    /// Accept a decoded partition in order. The stream may drop this future
    /// when its deadline expires, so delivery must tolerate cancellation.
    /// Effects completed before that boundary are not rolled back by transport.
    fn accept(
        &mut self,
        cx: &Cx,
        partition: DecodedPartition,
    ) -> impl std::future::Future<Output = Result<(), TransportError>>;
}

/// Partition stream request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PartitionStreamRequest {
    /// Authorization for partition GETs and optional cleanup cancellation.
    pub auth: AuthorizationDescriptor,
    /// Statement handle.
    pub statement_handle: StatementHandle,
    /// First partition index to fetch.
    pub first_partition: u32,
    /// Exclusive end partition index.
    pub end_partition_exclusive: u32,
    /// Maximum concurrent fetches.
    pub max_concurrent_fetches: usize,
    /// Child budget meet-composed with the ambient query budget. Its deadline
    /// bounds the whole stream, including seed delivery, fetches and sinks.
    pub child_budget: Budget,
    /// Whether a local cancellation should attempt a remote statement cancel.
    pub remote_cancel_on_local_cancel: bool,
    /// Seed partitions already decoded, normally inline partition zero.
    pub seed_partitions: Vec<DecodedPartition>,
}

impl PartitionStreamRequest {
    /// Validate and summarize the streaming plan.
    pub fn plan(&self) -> Result<PartitionStreamSummary, TransportError> {
        if self.end_partition_exclusive < self.first_partition {
            return Err(TransportError::new(
                TransportErrorCode::InvalidPartitionPlan,
                "partition end must be greater than or equal to start",
            ));
        }
        if self.max_concurrent_fetches == 0 {
            return Err(TransportError::new(
                TransportErrorCode::InvalidPartitionPlan,
                "partition fetch concurrency must be at least one",
            ));
        }
        let mut previous_seed = None;
        for seed in &self.seed_partitions {
            if seed.partition >= self.first_partition {
                return Err(TransportError::new(
                    TransportErrorCode::InvalidPartitionPlan,
                    "seed partitions must precede the fetch range",
                ));
            }
            if previous_seed.is_some_and(|previous| seed.partition <= previous) {
                return Err(TransportError::new(
                    TransportErrorCode::InvalidPartitionPlan,
                    "seed partitions must be strictly increasing",
                ));
            }
            previous_seed = Some(seed.partition);
        }
        let accepted_seed_partitions = u32::try_from(self.seed_partitions.len()).map_err(|_| {
            TransportError::new(
                TransportErrorCode::InvalidPartitionPlan,
                "too many seed partitions",
            )
        })?;
        Ok(PartitionStreamSummary {
            statement_handle: self.statement_handle.clone(),
            planned_partitions: self.end_partition_exclusive - self.first_partition,
            accepted_seed_partitions,
            max_concurrent_fetches: self.max_concurrent_fetches,
        })
    }
}

/// Partition streaming summary.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PartitionStreamSummary {
    /// Statement handle.
    pub statement_handle: StatementHandle,
    /// Number of non-seed partitions planned.
    pub planned_partitions: u32,
    /// Number of seed partitions pushed to the sink.
    pub accepted_seed_partitions: u32,
    /// Concurrency bound.
    pub max_concurrent_fetches: usize,
}

/// Request body wrapper for submit.
#[derive(Clone, PartialEq, Eq)]
pub struct SubmitHttpRequest {
    /// Submit route.
    pub route: TransportRoute,
    /// Authorization.
    pub auth: AuthorizationDescriptor,
    /// JSON body bytes owned by the SQL API crate.
    pub body: Vec<u8>,
    /// Whether this call is a retry/resubmit attempt.
    pub retry_resubmit: bool,
}

impl fmt::Debug for SubmitHttpRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SubmitHttpRequest")
            .field("route", &self.route)
            .field("auth", &self.auth)
            .field("body_len", &self.body.len())
            .field("retry_resubmit", &self.retry_resubmit)
            .finish()
    }
}

/// Submit response body.
#[derive(Clone, PartialEq, Eq)]
pub struct SubmitHttpResponse {
    /// HTTP status class.
    pub status: StatusClass,
    /// Raw response body.
    pub body: Vec<u8>,
}

impl fmt::Debug for SubmitHttpResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SubmitHttpResponse")
            .field("status", &self.status)
            .field("body_len", &self.body.len())
            .finish()
    }
}

/// The whole operation's poll GET allowance. Borrow the caller's counter so
/// an interrupted exchange retains every attempt already sent.
pub struct PollRequestQuota<'a> {
    used: &'a mut u32,
    limit: u32,
}

impl<'a> PollRequestQuota<'a> {
    /// Share a counter across poll calls, credential refresh and batch children.
    pub fn new(used: &'a mut u32, limit: u32) -> Self {
        Self { used, limit }
    }

    /// Charge a request immediately before sending. False denies the send.
    pub fn try_consume(&mut self) -> bool {
        if self.exhausted() {
            return false;
        }
        *self.used += 1;
        true
    }

    fn exhausted(&self) -> bool {
        *self.used >= self.limit
    }
}

/// Poll request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PollHttpRequest {
    /// Authorization.
    pub auth: AuthorizationDescriptor,
    /// Statement handle.
    pub statement_handle: StatementHandle,
}

/// Poll response body.
#[derive(Clone, PartialEq, Eq)]
pub struct PollHttpResponse {
    /// HTTP status class.
    pub status: StatusClass,
    /// Raw response body.
    pub body: Vec<u8>,
}

impl fmt::Debug for PollHttpResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PollHttpResponse")
            .field("status", &self.status)
            .field("body_len", &self.body.len())
            .finish()
    }
}

/// Partition fetch request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PartitionHttpRequest {
    /// Authorization.
    pub auth: AuthorizationDescriptor,
    /// Statement handle.
    pub statement_handle: StatementHandle,
    /// Partition index.
    pub partition: u32,
}

/// Partition response body.
#[derive(Clone, PartialEq, Eq)]
pub struct PartitionBody {
    /// HTTP status class.
    pub status: StatusClass,
    /// Raw response body.
    pub body: Vec<u8>,
    /// Compression evidence from the wire response.
    pub compression: CompressionEvidence,
}

impl fmt::Debug for PartitionBody {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PartitionBody")
            .field("status", &self.status)
            .field("body_len", &self.body.len())
            .field("compression", &self.compression)
            .finish()
    }
}

/// Cancel request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CancelHttpRequest {
    /// Authorization.
    pub auth: AuthorizationDescriptor,
    /// Statement handle.
    pub statement_handle: StatementHandle,
    /// Cancellation reason kind.
    pub reason_kind: CancelKind,
}

/// Cancel response body.
#[derive(Clone, PartialEq, Eq)]
pub struct CancelHttpResponse {
    /// HTTP status class.
    pub status: StatusClass,
    /// Raw response body.
    pub body: Vec<u8>,
}

impl fmt::Debug for CancelHttpResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CancelHttpResponse")
            .field("status", &self.status)
            .field("body_len", &self.body.len())
            .finish()
    }
}

struct PlannedTransportRequest {
    route: TransportRoute,
    auth: AuthorizationDescriptor,
    body: Vec<u8>,
    retry_resubmit: bool,
    request_id: Option<RequestId>,
    partition: Option<u32>,
    budget: Budget,
}

impl PlannedTransportRequest {
    fn partition(
        auth: AuthorizationDescriptor,
        statement_handle: StatementHandle,
        partition: u32,
        budget: Budget,
    ) -> Self {
        Self {
            route: TransportRoute::Partition {
                handle: statement_handle,
                partition,
            },
            auth,
            body: Vec::new(),
            retry_resubmit: false,
            request_id: None,
            partition: Some(partition),
            budget,
        }
    }
}

impl From<SubmitHttpRequest> for PlannedTransportRequest {
    fn from(value: SubmitHttpRequest) -> Self {
        let request_id = match &value.route {
            TransportRoute::SubmitRetry { request_id } => Some(request_id.clone()),
            TransportRoute::SubmitWithQuery { query } => query
                .iter()
                .find_map(|(key, value)| (*key == "requestId").then(|| RequestId::new(value))),
            TransportRoute::Submit
            | TransportRoute::Poll { .. }
            | TransportRoute::Partition { .. }
            | TransportRoute::Cancel { .. } => None,
        };
        Self {
            route: value.route,
            auth: value.auth,
            body: value.body,
            retry_resubmit: value.retry_resubmit,
            request_id,
            partition: None,
            budget: Budget::unlimited(),
        }
    }
}

impl From<PollHttpRequest> for PlannedTransportRequest {
    fn from(value: PollHttpRequest) -> Self {
        Self {
            route: TransportRoute::Poll {
                handle: value.statement_handle,
            },
            auth: value.auth,
            body: Vec::new(),
            retry_resubmit: false,
            request_id: None,
            partition: None,
            budget: Budget::unlimited(),
        }
    }
}

impl From<PartitionHttpRequest> for PlannedTransportRequest {
    fn from(value: PartitionHttpRequest) -> Self {
        Self {
            route: TransportRoute::Partition {
                handle: value.statement_handle,
                partition: value.partition,
            },
            auth: value.auth,
            body: Vec::new(),
            retry_resubmit: false,
            request_id: None,
            partition: Some(value.partition),
            budget: Budget::unlimited(),
        }
    }
}

impl From<CancelHttpRequest> for PlannedTransportRequest {
    fn from(value: CancelHttpRequest) -> Self {
        Self {
            route: TransportRoute::Cancel {
                handle: value.statement_handle,
            },
            auth: value.auth,
            body: Vec::new(),
            retry_resubmit: false,
            request_id: None,
            partition: None,
            budget: Budget::unlimited(),
        }
    }
}

trait FromResponseBody: Sized {
    fn from_response(
        response: Response,
        limits: BodyLimits,
        partition: Option<u32>,
    ) -> Result<Self, TransportError>;
}

impl FromResponseBody for SubmitHttpResponse {
    fn from_response(
        response: Response,
        limits: BodyLimits,
        _partition: Option<u32>,
    ) -> Result<Self, TransportError> {
        limits.enforce_http_response_size(
            TransportRouteKind::Submit,
            response.status,
            response.body.len(),
        )?;
        Ok(Self {
            status: classify_status(StatusCode(response.status)),
            body: response.body,
        })
    }
}

impl FromResponseBody for PollHttpResponse {
    fn from_response(
        response: Response,
        limits: BodyLimits,
        _partition: Option<u32>,
    ) -> Result<Self, TransportError> {
        limits.enforce_http_response_size(
            TransportRouteKind::Poll,
            response.status,
            response.body.len(),
        )?;
        Ok(Self {
            status: classify_status(StatusCode(response.status)),
            body: response.body,
        })
    }
}

impl FromResponseBody for PartitionBody {
    fn from_response(
        response: Response,
        limits: BodyLimits,
        partition: Option<u32>,
    ) -> Result<Self, TransportError> {
        let decoded = decode_partition_response(response, limits, partition.unwrap_or_default())?;
        Ok(Self {
            status: decoded.status,
            body: decoded.body,
            compression: decoded.compression,
        })
    }
}

impl FromResponseBody for CancelHttpResponse {
    fn from_response(
        response: Response,
        limits: BodyLimits,
        _partition: Option<u32>,
    ) -> Result<Self, TransportError> {
        limits.enforce_http_response_size(
            TransportRouteKind::Cancel,
            response.status,
            response.body.len(),
        )?;
        Ok(Self {
            status: classify_status(StatusCode(response.status)),
            body: response.body,
        })
    }
}

/// Stable transport error codes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TransportErrorCode {
    /// TLS root policy refused.
    TlsRootPolicyRefused,
    /// Invalid Snowflake host or endpoint.
    InvalidSnowflakeHost,
    /// Body size limit exceeded.
    BodyLimitExceeded,
    /// Header failed validation.
    HeaderRejected,
    /// Retry budget exhausted.
    RetryBudgetExhausted,
    /// Cancelled during TCP connect or TLS handshake.
    CancelledDuringConnect,
    /// Remote cancel after submit failed.
    CancelAfterSubmitFailed,
    /// Unexpected HTTP status.
    HttpStatusUnexpected,
    /// Response decode failed.
    ResponseDecodeFailed,
    /// Gzip decode failed.
    GzipDecodeFailed,
    /// Unsupported content encoding.
    UnsupportedContentEncoding,
    /// Submit retry lacks the requestId + retry=true contract.
    NonIdempotentSubmitRetryRefused,
    /// The requested operation and concrete endpoint do not match.
    InvalidRequestRoute,
    /// Invalid partition streaming plan.
    InvalidPartitionPlan,
    /// Asupersync HTTP/network error.
    NetworkError,
}

/// Transport error with a stable code and redacted message.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransportError {
    /// Stable transport error code.
    pub code: TransportErrorCode,
    /// Redacted message.
    pub message: String,
}

impl TransportError {
    /// Create a transport error.
    #[must_use]
    pub fn new(code: TransportErrorCode, message: impl Into<String>) -> Self {
        let message = message.into();
        Self {
            code,
            message: redact(&message).into_owned(),
        }
    }

    /// Map to the shared connector error registry.
    #[must_use]
    pub fn into_snowflake_error(self) -> franken_snowflake_core::error::SnowflakeError {
        use franken_snowflake_core::error::{SnowflakeError, SnowflakeErrorCode};
        let code = match self.code {
            TransportErrorCode::RetryBudgetExhausted => SnowflakeErrorCode::RetryBudgetExhausted,
            TransportErrorCode::BodyLimitExceeded => SnowflakeErrorCode::SafetyLimitExceeded,
            TransportErrorCode::HttpStatusUnexpected | TransportErrorCode::ResponseDecodeFailed => {
                SnowflakeErrorCode::UpstreamError
            }
            TransportErrorCode::NetworkError
            | TransportErrorCode::TlsRootPolicyRefused
            | TransportErrorCode::InvalidSnowflakeHost
            | TransportErrorCode::CancelledDuringConnect
            | TransportErrorCode::CancelAfterSubmitFailed => SnowflakeErrorCode::NetworkError,
            TransportErrorCode::HeaderRejected
            | TransportErrorCode::GzipDecodeFailed
            | TransportErrorCode::UnsupportedContentEncoding
            | TransportErrorCode::NonIdempotentSubmitRetryRefused
            | TransportErrorCode::InvalidRequestRoute
            | TransportErrorCode::InvalidPartitionPlan => SnowflakeErrorCode::UsageError,
        };
        SnowflakeError::new(code, self.message)
    }
}

impl fmt::Display for TransportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:?}: {}", self.code, self.message)
    }
}

impl std::error::Error for TransportError {}

#[cfg(test)]
mod tests {
    use super::*;

    use std::collections::VecDeque;
    use std::sync::Mutex;

    fn endpoint() -> SnowflakeEndpoint {
        SnowflakeEndpoint {
            base_url: "https://xy12345.us-east-1.snowflakecomputing.com".to_string(),
            host: "xy12345.us-east-1.snowflakecomputing.com".to_string(),
        }
    }

    fn auth() -> AuthorizationDescriptor {
        auth_with_token("secret-token")
    }

    fn auth_with_token(token: &str) -> AuthorizationDescriptor {
        AuthorizationDescriptor::bearer(
            SnowflakeAuthTokenType::ProgrammaticAccessToken,
            token,
            "sha256:abc123",
        )
    }

    fn header(name: &str, value: &str) -> Vec<(String, String)> {
        vec![(name.to_string(), value.to_string())]
    }

    /// Reality-check bead F1: a CA bundle is loaded, or refused typed; the OS
    /// trust store is never a silent fallback, and verification can never be
    /// switched off for a live transport.
    #[test]
    fn pem_bundle_roots_are_loaded_or_refused() {
        let dir = std::env::temp_dir().join(format!("fsnow-pem-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let limits = BodyLimits::default();
        let missing = PemBundleHttp::from_pem_file(&dir.join("absent.pem"), &limits)
            .err()
            .unwrap();
        assert_eq!(missing.code, TransportErrorCode::TlsRootPolicyRefused);
        let empty = dir.join("empty.pem");
        std::fs::write(&empty, "not a certificate\n").unwrap();
        let refused = PemBundleHttp::from_pem_file(&empty, &limits).err().unwrap();
        assert_eq!(refused.code, TransportErrorCode::TlsRootPolicyRefused);
        // Asupersync's PEM reader itself rejects a file without a certificate;
        // either way the refusal names the bundle.
        assert!(refused.message.contains("empty.pem"), "{refused}");

        let mut config = TransportConfig::new(endpoint());
        config.tls_roots = TlsRootPolicy::TestOnlyInsecureDisabledByDefault;
        let error = SnowflakeHttpClient::for_runtime(config.clone())
            .err()
            .unwrap();
        assert_eq!(error.code, TransportErrorCode::TlsRootPolicyRefused);
        config.tls_roots = TlsRootPolicy::ExplicitPemBundle(empty);
        assert!(SnowflakeHttpClient::for_runtime(config.clone()).is_err());
        config.tls_roots = TlsRootPolicy::NativeRoots;
        assert!(SnowflakeHttpClient::for_runtime(config).is_ok());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Both live transports read up to the largest configured route limit,
    /// not Asupersync's 16 MiB default.
    #[test]
    fn live_transports_read_up_to_the_configured_body_limit() {
        let limits = BodyLimits::default();
        assert_eq!(max_response_body_bytes(&limits), 64 * 1024 * 1024);
        assert!(max_response_body_bytes(&limits) > 16 * 1024 * 1024);
        let tight = BodyLimits {
            max_partition_compressed_bytes: 1024,
            max_poll_response_bytes: 2048,
            max_submit_response_bytes: 512,
            ..limits
        };
        assert_eq!(max_response_body_bytes(&tight), 2048);
    }

    // The first partition in Snowflake's SQL API example exceeds 8 MiB.
    // https://docs.snowflake.com/en/developer-guide/sql-api/handling-responses
    #[test]
    fn completed_queries_accept_large_inline_partitions_with_bounded_control_responses() {
        let partition_and_metadata = 14_384_873 + 4096;
        let limits = BodyLimits::default();
        for route in [TransportRouteKind::Submit, TransportRouteKind::Poll] {
            assert!(
                limits
                    .enforce_http_response_size(route, 200, partition_and_metadata)
                    .is_ok()
            );
            assert!(
                limits
                    .enforce_http_response_size(route, 200, RESULT_RESPONSE_BYTES as usize + 1)
                    .is_err()
            );
            for status in [202, 401, 408, 422, 429, 500] {
                assert!(
                    limits
                        .enforce_http_response_size(route, status, CONTROL_RESPONSE_BYTES as usize)
                        .is_ok()
                );
                assert!(
                    limits
                        .enforce_http_response_size(route, status, partition_and_metadata)
                        .is_err()
                );
            }
        }
        assert!(
            limits
                .enforce_http_response_size(TransportRouteKind::Cancel, 200, partition_and_metadata)
                .is_err()
        );

        let tight = BodyLimits {
            max_submit_response_bytes: 17,
            max_poll_response_bytes: 17,
            ..limits
        };
        for status in [200, 202] {
            for route in [TransportRouteKind::Submit, TransportRouteKind::Poll] {
                assert!(tight.enforce_http_response_size(route, status, 17).is_ok());
                assert!(tight.enforce_http_response_size(route, status, 18).is_err());
            }
        }
    }

    #[cfg(feature = "testkit-endpoint")]
    #[test]
    fn testkit_loopback_accepts_only_loopback_https_with_a_port() {
        let ok = SnowflakeEndpoint::parse_testkit_loopback("https://127.0.0.1:8443/").unwrap();
        assert_eq!(ok.base_url(), "https://127.0.0.1:8443");
        assert!(SnowflakeEndpoint::parse_testkit_loopback("https://localhost:9").is_ok());
        for refused in [
            "http://127.0.0.1:8443",
            "https://127.0.0.1",
            "https://127.0.0.1:0",
            "https://10.0.0.1:8443",
            "https://xy123.snowflakecomputing.com:443",
            "https://127.0.0.1:8443/path",
            "https://user@127.0.0.1:8443",
        ] {
            assert!(
                SnowflakeEndpoint::parse_testkit_loopback(refused).is_err(),
                "{refused} must be refused"
            );
        }
        // The production parser still refuses loopback.
        assert!(SnowflakeEndpoint::parse("https://127.0.0.1:8443").is_err());
    }

    #[test]
    fn endpoint_requires_https_and_rejects_credentials() -> Result<(), String> {
        assert!(SnowflakeEndpoint::parse("http://xy123.snowflakecomputing.com").is_err());
        assert!(SnowflakeEndpoint::parse("https://user@xy123.snowflakecomputing.com").is_err());
        assert!(SnowflakeEndpoint::parse("https://xy123.snowflakecomputing.com?role=x").is_err());
        assert!(SnowflakeEndpoint::parse("https://xy123.snowflakecomputing.com/proxy").is_err());
        assert!(SnowflakeEndpoint::parse("https://attacker.example.com").is_err());
        let parsed = SnowflakeEndpoint::parse("https://xy123.snowflakecomputing.com/")
            .map_err(|e| format!("valid endpoint failed: {e}"))?;
        assert_eq!(parsed.base_url(), "https://xy123.snowflakecomputing.com");
        let parsed_upper = SnowflakeEndpoint::parse("HTTPS://XY123.SNOWFLAKECOMPUTING.COM/")
            .map_err(|e| format!("valid uppercase endpoint failed: {e}"))?;
        assert_eq!(
            parsed_upper.base_url(),
            "https://xy123.snowflakecomputing.com"
        );
        assert_eq!(parsed_upper.host(), "xy123.snowflakecomputing.com");
        Ok(())
    }

    #[test]
    fn route_urls_are_canonical() {
        let request_id = RequestId::new("req-123");
        let handle = StatementHandle::new("stmt-456");
        assert_eq!(
            endpoint().route_url(&TransportRoute::SubmitRetry { request_id }),
            "https://xy12345.us-east-1.snowflakecomputing.com/api/v2/statements?requestId=req-123&retry=true"
        );
        assert_eq!(
            endpoint().route_url(&TransportRoute::Partition {
                handle,
                partition: 7,
            }),
            "https://xy12345.us-east-1.snowflakecomputing.com/api/v2/statements/stmt-456?partition=7"
        );
    }

    #[test]
    fn route_components_are_percent_encoded() {
        let request_id = RequestId::new("req-123&retry=false");
        let handle = StatementHandle::new("stmt/456?partition=9#frag");

        assert_eq!(
            endpoint().route_url(&TransportRoute::SubmitRetry { request_id }),
            "https://xy12345.us-east-1.snowflakecomputing.com/api/v2/statements?requestId=req-123%26retry%3Dfalse&retry=true"
        );
        assert_eq!(
            endpoint().route_url(&TransportRoute::Poll {
                handle: handle.clone(),
            }),
            "https://xy12345.us-east-1.snowflakecomputing.com/api/v2/statements/stmt%2F456%3Fpartition%3D9%23frag"
        );
        assert_eq!(
            endpoint().route_url(&TransportRoute::Cancel { handle }),
            "https://xy12345.us-east-1.snowflakecomputing.com/api/v2/statements/stmt%2F456%3Fpartition%3D9%23frag/cancel"
        );
    }

    #[test]
    fn submit_query_values_are_percent_encoded() {
        let route = TransportRoute::SubmitWithQuery {
            query: vec![
                ("requestId", "req-123&retry=false".to_owned()),
                ("retry", "true".to_owned()),
                ("nullable", "false".to_owned()),
            ],
        };

        assert_eq!(
            endpoint().route_url(&route),
            "https://xy12345.us-east-1.snowflakecomputing.com/api/v2/statements?requestId=req-123%26retry%3Dfalse&retry=true&nullable=false"
        );
        assert!(route.has_retry_contract());
    }

    #[test]
    fn auth_debug_redacts_secret_bearer() {
        let rendered = format!("{:?}", auth());
        assert!(rendered.contains("sha256:abc123"));
        assert!(!rendered.contains("secret-token"));
    }

    #[test]
    fn auth_headers_wire_token_type_without_logging_secret() -> Result<(), String> {
        let headers = auth()
            .wire_headers()
            .map_err(|e| format!("wire_headers failed: {e}"))?;
        assert!(
            headers
                .iter()
                .any(|h| { h.name == HEADER_AUTHORIZATION && h.value == "Bearer secret-token" })
        );
        assert!(
            headers
                .iter()
                .any(|h| { h.name == HEADER_TOKEN_TYPE && h.value == "PROGRAMMATIC_ACCESS_TOKEN" })
        );
        Ok(())
    }

    #[test]
    fn wire_request_and_header_debug_redact_authorization_bearer() -> Result<(), String> {
        let token = "sfpat_http_debug_secret_123";
        let client = SnowflakeHttpClient::new(
            TransportConfig::new(endpoint()),
            AsupersyncHttpClient::new(),
        );
        let request = SubmitHttpRequest {
            route: TransportRoute::Submit,
            auth: auth_with_token(token),
            body: b"{}".to_vec(),
            retry_resubmit: false,
        };
        let plan = client
            .submit_plan(&request)
            .map_err(|e| format!("submit plan failed: {e}"))?;
        let authorization = plan
            .headers
            .iter()
            .find(|header| header.name == HEADER_AUTHORIZATION)
            .ok_or_else(|| "authorization header not found".to_string())?;

        assert_eq!(authorization.value, format!("Bearer {token}"));

        for rendered in [
            format!("{authorization:?}"),
            format!("{:?}", plan.headers),
            format!("{plan:?}"),
            serde_json::to_string(authorization)
                .map_err(|e| format!("header json serialization failed: {e}"))?,
        ] {
            assert!(
                !rendered.contains(token),
                "diagnostic surface leaked bearer token: {rendered}"
            );
            assert!(rendered.contains(REDACTION_PLACEHOLDER));
        }
        Ok(())
    }

    #[test]
    fn body_bearing_debug_surfaces_only_report_lengths() {
        let secret_body = b"sfpat_http_body_secret_123".to_vec();
        let decimal_secret_prefix = "115, 102, 112, 97, 116";
        let compression = CompressionEvidence {
            content_encoding: ContentEncoding::Identity,
            compressed_bytes: secret_body.len() as u64,
            uncompressed_bytes: secret_body.len() as u64,
        };
        let decoded = DecodedPartition {
            partition: 0,
            body: secret_body.clone(),
            compression,
        };
        let stream = PartitionStreamRequest {
            auth: auth(),
            statement_handle: StatementHandle::new("stmt-1"),
            first_partition: 1,
            end_partition_exclusive: 1,
            max_concurrent_fetches: 1,
            child_budget: Budget::unlimited(),
            remote_cancel_on_local_cancel: false,
            seed_partitions: vec![decoded.clone()],
        };

        for rendered in [
            format!(
                "{:?}",
                SubmitHttpRequest {
                    route: TransportRoute::Submit,
                    auth: auth(),
                    body: secret_body.clone(),
                    retry_resubmit: false,
                }
            ),
            format!(
                "{:?}",
                SubmitHttpResponse {
                    status: StatusClass::Completed,
                    body: secret_body.clone(),
                }
            ),
            format!(
                "{:?}",
                PollHttpResponse {
                    status: StatusClass::Running,
                    body: secret_body.clone(),
                }
            ),
            format!(
                "{:?}",
                PartitionBody {
                    status: StatusClass::Completed,
                    body: secret_body.clone(),
                    compression,
                }
            ),
            format!(
                "{:?}",
                CancelHttpResponse {
                    status: StatusClass::Completed,
                    body: secret_body.clone(),
                }
            ),
            format!("{decoded:?}"),
            format!("{stream:?}"),
        ] {
            assert!(
                !rendered.contains("sfpat_http_body_secret_123"),
                "debug surface leaked body as text: {rendered}"
            );
            assert!(
                !rendered.contains(decimal_secret_prefix),
                "debug surface leaked body as reconstructable bytes: {rendered}"
            );
            assert!(rendered.contains("body_len"));
        }
    }

    #[test]
    fn transport_error_constructor_redacts_secret_shaped_messages() -> Result<(), String> {
        let token = "ghp_httpTransportSecret0123";
        let error = TransportError::new(
            TransportErrorCode::NetworkError,
            format!("connect failed with token={token}"),
        );

        for rendered in [
            error.message.clone(),
            error.to_string(),
            serde_json::to_string(&error).map_err(|e| format!("error json failed: {e}"))?,
            format!("{error:?}"),
        ] {
            assert!(
                !rendered.contains(token),
                "transport error leaked secret-shaped token: {rendered}"
            );
            assert!(rendered.contains(REDACTION_PLACEHOLDER));
        }
        Ok(())
    }

    #[test]
    fn body_limits_refuse_oversize_submit_request() {
        let limits = BodyLimits {
            max_submit_request_bytes: 3,
            ..BodyLimits::default()
        };
        assert!(limits.enforce(TransportRouteKind::Submit, 4).is_err());
        assert!(limits.enforce(TransportRouteKind::Poll, 4).is_ok());
    }

    #[test]
    fn partition_limits_count_both_compressed_and_uncompressed() {
        let limits = BodyLimits {
            max_partition_compressed_bytes: 10,
            max_partition_uncompressed_bytes: 20,
            ..BodyLimits::default()
        };
        assert!(limits.enforce_partition_sizes(10, 20).is_ok());
        assert!(limits.enforce_partition_sizes(11, 20).is_err());
        assert!(limits.enforce_partition_sizes(10, 21).is_err());
    }

    #[test]
    fn configured_body_limits_map_to_safety_refusals() {
        use franken_snowflake_core::error::SnowflakeErrorCode;

        let limits = BodyLimits {
            max_submit_request_bytes: 2,
            max_submit_response_bytes: 3,
            max_poll_response_bytes: 4,
            max_partition_compressed_bytes: 5,
            max_partition_uncompressed_bytes: 6,
        };
        for refused in [
            limits.enforce(TransportRouteKind::Submit, 3),
            limits.enforce_response_size(TransportRouteKind::Submit, 4),
            limits.enforce_response_size(TransportRouteKind::Poll, 5),
            limits.enforce_response_size(TransportRouteKind::Cancel, 5),
            limits.enforce_response_size(TransportRouteKind::Partition, 6),
            limits.enforce_partition_sizes(6, 0),
            limits.enforce_partition_sizes(5, 7),
        ] {
            let error = refused.expect_err("the configured byte ceiling was exceeded");
            assert_eq!(error.code, TransportErrorCode::BodyLimitExceeded);
            assert_eq!(
                error.into_snowflake_error().code,
                SnowflakeErrorCode::SafetyLimitExceeded
            );
        }
    }

    #[test]
    fn retry_after_wins_before_exponential_jitter() -> Result<(), String> {
        let policy = RetryPolicy::default();
        let request_id = RequestId::new("req-123");
        assert_eq!(
            policy.delay_for(Some(&request_id), TransportRouteKind::Poll, 1, Some(500), 0),
            Some(Duration::from_millis(500))
        );
        let exponential = policy
            .delay_for(Some(&request_id), TransportRouteKind::Poll, 2, None, 0)
            .ok_or_else(|| "expected exponential delay".to_string())?;
        assert!(exponential >= Duration::from_millis(200));
        assert!(exponential <= Duration::from_millis(230));
        Ok(())
    }

    #[test]
    fn retry_after_delta_seconds_form_is_clock_independent() {
        assert_eq!(retry_after_ms(&header("Retry-After", "5")), Some(5_000));
        assert_eq!(retry_after_ms(&header("Retry-After", "0")), Some(0));
        assert_eq!(retry_after_ms(&header("Retry-After", "not-a-value")), None);
    }

    #[test]
    fn retry_after_http_date_formats_parse_to_unix_seconds() {
        // All three RFC 7231 date forms denote 2015-10-21T07:28:00Z. Parsing is a
        // pure function (no clock) and must accept IMF-fixdate, RFC-850, and
        // asctime forms identically.
        for raw in [
            "Wed, 21 Oct 2015 07:28:00 GMT",
            "Wednesday, 21-Oct-15 07:28:00 GMT",
            "Wed Oct 21 07:28:00 2015",
        ] {
            assert_eq!(parse_http_date_unix_seconds(raw), Some(1_445_412_480));
        }
    }

    #[test]
    fn retry_after_http_date_is_measured_against_absolute_wall_clock() -> Result<(), String> {
        // Regression: an HTTP-date `Retry-After` must be differenced against
        // absolute Unix time, not asupersync's process-relative `wall_now()`. A
        // date already in the past yields a zero delay. Under the old
        // process-relative clock (≈ seconds since process start) the same past
        // date produced a ~decades-long bogus delay that blew the retry budget and
        // aborted retries on the first attempt — so this would have returned a huge
        // value, not `Some(0)`.
        for raw in [
            "Wed, 21 Oct 2015 07:28:00 GMT",
            "Wednesday, 21-Oct-15 07:28:00 GMT",
            "Wed Oct 21 07:28:00 2015",
        ] {
            assert_eq!(retry_after_ms(&header("Retry-After", raw)), Some(0));
        }

        // A clearly-future date yields a positive (non-zero) delay rather than the
        // saturated-to-zero past case, confirming the sign of the difference is
        // correct.
        let delay = retry_after_ms(&header("Retry-After", "Fri, 31 Dec 2100 23:59:59 GMT"))
            .ok_or_else(|| "expected future date delay".to_string())?;
        assert!(
            delay > 0,
            "future date must yield a positive delay, got {delay}"
        );
        Ok(())
    }

    #[test]
    fn retry_budget_stops_before_sleeping_past_total_budget() {
        let policy = RetryPolicy {
            total_budget_ms: 50,
            ..RetryPolicy::default()
        };
        assert_eq!(
            policy.delay_for(None, TransportRouteKind::Poll, 1, Some(100), 0),
            None
        );
    }

    #[test]
    fn retry_decision_charges_each_delay_once() -> Result<(), String> {
        let policy = RetryPolicy {
            max_attempts: 4,
            base_delay_ms: 25,
            max_delay_ms: 100,
            total_budget_ms: 75,
            respect_retry_after: false,
            deterministic_jitter: false,
        };
        let first = policy
            .next_retry(None, TransportRouteKind::Poll, 1, None, 0)
            .ok_or_else(|| "expected first retry".to_string())?;
        assert_eq!(first.delay, Duration::from_millis(25));
        assert_eq!(first.spent_after_ms, 25);

        let second = policy
            .next_retry(
                None,
                TransportRouteKind::Poll,
                2,
                None,
                first.spent_after_ms,
            )
            .ok_or_else(|| "expected second retry".to_string())?;
        assert_eq!(second.delay, Duration::from_millis(50));
        assert_eq!(second.spent_after_ms, 75);

        assert_eq!(
            policy.next_retry(
                None,
                TransportRouteKind::Poll,
                3,
                None,
                second.spent_after_ms
            ),
            None
        );
        Ok(())
    }

    #[test]
    fn attempt_budget_meets_parent_child_and_attempt_quota_once() {
        let parent = Budget::new()
            .with_deadline(Time::from_secs(30))
            .with_poll_quota(10)
            .with_cost_quota(100)
            .with_priority(1);
        let child = Budget::new()
            .with_deadline(Time::from_secs(20))
            .with_poll_quota(8)
            .with_cost_quota(50)
            .with_priority(9);
        let policy = RetryPolicy {
            max_attempts: 4,
            ..RetryPolicy::default()
        };

        let effective = policy.attempt_budget(parent, child, 2);
        let expected = parent
            .meet(child)
            .meet(Budget::new().with_poll_quota(3).with_priority(0));

        assert_eq!(effective, expected);
        assert_eq!(effective.deadline, Some(Time::from_secs(20)));
        assert_eq!(effective.poll_quota, 3);
        assert_eq!(effective.cost_quota, Some(50));
        assert_eq!(effective.priority, 9);
    }

    #[test]
    fn partition_stream_child_budget_flows_to_internal_partition_plan() {
        let parent = Budget::new().with_poll_quota(10).with_cost_quota(100);
        let child = Budget::new().with_poll_quota(2).with_cost_quota(40);
        let planned =
            PlannedTransportRequest::partition(auth(), StatementHandle::new("stmt-1"), 7, child);

        assert_eq!(planned.partition, Some(7));
        assert_eq!(planned.budget, child);
        assert_eq!(
            RetryPolicy::default().attempt_budget(parent, planned.budget, 1),
            parent
                .meet(child)
                .meet(Budget::new().with_poll_quota(RetryPolicy::default().max_attempts))
        );
    }

    #[test]
    fn effective_budget_drives_timeout_and_exhaustion_reason() -> Result<(), String> {
        let now = Time::from_secs(10);
        let bounded = Budget::new().with_deadline(Time::from_secs(12));
        assert_eq!(
            budget_timeout_at(bounded, now),
            Some(Duration::from_secs(2))
        );
        assert!(
            budget_exhaustion_reason_at(Budget::new().with_deadline(Time::from_secs(10)), now)
                .ok_or_else(|| "expected deadline exhausted reason".to_string())?
                .is_kind(CancelKind::Deadline)
        );
        assert!(
            budget_exhaustion_reason_at(Budget::new().with_poll_quota(0), now)
                .ok_or_else(|| "expected poll quota exhausted reason".to_string())?
                .is_kind(CancelKind::PollQuota)
        );
        assert!(
            budget_exhaustion_reason_at(Budget::new().with_cost_quota(0), now)
                .ok_or_else(|| "expected cost budget exhausted reason".to_string())?
                .is_kind(CancelKind::CostBudget)
        );
        Ok(())
    }

    #[test]
    fn status_classification_keeps_202_and_429_distinct() {
        assert_eq!(classify_status(StatusCode(200)), StatusClass::Completed);
        assert_eq!(classify_status(StatusCode(202)), StatusClass::Running);
        assert_eq!(classify_status(StatusCode(401)), StatusClass::Unauthorized);
        assert_eq!(classify_status(StatusCode(403)), StatusClass::Unexpected);
        assert_eq!(
            classify_status(StatusCode(408)),
            StatusClass::StatementTimeout
        );
        assert_eq!(classify_status(StatusCode(422)), StatusClass::QueryFailure);
        assert_eq!(classify_status(StatusCode(429)), StatusClass::RateLimited);
        assert_eq!(
            classify_status(StatusCode(503)),
            StatusClass::ServerErrorRetryable
        );
    }

    #[test]
    fn statement_timeout_408_is_not_retried() {
        // Regression: a 408 statement timeout is terminal, never retried — it
        // would just time out again. Only transient overload/5xx retry. Matches
        // the authoritative sqlapi ResponseClass::is_retryable.
        assert!(!is_retryable_status(408));
        assert!(is_retryable_status(429));
        assert!(is_retryable_status(500));
        assert!(is_retryable_status(503));
        // Terminal/success statuses are never retried.
        assert!(!is_retryable_status(200));
        assert!(!is_retryable_status(422));
        assert!(!is_retryable_status(404));
    }

    #[test]
    fn content_encoding_fails_closed() -> Result<(), String> {
        assert_eq!(
            ContentEncoding::parse(None).map_err(|e| format!("identity parse failed: {e}"))?,
            ContentEncoding::Identity
        );
        assert_eq!(
            ContentEncoding::parse(Some("gzip")).map_err(|e| format!("gzip parse failed: {e}"))?,
            ContentEncoding::Gzip
        );
        assert!(ContentEncoding::parse(Some("br")).is_err());
        Ok(())
    }

    #[test]
    fn submit_retry_requires_idempotency_contract() {
        let client = SnowflakeHttpClient::new(
            TransportConfig::new(endpoint()),
            AsupersyncHttpClient::new(),
        );
        let request = SubmitHttpRequest {
            route: TransportRoute::Submit,
            auth: auth(),
            body: b"{}".to_vec(),
            retry_resubmit: true,
        };
        assert!(client.submit_plan(&request).is_err());
        let request = SubmitHttpRequest {
            route: TransportRoute::SubmitRetry {
                request_id: RequestId::new("req-123"),
            },
            auth: auth(),
            body: b"{}".to_vec(),
            retry_resubmit: true,
        };
        assert!(client.submit_plan(&request).is_ok());
    }

    #[test]
    fn plain_submit_post_is_not_blindly_retried_but_cancel_is_retry_safe() {
        assert_eq!(SNOWFLAKE_SQL_API_RESUBMIT_DOC_CONSULTED, "2026-06-25");
        assert!(
            SNOWFLAKE_SQL_API_RESUBMIT_DOC_URL
                .contains("/developer-guide/sql-api/submitting-requests")
        );
        assert!(is_retryable_status(503));
        assert!(is_retryable_status(429));

        assert!(!route_allows_automatic_retry(&TransportRoute::Submit));
        assert!(route_allows_automatic_retry(&TransportRoute::SubmitRetry {
            request_id: RequestId::new("req-123")
        }));
        assert!(route_allows_automatic_retry(&TransportRoute::Poll {
            handle: StatementHandle::new("stmt-1")
        }));
        assert!(route_allows_automatic_retry(&TransportRoute::Partition {
            handle: StatementHandle::new("stmt-1"),
            partition: 1,
        }));
        assert!(route_allows_automatic_retry(&TransportRoute::Cancel {
            handle: StatementHandle::new("stmt-1")
        }));
    }

    #[test]
    fn wire_plan_adds_json_headers() -> Result<(), String> {
        let client = SnowflakeHttpClient::new(
            TransportConfig::new(endpoint()),
            AsupersyncHttpClient::new(),
        );
        let request = SubmitHttpRequest {
            route: TransportRoute::Submit,
            auth: auth(),
            body: b"{}".to_vec(),
            retry_resubmit: false,
        };
        let plan = client
            .submit_plan(&request)
            .map_err(|e| format!("submit plan failed: {e}"))?;
        assert_eq!(plan.method, Method::Post);
        assert!(plan.headers.iter().any(|h| h.name == HEADER_ACCEPT));
        assert!(plan.headers.iter().any(|h| h.name == HEADER_CONTENT_TYPE));
        Ok(())
    }

    /// Every route names the application once, the way the SQL API requires.
    /// The raw transport receives the header too, so the CA-bundle path (which
    /// adds no default of its own) sends it.
    #[test]
    fn every_route_names_the_application_in_user_agent() -> Result<(), String> {
        let client = SnowflakeHttpClient::new(
            TransportConfig::new(endpoint()),
            AsupersyncHttpClient::new(),
        );
        let handle = StatementHandle::new("stmt-1");
        let routes = [
            TransportRoute::Submit,
            TransportRoute::Poll {
                handle: handle.clone(),
            },
            TransportRoute::Partition {
                handle: handle.clone(),
                partition: 1,
            },
            TransportRoute::Cancel { handle },
        ];
        for route in routes {
            let kind = route.kind();
            let body = if kind.method() == Method::Post {
                b"{}".to_vec()
            } else {
                Vec::new()
            };
            let wire = client
                .wire_request(kind, route, body, &auth(), false)
                .map_err(|error| format!("{kind:?}: {error}"))?;
            let agents: Vec<&str> = wire
                .headers
                .iter()
                .filter(|header| header.name.eq_ignore_ascii_case("user-agent"))
                .map(|header| header.value.as_str())
                .collect();
            assert_eq!(agents, [USER_AGENT], "{kind:?}");
        }
        assert_eq!(USER_AGENT, format!("franken-snowflake/{VERSION}"));
        Ok(())
    }

    #[test]
    fn partition_wire_plan_advertises_gzip() -> Result<(), String> {
        let client = SnowflakeHttpClient::new(
            TransportConfig::new(endpoint()),
            AsupersyncHttpClient::new(),
        );
        let request = PartitionHttpRequest {
            auth: auth(),
            statement_handle: StatementHandle::new("stmt-1"),
            partition: 2,
        };
        let plan = client
            .partition_plan(&request)
            .map_err(|e| format!("partition plan failed: {e}"))?;
        assert!(
            plan.headers
                .iter()
                .any(|h| h.name == HEADER_ACCEPT_ENCODING && h.value == PARTITION_ACCEPT_ENCODING)
        );
        Ok(())
    }

    #[test]
    fn gzip_partition_response_is_decoded_with_evidence() -> Result<(), String> {
        use asupersync::http::compress::{Compressor, GzipCompressor};

        let mut compressed = Vec::new();
        let mut compressor = GzipCompressor::new();
        compressor
            .compress(br#"{"data":[["one"]]}"#, &mut compressed)
            .map_err(|e| format!("compress failed: {e}"))?;
        compressor
            .finish(&mut compressed)
            .map_err(|e| format!("finish failed: {e}"))?;

        let response =
            Response::new(200, "OK", compressed.clone()).with_header("content-encoding", "gzip");
        let body = PartitionBody::from_response(response, BodyLimits::default(), Some(1))
            .map_err(|e| format!("decode failed: {e}"))?;
        assert_eq!(body.body, br#"{"data":[["one"]]}"#);
        assert_eq!(body.compression.content_encoding, ContentEncoding::Gzip);
        assert_eq!(body.compression.compressed_bytes, compressed.len() as u64);
        assert_eq!(
            body.compression.uncompressed_bytes,
            br#"{"data":[["one"]]}"#.len() as u64
        );
        Ok(())
    }

    #[test]
    fn decoded_partition_limits_preserve_exact_bounds_for_identity_and_gzip() {
        use asupersync::http::compress::{Compressor, GzipCompressor};
        use franken_snowflake_core::error::SnowflakeErrorCode;

        let input = br#"{"data":[["a private result value"]]}"#;
        let mut compressed = Vec::new();
        let mut compressor = GzipCompressor::new();
        compressor
            .compress(input, &mut compressed)
            .expect("compress fixture");
        compressor.finish(&mut compressed).expect("finish fixture");
        let length = input.len() as u64;
        for gzip in [false, true] {
            for cap in [0, length - 1, length, length + 1] {
                let response = if gzip {
                    Response::new(200, "OK", compressed.clone())
                        .with_header("content-encoding", "gzip")
                } else {
                    Response::new(200, "OK", input.to_vec())
                };
                let limits = BodyLimits {
                    max_partition_uncompressed_bytes: cap,
                    ..BodyLimits::default()
                };
                let decoded = PartitionBody::from_response(response, limits, Some(1));
                if cap >= length {
                    let body = decoded.expect("an exact allowance accepts the whole body");
                    assert_eq!(body.body, input);
                    assert_eq!(body.compression.uncompressed_bytes, length);
                } else {
                    let error = decoded.expect_err("decompression must stop at its allowance");
                    assert_eq!(
                        error.code,
                        TransportErrorCode::BodyLimitExceeded,
                        "gzip={gzip}, cap={cap}: {error:?}"
                    );
                    assert!(!error.message.contains("private result value"));
                    assert_eq!(
                        error.into_snowflake_error().code,
                        SnowflakeErrorCode::SafetyLimitExceeded
                    );
                }
            }
        }
    }

    #[test]
    fn corrupt_or_truncated_gzip_remains_a_decode_failure() {
        use asupersync::http::compress::{Compressor, GzipCompressor};
        use franken_snowflake_core::error::SnowflakeErrorCode;

        let input = br#"{"data":[["one"]]}"#;
        let mut compressed = Vec::new();
        let mut compressor = GzipCompressor::new();
        compressor
            .compress(input, &mut compressed)
            .expect("compress fixture");
        compressor.finish(&mut compressed).expect("finish fixture");
        let mut corrupt_crc = compressed.clone();
        let crc_offset = corrupt_crc.len() - 8;
        corrupt_crc[crc_offset] ^= 0xff;
        let truncated = compressed[..compressed.len() - 4].to_vec();
        for body in [b"not a gzip stream".to_vec(), corrupt_crc, truncated] {
            let response = Response::new(200, "OK", body).with_header("content-encoding", "gzip");
            let limits = BodyLimits {
                max_partition_uncompressed_bytes: 1024,
                ..BodyLimits::default()
            };
            let error = PartitionBody::from_response(response, limits, Some(1))
                .expect_err("invalid gzip cannot be accepted");
            assert_eq!(error.code, TransportErrorCode::GzipDecodeFailed);
            assert_eq!(
                error.into_snowflake_error().code,
                SnowflakeErrorCode::UsageError,
                "corruption retains its existing error mapping, not a budget refusal"
            );
        }
    }

    #[test]
    fn compressed_partition_limit_is_checked_before_gzip_decode() {
        let response = Response::new(200, "OK", b"not a valid gzip body".to_vec())
            .with_header("content-encoding", "gzip");
        let limits = BodyLimits {
            max_partition_compressed_bytes: 3,
            ..BodyLimits::default()
        };

        let error = PartitionBody::from_response(response, limits, Some(1))
            .expect_err("compressed limit should fail before gzip decode");

        assert_eq!(error.code, TransportErrorCode::BodyLimitExceeded);
        assert!(error.message.contains("compressed partition"));
    }

    /// A scripted raw transport: answers each `send` from a queue and records
    /// every request the retry loop actually issued.
    struct ScriptedRaw {
        responses: Mutex<VecDeque<Result<Response, AsupersyncClientError>>>,
        requests: Mutex<Vec<RecordedRequest>>,
        /// Cancel this context from inside `send` (an in-flight cancellation).
        cancel_in_flight: Option<Cx>,
    }

    #[derive(Clone, Debug)]
    struct RecordedRequest {
        cx: Cx,
        ambient_capabilities: Option<asupersync::cx::CapabilitySnapshot>,
        method: Method,
        url: String,
        headers: Vec<(String, String)>,
        body: Vec<u8>,
        timeout: Option<Duration>,
    }

    impl ScriptedRaw {
        fn new(responses: Vec<Result<Response, AsupersyncClientError>>) -> Self {
            Self {
                responses: Mutex::new(responses.into()),
                requests: Mutex::new(Vec::new()),
                cancel_in_flight: None,
            }
        }

        fn requests(&self) -> Vec<RecordedRequest> {
            self.requests.lock().expect("request log lock").clone()
        }
    }

    impl RawHttp for ScriptedRaw {
        async fn send(
            &self,
            cx: &Cx,
            method: Method,
            url: String,
            headers: Vec<(String, String)>,
            body: Vec<u8>,
            timeout: Option<Duration>,
        ) -> Result<Response, AsupersyncClientError> {
            self.requests
                .lock()
                .expect("request log lock")
                .push(RecordedRequest {
                    cx: cx.clone(),
                    ambient_capabilities: Cx::current().map(|cx| cx.capabilities()),
                    method,
                    url,
                    headers,
                    body,
                    timeout,
                });
            if let Some(cx) = &self.cancel_in_flight {
                cx.cancel_with(
                    CancelKind::User,
                    Some("cancelled while the request was in flight"),
                );
            }
            self.responses
                .lock()
                .expect("response script lock")
                .pop_front()
                .unwrap_or_else(|| {
                    Err(AsupersyncClientError::Io(std::io::Error::other(
                        "scripted transport exhausted",
                    )))
                })
        }
    }

    fn fast_retry_config(max_attempts: u32) -> TransportConfig {
        TransportConfig {
            retry: RetryPolicy {
                max_attempts,
                base_delay_ms: 1,
                max_delay_ms: 1,
                total_budget_ms: 1_000,
                respect_retry_after: true,
                deterministic_jitter: true,
            },
            ..TransportConfig::new(endpoint())
        }
    }

    fn scripted_client(
        max_attempts: u32,
        responses: Vec<Result<Response, AsupersyncClientError>>,
    ) -> SnowflakeHttpClient<ScriptedRaw> {
        SnowflakeHttpClient::new(fast_retry_config(max_attempts), ScriptedRaw::new(responses))
    }

    fn ok_json(status: u16, body: &str) -> Result<Response, AsupersyncClientError> {
        Ok(Response::new(status, "scripted", body.as_bytes().to_vec())
            .with_header("content-type", "application/json"))
    }

    fn network_error() -> Result<Response, AsupersyncClientError> {
        Err(AsupersyncClientError::Io(std::io::Error::other(
            "connection reset by peer",
        )))
    }

    fn retry_submit(request_id: &str) -> SubmitHttpRequest {
        SubmitHttpRequest {
            route: TransportRoute::SubmitRetry {
                request_id: RequestId::new(request_id),
            },
            auth: auth(),
            body: b"{\"statement\":\"select 1\"}".to_vec(),
            retry_resubmit: true,
        }
    }

    fn poll_request() -> PollHttpRequest {
        PollHttpRequest {
            auth: auth(),
            statement_handle: StatementHandle::new("stmt-poll-1"),
        }
    }

    #[test]
    fn execute_retries_a_429_by_resubmitting_the_same_request_id_with_retry_true() {
        asupersync::test_utils::run_test(|| async {
            let client = scripted_client(
                4,
                vec![
                    Ok(Response::new(429, "Too Many Requests", Vec::new())
                        .with_header("Retry-After", "0")),
                    ok_json(202, "{\"statementHandle\":\"h1\"}"),
                ],
            );
            let cx = Cx::for_testing();
            let outcome = client
                .submit_statement(&cx, retry_submit("req-idem-1"))
                .await;
            let response = match outcome {
                TransportOutcome::Ok(response) => response,
                other => {
                    assert!(
                        matches!(other, TransportOutcome::Ok(_)),
                        "expected a submit response, got {other:?}"
                    );
                    return;
                }
            };
            assert_eq!(response.status, StatusClass::Running);
            let requests = client.client.requests();
            assert_eq!(requests.len(), 2, "one 429 then one resubmit");
            for request in &requests {
                assert_eq!(request.method, Method::Post);
                assert!(
                    request.url.contains("requestId=req-idem-1"),
                    "{}",
                    request.url
                );
                assert!(request.url.contains("retry=true"), "{}", request.url);
                assert!(
                    request.headers.iter().any(
                        |(name, value)| name == "Authorization" && value.starts_with("Bearer ")
                    ),
                    "bearer header present on every attempt"
                );
            }
            // The resubmit is byte-identical to the original: same URL, same body,
            // and with an unlimited budget each attempt carries only the
            // default exchange bound.
            assert_eq!(requests[0].url, requests[1].url);
            assert_eq!(requests[0].body, requests[1].body);
            assert!(
                requests
                    .iter()
                    .all(|request| request.timeout == Some(DEFAULT_ATTEMPT_TIMEOUT))
            );
        });
    }

    #[test]
    fn execute_refuses_to_auto_retry_a_bare_submit_on_a_retryable_status() {
        asupersync::test_utils::run_test(|| async {
            let client = scripted_client(
                4,
                vec![Ok(Response::new(503, "Service Unavailable", Vec::new()))],
            );
            let cx = Cx::for_testing();
            let outcome = client
                .submit_statement(
                    &cx,
                    SubmitHttpRequest {
                        route: TransportRoute::Submit,
                        auth: auth(),
                        body: b"{}".to_vec(),
                        retry_resubmit: false,
                    },
                )
                .await;
            let error = match outcome {
                TransportOutcome::Err(error) => error,
                other => {
                    assert!(
                        matches!(other, TransportOutcome::Err(_)),
                        "expected a typed refusal, got {other:?}"
                    );
                    return;
                }
            };
            assert!(
                error.message.contains("requestId plus retry=true"),
                "{}",
                error.message
            );
            assert_eq!(
                client.client.requests().len(),
                1,
                "no second attempt was sent"
            );
        });
    }

    #[test]
    fn ambiguous_submit_contracts_never_authorize_another_post() {
        asupersync::test_utils::run_test(|| async {
            let mut routes = vec![TransportRoute::SubmitRetry {
                request_id: RequestId::new(""),
            }];
            for (key, value) in [
                ("requestId", "another-id"),
                ("requestId", "req-1"),
                ("REQUESTID", ""),
                ("retry", "false"),
                ("Retry", "false"),
            ] {
                routes.push(TransportRoute::SubmitWithQuery {
                    query: vec![
                        ("requestId", "req-1".into()),
                        ("retry", "true".into()),
                        (key, value.into()),
                    ],
                });
            }
            for route in routes {
                for retry_resubmit in [false, true] {
                    for failure in [ok_json(503, "{}"), network_error()] {
                        let client = scripted_client(4, vec![failure, ok_json(202, "{}")]);
                        let request = SubmitHttpRequest {
                            route: route.clone(),
                            auth: auth(),
                            body: br#"{"statement":"insert into t values (1)"}"#.to_vec(),
                            retry_resubmit,
                        };
                        assert_eq!(client.submit_plan(&request).is_err(), retry_resubmit);
                        let outcome = client.submit_statement(&Cx::for_testing(), request).await;
                        assert!(matches!(outcome, TransportOutcome::Err(_)), "{outcome:?}");
                        assert_eq!(client.client.requests().len(), usize::from(!retry_resubmit));
                    }
                }
            }
        });
    }

    #[test]
    fn submit_refuses_every_non_submit_endpoint_before_io() {
        asupersync::test_utils::run_test(|| async {
            let handle = StatementHandle::new("stmt-existing");
            for route in [
                TransportRoute::Poll {
                    handle: handle.clone(),
                },
                TransportRoute::Partition {
                    handle: handle.clone(),
                    partition: 1,
                },
                TransportRoute::Cancel { handle },
            ] {
                let client = scripted_client(4, vec![ok_json(200, "{}")]);
                let request = SubmitHttpRequest {
                    route,
                    auth: auth(),
                    body: b"{}".to_vec(),
                    retry_resubmit: false,
                };
                assert!(matches!(client.submit_plan(&request), Err(error)
                    if error.code == TransportErrorCode::InvalidRequestRoute));
                let outcome = client.submit_statement(&Cx::for_testing(), request).await;
                assert!(matches!(outcome, TransportOutcome::Err(_)), "{outcome:?}");
                assert!(client.client.requests().is_empty());
            }
        });
    }

    #[test]
    fn execute_exhausts_the_retry_budget_after_max_attempts() {
        asupersync::test_utils::run_test(|| async {
            let client = scripted_client(
                3,
                vec![
                    Ok(Response::new(503, "Service Unavailable", Vec::new())),
                    Ok(Response::new(503, "Service Unavailable", Vec::new())),
                    Ok(Response::new(503, "Service Unavailable", Vec::new())),
                    ok_json(200, "{}"),
                ],
            );
            let cx = Cx::for_testing();
            let outcome = client.poll_statement(&cx, poll_request()).await;
            let error = match outcome {
                TransportOutcome::Err(error) => error,
                other => {
                    assert!(
                        matches!(other, TransportOutcome::Err(_)),
                        "expected retry exhaustion, got {other:?}"
                    );
                    return;
                }
            };
            assert!(
                error
                    .message
                    .contains("exhausted retry budget after 3 attempts"),
                "{}",
                error.message
            );
            assert_eq!(client.client.requests().len(), 3);
        });
    }

    #[test]
    fn execute_retries_a_network_error_on_a_poll_route_then_succeeds() {
        asupersync::test_utils::run_test(|| async {
            let client = scripted_client(
                4,
                vec![
                    network_error(),
                    ok_json(202, "{\"statementHandle\":\"h1\"}"),
                ],
            );
            let cx = Cx::for_testing();
            let outcome = client.poll_statement(&cx, poll_request()).await;
            let response = match outcome {
                TransportOutcome::Ok(response) => response,
                other => {
                    assert!(
                        matches!(other, TransportOutcome::Ok(_)),
                        "expected a poll response, got {other:?}"
                    );
                    return;
                }
            };
            assert_eq!(response.status, StatusClass::Running);
            let requests = client.client.requests();
            assert_eq!(requests.len(), 2);
            assert!(
                requests[1].url.ends_with("/api/v2/statements/stmt-poll-1"),
                "{}",
                requests[1].url
            );
            assert_eq!(requests[1].method, Method::Get);
        });
    }

    /// Reality-check bead E3: every exchange is bounded by default (a stalled
    /// connection cannot hang a command); the sooner bound wins; turning the
    /// default off leaves the ambient budget alone.
    #[test]
    fn every_exchange_carries_a_bound() {
        assert_eq!(
            sooner(Some(Duration::from_secs(9)), Some(Duration::from_secs(3))),
            Some(Duration::from_secs(3))
        );
        assert_eq!(
            sooner(None, Some(Duration::from_secs(3))),
            Some(Duration::from_secs(3))
        );
        assert_eq!(
            sooner(Some(Duration::from_secs(9)), None),
            Some(Duration::from_secs(9))
        );
        assert_eq!(sooner(None, None), None);
        asupersync::test_utils::run_test(|| async {
            let cx = Cx::for_testing();
            let bounded = scripted_client(1, vec![ok_json(200, "{}")]);
            let _ = bounded.poll_statement(&cx, poll_request()).await;
            assert_eq!(
                bounded.client.requests()[0].timeout,
                Some(DEFAULT_ATTEMPT_TIMEOUT)
            );
            let mut config = fast_retry_config(1);
            config.attempt_timeout = None;
            let unbounded =
                SnowflakeHttpClient::new(config, ScriptedRaw::new(vec![ok_json(200, "{}")]));
            let _ = unbounded.poll_statement(&cx, poll_request()).await;
            assert_eq!(unbounded.client.requests()[0].timeout, None);

            // A remote cancel gets the short cancel bound, not the 300 s one.
            let cancel = CancelHttpRequest {
                auth: auth(),
                statement_handle: StatementHandle::new("stmt-cancel-1"),
                reason_kind: CancelKind::User,
            };
            let canceller = scripted_client(1, vec![ok_json(200, "{}")]);
            let _ = canceller.cancel_statement(&cx, cancel.clone()).await;
            assert_eq!(
                canceller.client.requests()[0].timeout,
                Some(DEFAULT_CANCEL_ATTEMPT_TIMEOUT)
            );
            // A tighter exchange bound still wins.
            let mut config = fast_retry_config(1);
            config.attempt_timeout = Some(Duration::from_secs(2));
            let tight =
                SnowflakeHttpClient::new(config, ScriptedRaw::new(vec![ok_json(200, "{}")]));
            let _ = tight.cancel_statement(&cx, cancel).await;
            assert_eq!(
                tight.client.requests()[0].timeout,
                Some(Duration::from_secs(2))
            );
        });
    }

    #[test]
    fn execute_maps_a_client_deadline_to_a_deadline_cancel() {
        asupersync::test_utils::run_test(|| async {
            let client = scripted_client(4, vec![Err(AsupersyncClientError::DeadlineExceeded)]);
            let cx = Cx::for_testing();
            let outcome = client.poll_statement(&cx, poll_request()).await;
            let reason = match outcome {
                TransportOutcome::Cancelled(reason) => reason,
                other => {
                    assert!(
                        matches!(other, TransportOutcome::Cancelled(_)),
                        "expected a deadline cancel, got {other:?}"
                    );
                    return;
                }
            };
            assert_eq!(reason.kind, CancelKind::Deadline);
            assert_eq!(client.client.requests().len(), 1);
        });
    }

    #[test]
    fn execute_reports_an_in_flight_user_cancel_and_the_masked_cleanup_still_sends_the_remote_cancel()
     {
        asupersync::test_utils::run_test(|| async {
            let cx = Cx::for_testing();
            let mut raw = ScriptedRaw::new(vec![
                Err(AsupersyncClientError::Cancelled),
                ok_json(200, "{\"status\":\"cancelled\"}"),
            ]);
            raw.cancel_in_flight = Some(cx.clone());
            let client = SnowflakeHttpClient::new(fast_retry_config(4), raw);

            let outcome = client.poll_statement(&cx, poll_request()).await;
            let reason = match outcome {
                TransportOutcome::Cancelled(reason) => reason,
                other => {
                    assert!(
                        matches!(other, TransportOutcome::Cancelled(_)),
                        "expected a cancellation, got {other:?}"
                    );
                    return;
                }
            };
            assert_eq!(reason.kind, CancelKind::User);

            // The cleanup runs on the same (now cancelled) context and must still
            // reach the cancel endpoint: that is what the cancellation mask is for.
            let cleanup = client
                .cancel_after_local_cancel(&cx, auth(), StatementHandle::new("stmt-poll-1"), reason)
                .await;
            // The transport reports the cancel endpoint's own outcome (the driver
            // is what turns the statement into a local `Cancelled`).
            assert!(
                matches!(cleanup, TransportOutcome::Ok(_)),
                "the masked cleanup must reach the endpoint and be acknowledged: {cleanup:?}"
            );
            let requests = client.client.requests();
            assert_eq!(requests.len(), 2, "poll + remote cancel");
            assert_eq!(requests[1].method, Method::Post);
            assert!(
                requests[1]
                    .url
                    .ends_with("/api/v2/statements/stmt-poll-1/cancel"),
                "{}",
                requests[1].url
            );
        });
    }

    #[test]
    fn remote_cleanup_survives_exhausted_query_budgets() {
        asupersync::test_utils::run_test(|| async {
            for (budget, kind) in [
                (
                    Budget::new().with_deadline(Time::ZERO),
                    CancelKind::Deadline,
                ),
                (Budget::new().with_poll_quota(0), CancelKind::PollQuota),
                (Budget::new().with_cost_quota(0), CancelKind::CostBudget),
                (Budget::new(), CancelKind::User),
            ] {
                for orphaned in [false, true] {
                    let cx = Cx::for_testing_with_budget(budget);
                    cx.cancel_with(kind, Some("query budget ended"));
                    let client = scripted_client(4, vec![ok_json(200, "{}")]);
                    let handle = StatementHandle::new("stmt-cleanup");
                    // An ordinary request must still refuse this context.
                    assert!(matches!(
                        client.poll_statement(&cx, poll_request()).await,
                        TransportOutcome::Cancelled(_)
                    ));
                    assert!(client.client.requests().is_empty());
                    let outcome = if orphaned {
                        client.cancel_orphaned_statement(&cx, auth(), handle).await
                    } else {
                        client
                            .cancel_after_local_cancel(
                                &cx,
                                auth(),
                                handle,
                                cx.cancel_reason().expect("original cancellation reason"),
                            )
                            .await
                    };
                    assert!(
                        matches!(outcome, TransportOutcome::Ok(_)),
                        "cleanup after {kind:?}, orphaned={orphaned}: {outcome:?}"
                    );
                    let requests = client.client.requests();
                    assert_eq!(requests.len(), 1);
                    assert_eq!(requests[0].method, Method::Post);
                    assert!(requests[0].url.ends_with("/statements/stmt-cleanup/cancel"));
                    assert_eq!(cx.budget(), budget, "cleanup must not renew the query");
                    assert_eq!(cx.cancel_reason().map(|reason| reason.kind), Some(kind));
                }
            }
        });
    }

    fn read_recovery_request() -> SubmitHttpRequest {
        SubmitHttpRequest {
            route: TransportRoute::SubmitWithQuery {
                query: vec![
                    ("requestId", "11111111-1111-4111-8111-111111111111".to_owned()),
                    ("retry", "true".to_owned()),
                    ("async", "true".to_owned()),
                    ("nullable", "true".to_owned()),
                ],
            },
            auth: auth(),
            body: br#"{"statement":"select ?","bindings":{"1":{"type":"TEXT","value":"original value"}}}"#.to_vec(),
            retry_resubmit: true,
        }
    }

    #[test]
    fn read_submission_recovery_survives_exhausted_query_budgets() {
        asupersync::test_utils::run_test(|| async {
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
                cx.cancel_with(kind, Some("query budget ended"));
                cx.set_request_id("interrupted-read");
                let client = scripted_client(4, vec![ok_json(202, "{}")]);
                let request = read_recovery_request();
                assert!(matches!(
                    client.submit_statement(&cx, request.clone()).await,
                    TransportOutcome::Cancelled(_)
                ));
                assert!(client.client.requests().is_empty());

                let outcome = client.recover_read_submission(&cx, request.clone()).await;
                assert!(
                    matches!(outcome, TransportOutcome::Ok(_)),
                    "{kind:?}: {outcome:?}"
                );
                let sent = client.client.requests();
                assert_eq!(sent.len(), 1);
                assert_eq!(sent[0].body, request.body);
                assert_eq!(sent[0].url, endpoint().route_url(&request.route));
                assert_eq!(sent[0].method, Method::Post);
                assert!(
                    sent[0]
                        .timeout
                        .is_some_and(|timeout| timeout <= DEFAULT_SUBMIT_RECOVERY_TIMEOUT)
                );
                assert_eq!(sent[0].cx.request_id().as_deref(), Some("interrupted-read"));
                let caps = sent[0].cx.capabilities();
                assert!(caps.io && caps.time);
                assert!(!caps.spawn && !caps.entropy && !caps.remote);
                assert_eq!(sent[0].ambient_capabilities, Some(caps));
                assert_eq!(cx.budget(), budget, "query authority must stay exhausted");
                assert_eq!(cx.cancel_reason().map(|reason| reason.kind), Some(kind));
            }
        });
    }

    #[test]
    fn read_submission_recovery_refuses_mutation_or_ambiguous_replay() {
        asupersync::test_utils::run_test(|| async {
            let mut invalid = Vec::new();
            for body in [
                br#"{"statement":"insert into t values (1)"}"#.as_slice(),
                br#"{"statement":"select my_seq.nextval"}"#,
                br#"{"statement":"select * from table(to_query(?))"}"#,
                br#"{"statement":"select 1; delete from t"}"#,
                br#"{"statement":"select 1","statement":"delete from t"}"#,
                br#"{"statement":null}"#,
                br#"{}"#,
                b"not JSON",
            ] {
                let mut request = read_recovery_request();
                request.body = body.to_vec();
                invalid.push(request);
            }
            for (key, value) in [
                ("requestId", "different-id"),
                ("retry", "false"),
                ("async", "false"),
            ] {
                let mut request = read_recovery_request();
                let TransportRoute::SubmitWithQuery { query } = &mut request.route else {
                    unreachable!("fixture route");
                };
                query.push((key, value.to_owned()));
                invalid.push(request);
            }
            for missing in ["requestId", "retry", "async"] {
                let mut request = read_recovery_request();
                let TransportRoute::SubmitWithQuery { query } = &mut request.route else {
                    unreachable!("fixture route");
                };
                query.retain(|(key, _)| *key != missing);
                invalid.push(request);
            }
            let mut not_a_retry = read_recovery_request();
            not_a_retry.retry_resubmit = false;
            invalid.push(not_a_retry);

            for request in invalid {
                let client = scripted_client(4, vec![ok_json(202, "{}")]);
                let cx = Cx::for_testing_with_budget(Budget::new().with_cost_quota(0));
                let outcome = client.recover_read_submission(&cx, request).await;
                assert!(matches!(outcome, TransportOutcome::Err(_)), "{outcome:?}");
                assert!(client.client.requests().is_empty());
            }
        });
    }

    #[test]
    fn read_submission_recovery_respects_cleanup_limits_and_bounds_stalled_io() {
        use asupersync::cx::cap::CapSet;
        use asupersync::{CapabilityBudget, CapabilityBudgetRequirements};

        asupersync::test_utils::run_test(|| async {
            for resources in [
                CapabilityBudget::new().with_io_bytes(0),
                CapabilityBudget::new().with_cleanup_budget(Budget::new().with_cost_quota(0)),
                CapabilityBudget::new().with_cleanup_budget(Budget::new().with_poll_quota(0)),
                CapabilityBudget::new()
                    .with_cleanup_budget(Budget::new().with_deadline(Time::ZERO)),
            ] {
                let cx = Cx::for_testing();
                cx.apply_child_capability_budget(resources, CapabilityBudgetRequirements::NONE)
                    .expect("test resource limits");
                let client = scripted_client(4, vec![ok_json(202, "{}")]);
                let outcome = client
                    .recover_read_submission(&cx, read_recovery_request())
                    .await;
                assert!(!matches!(outcome, TransportOutcome::Ok(_)), "{outcome:?}");
                assert!(client.client.requests().is_empty());
            }
            let parent = Cx::for_testing();
            let cx = {
                let _guard = parent
                    .restrict::<CapSet<false, true, false, false, false>>()
                    .set_current_restricted();
                Cx::current().expect("no IO context")
            };
            let client = scripted_client(4, vec![ok_json(202, "{}")]);
            assert!(matches!(
                client
                    .recover_read_submission(&cx, read_recovery_request())
                    .await,
                TransportOutcome::Err(_)
            ));
            assert!(client.client.requests().is_empty());

            let cx = Cx::for_testing_with_budget(Budget::new().with_deadline(Time::ZERO));
            let mut config = fast_retry_config(4);
            config.attempt_timeout = Some(Duration::from_millis(25));
            let client = SnowflakeHttpClient::new(
                config,
                UnresponsiveRaw(std::sync::atomic::AtomicUsize::new(0)),
            );
            let started = std::time::Instant::now();
            let outcome = client
                .recover_read_submission(&cx, read_recovery_request())
                .await;
            assert!(
                matches!(outcome, TransportOutcome::Cancelled(ref reason) if reason.kind == CancelKind::Deadline)
            );
            assert_eq!(
                client.client.0.load(std::sync::atomic::Ordering::Relaxed),
                1
            );
            assert!(started.elapsed() < Duration::from_secs(1));
        });
    }

    #[test]
    fn remote_cleanup_preserves_capability_limits_and_correlation() {
        use asupersync::{CapabilityBudget, CapabilityBudgetRequirements};

        asupersync::test_utils::run_test(|| async {
            let cx = Cx::for_testing_with_budget(Budget::new().with_cost_quota(0));
            let cleanup_limit = Budget::new()
                .with_deadline(asupersync::time::wall_now() + Duration::from_secs(3))
                .with_poll_quota(50)
                .with_cost_quota(7);
            let resource_limits = CapabilityBudget::new()
                .with_memory_bytes(1_000_000)
                .with_cpu_units(1_000)
                .with_io_bytes(4_096)
                .with_cleanup_budget(cleanup_limit);
            cx.apply_child_capability_budget(resource_limits, CapabilityBudgetRequirements::NONE)
                .expect("valid resource limits");
            cx.set_request_id("query-correlation");
            cx.cancel_with(CancelKind::CostBudget, Some("credit cap"));
            let client = scripted_client(4, vec![ok_json(200, "{}")]);
            let outcome = client
                .cancel_orphaned_statement(&cx, auth(), StatementHandle::new("stmt-cleanup"))
                .await;
            assert!(matches!(outcome, TransportOutcome::Ok(_)), "{outcome:?}");
            let requests = client.client.requests();
            let cleanup = &requests[0].cx;
            assert_eq!(cleanup.request_id().as_deref(), Some("query-correlation"));
            assert_eq!(cleanup.capability_budget(), resource_limits);
            assert_eq!(cleanup.budget().poll_quota, cleanup_limit.poll_quota);
            assert_eq!(cleanup.budget().cost_quota, cleanup_limit.cost_quota);
            assert_eq!(cleanup.budget().deadline, cleanup_limit.deadline);
            let capabilities = cleanup.capabilities();
            assert!(capabilities.io && capabilities.time);
            assert!(!capabilities.spawn && !capabilities.entropy && !capabilities.remote);
            assert_eq!(requests[0].ambient_capabilities, Some(capabilities));
            assert_eq!(cx.capability_budget(), resource_limits);
            assert_eq!(cx.budget().cost_quota, Some(0));
        });
    }

    #[test]
    fn remote_cleanup_never_restores_missing_effect_authority() {
        use asupersync::cx::cap::CapSet;

        asupersync::test_utils::run_test(|| async {
            let parent = Cx::for_testing();
            let without_io = {
                let _guard = parent
                    .restrict::<CapSet<true, true, true, false, true>>()
                    .set_current_restricted();
                Cx::current().expect("restricted context")
            };
            let without_time = {
                let _guard = parent
                    .restrict::<CapSet<true, false, true, true, true>>()
                    .set_current_restricted();
                Cx::current().expect("restricted context")
            };
            for cx in [without_io, without_time] {
                let client = scripted_client(4, vec![ok_json(200, "{}")]);
                let outcome = client
                    .cancel_orphaned_statement(&cx, auth(), StatementHandle::new("stmt-cleanup"))
                    .await;
                assert!(matches!(outcome, TransportOutcome::Err(_)), "{outcome:?}");
                assert!(client.client.requests().is_empty());
            }
        });
    }

    #[test]
    fn remote_cleanup_refuses_exhausted_resource_and_cleanup_limits() {
        use asupersync::{CapabilityBudget, CapabilityBudgetRequirements};

        asupersync::test_utils::run_test(|| async {
            for limits in [
                CapabilityBudget::new().with_io_bytes(0),
                CapabilityBudget::new().with_cleanup_budget(Budget::new().with_poll_quota(0)),
                CapabilityBudget::new().with_cleanup_budget(Budget::new().with_cost_quota(0)),
                CapabilityBudget::new()
                    .with_cleanup_budget(Budget::new().with_deadline(Time::ZERO)),
            ] {
                let cx = Cx::for_testing();
                cx.apply_child_capability_budget(limits, CapabilityBudgetRequirements::NONE)
                    .expect("optional limits can be exhausted");
                let client = scripted_client(4, vec![ok_json(200, "{}")]);
                let outcome = client
                    .cancel_orphaned_statement(&cx, auth(), StatementHandle::new("stmt-cleanup"))
                    .await;
                assert!(!matches!(outcome, TransportOutcome::Ok(_)), "{outcome:?}");
                assert!(client.client.requests().is_empty());
            }
        });
    }

    #[test]
    fn remote_cleanup_does_not_manufacture_runtime_authority() {
        let cx = Cx::for_testing();
        let client = scripted_client(4, vec![ok_json(200, "{}")]);
        let outcome = poll_ready(client.cancel_orphaned_statement(
            &cx,
            auth(),
            StatementHandle::new("stmt-cleanup"),
        ));
        assert!(matches!(outcome, TransportOutcome::Err(_)), "{outcome:?}");
        assert!(client.client.requests().is_empty());
    }

    #[test]
    fn remote_cleanup_preserves_lab_context_clock_and_limits() {
        use asupersync::{CapabilityBudget, CapabilityBudgetRequirements};

        let ((), report) = asupersync::lab::run_async_under_lab(7, |cx| async move {
            assert!(asupersync::runtime::Runtime::current_handle().is_none());
            assert!(cx.timer_driver().is_some());
            let before = cx.budget();
            let cleanup_limit = Duration::from_millis(250);
            let resources = CapabilityBudget::new().with_cleanup_budget(
                Budget::new()
                    .with_deadline(cx.now_for_observability() + cleanup_limit)
                    .with_poll_quota(10)
                    .with_cost_quota(3),
            );
            cx.apply_child_capability_budget(resources, CapabilityBudgetRequirements::NONE)
                .expect("valid cleanup limit");
            cx.set_request_id("lab-cleanup");
            let client = scripted_client(4, vec![ok_json(200, "{}")]);
            // This response is ready on its first poll. The actual HTTP
            // cleanup executes inside the lab task.
            let outcome = poll_ready(client.cancel_orphaned_statement(
                &cx,
                auth(),
                StatementHandle::new("stmt-cleanup"),
            ));
            assert!(matches!(outcome, TransportOutcome::Ok(_)), "{outcome:?}");
            let requests = client.client.requests();
            assert_eq!(requests.len(), 1);
            assert_eq!(requests[0].cx.task_id(), cx.task_id());
            assert_eq!(requests[0].cx.region_id(), cx.region_id());
            assert_eq!(requests[0].cx.budget(), before);
            assert_eq!(requests[0].cx.capability_budget(), resources);
            assert_eq!(requests[0].cx.request_id().as_deref(), Some("lab-cleanup"));
            assert_eq!(requests[0].timeout, Some(cleanup_limit));
            let capabilities = requests[0].cx.capabilities();
            assert!(capabilities.io && capabilities.time);
            assert!(!capabilities.spawn && !capabilities.entropy && !capabilities.remote);
            assert_eq!(requests[0].ambient_capabilities, Some(capabilities));
            assert_eq!(cx.budget(), before);

            // An unrelated context cannot borrow an active lab task's authority.
            let unrelated = Cx::for_testing();
            let refused = poll_ready(client.cancel_orphaned_statement(
                &unrelated,
                auth(),
                StatementHandle::new("stmt-unrelated"),
            ));
            assert!(matches!(refused, TransportOutcome::Err(_)), "{refused:?}");
            assert_eq!(client.client.requests().len(), 1);
        });
        assert!(report.quiescent);
        assert!(report.invariant_violations.is_empty());
    }

    #[test]
    fn remote_cleanup_total_bound_uses_lab_time() {
        use asupersync::lab::{LabConfig, LabRuntime};

        let mut runtime = LabRuntime::new(LabConfig::new(11));
        let region = runtime.state.create_root_region(Budget::INFINITE);
        let (task, mut handle) = runtime
            .state
            .create_task(region, Budget::INFINITE, async move {
                let cx = Cx::current().expect("active lab task");
                let mut config = fast_retry_config(4);
                config.cancel_attempt_timeout = Some(Duration::from_millis(25));
                let client = SnowflakeHttpClient::new(
                    config,
                    UnresponsiveRaw(std::sync::atomic::AtomicUsize::new(0)),
                );
                let started = cx.now_for_observability();
                let outcome = client
                    .cancel_orphaned_statement(&cx, auth(), StatementHandle::new("stmt-cleanup"))
                    .await;
                assert!(
                    matches!(outcome, TransportOutcome::Cancelled(ref reason)
                        if reason.kind == CancelKind::Deadline),
                    "{outcome:?}",
                );
                assert_eq!(
                    client.client.0.load(std::sync::atomic::Ordering::Relaxed),
                    1,
                );
                assert_eq!(
                    cx.now_for_observability().duration_since(started),
                    25_000_000,
                );
            })
            .expect("spawn cleanup task");
        runtime.scheduler.lock().schedule(task, 0);
        runtime.run_until_idle();
        assert!(!runtime.is_quiescent());
        runtime.advance_time(25_000_000);
        runtime.run_until_quiescent();
        assert!(matches!(handle.try_join(), Ok(Some(()))));
        assert!(runtime.is_quiescent());
        assert!(runtime.check_invariants().is_empty());
    }

    struct UnresponsiveRaw(std::sync::atomic::AtomicUsize);

    impl RawHttp for UnresponsiveRaw {
        async fn send(
            &self,
            _cx: &Cx,
            _method: Method,
            _url: String,
            _headers: Vec<(String, String)>,
            _body: Vec<u8>,
            _timeout: Option<Duration>,
        ) -> Result<Response, AsupersyncClientError> {
            self.0.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            // Deliberately ignore the per-attempt timeout. The cleanup phase
            // itself, not cooperation from a RawHttp implementation, must bind it.
            std::future::pending().await
        }
    }

    #[test]
    fn remote_cleanup_total_bound_covers_unresponsive_sends_and_backoff() {
        asupersync::test_utils::run_test(|| async {
            let cx = Cx::for_testing_with_budget(Budget::new().with_deadline(Time::ZERO));
            let mut config = fast_retry_config(4);
            config.cancel_attempt_timeout = Some(Duration::from_millis(25));
            let client = SnowflakeHttpClient::new(
                config.clone(),
                UnresponsiveRaw(std::sync::atomic::AtomicUsize::new(0)),
            );
            let started = std::time::Instant::now();
            let outcome = client
                .cancel_orphaned_statement(&cx, auth(), StatementHandle::new("stmt-cleanup"))
                .await;
            assert!(
                matches!(outcome, TransportOutcome::Cancelled(ref reason) if reason.kind == CancelKind::Deadline),
                "{outcome:?}"
            );
            assert_eq!(
                client.client.0.load(std::sync::atomic::Ordering::Relaxed),
                1
            );
            assert!(started.elapsed() < Duration::from_secs(1));

            config.retry.base_delay_ms = 10_000;
            config.retry.max_delay_ms = 10_000;
            config.retry.total_budget_ms = 60_000;
            let client = SnowflakeHttpClient::new(
                config,
                ScriptedRaw::new(vec![ok_json(503, "{}"), ok_json(200, "{}")]),
            );
            let started = std::time::Instant::now();
            let outcome = client
                .cancel_orphaned_statement(&cx, auth(), StatementHandle::new("stmt-cleanup"))
                .await;
            assert!(
                matches!(outcome, TransportOutcome::Cancelled(ref reason) if reason.kind == CancelKind::Deadline),
                "{outcome:?}"
            );
            assert_eq!(
                client.client.requests().len(),
                1,
                "retry must remain bounded"
            );
            assert!(started.elapsed() < Duration::from_secs(1));
        });
    }

    #[test]
    fn remote_cleanup_stays_bounded_when_exchange_timeouts_are_disabled() {
        asupersync::test_utils::run_test(|| async {
            for configured in [None, Some(Duration::from_secs(60))] {
                let cx = Cx::for_testing();
                let mut config = fast_retry_config(4);
                config.attempt_timeout = configured;
                config.cancel_attempt_timeout = configured;
                let client =
                    SnowflakeHttpClient::new(config, ScriptedRaw::new(vec![ok_json(200, "{}")]));
                let outcome = client
                    .cancel_orphaned_statement(&cx, auth(), StatementHandle::new("stmt-cleanup"))
                    .await;
                assert!(matches!(outcome, TransportOutcome::Ok(_)), "{outcome:?}");
                let requests = client.client.requests();
                let bound = requests[0].timeout.expect("cleanup always has a bound");
                assert!(!bound.is_zero());
                assert!(bound <= DEFAULT_CANCEL_ATTEMPT_TIMEOUT);
                assert!(requests[0].cx.budget().deadline.is_some());
            }
        });
    }

    #[test]
    fn execute_short_circuits_on_an_already_cancelled_context() {
        asupersync::test_utils::run_test(|| async {
            let client = scripted_client(4, vec![ok_json(202, "{}")]);
            let cx = Cx::for_testing();
            cx.cancel_with(CancelKind::User, Some("operator hit ctrl-c"));
            let outcome = client.poll_statement(&cx, poll_request()).await;
            assert!(
                matches!(outcome, TransportOutcome::Cancelled(_)),
                "{outcome:?}"
            );
            assert!(
                client.client.requests().is_empty(),
                "nothing is sent after a cancel"
            );
        });
    }

    #[test]
    fn execute_decodes_a_gzip_partition_end_to_end_and_asks_for_gzip() {
        use asupersync::http::compress::{Compressor, GzipCompressor};
        asupersync::test_utils::run_test(|| async {
            let plain = br#"{"data":[["1","alpha"]]}"#;
            let mut compressed = Vec::new();
            let mut compressor = GzipCompressor::new();
            let compress_res = compressor.compress(plain, &mut compressed);
            assert!(compress_res.is_ok(), "compress failed: {compress_res:?}");
            let finish_res = compressor.finish(&mut compressed);
            assert!(finish_res.is_ok(), "finish failed: {finish_res:?}");
            let client = scripted_client(
                4,
                vec![Ok(Response::new(200, "OK", compressed.clone())
                    .with_header("content-encoding", "gzip"))],
            );
            let cx = Cx::for_testing();
            let outcome = client
                .fetch_partition(
                    &cx,
                    PartitionHttpRequest {
                        auth: auth(),
                        statement_handle: StatementHandle::new("stmt-1"),
                        partition: 3,
                    },
                )
                .await;
            let body = match outcome {
                TransportOutcome::Ok(body) => body,
                other => {
                    assert!(
                        matches!(other, TransportOutcome::Ok(_)),
                        "expected a decoded partition, got {other:?}"
                    );
                    return;
                }
            };
            assert_eq!(body.body, plain);
            assert_eq!(body.compression.content_encoding, ContentEncoding::Gzip);
            assert_eq!(body.compression.compressed_bytes, compressed.len() as u64);
            let requests = client.client.requests();
            assert_eq!(requests.len(), 1);
            assert!(
                requests[0]
                    .url
                    .ends_with("/api/v2/statements/stmt-1?partition=3"),
                "{}",
                requests[0].url
            );
            assert!(
                requests[0]
                    .headers
                    .iter()
                    .any(|(name, value)| name == HEADER_ACCEPT_ENCODING
                        && value == PARTITION_ACCEPT_ENCODING),
                "partition fetches advertise gzip"
            );
        });
    }

    fn poll_ready<F: Future>(future: F) -> F::Output {
        let waker = std::task::Waker::noop();
        let mut task = std::task::Context::from_waker(waker);
        let mut future = std::pin::pin!(future);
        match future.as_mut().poll(&mut task) {
            std::task::Poll::Ready(output) => output,
            std::task::Poll::Pending => unreachable!("test future unexpectedly pending"),
        }
    }

    #[test]
    fn cancellation_mask_defers_cleanup_checkpoint() {
        let cx = Cx::for_testing();
        cx.cancel_with(CancelKind::User, Some("cleanup"));

        let checkpoint_ok = poll_ready(run_with_cancellation_mask(&cx, async {
            cx.checkpoint().is_ok()
        }));

        assert!(checkpoint_ok);
        assert!(cx.checkpoint().is_err());
    }

    #[test]
    fn stream_cancel_cleanup_success_still_reports_cancelled() {
        let reason = CancelReason::user("partition stream cancelled");
        let cleanup = TransportOutcome::ok(CancelHttpResponse {
            status: StatusClass::Completed,
            body: br#"{"code":"000604"}"#.to_vec(),
        });

        let outcome = stream_cancel_cleanup_outcome(cleanup, reason.clone());

        match outcome {
            TransportOutcome::Cancelled(actual) => assert_eq!(actual.kind, reason.kind),
            other => {
                assert!(
                    matches!(other, TransportOutcome::Cancelled(_)),
                    "cancelled stream cleanup must not report success, got {other:?}"
                );
            }
        }
    }

    #[derive(Default)]
    struct RecordingPartitionSink {
        accepted: Vec<DecodedPartition>,
    }

    impl PartitionSink for RecordingPartitionSink {
        fn accept(
            &mut self,
            _cx: &Cx,
            partition: DecodedPartition,
        ) -> impl Future<Output = Result<(), TransportError>> {
            self.accepted.push(partition);
            std::future::ready(Ok(()))
        }
    }

    fn partition_stream_request() -> PartitionStreamRequest {
        PartitionStreamRequest {
            auth: auth(),
            statement_handle: StatementHandle::new("stmt-stream"),
            first_partition: 1,
            end_partition_exclusive: 3,
            max_concurrent_fetches: 2,
            child_budget: Budget::unlimited(),
            remote_cancel_on_local_cancel: true,
            seed_partitions: vec![decoded_partition(0)],
        }
    }

    #[test]
    fn partition_stream_never_delivers_http_error_bodies_or_fetches_past_them() {
        use franken_snowflake_core::error::SnowflakeErrorCode;

        asupersync::test_utils::run_test(|| async {
            for (status, code) in [
                (202, SnowflakeErrorCode::UpstreamError),
                (204, SnowflakeErrorCode::UpstreamError),
                (400, SnowflakeErrorCode::UpstreamError),
                (401, SnowflakeErrorCode::CredentialExpired),
                (403, SnowflakeErrorCode::UpstreamError),
                (404, SnowflakeErrorCode::UpstreamError),
                (408, SnowflakeErrorCode::StatementTimeout),
                (422, SnowflakeErrorCode::StatementFailed),
                (429, SnowflakeErrorCode::RetryBudgetExhausted),
                (503, SnowflakeErrorCode::RetryBudgetExhausted),
            ] {
                let client = scripted_client(
                    1,
                    vec![
                        ok_json(status, r#"{"message":"private upstream query detail"}"#),
                        ok_json(200, r#"[["must not be fetched"]]"#),
                    ],
                );
                let cx = Cx::for_testing();
                let mut sink = RecordingPartitionSink::default();
                let outcome = client
                    .stream_partitions(&cx, partition_stream_request(), &mut sink)
                    .await;
                match outcome {
                    TransportOutcome::Err(error) => {
                        assert_eq!(error.code, code, "HTTP {status}: {error:?}");
                        assert!(!error.message.contains("private upstream query detail"));
                    }
                    other => assert!(
                        matches!(other, TransportOutcome::Err(_)),
                        "HTTP {status} was not refused: {other:?}",
                    ),
                }
                assert_eq!(sink.accepted, vec![decoded_partition(0)], "HTTP {status}");
                assert_eq!(client.client.requests().len(), 1, "HTTP {status}");
            }
        });
    }

    #[test]
    fn partition_stream_delivers_seeds_identity_and_gzip_partitions_in_order() {
        use asupersync::http::compress::{Compressor, GzipCompressor};

        asupersync::test_utils::run_test(|| async {
            let first = br#"[["one"]]"#;
            let second = br#"[["two"]]"#;
            let mut compressed = Vec::new();
            let mut compressor = GzipCompressor::new();
            assert!(compressor.compress(first, &mut compressed).is_ok());
            assert!(compressor.finish(&mut compressed).is_ok());
            let compressed_len = compressed.len();
            let client = scripted_client(
                1,
                vec![
                    Ok(Response::new(200, "OK", compressed)
                        .with_header("content-encoding", "gzip")),
                    Ok(Response::new(200, "OK", second.to_vec())),
                ],
            );
            let cx = Cx::for_testing();
            let mut sink = RecordingPartitionSink::default();
            let outcome = client
                .stream_partitions(&cx, partition_stream_request(), &mut sink)
                .await;
            assert!(
                matches!(outcome, TransportOutcome::Ok(ref summary)
                    if summary.planned_partitions == 2 && summary.accepted_seed_partitions == 1),
                "{outcome:?}",
            );
            assert_eq!(
                sink.accepted
                    .iter()
                    .map(|body| body.partition)
                    .collect::<Vec<_>>(),
                vec![0, 1, 2],
            );
            assert_eq!(sink.accepted[1].body, first);
            assert_eq!(sink.accepted[2].body, second);
            assert_eq!(
                sink.accepted[1].compression.content_encoding,
                ContentEncoding::Gzip,
            );
            assert_eq!(
                sink.accepted[1].compression.compressed_bytes,
                compressed_len as u64,
            );
            assert_eq!(
                sink.accepted[1].compression.uncompressed_bytes,
                first.len() as u64,
            );
            let requests = client.client.requests();
            assert_eq!(requests.len(), 2);
            assert!(requests[0].url.ends_with("stmt-stream?partition=1"));
            assert!(requests[1].url.ends_with("stmt-stream?partition=2"));
        });
    }

    #[test]
    fn partition_stream_cleans_up_fetch_cancellation_before_delivering_late_data() {
        asupersync::test_utils::run_test(|| async {
            for (response, cancel_in_flight, expected_kind) in [
                (
                    Err(AsupersyncClientError::Cancelled),
                    true,
                    CancelKind::User,
                ),
                (ok_json(200, r#"[["late data"]]"#), true, CancelKind::User),
                (ok_json(429, "{}"), true, CancelKind::User),
                (ok_json(503, "{}"), true, CancelKind::User),
                (network_error(), true, CancelKind::User),
                (
                    Err(AsupersyncClientError::DeadlineExceeded),
                    false,
                    CancelKind::Deadline,
                ),
            ] {
                let cx = Cx::for_testing();
                let mut raw = ScriptedRaw::new(vec![response, ok_json(200, "{}")]);
                raw.cancel_in_flight = cancel_in_flight.then(|| cx.clone());
                let client = SnowflakeHttpClient::new(fast_retry_config(4), raw);
                let request = PartitionStreamRequest {
                    seed_partitions: Vec::new(),
                    ..partition_stream_request()
                };
                let mut sink = RecordingPartitionSink::default();
                let outcome = client.stream_partitions(&cx, request, &mut sink).await;
                assert!(
                    matches!(outcome, TransportOutcome::Cancelled(ref reason)
                        if reason.kind == expected_kind),
                    "{outcome:?}",
                );
                assert!(sink.accepted.is_empty());
                let requests = client.client.requests();
                assert_eq!(requests.len(), 2);
                assert_eq!(requests[0].method, Method::Get);
                assert_eq!(requests[1].method, Method::Post);
                assert!(requests[1].url.ends_with("/stmt-stream/cancel"));
                assert!(requests[1].timeout.is_some_and(
                    |limit| !limit.is_zero() && limit <= DEFAULT_CANCEL_ATTEMPT_TIMEOUT
                ));
            }
        });
    }

    #[test]
    fn partition_stream_honors_preexisting_cancellation_cleanup_policy() {
        asupersync::test_utils::run_test(|| async {
            for (kind, enabled, cleanup_status, expected_requests) in [
                (CancelKind::User, true, 200, 1),
                (CancelKind::User, true, 503, 1),
                (CancelKind::User, false, 200, 0),
                (CancelKind::ParentCancelled, true, 200, 0),
            ] {
                let cx = Cx::for_testing();
                cx.cancel_with(kind, Some("stopped before streaming"));
                let client = scripted_client(1, vec![ok_json(cleanup_status, "{}")]);
                let request = PartitionStreamRequest {
                    end_partition_exclusive: 1,
                    remote_cancel_on_local_cancel: enabled,
                    seed_partitions: Vec::new(),
                    ..partition_stream_request()
                };
                let mut sink = RecordingPartitionSink::default();
                let outcome = client.stream_partitions(&cx, request, &mut sink).await;
                assert!(
                    matches!(outcome, TransportOutcome::Cancelled(ref reason)
                        if reason.kind == kind),
                    "{outcome:?}",
                );
                assert!(sink.accepted.is_empty());
                let requests = client.client.requests();
                assert_eq!(requests.len(), expected_requests);
                assert!(requests.iter().all(|request| {
                    request.method == Method::Post && request.url.ends_with("/stmt-stream/cancel")
                }));
            }
        });
    }

    #[test]
    fn partition_stream_cleans_up_an_exhausted_child_budget_without_fetching() {
        asupersync::test_utils::run_test(|| async {
            let cx = Cx::for_testing();
            let client = scripted_client(1, vec![ok_json(200, "{}")]);
            let request = PartitionStreamRequest {
                child_budget: Budget::new().with_deadline(Time::ZERO),
                seed_partitions: Vec::new(),
                ..partition_stream_request()
            };
            let mut sink = RecordingPartitionSink::default();
            let outcome = client.stream_partitions(&cx, request, &mut sink).await;
            assert!(
                matches!(outcome, TransportOutcome::Cancelled(ref reason)
                    if reason.kind == CancelKind::Deadline),
                "{outcome:?}",
            );
            assert!(sink.accepted.is_empty());
            let requests = client.client.requests();
            assert_eq!(requests.len(), 1);
            assert_eq!(requests[0].method, Method::Post);
            assert!(requests[0].url.ends_with("/stmt-stream/cancel"));
        });
    }

    #[test]
    fn partition_stream_exhausted_child_budget_blocks_seeds_and_empty_success() {
        asupersync::test_utils::run_test(|| async {
            for (budget, kind) in [
                (
                    Budget::new().with_deadline(Time::ZERO),
                    CancelKind::Deadline,
                ),
                (Budget::new().with_poll_quota(0), CancelKind::PollQuota),
                (Budget::new().with_cost_quota(0), CancelKind::CostBudget),
            ] {
                for seeds in [false, true] {
                    for cleanup in [false, true] {
                        let cx = Cx::for_testing();
                        let client = scripted_client(1, vec![ok_json(200, "{}")]);
                        let request = PartitionStreamRequest {
                            child_budget: budget,
                            end_partition_exclusive: 1,
                            remote_cancel_on_local_cancel: cleanup,
                            seed_partitions: if seeds {
                                vec![decoded_partition(0)]
                            } else {
                                Vec::new()
                            },
                            ..partition_stream_request()
                        };
                        let mut sink = RecordingPartitionSink::default();
                        let outcome = client.stream_partitions(&cx, request, &mut sink).await;
                        assert!(
                            matches!(outcome, TransportOutcome::Cancelled(ref reason)
                                if reason.kind == kind),
                            "{kind:?}, seeds={seeds}, cleanup={cleanup}: {outcome:?}",
                        );
                        assert!(
                            sink.accepted.is_empty(),
                            "no seed escapes the exhausted budget"
                        );
                        let requests = client.client.requests();
                        assert_eq!(requests.len(), usize::from(cleanup));
                        assert!(requests.iter().all(|request| {
                            request.method == Method::Post
                                && request.url.ends_with("/stmt-stream/cancel")
                        }));
                        assert!(cx.cancel_reason().is_none(), "child does not cancel parent");
                    }
                }
            }
        });
    }

    /// Deliberately disregard RawHttp's supplied timeout. The stream's child
    /// deadline must also cover uncooperative and exact-boundary responses.
    struct DelayedPartitionRaw {
        script: ScriptedRaw,
        delay: Option<Duration>,
    }

    impl RawHttp for DelayedPartitionRaw {
        async fn send(
            &self,
            cx: &Cx,
            method: Method,
            url: String,
            headers: Vec<(String, String)>,
            body: Vec<u8>,
            timeout: Option<Duration>,
        ) -> Result<Response, AsupersyncClientError> {
            let partition = url.contains("?partition=");
            let response = self
                .script
                .send(cx, method, url, headers, body, timeout)
                .await;
            if partition {
                match self.delay {
                    Some(delay) => asupersync::time::sleep(cx.now_for_observability(), delay).await,
                    None => std::future::pending().await,
                }
            }
            response
        }
    }

    #[test]
    fn partition_stream_deadline_rejects_ready_and_pending_fetches_before_sink() {
        use asupersync::lab::{LabConfig, LabRuntime};

        for delay_ms in [Some(24_u64), Some(25), Some(26), None] {
            for cleanup in [false, true] {
                let within_budget = delay_ms == Some(24);
                let mut runtime = LabRuntime::new(LabConfig::new(31));
                let region = runtime.state.create_root_region(Budget::INFINITE);
                let (task, mut handle) = runtime
                    .state
                    .create_task(region, Budget::INFINITE, async move {
                        let cx = Cx::current().expect("active lab task");
                        let started = cx.now_for_observability();
                        let client = SnowflakeHttpClient::new(
                            fast_retry_config(1),
                            DelayedPartitionRaw {
                                script: ScriptedRaw::new(vec![
                                    ok_json(200, r#"[["bounded row"]]"#),
                                    ok_json(200, "{}"),
                                ]),
                                delay: delay_ms.map(Duration::from_millis),
                            },
                        );
                        let request = PartitionStreamRequest {
                            child_budget: Budget::new()
                                .with_deadline(started + Duration::from_millis(25)),
                            end_partition_exclusive: 2,
                            remote_cancel_on_local_cancel: cleanup,
                            seed_partitions: Vec::new(),
                            ..partition_stream_request()
                        };
                        let mut sink = RecordingPartitionSink::default();
                        let outcome = client.stream_partitions(&cx, request, &mut sink).await;
                        if within_budget {
                            assert!(matches!(outcome, TransportOutcome::Ok(_)), "{outcome:?}");
                            assert_eq!(sink.accepted.len(), 1);
                            assert_eq!(sink.accepted[0].body, br#"[["bounded row"]]"#);
                        } else {
                            assert!(
                                matches!(outcome, TransportOutcome::Cancelled(ref reason)
                                    if reason.kind == CancelKind::Deadline),
                                "delay={delay_ms:?}: {outcome:?}",
                            );
                            assert!(sink.accepted.is_empty(), "late response cannot reach sink");
                        }
                        assert_eq!(
                            cx.now_for_observability().duration_since(started),
                            if within_budget {
                                24_000_000
                            } else {
                                25_000_000
                            },
                        );
                        let requests = client.client.script.requests();
                        assert_eq!(requests.len(), 1 + usize::from(cleanup && !within_budget));
                        assert_eq!(requests[0].method, Method::Get);
                        assert_eq!(requests[0].timeout, Some(Duration::from_millis(25)));
                        if cleanup && !within_budget {
                            assert_eq!(requests[1].method, Method::Post);
                            assert!(requests[1].url.ends_with("/stmt-stream/cancel"));
                            assert!(requests[1].timeout.is_some_and(|limit| {
                                !limit.is_zero() && limit <= DEFAULT_CANCEL_ATTEMPT_TIMEOUT
                            }));
                        }
                        assert!(cx.cancel_reason().is_none());
                    })
                    .expect("spawn bounded stream");
                runtime.scheduler.lock().schedule(task, 0);
                runtime.run_until_idle();
                assert!(matches!(handle.try_join(), Ok(None)));
                runtime.advance_time(if within_budget {
                    24_000_000
                } else {
                    25_000_000
                });
                runtime.run_until_quiescent();
                assert!(matches!(handle.try_join(), Ok(Some(()))));
                assert!(runtime.is_quiescent());
                assert!(runtime.check_invariants().is_empty());
            }
        }
    }

    struct DelayedPartitionSink {
        delay: Option<Duration>,
        started: Vec<u32>,
        completed: Vec<u32>,
        reject: bool,
    }

    impl PartitionSink for DelayedPartitionSink {
        async fn accept(
            &mut self,
            cx: &Cx,
            partition: DecodedPartition,
        ) -> Result<(), TransportError> {
            self.started.push(partition.partition);
            match self.delay {
                Some(delay) => asupersync::time::sleep(cx.now_for_observability(), delay).await,
                None => std::future::pending().await,
            }
            self.completed.push(partition.partition);
            if self.reject {
                Err(TransportError::new(
                    TransportErrorCode::ResponseDecodeFailed,
                    "sink returned after its wait",
                ))
            } else {
                Ok(())
            }
        }
    }

    #[test]
    fn partition_stream_deadline_bounds_final_seed_and_download_sink_waits() {
        use asupersync::lab::{LabConfig, LabRuntime};

        for seed in [false, true] {
            for delay_ms in [Some(24_u64), Some(25), Some(26), None] {
                let within_budget = delay_ms == Some(24);
                let mut runtime = LabRuntime::new(LabConfig::new(37));
                let region = runtime.state.create_root_region(Budget::INFINITE);
                let (task, mut handle) = runtime
                    .state
                    .create_task(region, Budget::INFINITE, async move {
                        let cx = Cx::current().expect("active lab task");
                        let started = cx.now_for_observability();
                        let client = scripted_client(
                            1,
                            if seed {
                                vec![ok_json(200, "{}")]
                            } else {
                                vec![ok_json(200, "[]"), ok_json(200, "{}")]
                            },
                        );
                        let request = PartitionStreamRequest {
                            child_budget: Budget::new()
                                .with_deadline(started + Duration::from_millis(25)),
                            end_partition_exclusive: if seed { 1 } else { 2 },
                            seed_partitions: if seed {
                                vec![decoded_partition(0)]
                            } else {
                                Vec::new()
                            },
                            ..partition_stream_request()
                        };
                        let mut sink = DelayedPartitionSink {
                            delay: delay_ms.map(Duration::from_millis),
                            started: Vec::new(),
                            completed: Vec::new(),
                            reject: false,
                        };
                        let outcome = client.stream_partitions(&cx, request, &mut sink).await;
                        if within_budget {
                            assert!(matches!(outcome, TransportOutcome::Ok(_)), "{outcome:?}");
                        } else {
                            assert!(
                                matches!(outcome, TransportOutcome::Cancelled(ref reason)
                                    if reason.kind == CancelKind::Deadline),
                                "seed={seed}, delay={delay_ms:?}: {outcome:?}",
                            );
                        }
                        assert_eq!(sink.started, vec![u32::from(!seed)]);
                        // The timeout cannot roll back effects a ready sink
                        // already performed. It must reject its late success
                        // and drop a still-pending delivery at the deadline.
                        assert_eq!(
                            sink.completed.len(),
                            usize::from(delay_ms.is_some_and(|ms| ms <= 25))
                        );
                        assert_eq!(
                            cx.now_for_observability().duration_since(started),
                            if within_budget {
                                24_000_000
                            } else {
                                25_000_000
                            },
                        );
                        let requests = client.client.requests();
                        assert_eq!(
                            requests.len(),
                            usize::from(!seed) + usize::from(!within_budget)
                        );
                        if !within_budget {
                            assert!(requests.last().is_some_and(|request| {
                                request.method == Method::Post
                                    && request.url.ends_with("/stmt-stream/cancel")
                            }));
                        }
                        assert!(cx.cancel_reason().is_none());
                    })
                    .expect("spawn bounded sink");
                runtime.scheduler.lock().schedule(task, 0);
                runtime.run_until_idle();
                assert!(matches!(handle.try_join(), Ok(None)));
                runtime.advance_time(if within_budget {
                    24_000_000
                } else {
                    25_000_000
                });
                runtime.run_until_quiescent();
                assert!(matches!(handle.try_join(), Ok(Some(()))));
                assert!(runtime.is_quiescent());
                assert!(runtime.check_invariants().is_empty());
            }
        }
    }

    #[test]
    fn partition_stream_sink_deadline_stops_followup_work_and_wins_over_sink_error() {
        use asupersync::lab::{LabConfig, LabRuntime};

        for seed in [false, true] {
            let mut runtime = LabRuntime::new(LabConfig::new(41));
            let region = runtime.state.create_root_region(Budget::INFINITE);
            let (task, mut handle) = runtime
                .state
                .create_task(region, Budget::INFINITE, async move {
                    let cx = Cx::current().expect("active lab task");
                    let client = scripted_client(
                        1,
                        if seed {
                            vec![ok_json(200, "{}")]
                        } else {
                            vec![ok_json(200, "[]"), ok_json(200, "{}")]
                        },
                    );
                    let request = PartitionStreamRequest {
                        child_budget: Budget::new()
                            .with_deadline(cx.now_for_observability() + Duration::from_millis(25)),
                        seed_partitions: if seed {
                            vec![decoded_partition(0)]
                        } else {
                            Vec::new()
                        },
                        ..partition_stream_request()
                    };
                    let mut sink = DelayedPartitionSink {
                        delay: Some(Duration::from_millis(25)),
                        started: Vec::new(),
                        completed: Vec::new(),
                        reject: true,
                    };
                    let outcome = client.stream_partitions(&cx, request, &mut sink).await;
                    assert!(
                        matches!(outcome, TransportOutcome::Cancelled(ref reason)
                            if reason.kind == CancelKind::Deadline),
                        "{outcome:?}",
                    );
                    assert_eq!(sink.started, vec![u32::from(!seed)]);
                    let requests = client.client.requests();
                    assert_eq!(requests.len(), 1 + usize::from(!seed));
                    assert!(requests.last().is_some_and(|request| {
                        request.method == Method::Post
                            && request.url.ends_with("/stmt-stream/cancel")
                    }));
                })
                .expect("spawn deadline/error race");
            runtime.scheduler.lock().schedule(task, 0);
            runtime.run_until_idle();
            assert!(matches!(handle.try_join(), Ok(None)));
            runtime.advance_time(25_000_000);
            runtime.run_until_quiescent();
            assert!(matches!(handle.try_join(), Ok(Some(()))));
            assert!(runtime.is_quiescent());
            assert!(runtime.check_invariants().is_empty());
        }
    }

    #[test]
    fn partition_retry_backoff_stops_at_the_child_deadline_and_cleans_up() {
        use asupersync::lab::{LabConfig, LabRuntime};

        // Exercise both retry branches through the public stream API. The
        // ambient task is unbounded; only the partition child has a deadline.
        // A long Retry-After, exponential 503 backoff and a network failure
        // must all stop at that deadline, before another GET or sink delivery.
        for first_status in [Some(429), Some(503), None] {
            let mut runtime = LabRuntime::new(LabConfig::new(23));
            let region = runtime.state.create_root_region(Budget::INFINITE);
            let (task, mut handle) = runtime
                .state
                .create_task(region, Budget::INFINITE, async move {
                    let cx = Cx::current().expect("active lab task");
                    let started = cx.now_for_observability();
                    let child_deadline = started + Duration::from_millis(25);
                    let first_response = match first_status {
                        Some(429) => Ok(Response::new(429, "rate limited", Vec::new())
                            .with_header("Retry-After", "30")),
                        Some(status) => ok_json(status, "{}"),
                        None => network_error(),
                    };
                    let mut config = fast_retry_config(4);
                    config.retry.base_delay_ms = 10_000;
                    config.retry.max_delay_ms = 10_000;
                    config.retry.total_budget_ms = 60_000;
                    config.retry.deterministic_jitter = false;
                    let client = SnowflakeHttpClient::new(
                        config,
                        ScriptedRaw::new(vec![first_response, ok_json(200, "{}")]),
                    );
                    let request = PartitionStreamRequest {
                        child_budget: Budget::new().with_deadline(child_deadline),
                        seed_partitions: Vec::new(),
                        ..partition_stream_request()
                    };
                    let mut sink = RecordingPartitionSink::default();
                    let outcome = client.stream_partitions(&cx, request, &mut sink).await;
                    assert!(
                        matches!(outcome, TransportOutcome::Cancelled(ref reason)
                            if reason.kind == CancelKind::Deadline),
                        "first_status={first_status:?}: {outcome:?}",
                    );
                    assert_eq!(cx.now_for_observability(), child_deadline);
                    assert!(sink.accepted.is_empty());
                    let requests = client.client.requests();
                    assert_eq!(requests.len(), 2, "one fetch and one cleanup");
                    assert_eq!(requests[0].method, Method::Get);
                    assert!(requests[0].url.ends_with("/stmt-stream?partition=1"));
                    assert_eq!(requests[0].timeout, Some(Duration::from_millis(25)));
                    assert_eq!(requests[1].method, Method::Post);
                    assert!(requests[1].url.ends_with("/stmt-stream/cancel"));
                    assert!(requests[1].timeout.is_some_and(
                        |limit| !limit.is_zero() && limit <= DEFAULT_CANCEL_ATTEMPT_TIMEOUT
                    ));
                    assert!(cx.cancel_reason().is_none(), "child does not cancel parent");
                })
                .expect("spawn partition stream");
            runtime.scheduler.lock().schedule(task, 0);
            runtime.run_until_idle();
            assert!(matches!(handle.try_join(), Ok(None)));
            runtime.advance_time(24_000_000);
            runtime.run_until_idle();
            assert!(
                matches!(handle.try_join(), Ok(None)),
                "deadline has not elapsed"
            );
            runtime.advance_time(1_000_000);
            runtime.run_until_quiescent();
            assert!(matches!(handle.try_join(), Ok(Some(()))));
            assert!(runtime.is_quiescent());
            assert!(runtime.check_invariants().is_empty());
        }
    }

    #[test]
    fn partition_retry_before_the_child_deadline_still_delivers_the_result() {
        use asupersync::lab::{LabConfig, LabRuntime};

        let mut runtime = LabRuntime::new(LabConfig::new(29));
        let region = runtime.state.create_root_region(Budget::INFINITE);
        let (task, mut handle) = runtime
            .state
            .create_task(region, Budget::INFINITE, async move {
                let cx = Cx::current().expect("active lab task");
                let started = cx.now_for_observability();
                let mut config = fast_retry_config(4);
                config.retry.base_delay_ms = 10;
                config.retry.max_delay_ms = 10;
                config.retry.deterministic_jitter = false;
                let client = SnowflakeHttpClient::new(
                    config,
                    ScriptedRaw::new(vec![ok_json(503, "{}"), ok_json(200, r#"[["row"]]"#)]),
                );
                let request = PartitionStreamRequest {
                    child_budget: Budget::new().with_deadline(started + Duration::from_millis(100)),
                    end_partition_exclusive: 2,
                    seed_partitions: Vec::new(),
                    ..partition_stream_request()
                };
                let mut sink = RecordingPartitionSink::default();
                let outcome = client.stream_partitions(&cx, request, &mut sink).await;
                assert!(matches!(outcome, TransportOutcome::Ok(_)), "{outcome:?}");
                assert_eq!(
                    cx.now_for_observability().duration_since(started),
                    10_000_000
                );
                assert_eq!(sink.accepted.len(), 1);
                assert_eq!(sink.accepted[0].body, br#"[["row"]]"#);
                let requests = client.client.requests();
                assert_eq!(requests.len(), 2);
                assert!(requests.iter().all(|request| request.method == Method::Get));
                assert_eq!(requests[0].timeout, Some(Duration::from_millis(100)));
                assert_eq!(requests[1].timeout, Some(Duration::from_millis(90)));
            })
            .expect("spawn partition stream");
        runtime.scheduler.lock().schedule(task, 0);
        runtime.run_until_idle();
        assert!(matches!(handle.try_join(), Ok(None)));
        runtime.advance_time(10_000_000);
        runtime.run_until_quiescent();
        assert!(matches!(handle.try_join(), Ok(Some(()))));
        assert!(runtime.is_quiescent());
        assert!(runtime.check_invariants().is_empty());
    }

    struct CancellingSink {
        cx: Cx,
        accepted: u32,
        reject: bool,
    }

    impl PartitionSink for CancellingSink {
        fn accept(
            &mut self,
            _cx: &Cx,
            _partition: DecodedPartition,
        ) -> impl Future<Output = Result<(), TransportError>> {
            self.accepted = self.accepted.saturating_add(1);
            self.cx
                .cancel_with(CancelKind::User, Some("partition sink cancelled"));
            std::future::ready(if self.reject {
                Err(TransportError::new(
                    TransportErrorCode::ResponseDecodeFailed,
                    "sink stopped after cancellation",
                ))
            } else {
                Ok(())
            })
        }
    }

    #[test]
    fn partition_stream_sink_cancellation_does_not_become_a_sink_error() {
        asupersync::test_utils::run_test(|| async {
            for seed in [true, false] {
                let cx = Cx::for_testing();
                let responses = if seed {
                    vec![ok_json(200, "{}")]
                } else {
                    vec![ok_json(200, "[]"), ok_json(200, "{}")]
                };
                let client = scripted_client(1, responses);
                let mut request = partition_stream_request();
                if !seed {
                    request.seed_partitions.clear();
                }
                let mut sink = CancellingSink {
                    cx: cx.clone(),
                    accepted: 0,
                    reject: true,
                };
                let outcome = client.stream_partitions(&cx, request, &mut sink).await;
                assert!(
                    matches!(outcome, TransportOutcome::Cancelled(ref reason)
                        if reason.kind == CancelKind::User),
                    "{outcome:?}",
                );
                assert_eq!(sink.accepted, 1);
                let requests = client.client.requests();
                assert_eq!(requests.len(), if seed { 1 } else { 2 });
                assert!(requests.last().is_some_and(|request| {
                    request.method == Method::Post && request.url.ends_with("/stmt-stream/cancel")
                }));
            }
        });
    }

    #[test]
    fn partition_stream_observes_cancel_after_seed_accept() {
        let cx = Cx::for_testing();
        let client = SnowflakeHttpClient::new(
            TransportConfig::new(endpoint()),
            AsupersyncHttpClient::new(),
        );
        let request = PartitionStreamRequest {
            auth: auth(),
            statement_handle: StatementHandle::new("stmt-1"),
            first_partition: 1,
            end_partition_exclusive: 1,
            max_concurrent_fetches: 1,
            child_budget: Budget::unlimited(),
            remote_cancel_on_local_cancel: false,
            seed_partitions: vec![DecodedPartition {
                partition: 0,
                body: b"[]".to_vec(),
                compression: CompressionEvidence {
                    content_encoding: ContentEncoding::Identity,
                    compressed_bytes: 2,
                    uncompressed_bytes: 2,
                },
            }],
        };
        let mut sink = CancellingSink {
            cx: cx.clone(),
            accepted: 0,
            reject: false,
        };

        let outcome = poll_ready(client.stream_partitions(&cx, request, &mut sink));
        let cancel_kind = match outcome {
            TransportOutcome::Cancelled(reason) => Some(reason.kind),
            TransportOutcome::Ok(_) | TransportOutcome::Err(_) | TransportOutcome::Panicked(_) => {
                None
            }
        };

        assert_eq!(sink.accepted, 1);
        assert_eq!(cancel_kind, Some(CancelKind::User));
    }

    #[test]
    fn partition_stream_plan_validates_concurrency() -> Result<(), String> {
        let request = PartitionStreamRequest {
            auth: auth(),
            statement_handle: StatementHandle::new("stmt-1"),
            first_partition: 1,
            end_partition_exclusive: 3,
            max_concurrent_fetches: 2,
            child_budget: Budget::unlimited(),
            remote_cancel_on_local_cancel: true,
            seed_partitions: Vec::new(),
        };
        assert_eq!(
            request
                .plan()
                .map_err(|e| format!("plan failed: {e}"))?
                .planned_partitions,
            2
        );

        let invalid = PartitionStreamRequest {
            max_concurrent_fetches: 0,
            ..request
        };
        assert!(invalid.plan().is_err());
        Ok(())
    }

    #[test]
    fn partition_stream_plan_rejects_seed_overlap_and_reordering() -> Result<(), String> {
        let request = PartitionStreamRequest {
            auth: auth(),
            statement_handle: StatementHandle::new("stmt-1"),
            first_partition: 2,
            end_partition_exclusive: 4,
            max_concurrent_fetches: 2,
            child_budget: Budget::unlimited(),
            remote_cancel_on_local_cancel: true,
            seed_partitions: vec![decoded_partition(0), decoded_partition(1)],
        };
        let summary = request
            .plan()
            .map_err(|e| format!("valid seeds before fetch range failed: {e}"))?;
        assert_eq!(summary.accepted_seed_partitions, 2);

        let overlaps = PartitionStreamRequest {
            first_partition: 1,
            seed_partitions: vec![decoded_partition(1)],
            ..request.clone()
        };
        assert!(overlaps.plan().is_err());

        let duplicate = PartitionStreamRequest {
            seed_partitions: vec![decoded_partition(0), decoded_partition(0)],
            ..request.clone()
        };
        assert!(duplicate.plan().is_err());

        let out_of_order = PartitionStreamRequest {
            seed_partitions: vec![decoded_partition(1), decoded_partition(0)],
            ..request
        };
        assert!(out_of_order.plan().is_err());
        Ok(())
    }

    fn decoded_partition(partition: u32) -> DecodedPartition {
        DecodedPartition {
            partition,
            body: b"[]".to_vec(),
            compression: CompressionEvidence {
                content_encoding: ContentEncoding::Identity,
                compressed_bytes: 2,
                uncompressed_bytes: 2,
            },
        }
    }
}
