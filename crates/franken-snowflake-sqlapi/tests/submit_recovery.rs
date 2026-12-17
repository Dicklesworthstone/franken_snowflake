//! Exercise submission cleanup through the production driver and HTTP budget
//! enforcement. Only the raw network exchange is scripted; no account is used.

#![allow(clippy::expect_used, clippy::panic)]

use std::future::Future;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use asupersync::http::{ClientError, Method, Response};
use asupersync::{Budget, CancelKind, Cx};
use franken_snowflake_core::cancel::CancelReason;
use franken_snowflake_core::ids::StatementHandle;
use franken_snowflake_core::outcome::SnowflakeOutcome;
use franken_snowflake_http::{
    AuthorizationDescriptor, CancelHttpResponse, PartitionBody, PartitionHttpRequest,
    PollHttpRequest, PollHttpResponse, RawHttp, SnowflakeAuthTokenType, SnowflakeEndpoint,
    SnowflakeHttpClient, SubmitHttpRequest, SubmitHttpResponse, TransportConfig, TransportOutcome,
};
use franken_snowflake_sqlapi::driver::{
    DriverEvent, DriverObserver, StatementHooks, StatementTransport, run_statement_hooked,
};
use franken_snowflake_sqlapi::lifecycle::PollPlan;
use franken_snowflake_sqlapi::request::{SubmitQueryParams, SubmitStatementRequest};

const HANDLE: &str = "01b2c3d4-0000-0000-0000-000000000002";
const REQUEST_ID: &str = "11111111-1111-4111-8111-111111111111";

struct SentRequest {
    cx: Cx,
    method: Method,
    url: String,
    body: Vec<u8>,
}

struct InterruptedRaw {
    requests: Arc<Mutex<Vec<SentRequest>>>,
    expire_ambient_budget: bool,
}

impl RawHttp for InterruptedRaw {
    async fn send(
        &self,
        cx: &Cx,
        method: Method,
        url: String,
        _headers: Vec<(String, String)>,
        body: Vec<u8>,
        timeout: Option<Duration>,
    ) -> Result<Response, ClientError> {
        let number = {
            let mut requests = self.requests.lock().expect("request log");
            requests.push(SentRequest {
                cx: cx.clone(),
                method,
                url,
                body,
            });
            requests.len()
        };
        match number {
            1 if self.expire_ambient_budget => {
                // Model an accepted request whose response exceeded the
                // remaining ambient deadline. The real transport reports the
                // same DeadlineExceeded error; the handle is still unknown.
                asupersync::time::sleep(
                    cx.now_for_observability(),
                    timeout.expect("ambient deadline") + Duration::from_millis(1),
                )
                .await;
                Err(ClientError::DeadlineExceeded)
            }
            1 => {
                cx.cancel_with(CancelKind::User, Some("caller stopped waiting"));
                Err(ClientError::Cancelled)
            }
            2 => {
                // Force the recovery future to yield. The outer driver timer
                // must not mistake its cancelled/expired ambient Cx for the
                // independently bounded cleanup timer expiring.
                asupersync::time::sleep(cx.now_for_observability(), Duration::from_millis(15))
                    .await;
                Ok(Response::new(
                    202,
                    "Accepted",
                    include_bytes!("fixtures/resp_202_running.json").to_vec(),
                ))
            }
            3 => Ok(Response::new(
                200,
                "OK",
                format!(r#"{{"code":"000604","statementHandle":"{HANDLE}"}}"#).into_bytes(),
            )),
            _ => panic!("unexpected extra SQL API exchange"),
        }
    }
}

/// Forward production behavior while recording detached fallback instead of
/// allowing a test failure to start a real network client on another thread.
struct RecordingClient {
    client: SnowflakeHttpClient<InterruptedRaw>,
    detached: AtomicUsize,
}

impl StatementTransport for RecordingClient {
    async fn submit_statement(
        &self,
        cx: &Cx,
        request: SubmitHttpRequest,
    ) -> TransportOutcome<SubmitHttpResponse> {
        self.client.submit_statement(cx, request).await
    }

    async fn recover_read_submission(
        &self,
        cx: &Cx,
        request: SubmitHttpRequest,
    ) -> TransportOutcome<SubmitHttpResponse> {
        self.client.recover_read_submission(cx, request).await
    }

    async fn poll_statement(
        &self,
        cx: &Cx,
        request: PollHttpRequest,
    ) -> TransportOutcome<PollHttpResponse> {
        self.client.poll_statement(cx, request).await
    }

    async fn fetch_partition(
        &self,
        cx: &Cx,
        request: PartitionHttpRequest,
    ) -> TransportOutcome<PartitionBody> {
        self.client.fetch_partition(cx, request).await
    }

    async fn cancel_after_local_cancel(
        &self,
        cx: &Cx,
        auth: AuthorizationDescriptor,
        handle: StatementHandle,
        reason: CancelReason,
    ) -> TransportOutcome<CancelHttpResponse> {
        self.client
            .cancel_after_local_cancel(cx, auth, handle, reason)
            .await
    }

    async fn cancel_orphaned_statement(
        &self,
        cx: &Cx,
        auth: AuthorizationDescriptor,
        handle: StatementHandle,
    ) -> TransportOutcome<CancelHttpResponse> {
        self.client
            .cancel_orphaned_statement(cx, auth, handle)
            .await
    }

    fn cancel_on_drop(&self, _auth: AuthorizationDescriptor, _handle: StatementHandle) {
        self.detached.fetch_add(1, Ordering::Relaxed);
    }

    fn cancel_pending_submit_on_drop(&self, _request: SubmitHttpRequest) {
        self.detached.fetch_add(1, Ordering::Relaxed);
    }
}

#[derive(Default)]
struct Events(Vec<DriverEvent>);

impl DriverObserver for Events {
    fn event(&mut self, event: DriverEvent) {
        self.0.push(event);
    }
}

#[test]
fn interrupted_read_recovers_and_acknowledges_cancel_with_expired_ambient_budget() {
    for expire_ambient_budget in [false, true] {
        asupersync::test_utils::run_test(|| async {
            let requests = Arc::new(Mutex::new(Vec::new()));
            let endpoint = SnowflakeEndpoint::parse("https://org-account.snowflakecomputing.com")
                .expect("fixture endpoint");
            let transport = RecordingClient {
                client: SnowflakeHttpClient::new(
                    TransportConfig::new(endpoint),
                    InterruptedRaw {
                        requests: Arc::clone(&requests),
                        expire_ambient_budget,
                    },
                ),
                detached: AtomicUsize::new(0),
            };
            let budget = if expire_ambient_budget {
                Budget::new()
                    .with_deadline(asupersync::time::wall_now() + Duration::from_millis(100))
            } else {
                Budget::new()
            };
            let cx = Cx::for_testing_with_budget(budget);
            let mut auth = AuthorizationDescriptor::bearer(
                SnowflakeAuthTokenType::ProgrammaticAccessToken,
                "fixture-only-token",
                "cred_submit_recovery",
            );
            let mut events = Events::default();
            let (outcome, stats) = {
                let mut operation = std::pin::pin!(run_statement_hooked(
                    &cx,
                    &transport,
                    &mut auth,
                    SubmitStatementRequest::new("select 1"),
                    SubmitQueryParams {
                        request_id: Some(REQUEST_ID.to_owned()),
                        retry: true,
                        asynchronous: false,
                        nullable: Some(true),
                    },
                    PollPlan::default(),
                    StatementHooks {
                        sink: None,
                        observer: Some(&mut events),
                    },
                ));
                std::future::poll_fn(|task| {
                    let _ambient = cx.clone().set_current_restricted();
                    operation.as_mut().poll(task)
                })
                .await
            };
            let expected_kind = if expire_ambient_budget {
                CancelKind::Deadline
            } else {
                CancelKind::User
            };
            assert!(
                matches!(&outcome, SnowflakeOutcome::Cancelled(reason) if reason.kind == expected_kind),
                "{outcome:?}"
            );
            assert_eq!(
                transport.detached.load(Ordering::Relaxed),
                0,
                "cleanup must finish before returning"
            );
            let sent = requests.lock().expect("request log");
            assert_eq!(
                sent.len(),
                3,
                "initial submit, handle lookup, acknowledged cancel"
            );
            assert!(sent.iter().all(|request| request.method == Method::Post));
            assert_eq!(sent[0].body, sent[1].body);
            assert!(sent[0].url.contains(REQUEST_ID));
            assert!(sent[1].url.contains(REQUEST_ID));
            assert!(sent[1].url.contains("retry=true"));
            assert!(sent[1].url.contains("async=true"));
            assert!(sent[1].url.contains("nullable=true"));
            assert!(
                sent[2]
                    .url
                    .ends_with(&format!("/statements/{HANDLE}/cancel"))
            );
            assert_eq!(cx.budget(), budget);
            let recovery_deadline = sent[1].cx.budget().deadline.expect("bounded recovery");
            if let Some(query_deadline) = budget.deadline {
                assert!(recovery_deadline > query_deadline);
            }
            assert_eq!(stats.polls, 0);
            assert_eq!(stats.partitions_fetched, 0);
            assert!(matches!(events.0.as_slice(), [
                DriverEvent::Submitted { statement_handle: Some(submitted), running: true },
                DriverEvent::RemoteCancel { statement_handle: cancelled, acknowledged: true, .. },
            ] if submitted == HANDLE && cancelled == HANDLE));
        });
    }
}
