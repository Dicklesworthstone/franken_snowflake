//! The shared SQL guard protects narrowed read execution and the recovery path
//! that may resubmit an abandoned request. These tests drive the real driver
//! against a recording transport; no Snowflake account is needed.

use std::cell::{Cell, RefCell};
use std::future::{Future, pending};
use std::pin::Pin;
use std::task::{Context, Poll, Waker};

use asupersync::Cx;
use franken_snowflake_core::cancel::CancelReason;
use franken_snowflake_core::capabilities::narrow_to_transport;
use franken_snowflake_core::error::{SnowflakeError, SnowflakeErrorCode};
use franken_snowflake_core::ids::StatementHandle;
use franken_snowflake_core::outcome::SnowflakeOutcome;
use franken_snowflake_http::{
    AuthorizationDescriptor, CancelHttpResponse, PartitionBody, PartitionHttpRequest,
    PollHttpRequest, PollHttpResponse, SnowflakeAuthTokenType, StatusClass, SubmitHttpRequest,
    SubmitHttpResponse, TransportOutcome, TransportRoute,
};
use franken_snowflake_sqlapi::driver::{
    AuthProvider, DriverStats, StatementHooks, StatementTransport,
    run_read_statement_with_transport_cx, run_statement_with_stats,
};
use franken_snowflake_sqlapi::lifecycle::PollPlan;
use franken_snowflake_sqlapi::request::{SubmitQueryParams, SubmitStatementRequest};

// Each statement hides mutation or uninspectable dynamic SQL behind SELECT.
// Plain .NEXTVAL and unquoted SYSTEM$ calls were already refused; wrappers and
// quoted spellings must be too.
const UNSAFE_READS: &[&str] = &[
    "SELECT s.* FROM TABLE(GETNEXTVAL(my_seq)) s",
    r#"SELECT s.* FROM TABLE("GETNEXTVAL"(my_seq)) s"#,
    "SELECT * FROM TABLE(TO_QUERY('SELECT my_seq.NEXTVAL'))",
    "SELECT * FROM TABLE(TO_QUERY(?))",
    r#"SELECT * FROM TABLE("TO_QUERY"($sql))"#,
    "SELECT IDENTIFIER('SYSTEM$CANCEL_QUERY')('query-handle')",
    "SELECT IDENTIFIER($function_name)()",
    "SELECT IDENTIFIER(?)()",
    r#"SELECT "SYSTEM$CANCEL_QUERY"('query-handle')"#,
    r#"SELECT my_seq."NEXTVAL""#,
];

enum Reply {
    Completed,
    Pending,
}

struct RecordingTransport {
    reply: Reply,
    submissions: RefCell<Vec<SubmitHttpRequest>>,
    recoveries: RefCell<Vec<SubmitHttpRequest>>,
    followups: Cell<usize>,
}

impl RecordingTransport {
    fn new(reply: Reply) -> Self {
        Self {
            reply,
            submissions: RefCell::new(Vec::new()),
            recoveries: RefCell::new(Vec::new()),
            followups: Cell::new(0),
        }
    }

    fn unexpected_followup<T>(&self) -> TransportOutcome<T> {
        self.followups.set(self.followups.get() + 1);
        SnowflakeOutcome::err(SnowflakeError::new(
            SnowflakeErrorCode::StatementFailed,
            "unexpected poll, partition fetch, or cancel in read-safety fixture",
        ))
    }
}

impl StatementTransport for RecordingTransport {
    async fn submit_statement(
        &self,
        _cx: &Cx,
        request: SubmitHttpRequest,
    ) -> TransportOutcome<SubmitHttpResponse> {
        self.submissions.borrow_mut().push(request);
        match self.reply {
            Reply::Completed => SnowflakeOutcome::ok(SubmitHttpResponse {
                status: StatusClass::Completed,
                body: include_bytes!("fixtures/resp_200_resultset_single_partition.json").to_vec(),
            }),
            Reply::Pending => pending().await,
        }
    }

    async fn poll_statement(
        &self,
        _cx: &Cx,
        _request: PollHttpRequest,
    ) -> TransportOutcome<PollHttpResponse> {
        self.unexpected_followup()
    }

    async fn fetch_partition(
        &self,
        _cx: &Cx,
        _request: PartitionHttpRequest,
    ) -> TransportOutcome<PartitionBody> {
        self.unexpected_followup()
    }

    async fn cancel_after_local_cancel(
        &self,
        _cx: &Cx,
        _auth: AuthorizationDescriptor,
        _statement_handle: StatementHandle,
        _reason: CancelReason,
    ) -> TransportOutcome<CancelHttpResponse> {
        self.unexpected_followup()
    }

    async fn cancel_orphaned_statement(
        &self,
        _cx: &Cx,
        _auth: AuthorizationDescriptor,
        _statement_handle: StatementHandle,
    ) -> TransportOutcome<CancelHttpResponse> {
        self.unexpected_followup()
    }

    fn cancel_on_drop(&self, _auth: AuthorizationDescriptor, _statement_handle: StatementHandle) {
        self.followups.set(self.followups.get() + 1);
    }

    fn cancel_pending_submit_on_drop(&self, request: SubmitHttpRequest) {
        self.recoveries.borrow_mut().push(request);
    }
}

#[derive(Default)]
struct RecordingAuth {
    requests: usize,
}

impl AuthProvider for RecordingAuth {
    fn descriptor(&mut self) -> Result<AuthorizationDescriptor, SnowflakeError> {
        self.requests += 1;
        Ok(auth())
    }

    fn on_unauthorized(&mut self) -> Result<bool, SnowflakeError> {
        self.requests += 1;
        Ok(false)
    }
}

fn auth() -> AuthorizationDescriptor {
    AuthorizationDescriptor::bearer(
        SnowflakeAuthTokenType::ProgrammaticAccessToken,
        "fixture-only-token",
        "cred_read_safety",
    )
}

fn idempotent_params(asynchronous: bool) -> SubmitQueryParams {
    SubmitQueryParams {
        request_id: Some("11111111-1111-4111-8111-111111111111".to_owned()),
        retry: true,
        asynchronous,
        nullable: Some(true),
    }
}

fn poll_once<F: Future>(future: Pin<&mut F>) -> Poll<F::Output> {
    future.poll(&mut Context::from_waker(Waker::noop()))
}

#[test]
fn hidden_mutations_are_refused_before_authentication_or_transport() {
    asupersync::test_utils::run_test(|| async {
        for &sql in UNSAFE_READS {
            let cx = narrow_to_transport(&Cx::for_testing());
            let transport = RecordingTransport::new(Reply::Completed);
            let mut provider = RecordingAuth::default();
            let (outcome, stats) = run_read_statement_with_transport_cx(
                &cx,
                &transport,
                &mut provider,
                SubmitStatementRequest::new(sql),
                idempotent_params(false),
                PollPlan::default(),
                StatementHooks::default(),
            )
            .await;

            assert!(
                matches!(&outcome, SnowflakeOutcome::Err(error)
                    if error.code == SnowflakeErrorCode::MutationRefused),
                "{sql}: {outcome:?}"
            );
            assert_eq!(stats, DriverStats::default(), "{sql}");
            assert_eq!(provider.requests, 0, "{sql}");
            assert!(transport.submissions.borrow().is_empty(), "{sql}");
            assert!(transport.recoveries.borrow().is_empty(), "{sql}");
            assert_eq!(transport.followups.get(), 0, "{sql}");
        }
    });
}

#[test]
fn dropping_hidden_mutations_never_schedules_a_recovery_submit() {
    for &sql in UNSAFE_READS {
        for asynchronous in [false, true] {
            let cx = Cx::for_testing();
            let transport = RecordingTransport::new(Reply::Pending);
            {
                // The unrestricted driver may submit the original statement;
                // its abandonment guard must never replay a possible mutation.
                let running = std::pin::pin!(run_statement_with_stats(
                    &cx,
                    &transport,
                    auth(),
                    SubmitStatementRequest::new(sql),
                    idempotent_params(asynchronous),
                    PollPlan::default(),
                ));
                assert!(poll_once(running).is_pending(), "{sql}");
            }
            assert_eq!(transport.submissions.borrow().len(), 1, "{sql}");
            assert!(transport.recoveries.borrow().is_empty(), "{sql}");
            assert_eq!(transport.followups.get(), 0, "{sql}");
        }
    }
}

#[test]
fn ordinary_reads_and_object_identifiers_still_execute_and_recover() -> Result<(), serde_json::Error>
{
    for sql in [
        "SELECT 42",
        "SELECT * FROM TABLE(FLATTEN(INPUT => PARSE_JSON('[]')))",
        "SELECT * FROM IDENTIFIER('ANALYTICS.PUBLIC.EVENTS')",
        "SELECT 'GETNEXTVAL(my_seq)', 'TO_QUERY(?)'",
    ] {
        asupersync::test_utils::run_test(|| async {
            let cx = narrow_to_transport(&Cx::for_testing());
            let transport = RecordingTransport::new(Reply::Completed);
            let mut provider = RecordingAuth::default();
            let (outcome, _) = run_read_statement_with_transport_cx(
                &cx,
                &transport,
                &mut provider,
                SubmitStatementRequest::new(sql),
                idempotent_params(false),
                PollPlan::default(),
                StatementHooks::default(),
            )
            .await;
            assert!(
                matches!(outcome, SnowflakeOutcome::Ok(_)),
                "{sql}: {outcome:?}"
            );
            assert_eq!(transport.submissions.borrow().len(), 1, "{sql}");
            assert!(transport.recoveries.borrow().is_empty(), "{sql}");
            assert_eq!(transport.followups.get(), 0, "{sql}");
        });

        for asynchronous in [false, true] {
            let cx = Cx::for_testing();
            let transport = RecordingTransport::new(Reply::Pending);
            let request = SubmitStatementRequest::new(sql);
            let body = serde_json::to_vec(&request)?;
            {
                let running = std::pin::pin!(run_statement_with_stats(
                    &cx,
                    &transport,
                    auth(),
                    request,
                    idempotent_params(asynchronous),
                    PollPlan::default(),
                ));
                assert!(poll_once(running).is_pending(), "{sql}");
            }
            assert_eq!(transport.submissions.borrow().len(), 1, "{sql}");
            let recoveries = transport.recoveries.borrow();
            assert_eq!(recoveries.len(), 1, "{sql}");
            assert_eq!(recoveries[0].body, body, "{sql}");
            assert_eq!(recoveries[0].auth, auth(), "{sql}");
            assert!(recoveries[0].retry_resubmit, "{sql}");
            assert_eq!(
                recoveries[0].route,
                TransportRoute::SubmitWithQuery {
                    query: idempotent_params(true).to_query_pairs(),
                },
                "{sql}"
            );
            assert_eq!(transport.followups.get(), 0, "{sql}");
        }
    }
    Ok(())
}
