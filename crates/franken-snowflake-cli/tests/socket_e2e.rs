//! Hermetic socket-level end-to-end proof (reality-check bead F1): the REAL
//! `franken-snowflake` binary, through the REAL Asupersync HTTP/1.1 + TLS
//! client, against a loopback mock SQL API served over a real TLS listener.
//!
//! Nothing below `main` is replaced. The only test seam is the `testkit-endpoint`
//! cargo feature plus the `FRANKEN_SNOWFLAKE_TESTKIT_ENDPOINT=1` opt-in, which
//! together admit a `https://127.0.0.1:<port>` account endpoint; certificate
//! verification runs through the production `<PREFIX>_CA_BUNDLE` path against a
//! CA minted per run. Response bodies come from the testkit's kx6 SQL API
//! fixtures. Every run plants a canary PAT and scans stdout, stderr and every
//! file the binary wrote for it.
//!
//! No-claim: this proves the connector's own wire behavior against a faithful
//! mock; it is not evidence that Snowflake answers the same way (that is the
//! credentialed live-proof lane).

#![cfg(feature = "testkit-endpoint")]
// Integration-test crate: panicking on an unexpected process result IS the
// failure mechanism, so the production panic/expect bans do not apply here.
#![allow(clippy::expect_used, clippy::unwrap_used, clippy::panic)]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use asupersync::http::h1::server::{HostPolicy, Http1Config, Http1Server};
use asupersync::http::{Request, Response};
use asupersync::net::TcpListener;
use asupersync::runtime::RuntimeBuilder;
use asupersync::tls::{CertificateChain, PrivateKey, TlsAcceptorBuilder};
use franken_snowflake_testkit::mock::http::{MockHttpResponse, reason_phrase};
use franken_snowflake_testkit::mock::scenarios;

const BIN: &str = env!("CARGO_BIN_EXE_franken-snowflake");
const CANARY_PAT: &str = "sfpat_socketCanaryPatValue0123456789";
const SUBMIT_PATH: &str = "/api/v2/statements";

// ---------------------------------------------------------------------------
// TLS material and the mock server
// ---------------------------------------------------------------------------

/// A throwaway self-signed certificate for 127.0.0.1/localhost.
struct TestCert {
    cert_pem: String,
    key_pem: String,
}

impl TestCert {
    fn mint() -> Self {
        let certified = rcgen::generate_simple_self_signed(vec![
            "127.0.0.1".to_owned(),
            "localhost".to_owned(),
        ])
        .expect("mint a test certificate");
        Self {
            cert_pem: certified.cert.pem(),
            key_pem: certified.signing_key.serialize_pem(),
        }
    }
}

/// One request as the mock saw it on the wire.
#[derive(Clone, Debug)]
struct Seen {
    method: String,
    target: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl Seen {
    fn from_request(request: Request) -> Self {
        Self {
            method: request.method.as_str().to_owned(),
            target: request.uri,
            headers: request.headers,
            body: request.body,
        }
    }

    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }

    fn path(&self) -> &str {
        self.target.split('?').next().unwrap_or(&self.target)
    }

    fn query(&self, key: &str) -> Option<&str> {
        let query = self.target.split_once('?')?.1;
        query.split('&').find_map(|pair| {
            let (name, value) = pair.split_once('=')?;
            (name == key).then_some(value)
        })
    }

    fn is_submit(&self) -> bool {
        self.method == "POST" && self.path() == SUBMIT_PATH
    }

    fn is_poll_of(&self, handle: &str) -> bool {
        self.method == "GET"
            && self.path() == format!("{SUBMIT_PATH}/{handle}")
            && self.query("partition").is_none()
    }

    fn body_json(&self) -> serde_json::Value {
        serde_json::from_slice(&self.body).expect("request body is JSON")
    }
}

type Script = dyn Fn(&Seen, &[Seen]) -> MockHttpResponse + Send + Sync;

/// A mock SQL API on `127.0.0.1:<ephemeral>` behind TLS. `script` answers each
/// request given everything seen before it; the log is shared with the test.
struct MockServer {
    port: u16,
    seen: Arc<Mutex<Vec<Seen>>>,
    connections: Arc<AtomicU64>,
}

/// Keep what the mock saw with the scenario's evidence (see [`artifact_dir`]),
/// bearer tokens replaced.
impl Drop for MockServer {
    fn drop(&mut self) {
        let Some(dir) = artifact_dir() else {
            return;
        };
        let lines: Vec<String> = self
            .seen()
            .iter()
            .map(|seen| {
                let headers: Vec<(String, String)> = seen
                    .headers
                    .iter()
                    .map(|(name, value)| {
                        let value = if name.eq_ignore_ascii_case("authorization") {
                            "<redacted>".to_owned()
                        } else {
                            value.clone()
                        };
                        (name.clone(), value)
                    })
                    .collect();
                serde_json::json!({
                    "method": seen.method,
                    "target": seen.target,
                    "headers": headers,
                    "body": String::from_utf8_lossy(&seen.body),
                })
                .to_string()
            })
            .collect();
        let _ = fs::write(dir.join("requests.jsonl"), lines.join("\n") + "\n");
    }
}

/// Where a run keeps each scenario's evidence (bead oj0.31): set by
/// `scripts/e2e/socket_e2e.sh` through `FSNOW_E2E_ARTIFACTS_DIR`, one
/// directory per test (the test thread carries its name). Unset, nothing is
/// kept.
fn artifact_dir() -> Option<PathBuf> {
    let root = std::env::var_os("FSNOW_E2E_ARTIFACTS_DIR")?;
    let current = std::thread::current();
    let scenario = current.name().unwrap_or("unnamed").replace("::", "-");
    let dir = PathBuf::from(root).join("socket").join(scenario);
    fs::create_dir_all(&dir).ok()?;
    Some(dir)
}

impl MockServer {
    fn start(
        cert: &TestCert,
        script: impl Fn(&Seen, &[Seen]) -> MockHttpResponse + Send + Sync + 'static,
    ) -> Self {
        let seen = Arc::new(Mutex::new(Vec::new()));
        let connections = Arc::new(AtomicU64::new(0));
        let script: Arc<Script> = Arc::new(script);
        let chain = CertificateChain::from_pem(cert.cert_pem.as_bytes()).expect("cert chain");
        let key = PrivateKey::from_pem(cert.key_pem.as_bytes()).expect("private key");
        let acceptor = Arc::new(
            TlsAcceptorBuilder::new(chain, key)
                .alpn_protocols(vec![b"http/1.1".to_vec()])
                .build()
                .expect("TLS acceptor"),
        );
        let (port_tx, port_rx) = std::sync::mpsc::channel();
        let log = Arc::clone(&seen);
        let accepted = Arc::clone(&connections);
        std::thread::spawn(move || {
            let runtime = RuntimeBuilder::current_thread()
                .build()
                .expect("server runtime");
            let tasks = runtime.handle();
            runtime.block_on(async move {
                let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
                let port = listener.local_addr().expect("local addr").port();
                port_tx.send(port).expect("report port");
                // The Host header the client must send (the server refuses any
                // other, so this also checks the client's Host header).
                let hosts = vec![format!("127.0.0.1:{port}"), "127.0.0.1".to_owned()];
                loop {
                    // A listener error ends the server; the test then times out
                    // loudly instead of spinning.
                    let Ok((tcp, _)) = listener.accept().await else {
                        break;
                    };
                    accepted.fetch_add(1, Ordering::SeqCst);
                    let acceptor = Arc::clone(&acceptor);
                    let script = Arc::clone(&script);
                    let log = Arc::clone(&log);
                    let hosts = hosts.clone();
                    // Each connection is its own task, as on a real server: an
                    // unanswered request or slow TLS handshake holds only its
                    // own connection.
                    drop(tasks.spawn_local(async move {
                        // A client that rejects our certificate fails here,
                        // before any request is read.
                        let Ok(tls) = acceptor.accept(tcp).await else {
                            return;
                        };
                        let handler = move |request: Request| {
                            let seen = Seen::from_request(request);
                            let mut log = log.lock().expect("request log");
                            let reply = script(&seen, &log);
                            log.push(seen);
                            let mut response =
                                (!reply.headers.iter().any(|(name, _)| name == UNANSWERED))
                                    .then(|| to_response(reply));
                            std::future::poll_fn(move |_| {
                                response
                                    .take()
                                    .map_or(std::task::Poll::Pending, std::task::Poll::Ready)
                            })
                        };
                        let config = Http1Config::default()
                            .keep_alive(false)
                            .host_policy(HostPolicy::allow_list(hosts));
                        let _ = Http1Server::with_config(handler, config).serve(tls).await;
                    }));
                }
            });
        });
        let port = port_rx
            .recv_timeout(Duration::from_secs(60))
            .expect("mock server bound");
        Self {
            port,
            seen,
            connections,
        }
    }

    fn seen(&self) -> Vec<Seen> {
        self.seen.lock().expect("request log").clone()
    }

    fn accepted_connections(&self) -> u64 {
        self.connections.load(Ordering::SeqCst)
    }

    // Only the (Unix) signal scenario waits on the server mid-run.
    #[cfg_attr(not(unix), allow(dead_code))]
    fn wait_for(&self, what: &str, done: impl Fn(&[Seen]) -> bool) {
        let deadline = Instant::now() + Duration::from_secs(60);
        while Instant::now() < deadline {
            if done(&self.seen()) {
                return;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        panic!("timed out waiting for {what}; saw {:?}", self.seen());
    }
}

fn to_response(reply: MockHttpResponse) -> Response {
    let mut response = Response::new(reply.status, reason_phrase(reply.status), reply.body);
    response.headers = reply.headers;
    response
}

fn json(status: u16, value: &serde_json::Value) -> MockHttpResponse {
    MockHttpResponse::json(status, value.to_string().into_bytes())
}

/// A reply header the mock never sends: the request it answers stays
/// unanswered until the client gives up on the connection.
const UNANSWERED: &str = "x-fsnow-mock-unanswered";

fn unanswered() -> MockHttpResponse {
    MockHttpResponse {
        status: 202,
        headers: vec![(UNANSWERED.to_owned(), "1".to_owned())],
        body: Vec::new(),
    }
}

fn not_found() -> MockHttpResponse {
    json(
        404,
        &serde_json::json!({"code": "390404", "message": "not found"}),
    )
}

/// The kx6 `202` golden, re-pointed at `handle`.
fn running(handle: &str) -> MockHttpResponse {
    let mut body: serde_json::Value =
        serde_json::from_slice(scenarios::RESP_202_RUNNING).expect("202 golden");
    body["statementHandle"] = handle.into();
    body["statementStatusUrl"] = format!("{SUBMIT_PATH}/{handle}").into();
    json(202, &body)
}

/// The kx6 multi-partition `200` golden, re-pointed at `handle`: two inline
/// rows plus partitions 1 (gzip, two rows) and 2 (identity, one row).
fn completed_multi(handle: &str) -> MockHttpResponse {
    let mut body: serde_json::Value =
        serde_json::from_slice(scenarios::RESP_200_MULTI).expect("200 golden");
    body["statementHandle"] = handle.into();
    body["statementStatusUrl"] = format!("{SUBMIT_PATH}/{handle}").into();
    json(200, &body)
}

/// The kx6 single-partition `200` golden, re-pointed at `handle`.
fn completed_single(handle: &str) -> MockHttpResponse {
    let mut body: serde_json::Value =
        serde_json::from_slice(scenarios::RESP_200_SINGLE).expect("200 golden");
    body["statementHandle"] = handle.into();
    body["statementStatusUrl"] = format!("{SUBMIT_PATH}/{handle}").into();
    json(200, &body)
}

/// Bind the cancellation fixture to the statement addressed by this request.
fn cancelled(request: &Seen) -> MockHttpResponse {
    let handle = request
        .path()
        .strip_prefix("/api/v2/statements/")
        .and_then(|path| path.strip_suffix("/cancel"))
        .expect("a statement cancellation request");
    scenarios::for_statement(scenarios::cancel(), handle)
}

/// A completed single-partition result with the given rowType
/// (`(name, type, precision, scale)`) and rows.
fn result_set(
    handle: &str,
    columns: &[(&str, &str, Option<i64>, Option<i64>)],
    rows: &[Vec<Option<&str>>],
) -> MockHttpResponse {
    let row_type: Vec<serde_json::Value> = columns
        .iter()
        .map(|(name, kind, precision, scale)| {
            serde_json::json!({
                "name": name, "type": kind, "nullable": true,
                "precision": precision, "scale": scale
            })
        })
        .collect();
    json(
        200,
        &serde_json::json!({
            "resultSetMetaData": {
                "numRows": rows.len(),
                "format": "jsonv2",
                "rowType": row_type,
                "partitionInfo": [{"rowCount": rows.len(), "uncompressedSize": 256}]
            },
            "data": rows,
            "code": "090001",
            "sqlState": "00000",
            "statementHandle": handle,
            "statementStatusUrl": format!("{SUBMIT_PATH}/{handle}"),
            "message": "Statement executed successfully."
        }),
    )
}

// ---------------------------------------------------------------------------
// The binary under test
// ---------------------------------------------------------------------------

/// A scratch store + CA bundle for one test, removed on drop.
struct Harness {
    dir: PathBuf,
    ca_bundle: PathBuf,
}

impl Harness {
    fn new(label: &str, trusted: &TestCert) -> Self {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let nonce = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "fsnow-socket-{label}-{}-{nonce}",
            std::process::id()
        ));
        fs::create_dir_all(dir.join("store")).expect("temp dir");
        let ca_bundle = dir.join("ca.pem");
        fs::write(&ca_bundle, &trusted.cert_pem).expect("write CA bundle");
        Self { dir, ca_bundle }
    }

    /// The binary with a scrubbed environment and the planted `sock` profile
    /// pointing at `port`.
    fn command(&self, port: u16, args: &[&str]) -> Command {
        let store = self.dir.join("store");
        let mut command = Command::new(BIN);
        command
            .args(args)
            .env_clear()
            .env("HOME", &store)
            .env("FRANKEN_SNOWFLAKE_DATA_DIR", &store)
            .env("FRANKEN_SNOWFLAKE_TESTKIT_ENDPOINT", "1")
            .env(
                "FRANKEN_SNOWFLAKE_SOCK_ACCOUNT",
                format!("https://127.0.0.1:{port}"),
            )
            .env("FRANKEN_SNOWFLAKE_SOCK_USER", "SOCK_USER")
            .env("FRANKEN_SNOWFLAKE_SOCK_AUTH", "pat")
            .env("FRANKEN_SNOWFLAKE_SOCK_WAREHOUSE", "SOCK_WH")
            .env("FRANKEN_SNOWFLAKE_SOCK_PAT", CANARY_PAT)
            .env("FRANKEN_SNOWFLAKE_SOCK_CA_BUNDLE", &self.ca_bundle);
        // Windows sockets need SYSTEMROOT to initialize.
        if let Some(root) = std::env::var_os("SYSTEMROOT") {
            command.env("SYSTEMROOT", root);
        }
        command
    }

    fn run(&self, port: u16, args: &[&str]) -> Run {
        self.finish(args, self.command(port, args).output().expect("spawn"))
    }

    /// Exit code, parsed envelope, and the canary scan over stdout, stderr and
    /// every file the binary left in the store.
    fn finish(&self, args: &[&str], output: Output) -> Run {
        let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
        let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
        assert!(
            !stdout.contains(CANARY_PAT) && !stderr.contains(CANARY_PAT),
            "canary PAT leaked by {args:?}: stdout={stdout} stderr={stderr}"
        );
        for file in files_under(&self.dir.join("store")) {
            let bytes = fs::read(&file).unwrap_or_default();
            assert!(
                !String::from_utf8_lossy(&bytes).contains(CANARY_PAT),
                "canary PAT leaked into {}",
                file.display()
            );
        }
        if let Some(dir) = artifact_dir() {
            let line = serde_json::json!({
                "args": args,
                "exit": output.status.code(),
                "stdout": stdout,
                "stderr": stderr,
            });
            let _ = fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(dir.join("runs.jsonl"))
                .and_then(|mut file| {
                    use std::io::Write as _;
                    writeln!(file, "{line}")
                });
        }
        let envelope = serde_json::from_str(&stdout)
            .unwrap_or_else(|error| panic!("stdout is not JSON ({error}): {stdout}\n{stderr}"));
        Run {
            exit: output.status.code().unwrap_or(-1),
            envelope,
            stderr,
        }
    }
}

impl Drop for Harness {
    fn drop(&mut self) {
        // With a run directory, the store the binary left is evidence: keep a
        // copy, minus key material (the local write-confirmation key).
        if let Some(dir) = artifact_dir() {
            let store = self.dir.join("store");
            for file in files_under(&store)
                .into_iter()
                .filter(|file| file.extension().is_none_or(|extension| extension != "key"))
            {
                if let Ok(relative) = file.strip_prefix(&store) {
                    let target = dir.join("store").join(relative);
                    if let Some(parent) = target.parent() {
                        let _ = fs::create_dir_all(parent);
                    }
                    let _ = fs::copy(&file, target);
                }
            }
        }
        let _ = fs::remove_dir_all(&self.dir);
    }
}

/// A spawned `mcp serve` killed and reaped however its test ends: a failing
/// assertion otherwise orphaned `mcp serve --http` (on Windows the orphan held
/// the test's pipes open and locked the binary against the next link).
#[cfg(feature = "mcp")]
struct KillOnDrop(std::process::Child);

#[cfg(feature = "mcp")]
impl Drop for KillOnDrop {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[cfg(feature = "mcp")]
impl std::ops::Deref for KillOnDrop {
    type Target = std::process::Child;
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

#[cfg(feature = "mcp")]
impl std::ops::DerefMut for KillOnDrop {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

fn files_under(dir: &Path) -> Vec<PathBuf> {
    let mut files = Vec::new();
    let mut pending = vec![dir.to_path_buf()];
    while let Some(next) = pending.pop() {
        let Ok(entries) = fs::read_dir(&next) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                pending.push(path);
            } else {
                files.push(path);
            }
        }
    }
    files
}

struct Run {
    exit: i32,
    envelope: serde_json::Value,
    stderr: String,
}

impl Run {
    fn context(&self) -> String {
        format!(
            "exit={} envelope={} stderr={}",
            self.exit, self.envelope, self.stderr
        )
    }
}

// ---------------------------------------------------------------------------
// Scenarios
// ---------------------------------------------------------------------------

/// Existing-handle observations must not invent an original submission or
/// session. Both successful and failed observations retain the requested handle.
fn assert_passive_handle_contract(run: &Run, verb: &str, handle: &str) {
    assert_existing_handle_contract(run, &format!("query.{verb}"), handle);
}

fn assert_existing_handle_contract(run: &Run, command: &str, handle: &str) {
    let envelope = &run.envelope;
    assert_eq!(envelope["command_id"], command, "{}", run.context());
    assert_eq!(
        envelope["output_contract_id"],
        format!("fsnow.{command}.v1"),
        "{}",
        run.context()
    );
    assert_eq!(envelope["statement_handle"], handle, "{}", run.context());
    assert_eq!(envelope["data"]["statement_handle"], handle);
    assert_eq!(envelope["data"]["passive"], true);
    assert_eq!(envelope["data"]["statements_submitted"], 0);
    assert_eq!(envelope["data"]["remote_cancel_attempted"], false);
    assert_eq!(envelope["budget_consumed"]["statements_submitted"], 0);
    for field in [
        "sql_api_request_id",
        "sql_preview_redacted",
        "original_session",
    ] {
        assert!(
            envelope["data"]
                .get(field)
                .is_some_and(serde_json::Value::is_null),
            "{field} must remain unknown: {}",
            run.context()
        );
    }
}

fn assert_passive_wire(seen: &[Seen]) {
    for request in seen {
        assert_eq!(request.method, "GET", "{seen:?}");
        assert!(request.body.is_empty(), "{seen:?}");
        assert!(request.query("requestId").is_none(), "{seen:?}");
        assert!(!request.path().ends_with("/cancel"), "{seen:?}");
    }
}

fn assert_observation_receipt(
    harness: &Harness,
    port: u16,
    run: &Run,
    handle: &str,
    state: &str,
    status: &str,
) -> serde_json::Value {
    let hash = run.envelope["receipt_hash"]
        .as_str()
        .expect("observation receipt");
    let shown = harness.run(port, &["receipt", "show", hash, "--json"]);
    assert_eq!(shown.exit, 0, "{}", shown.context());
    assert_eq!(shown.envelope["data"]["receipt_state"], state);
    let body = &shown.envelope["data"]["receipt"];
    assert_eq!(body["receipt_state"], state);
    assert_eq!(body["statement_status"], status);
    assert_eq!(body["statement_handle"], handle);
    assert_eq!(body["identity_basis"], "existing_statement.v1");
    assert_eq!(body["passive"], true);
    assert_eq!(body["statements_submitted"], 0);
    assert_eq!(body["original_execution_time_known"], false);
    for field in [
        "normalized_sql_hash",
        "sql_preview_redacted",
        "request_fingerprint",
        "sql_api_request_id",
        "accepted_by_snowflake",
    ] {
        assert!(
            body.get(field).is_some_and(serde_json::Value::is_null),
            "{field} must remain unknown: {body}"
        );
    }
    for field in [
        "warehouse",
        "database",
        "schema",
        "role",
        "query_tag",
        "statement_timeout_seconds",
    ] {
        assert!(
            body["session"]
                .get(field)
                .is_some_and(serde_json::Value::is_null),
            "session.{field} must remain unknown: {body}"
        );
    }
    body.clone()
}

fn completed_handle_batch(parent: &str, children: &[&str]) -> MockHttpResponse {
    json(
        200,
        &serde_json::json!({
            "resultSetMetaData": {
                "numRows": 1,
                "format": "jsonv2",
                "rowType": [{
                    "name": "multiple statement execution",
                    "type": "text",
                    "nullable": false,
                }]
            },
            "data": [["Multiple statements executed successfully."]],
            "code": "090001",
            "sqlState": "00000",
            "message": "Statement executed successfully.",
            "statementHandle": parent,
            "statementStatusUrl": format!("{SUBMIT_PATH}/{parent}"),
            "statementHandles": children,
        }),
    )
}

#[test]
fn passive_status_distinguishes_provider_terminal_failure_from_lost_observation() {
    const HANDLE: &str = "01b2c3d4-0000-0000-0000-00000000ee30";
    for (http, code, sql_state, status, receipt_state) in [
        (408, "000630", "57014", "timed_out", "observed_timed_out"),
        (422, "001003", "42000", "failed", "observed_failed"),
    ] {
        let cert = TestCert::mint();
        let server = MockServer::start(&cert, move |request, _| {
            assert!(request.is_poll_of(HANDLE));
            json(
                http,
                &serde_json::json!({"code":code,"sqlState":sql_state,
                "message":"bad argument sfpat_secretFailure001"}),
            )
        });
        let h = Harness::new(status, &cert);
        let run = h.run(
            server.port,
            &["query", "status", HANDLE, "--profile", "sock", "--json"],
        );
        assert_ne!(run.exit, 0, "{}", run.context());
        assert_eq!(run.envelope["data"]["status"], status);
        let provider = &run.envelope["data"]["provider_failure"];
        assert_eq!(provider["statement_handle"], HANDLE);
        assert_eq!(provider["sql_state"], sql_state);
        assert_eq!(provider["provider_code"], code);
        assert!(!run.envelope.to_string().contains("sfpat_secretFailure001"));
        let receipt =
            assert_observation_receipt(&h, server.port, &run, HANDLE, receipt_state, status);
        assert_eq!(receipt["error"]["provider_failure"], *provider);
        assert_eq!(server.seen().len(), 1);
    }
}

#[test]
fn query_status_observes_running_or_completed_metadata_with_one_get() {
    const HANDLE: &str = "01b2c3d4-0000-0000-0000-00000000f210";
    for pending in [true, false] {
        let cert = TestCert::mint();
        let server = MockServer::start(&cert, move |request, _| {
            if request.is_poll_of(HANDLE) {
                if pending {
                    running(HANDLE)
                } else {
                    completed_multi(HANDLE)
                }
            } else {
                not_found()
            }
        });
        let h = Harness::new("handle-status", &cert);
        let args = [
            "query",
            "status",
            HANDLE,
            "--profile",
            "sock",
            "--wait-timeout",
            "5",
            "--require-live",
            "--json",
        ];
        let run = h.finish(
            &args,
            h.command(server.port, &args)
                .env_remove("FRANKEN_SNOWFLAKE_SOCK_WAREHOUSE")
                .env("FRANKEN_SNOWFLAKE_SOCK_QUERY_TAG", "bad\ntag")
                .env("FRANKEN_SNOWFLAKE_SOCK_MAX_CREDITS", "invalid")
                .env(
                    "FRANKEN_SNOWFLAKE_SOCK_WAREHOUSE_CREDITS_PER_HOUR",
                    "invalid",
                )
                .env(
                    "FRANKEN_SNOWFLAKE_SOCK_STATEMENT_TIMEOUT_SECONDS",
                    "invalid",
                )
                .env("FRANKEN_SNOWFLAKE_SOCK_EXPORT_MAX_BYTES", "invalid")
                .output()
                .expect("status despite unrelated execution settings"),
        );
        assert_eq!(run.exit, if pending { 6 } else { 0 }, "{}", run.context());
        assert_eq!(run.envelope["ok"], true, "{}", run.context());
        assert_eq!(
            run.envelope["outcome_kind"],
            if pending {
                "partial_success"
            } else {
                "success"
            }
        );
        assert_eq!(run.envelope["data_source"], "live");
        assert_eq!(
            run.envelope["data"]["status"],
            if pending { "running" } else { "completed" }
        );
        assert_eq!(run.envelope["data"]["rows_included"], false);
        assert!(run.envelope["data"].get("rows").is_none());
        assert!(
            run.stderr.is_empty(),
            "pending is ordinary data: {}",
            run.context()
        );
        assert_passive_handle_contract(&run, "status", HANDLE);
        if !pending {
            assert_eq!(run.envelope["data"]["result_metadata"]["numRows"], 5);
            assert_eq!(
                run.envelope["data"]["result_metadata"]["partitionInfo"]
                    .as_array()
                    .map(Vec::len),
                Some(3)
            );
        }
        let receipt = assert_observation_receipt(
            &h,
            server.port,
            &run,
            HANDLE,
            if pending {
                "running"
            } else {
                "observed_completed"
            },
            if pending { "running" } else { "completed" },
        );
        assert!(
            receipt["row_count"].is_null(),
            "status does not retrieve rows"
        );
        // Observation time says nothing about the original RESULT_SCAN
        // retention window, even after a completed status response.
        let hash = run.envelope["receipt_hash"].as_str().expect("receipt");
        let refetch = h.run(server.port, &["receipt", "refetch", hash, "--json"]);
        assert_eq!(refetch.exit, 7, "{}", refetch.context());
        assert_eq!(refetch.envelope["error"]["code"], "FSNOW-7002");
        let seen = server.seen();
        assert_eq!(
            seen.len(),
            1,
            "status/refetch must never fetch rows: {seen:?}"
        );
        assert!(seen[0].is_poll_of(HANDLE));
        assert_passive_wire(&seen);
    }
}

#[test]
fn query_fetch_waits_and_decodes_gzip_without_warehouse_or_credit_probe() {
    const HANDLE: &str = "01b2c3d4-0000-0000-0000-00000000f211";
    const LAST: &[u8] = br#"{"data":[["5","epsilon"]]}"#;
    let cert = TestCert::mint();
    let server = MockServer::start(&cert, |request, before| {
        if request.is_poll_of(HANDLE) {
            return if before.iter().any(|seen| seen.is_poll_of(HANDLE)) {
                completed_multi(HANDLE)
            } else {
                running(HANDLE)
            };
        }
        if request.method == "GET" && request.path() == format!("{SUBMIT_PATH}/{HANDLE}") {
            return match request.query("partition") {
                Some("1") => scenarios::gzip_partition(),
                Some("2") => MockHttpResponse::json(200, LAST.to_vec()),
                _ => not_found(),
            };
        }
        not_found()
    });
    let h = Harness::new("handle-fetch", &cert);
    let args = [
        "query",
        "fetch",
        HANDLE,
        "--profile",
        "sock",
        "--wait-timeout",
        "5",
        "--require-live",
        "--progress",
        "--json",
    ];
    let run = h.finish(
        &args,
        h.command(server.port, &args)
            .env_remove("FRANKEN_SNOWFLAKE_SOCK_WAREHOUSE")
            .env("FRANKEN_SNOWFLAKE_SOCK_QUERY_TAG", "bad\ntag")
            .env("FRANKEN_SNOWFLAKE_SOCK_MAX_CREDITS", "invalid")
            .env(
                "FRANKEN_SNOWFLAKE_SOCK_WAREHOUSE_CREDITS_PER_HOUR",
                "invalid",
            )
            .env(
                "FRANKEN_SNOWFLAKE_SOCK_STATEMENT_TIMEOUT_SECONDS",
                "invalid",
            )
            .env("FRANKEN_SNOWFLAKE_SOCK_EXPORT_MAX_BYTES", "invalid")
            .env("FRANKEN_SNOWFLAKE_SOCK_DATABASE", "LOCAL_DATABASE")
            .env("FRANKEN_SNOWFLAKE_SOCK_SCHEMA", "LOCAL_SCHEMA")
            .env("FRANKEN_SNOWFLAKE_SOCK_ROLE", "LOCAL_ROLE")
            .env("FRANKEN_SNOWFLAKE_SOCK_PARTITION_CONCURRENCY", "1")
            .output()
            .expect("fetch"),
    );
    assert_eq!(run.exit, 0, "{}", run.context());
    assert_passive_handle_contract(&run, "fetch", HANDLE);
    assert_eq!(run.envelope["data_source"], "live");
    assert_eq!(run.envelope["data"]["status"], "completed");
    assert_eq!(run.envelope["data"]["row_encoding"], "typed.v1");
    assert_eq!(
        run.envelope["data"]["rows"],
        serde_json::json!([
            ["18262", "ENTITY123"],
            ["18263", "ENTITY124"],
            ["3", "gamma"],
            ["4", "delta"],
            ["5", "epsilon"],
        ])
    );
    // This invocation did not choose the original statement's output formats;
    // even a plausible DATE epoch count must retain its original wire text.
    assert_eq!(run.envelope["data"]["columns"][0]["json_repr"], "wire");
    assert_eq!(run.envelope["data"]["partitions_fetched"], 3);
    assert_eq!(
        run.envelope["budget_consumed"]["result_bytes"],
        completed_multi(HANDLE).body.len() + scenarios::PARTITION_1_PLAIN.len() + LAST.len()
    );
    assert!(
        run.envelope["budget_consumed"]
            .get("estimated_microcredits")
            .is_none()
    );
    assert_observation_receipt(
        &h,
        server.port,
        &run,
        HANDLE,
        "observed_completed",
        "completed",
    );
    let hash = run.envelope["receipt_hash"].as_str().expect("receipt");
    let refetch = h.run(server.port, &["receipt", "refetch", hash, "--json"]);
    assert_eq!(
        refetch.envelope["error"]["code"],
        "FSNOW-7002",
        "{}",
        refetch.context()
    );
    let seen = server.seen();
    assert_eq!(
        seen.len(),
        4,
        "two status GETs and two partitions: {seen:?}"
    );
    assert_eq!(
        seen.iter().filter(|seen| seen.is_poll_of(HANDLE)).count(),
        2
    );
    assert_eq!(
        seen.iter()
            .filter_map(|seen| seen.query("partition"))
            .collect::<Vec<_>>(),
        vec!["1", "2"]
    );
    assert_passive_wire(&seen);

    // The same passive path honors the row limit and explicit wire encoding.
    let raw = h.run(
        server.port,
        &[
            "query",
            "fetch",
            HANDLE,
            "--profile",
            "sock",
            "--limit",
            "1",
            "--raw-cells",
            "--json",
        ],
    );
    assert_eq!(raw.exit, 0, "{}", raw.context());
    assert_eq!(
        raw.envelope["outcome_kind"],
        "partial_success",
        "{}",
        raw.context()
    );
    assert_passive_handle_contract(&raw, "fetch", HANDLE);
    assert_eq!(raw.envelope["data"]["row_encoding"], "jsonv2.wire");
    let original: serde_json::Value =
        serde_json::from_slice(&completed_multi(HANDLE).body).expect("fixture");
    assert_eq!(
        raw.envelope["data"]["rows"],
        serde_json::json!([original["data"][0].clone()])
    );
    assert_eq!(server.seen().len(), 5, "inline rows satisfy the limit");
    assert_passive_wire(&server.seen());
}

/// Explicit pages expose only the requested slice and continue against the
/// same handle. Each invocation must fetch only its intersecting partitions.
#[test]
fn query_fetch_pages_skip_prefix_partitions_and_preserve_continuation() {
    const HANDLE: &str = "01b2c3d4-0000-0000-0000-00000000f221";
    const LAST: &[u8] = br#"{"data":[["5","epsilon"]]}"#;
    let cert = TestCert::mint();
    let server = MockServer::start(&cert, |request, _| {
        if request.is_poll_of(HANDLE) {
            return completed_multi(HANDLE);
        }
        if request.method == "GET" && request.path() == format!("{SUBMIT_PATH}/{HANDLE}") {
            return match request.query("partition") {
                Some("1") => scenarios::gzip_partition(),
                Some("2") => MockHttpResponse::json(200, LAST.to_vec()),
                _ => not_found(),
            };
        }
        not_found()
    });
    let h = Harness::new("handle-pages", &cert);
    let args = [
        "query",
        "fetch",
        HANDLE,
        "--profile",
        "sock",
        "--offset",
        "3",
        "--limit",
        "1",
        "--wait-timeout",
        "5",
        "--raw-cells",
        "--require-live",
        "--progress",
        "--json",
    ];
    let run = h.finish(
        &args,
        h.command(server.port, &args)
            .env_remove("FRANKEN_SNOWFLAKE_SOCK_WAREHOUSE")
            .env("FRANKEN_SNOWFLAKE_SOCK_MAX_CREDITS", "invalid")
            .env(
                "FRANKEN_SNOWFLAKE_SOCK_STATEMENT_TIMEOUT_SECONDS",
                "invalid",
            )
            .output()
            .expect("fetch middle page"),
    );
    assert_eq!(run.exit, 0, "{}", run.context());
    assert_passive_handle_contract(&run, "fetch", HANDLE);
    assert_eq!(run.envelope["data_source"], "live");
    assert_eq!(
        run.envelope["data"]["rows"],
        serde_json::json!([["4", "delta"]])
    );
    assert_eq!(run.envelope["data"]["row_encoding"], "jsonv2.wire");
    assert_eq!(run.envelope["data"]["truncated"], true);
    assert_eq!(run.envelope["data"]["fetched_rows"], 4);
    assert_eq!(run.envelope["data"]["partitions_fetched"], 2);
    assert_eq!(
        run.envelope["data"]["page"],
        serde_json::json!({
            "offset": 3, "limit": 1, "returned_rows": 1, "total_rows": 5,
            "has_more": true, "next_offset": 4,
        })
    );
    assert_eq!(
        run.envelope["budget_consumed"]["result_bytes"],
        completed_multi(HANDLE).body.len() + scenarios::PARTITION_1_PLAIN.len()
    );
    let receipt = assert_observation_receipt(
        &h,
        server.port,
        &run,
        HANDLE,
        "observed_completed",
        "completed",
    );
    assert_eq!(
        receipt["extra"]["details"]["page"],
        run.envelope["data"]["page"]
    );
    assert_eq!(receipt["result_completeness"]["returned_rows"], 1);
    assert_eq!(receipt["result_completeness"]["fetched_rows"], 4);
    assert_eq!(receipt["result_completeness"]["partitions_fetched"], 2);
    assert_eq!(receipt["result_completeness"]["truncated"], true);
    let seen = server.seen();
    assert_eq!(seen.len(), 2, "{seen:?}");
    assert!(seen[0].is_poll_of(HANDLE));
    assert_eq!(seen[1].query("partition"), Some("1"));
    assert_passive_wire(&seen);
    assert!(
        !run.envelope["warnings"]
            .to_string()
            .contains("rows are a prefix")
    );
    assert!(!run.envelope["warnings"].to_string().contains("COPY INTO"));

    let continuation = run.envelope["safe_next_commands"][0]
        .as_str()
        .expect("next page command");
    assert_eq!(
        continuation,
        format!(
            "franken-snowflake query fetch {HANDLE} --profile sock --offset 4 --limit 1 --wait-timeout 5 --raw-cells --require-live --progress --json"
        )
    );
    // Run the emitted command verbatim after removing only its executable name.
    let next_args: Vec<&str> = continuation.split_whitespace().skip(1).collect();
    let last = h.run(server.port, &next_args);
    assert_eq!(last.exit, 0, "{}", last.context());
    assert_passive_handle_contract(&last, "fetch", HANDLE);
    assert_eq!(
        last.envelope["data"]["rows"],
        serde_json::json!([["5", "epsilon"]])
    );
    assert_eq!(last.envelope["data"]["fetched_rows"], 3);
    assert_eq!(last.envelope["data"]["partitions_fetched"], 2);
    assert_eq!(
        last.envelope["data"]["truncated"], true,
        "earlier rows are omitted"
    );
    assert_eq!(
        last.envelope["data"]["page"],
        serde_json::json!({
            "offset": 4, "limit": 1, "returned_rows": 1, "total_rows": 5,
            "has_more": false, "next_offset": null,
        })
    );
    let receipt = assert_observation_receipt(
        &h,
        server.port,
        &last,
        HANDLE,
        "observed_completed",
        "completed",
    );
    assert_eq!(
        receipt["extra"]["details"]["page"],
        last.envelope["data"]["page"]
    );
    assert_eq!(receipt["result_completeness"]["fetched_rows"], 3);
    assert!(
        last.envelope["safe_next_commands"]
            .as_array()
            .expect("commands")
            .iter()
            .all(|command| !command.as_str().unwrap_or_default().contains("query fetch"))
    );
    let seen = server.seen();
    assert_eq!(seen.len(), 4, "{seen:?}");
    assert!(seen[2].is_poll_of(HANDLE));
    assert_eq!(
        seen[3].query("partition"),
        Some("2"),
        "partition 1 is skipped"
    );
    assert_passive_wire(&seen);
}

/// Exhausted pages and empty results are successful observations. Their
/// metadata GET is required, but no external partition is relevant.
#[test]
fn query_fetch_pages_return_empty_at_or_beyond_end_without_extra_gets() {
    const HANDLE: &str = "01b2c3d4-0000-0000-0000-00000000f222";
    for (offset, empty) in [
        ("5", false),
        ("9223372036854775807", false),
        ("0", true),
        ("7", true),
    ] {
        let cert = TestCert::mint();
        let server = MockServer::start(&cert, move |request, _| {
            if request.is_poll_of(HANDLE) {
                if empty {
                    result_set(HANDLE, &[("N", "FIXED", Some(9), Some(0))], &[])
                } else {
                    completed_multi(HANDLE)
                }
            } else {
                not_found()
            }
        });
        let h = Harness::new(&format!("handle-empty-page-{offset}-{empty}"), &cert);
        let run = h.run(
            server.port,
            &[
                "query",
                "fetch",
                HANDLE,
                "--profile",
                "sock",
                "--offset",
                offset,
                "--limit",
                "2",
                "--json",
            ],
        );
        assert_eq!(run.exit, 0, "{}", run.context());
        assert_passive_handle_contract(&run, "fetch", HANDLE);
        let page = &run.envelope["data"]["page"];
        assert_eq!(
            page["offset"],
            offset.parse::<u64>().expect("fixture offset")
        );
        assert_eq!(page["limit"], 2);
        assert_eq!(page["returned_rows"], 0);
        assert_eq!(page["total_rows"], if empty { 0 } else { 5 });
        assert_eq!(page["has_more"], false);
        assert!(page["next_offset"].is_null());
        assert_eq!(run.envelope["data"]["rows"], serde_json::json!([]));
        assert_eq!(
            run.envelope["data"]["fetched_rows"],
            if empty { 0 } else { 2 }
        );
        assert_eq!(run.envelope["data"]["truncated"], !empty);
        let receipt = assert_observation_receipt(
            &h,
            server.port,
            &run,
            HANDLE,
            "observed_completed",
            "completed",
        );
        assert_eq!(receipt["extra"]["details"]["page"], *page);
        let seen = server.seen();
        assert_eq!(seen.len(), 1, "{seen:?}");
        assert!(seen[0].is_poll_of(HANDLE));
        assert_passive_wire(&seen);
    }
}

/// Zero-row trailing partitions need no GET and do not make an otherwise
/// complete page a truncated result.
#[test]
fn query_fetch_page_completeness_uses_rows_not_unneeded_empty_partitions() {
    const HANDLE: &str = "01b2c3d4-0000-0000-0000-00000000f223";
    let cert = TestCert::mint();
    let server = MockServer::start(&cert, |request, _| {
        if request.is_poll_of(HANDLE) {
            let reply = result_set(
                HANDLE,
                &[("N", "FIXED", Some(9), Some(0))],
                &[vec![Some("1")], vec![Some("2")]],
            );
            let mut body: serde_json::Value = serde_json::from_slice(&reply.body).expect("fixture");
            body["resultSetMetaData"]["partitionInfo"]
                .as_array_mut()
                .expect("partitions")
                .push(serde_json::json!({"rowCount": 0}));
            json(200, &body)
        } else {
            not_found()
        }
    });
    let h = Harness::new("handle-page-empty-partition", &cert);
    let run = h.run(
        server.port,
        &[
            "query",
            "fetch",
            HANDLE,
            "--profile",
            "sock",
            "--offset",
            "0",
            "--limit",
            "2",
            "--json",
        ],
    );
    assert_eq!(run.exit, 0, "{}", run.context());
    assert_eq!(run.envelope["outcome_kind"], "success");
    assert_eq!(run.envelope["data"]["rows"], serde_json::json!([[1], [2]]));
    assert_eq!(run.envelope["data"]["partition_count"], 2);
    assert_eq!(run.envelope["data"]["partitions_fetched"], 1);
    assert_eq!(run.envelope["data"]["truncated"], false);
    assert_eq!(run.envelope["data"]["page"]["has_more"], false);
    let receipt = assert_observation_receipt(
        &h,
        server.port,
        &run,
        HANDLE,
        "observed_completed",
        "completed",
    );
    assert_eq!(receipt["result_completeness"]["truncated"], false);
    let seen = server.seen();
    assert_eq!(seen.len(), 1, "{seen:?}");
    assert_passive_wire(&seen);
}

#[test]
fn query_fetch_page_refuses_a_batch_parent_without_fetching_children() {
    const PARENT: &str = "01b2c3d4-0000-0000-0000-00000000f224";
    const CHILD: &str = "01b2c3d4-0000-0000-0000-00000000f225";
    let cert = TestCert::mint();
    let server = MockServer::start(&cert, |request, _| {
        if request.is_poll_of(PARENT) {
            completed_handle_batch(PARENT, &[CHILD])
        } else {
            not_found()
        }
    });
    let h = Harness::new("handle-page-batch", &cert);
    let run = h.run(
        server.port,
        &[
            "query",
            "fetch",
            PARENT,
            "--profile",
            "sock",
            "--offset",
            "0",
            "--limit",
            "1",
            "--json",
        ],
    );
    assert_eq!(run.exit, 64, "{}", run.context());
    assert_eq!(run.envelope["error"]["code"], "FSNOW-1002");
    assert!(
        run.envelope["error"]["message"]
            .as_str()
            .expect("message")
            .contains("child")
    );
    assert_passive_handle_contract(&run, "fetch", PARENT);
    let seen = server.seen();
    assert_eq!(seen.len(), 1, "{seen:?}");
    assert!(seen[0].is_poll_of(PARENT));
    assert_passive_wire(&seen);
}

/// Page selection must retain the same observation deadline and aggregate byte
/// cap as ordinary fetches, and an interrupted page must remain GET-only.
#[test]
fn query_fetch_page_bounds_preserve_retry_offset_and_never_cancel() {
    const HANDLE: &str = "01b2c3d4-0000-0000-0000-00000000f226";
    const LAST: &[u8] = br#"{"data":[["5","epsilon"]]}"#;
    for timeout in [false, true] {
        let cert = TestCert::mint();
        let server = MockServer::start(&cert, move |request, _| {
            if request.is_poll_of(HANDLE) {
                return completed_multi(HANDLE);
            }
            if request.method == "GET"
                && request.path() == format!("{SUBMIT_PATH}/{HANDLE}")
                && request.query("partition") == Some("2")
            {
                return if timeout {
                    unanswered()
                } else {
                    MockHttpResponse::json(200, LAST.to_vec())
                };
            }
            not_found()
        });
        let h = Harness::new(&format!("handle-page-bound-{timeout}"), &cert);
        let wait_timeout = if timeout { "1" } else { "5" };
        let args = [
            "query",
            "fetch",
            HANDLE,
            "--profile",
            "sock",
            "--offset",
            "4",
            "--limit",
            "1",
            "--wait-timeout",
            wait_timeout,
            "--json",
        ];
        let mut command = h.command(server.port, &args);
        if !timeout {
            command.env(
                "FRANKEN_SNOWFLAKE_SOCK_MAX_RESULT_BYTES",
                (completed_multi(HANDLE).body.len() + LAST.len() - 1).to_string(),
            );
        }
        let start = Instant::now();
        let run = h.finish(&args, command.output().expect("bounded page"));
        assert!(start.elapsed() < Duration::from_secs(15));
        assert_eq!(run.exit, if timeout { 5 } else { 2 }, "{}", run.context());
        assert_eq!(run.envelope["ok"], false);
        assert_eq!(
            run.envelope["error"]["code"],
            if timeout { "FSNOW-5004" } else { "FSNOW-3005" }
        );
        assert_passive_handle_contract(&run, "fetch", HANDLE);
        assert_eq!(
            run.envelope["safe_next_commands"][0],
            format!(
                "franken-snowflake query fetch {HANDLE} --profile sock --offset 4 --limit 1 --wait-timeout {wait_timeout} --json"
            )
        );
        let receipt = assert_observation_receipt(
            &h,
            server.port,
            &run,
            HANDLE,
            "observation_failed",
            "unknown",
        );
        assert_eq!(
            receipt["extra"]["details"]["requested_page"],
            serde_json::json!({"offset": 4, "limit": 1})
        );
        assert!(run.envelope["data"].get("rows").is_none());
        let seen = server.seen();
        assert_eq!(seen.len(), 2, "{seen:?}");
        assert!(seen[0].is_poll_of(HANDLE));
        assert_eq!(seen[1].query("partition"), Some("2"));
        assert_passive_wire(&seen);
    }
}

/// An existing handle is enough to write a complete local artifact. These are
/// real GETs, including a running response and a compressed partition, through
/// the production binary; no SQL submission or warehouse probe is allowed.
#[test]
fn export_fetch_streams_existing_partitions_with_passive_receipts() {
    const HANDLE: &str = "01b2c3d4-0000-0000-0000-00000000f251";
    const LAST: &[u8] = br#"{"data":[["5","epsilon"]]}"#;
    let total_bytes =
        completed_multi(HANDLE).body.len() + scenarios::PARTITION_1_PLAIN.len() + LAST.len();
    let expected_rows: Vec<Vec<Option<String>>> = [
        ("18262", "ENTITY123"),
        ("18263", "ENTITY124"),
        ("3", "gamma"),
        ("4", "delta"),
        ("5", "epsilon"),
    ]
    .into_iter()
    .map(|(date, entity)| vec![Some(date.to_owned()), Some(entity.to_owned())])
    .collect();
    for format in ["csv", "jsonl", "parquet"] {
        let cert = TestCert::mint();
        let server = MockServer::start(&cert, |request, before| {
            if request.is_poll_of(HANDLE) {
                return if before.iter().any(|seen| seen.is_poll_of(HANDLE)) {
                    completed_multi(HANDLE)
                } else {
                    running(HANDLE)
                };
            }
            if request.method == "GET" && request.path() == format!("{SUBMIT_PATH}/{HANDLE}") {
                return match request.query("partition") {
                    Some("1") => scenarios::gzip_partition(),
                    Some("2") => MockHttpResponse::json(200, LAST.to_vec()),
                    _ => not_found(),
                };
            }
            not_found()
        });
        let h = Harness::new("handle-export", &cert);
        let out = h.dir.join("store").join(format!("existing.{format}"));
        let out_arg = out.to_string_lossy().into_owned();
        let args = [
            "export",
            "fetch",
            HANDLE,
            "--profile",
            "sock",
            "--out",
            &out_arg,
            "--format",
            format,
            "--max-rows",
            "5",
            "--wait-timeout",
            "5",
            "--require-live",
            "--progress",
            "--json",
        ];
        let run = h.finish(
            &args,
            h.command(server.port, &args)
                .env_remove("FRANKEN_SNOWFLAKE_SOCK_WAREHOUSE")
                .env("FRANKEN_SNOWFLAKE_SOCK_QUERY_TAG", "bad\ntag")
                .env("FRANKEN_SNOWFLAKE_SOCK_MAX_CREDITS", "invalid")
                .env(
                    "FRANKEN_SNOWFLAKE_SOCK_WAREHOUSE_CREDITS_PER_HOUR",
                    "invalid",
                )
                .env(
                    "FRANKEN_SNOWFLAKE_SOCK_STATEMENT_TIMEOUT_SECONDS",
                    "invalid",
                )
                .env("FRANKEN_SNOWFLAKE_SOCK_MAX_RESULT_BYTES", "invalid")
                .env(
                    "FRANKEN_SNOWFLAKE_SOCK_EXPORT_MAX_BYTES",
                    total_bytes.to_string(),
                )
                .env("FRANKEN_SNOWFLAKE_SOCK_PARTITION_CONCURRENCY", "1")
                .output()
                .expect("fetch existing result into an artifact"),
        );
        assert_eq!(run.exit, 0, "{format}: {}", run.context());
        assert_existing_handle_contract(&run, "export.fetch", HANDLE);
        assert_eq!(run.envelope["data_source"], "live");
        let data = &run.envelope["data"];
        assert_eq!(data["artifact_published"], true);
        assert_eq!(data["streamed"], true);
        assert_eq!(data["row_count"], 5);
        assert_eq!(data["result_completeness"]["returned_rows"], 5);
        assert_eq!(data["result_completeness"]["fetched_rows"], 5);
        assert_eq!(data["result_completeness"]["partitions_fetched"], 3);
        assert_eq!(data["result_completeness"]["truncated"], false);
        assert_eq!(data["export_columns"][0]["snowflake_type"], "DATE");
        assert_eq!(data["export_columns"][0]["export_type"], "TEXT");
        assert_eq!(data["export_columns"][0]["wire_preserved"], true);
        assert_eq!(run.envelope["budget_consumed"]["result_bytes"], total_bytes);
        assert_eq!(
            run.envelope["budget_consumed"]["result_byte_cap"],
            total_bytes
        );
        assert!(
            run.envelope["budget_consumed"]
                .get("estimated_microcredits")
                .is_none()
        );
        let bytes = fs::read(&out).expect("published export");
        let artifact_receipt: franken_snowflake_export::ExportReceipt =
            serde_json::from_value(data["export_receipt"].clone()).expect("export receipt");
        artifact_receipt
            .content_address
            .verify(&bytes)
            .expect("receipt hashes the exact published artifact");
        assert_eq!(artifact_receipt.row_count, Some(5));
        match format {
            "csv" => assert_eq!(
                bytes,
                b"EVENT_DATE,ENTITY_ID\n18262,ENTITY123\n18263,ENTITY124\n3,gamma\n4,delta\n5,epsilon\n"
            ),
            "jsonl" => {
                let records: Vec<serde_json::Value> = String::from_utf8(bytes)
                    .expect("JSONL UTF8")
                    .lines()
                    .map(|line| serde_json::from_str(line).expect("one JSON object per line"))
                    .collect();
                let expected: Vec<serde_json::Value> = expected_rows
                    .iter()
                    .map(|row| serde_json::json!({"EVENT_DATE": row[0], "ENTITY_ID": row[1]}))
                    .collect();
                assert_eq!(records, expected);
            }
            "parquet" => {
                let input = franken_snowflake_export::parquet::read_parquet_records(&bytes)
                    .expect("valid Parquet artifact");
                assert_eq!(input.columns[0].snowflake_type, "TEXT");
                let actual_rows: Vec<_> = input
                    .partitions
                    .into_iter()
                    .flat_map(|partition| partition.rows)
                    .collect();
                assert_eq!(actual_rows, expected_rows);
            }
            _ => unreachable!("formats enumerated above"),
        }
        let receipt = assert_observation_receipt(
            &h,
            server.port,
            &run,
            HANDLE,
            "observed_completed",
            "completed",
        );
        assert_eq!(receipt["outcome_kind"], "success");
        assert_eq!(receipt["row_count"], 5);
        assert_eq!(receipt["result_completeness"]["truncated"], false);
        assert_eq!(receipt["extra"]["details"]["artifact_published"], true);
        assert_eq!(
            receipt["extra"]["details"]["content_hash"],
            artifact_receipt.content_address.digest_hex
        );
        let seen = server.seen();
        assert_eq!(seen.len(), 4, "two polls and two partitions: {seen:?}");
        assert_eq!(
            seen.iter()
                .filter(|request| request.is_poll_of(HANDLE))
                .count(),
            2
        );
        assert_eq!(
            seen.iter()
                .filter_map(|request| request.query("partition"))
                .collect::<Vec<_>>(),
            vec!["1", "2"]
        );
        assert_passive_wire(&seen);
    }
}

/// Even with --overwrite, bytes streamed before a later transfer failure must
/// remain private. The prior complete artifact survives and the remote handle
/// is never cancelled by this passive observer.
#[test]
fn export_fetch_transfer_failures_preserve_prior_artifacts_without_remote_cancel() {
    const HANDLE: &str = "01b2c3d4-0000-0000-0000-00000000f252";
    const LAST: &[u8] = br#"{"data":[["5","epsilon"]]}"#;
    const PREVIOUS: &[u8] = b"previous complete artifact\n";
    let total_bytes =
        completed_multi(HANDLE).body.len() + scenarios::PARTITION_1_PLAIN.len() + LAST.len();
    for truncated in [false, true] {
        let cert = TestCert::mint();
        let server = MockServer::start(&cert, move |request, _| {
            if request.is_poll_of(HANDLE) {
                return completed_multi(HANDLE);
            }
            if request.method == "GET" && request.path() == format!("{SUBMIT_PATH}/{HANDLE}") {
                return match request.query("partition") {
                    Some("1") => scenarios::gzip_partition(),
                    Some("2") if truncated => {
                        MockHttpResponse::json(200, br#"{"data":[]}"#.to_vec())
                    }
                    Some("2") => MockHttpResponse::json(200, LAST.to_vec()),
                    _ => not_found(),
                };
            }
            not_found()
        });
        let h = Harness::new("handle-export-rollback", &cert);
        let out = h.dir.join("store").join("existing.csv");
        fs::write(&out, PREVIOUS).expect("prior complete artifact");
        let out_arg = out.to_string_lossy().into_owned();
        let args = [
            "export",
            "fetch",
            HANDLE,
            "--profile",
            "sock",
            "--out",
            &out_arg,
            "--format",
            "csv",
            "--overwrite",
            "--wait-timeout",
            "5",
            "--json",
        ];
        let cap = if truncated {
            total_bytes
        } else {
            total_bytes - 1
        };
        let run = h.finish(
            &args,
            h.command(server.port, &args)
                .env_remove("FRANKEN_SNOWFLAKE_SOCK_WAREHOUSE")
                .env("FRANKEN_SNOWFLAKE_SOCK_PARTITION_CONCURRENCY", "1")
                .env("FRANKEN_SNOWFLAKE_SOCK_EXPORT_MAX_BYTES", cap.to_string())
                .output()
                .expect("refused existing-result export"),
        );
        assert_ne!(run.exit, 0, "{}", run.context());
        assert_eq!(run.envelope["ok"], false, "{}", run.context());
        assert_eq!(
            run.envelope["error"]["code"],
            if truncated {
                "FSNOW-4001"
            } else {
                "FSNOW-3005"
            },
            "{}",
            run.context()
        );
        assert_existing_handle_contract(&run, "export.fetch", HANDLE);
        assert_eq!(fs::read(&out).expect("prior artifact remains"), PREVIOUS);
        assert!(
            files_under(&h.dir).iter().all(|path| {
                !path
                    .file_name()
                    .is_some_and(|name| name.to_string_lossy().starts_with(".fsnow-tmp-"))
            }),
            "failed export must discard its private temporary file"
        );
        let receipt = assert_observation_receipt(
            &h,
            server.port,
            &run,
            HANDLE,
            "observation_failed",
            "unknown",
        );
        assert!(receipt["row_count"].is_null());
        assert!(receipt["result_completeness"].is_null());
        assert_eq!(receipt["extra"]["details"]["artifact_published"], false);
        assert_eq!(
            receipt["extra"]["details"]["remote_cancel_attempted"],
            false
        );
        let seen = server.seen();
        assert_eq!(seen.len(), 3, "one poll and two partitions: {seen:?}");
        assert_eq!(
            seen.iter()
                .filter_map(|request| request.query("partition"))
                .collect::<Vec<_>>(),
            vec!["1", "2"]
        );
        assert_passive_wire(&seen);
    }
}

#[test]
fn handle_reads_refuse_invalid_relevant_byte_caps_before_transport() {
    const HANDLE: &str = "01b2c3d4-0000-0000-0000-00000000f252";
    for (command, verb, setting) in [
        ("query", "fetch", "MAX_RESULT_BYTES"),
        ("query", "status", "MAX_RESULT_BYTES"),
        ("export", "fetch", "EXPORT_MAX_BYTES"),
        // Without an export override, the query cap is its effective ceiling.
        ("export", "fetch", "MAX_RESULT_BYTES"),
    ] {
        for invalid in ["0", "invalid"] {
            let cert = TestCert::mint();
            let server = MockServer::start(&cert, |_, _| not_found());
            let h = Harness::new("invalid-handle-byte-cap", &cert);
            let out = h.dir.join("store").join("never-published.csv");
            let out_arg = out.to_string_lossy().into_owned();
            let mut args = vec![command, verb, HANDLE, "--profile", "sock", "--json"];
            if command == "export" {
                args.extend(["--out", out_arg.as_str(), "--format", "csv"]);
            }
            let key = format!("FRANKEN_SNOWFLAKE_SOCK_{setting}");
            let run = h.finish(
                &args,
                h.command(server.port, &args)
                    .env_remove("FRANKEN_SNOWFLAKE_SOCK_WAREHOUSE")
                    .env("FRANKEN_SNOWFLAKE_SOCK_QUERY_TAG", "bad\ntag")
                    .env("FRANKEN_SNOWFLAKE_SOCK_MAX_CREDITS", "invalid")
                    .env("FRANKEN_SNOWFLAKE_SOCK_MAX_RESULT_BYTES", "1048576")
                    .env(&key, invalid)
                    .output()
                    .expect("invalid relevant byte cap"),
            );
            assert_eq!(run.exit, 3, "{command} {verb}: {}", run.context());
            assert_eq!(run.envelope["error"]["code"], "FSNOW-2002");
            assert!(
                run.envelope["error"]["message"]
                    .as_str()
                    .is_some_and(|message| message.contains(&key)),
                "the effective byte cap must be validated: {}",
                run.context()
            );
            assert!(server.seen().is_empty(), "invalid cap must precede GETs");
            assert!(!out.exists(), "invalid cap must not publish an export");
        }
    }
}

#[test]
fn executing_new_sql_still_validates_execution_settings() {
    for (setting, invalid) in [
        ("QUERY_TAG", "bad\ntag"),
        ("MAX_CREDITS", "invalid"),
        ("WAREHOUSE_CREDITS_PER_HOUR", "invalid"),
        ("MAX_RESULT_BYTES", "invalid"),
    ] {
        let cert = TestCert::mint();
        let server = MockServer::start(&cert, |_, _| not_found());
        let h = Harness::new("invalid-execution-setting", &cert);
        let args = [
            "query",
            "run",
            "--profile",
            "sock",
            "--sql",
            "select 1",
            "--json",
        ];
        let run = h.finish(
            &args,
            h.command(server.port, &args)
                .env(format!("FRANKEN_SNOWFLAKE_SOCK_{setting}"), invalid)
                .output()
                .expect("invalid execution settings"),
        );
        assert_eq!(run.exit, 3, "{setting}: {}", run.context());
        assert_eq!(run.envelope["error"]["code"], "FSNOW-2002");
        assert!(
            server.seen().is_empty(),
            "invalid execution policy must precede all SQL submissions"
        );
    }
}

#[test]
fn query_fetch_batch_keeps_child_order_limits_and_shared_budgets() {
    const PARENT: &str = "01b2c3d4-0000-0000-0000-00000000f212";
    const FIRST: &str = "01b2c3d4-0000-0000-0000-00000000f213";
    const SECOND: &str = "01b2c3d4-0000-0000-0000-00000000f214";
    let first = || {
        result_set(
            FIRST,
            &[("N", "FIXED", Some(9), Some(0))],
            &[vec![Some("1")], vec![Some("2")]],
        )
    };
    let second = || {
        result_set(
            SECOND,
            &[("WORD", "TEXT", None, None)],
            &[vec![Some("two")], vec![Some("deux")]],
        )
    };
    let prefix = completed_handle_batch(PARENT, &[FIRST, SECOND]).body.len() + first().body.len();
    let total = prefix + second().body.len();
    for (label, cap, polls, exit) in [
        ("complete", total, 3, 0),
        ("bytes", total - 1, 3, 2),
        ("polls", total, 2, 5),
    ] {
        let cert = TestCert::mint();
        let server = MockServer::start(&cert, move |request, _| {
            if request.is_poll_of(PARENT) {
                completed_handle_batch(PARENT, &[FIRST, SECOND])
            } else if request.is_poll_of(FIRST) {
                first()
            } else if request.is_poll_of(SECOND) {
                second()
            } else {
                not_found()
            }
        });
        let h = Harness::new(&format!("handle-batch-{label}"), &cert);
        let args = [
            "query",
            "fetch",
            PARENT,
            "--profile",
            "sock",
            "--limit",
            "1",
            "--wait-timeout",
            "5",
            "--json",
        ];
        let run = h.finish(
            &args,
            h.command(server.port, &args)
                .env("FRANKEN_SNOWFLAKE_SOCK_QUERY_TAG", "bad\ntag")
                .env("FRANKEN_SNOWFLAKE_SOCK_MAX_CREDITS", "invalid")
                .env(
                    "FRANKEN_SNOWFLAKE_SOCK_WAREHOUSE_CREDITS_PER_HOUR",
                    "invalid",
                )
                .env("FRANKEN_SNOWFLAKE_SOCK_MAX_RESULT_BYTES", cap.to_string())
                .env("FRANKEN_SNOWFLAKE_SOCK_MAX_POLLS", polls.to_string())
                .output()
                .expect("batch fetch"),
        );
        assert_eq!(run.exit, exit, "{}", run.context());
        assert_passive_handle_contract(&run, "fetch", PARENT);
        assert_eq!(run.envelope["budget_consumed"]["result_byte_cap"], cap);
        if label == "complete" {
            assert_eq!(run.envelope["outcome_kind"], "partial_success");
            let data = &run.envelope["data"];
            assert_eq!(data["statement_count"], 2);
            assert_eq!(data["statements"][0]["statement_handle"], FIRST);
            assert_eq!(data["statements"][1]["statement_handle"], SECOND);
            assert_eq!(data["statements"][0]["rows"], serde_json::json!([[1]]));
            assert_eq!(data["statements"][1]["rows"], serde_json::json!([["two"]]));
            for statement in data["statements"].as_array().expect("children") {
                assert_eq!(statement["row_count"], 2);
                assert_eq!(statement["returned_rows"], 1);
                assert_eq!(statement["truncated"], true);
                assert!(
                    statement
                        .get("sql_preview_redacted")
                        .is_some_and(serde_json::Value::is_null)
                );
            }
            assert_eq!(run.envelope["budget_consumed"]["result_bytes"], total);
            assert_observation_receipt(
                &h,
                server.port,
                &run,
                PARENT,
                "observed_completed",
                "completed",
            );
        } else {
            assert_eq!(run.envelope["ok"], false);
            assert_eq!(run.envelope["data"]["status"], "unknown");
            assert_eq!(
                run.envelope["error"]["code"],
                if label == "bytes" {
                    "FSNOW-3005"
                } else {
                    "FSNOW-5004"
                }
            );
            assert_eq!(run.envelope["budget_consumed"]["result_bytes"], prefix);
            assert_observation_receipt(
                &h,
                server.port,
                &run,
                PARENT,
                "observation_failed",
                "unknown",
            );
        }
        let seen = server.seen();
        assert_eq!(seen.len(), if label == "polls" { 2 } else { 3 }, "{seen:?}");
        assert!(seen[0].is_poll_of(PARENT));
        assert!(seen[1].is_poll_of(FIRST));
        if label != "polls" {
            assert!(seen[2].is_poll_of(SECOND));
        }
        assert_passive_wire(&seen);
    }
}

#[test]
fn handle_wait_timeout_bounds_initial_get_and_partition_download_without_cancel() {
    const HANDLE: &str = "01b2c3d4-0000-0000-0000-00000000f215";
    for (verb, partition) in [("status", false), ("fetch", false), ("fetch", true)] {
        let cert = TestCert::mint();
        let server = MockServer::start(&cert, move |request, _| {
            if request.is_poll_of(HANDLE) {
                return if partition {
                    completed_multi(HANDLE)
                } else {
                    unanswered()
                };
            }
            if request.method == "GET"
                && request.path() == format!("{SUBMIT_PATH}/{HANDLE}")
                && request.query("partition") == Some("1")
            {
                return unanswered();
            }
            not_found()
        });
        let h = Harness::new("handle-timeout", &cert);
        let args = [
            "query",
            verb,
            HANDLE,
            "--profile",
            "sock",
            "--wait-timeout",
            "1",
            "--json",
        ];
        let start = Instant::now();
        let run = h.finish(
            &args,
            h.command(server.port, &args)
                .env("FRANKEN_SNOWFLAKE_SOCK_PARTITION_CONCURRENCY", "1")
                .output()
                .expect("bounded observation"),
        );
        assert!(
            start.elapsed() < Duration::from_secs(15),
            "the one-second observation bound must win over the HTTP read timeout"
        );
        assert_eq!(run.exit, 5, "{}", run.context());
        assert_eq!(run.envelope["ok"], false);
        assert_eq!(run.envelope["outcome_kind"], "timeout");
        assert_eq!(run.envelope["error"]["code"], "FSNOW-5004");
        assert_eq!(run.envelope["data"]["status"], "unknown");
        assert_passive_handle_contract(&run, verb, HANDLE);
        assert!(
            run.envelope["safe_next_commands"]
                .as_array()
                .expect("next commands")
                .iter()
                .any(|command| {
                    command
                        .as_str()
                        .is_some_and(|command| command.contains(&format!("query fetch {HANDLE}")))
                })
        );
        assert_observation_receipt(
            &h,
            server.port,
            &run,
            HANDLE,
            "observation_failed",
            "unknown",
        );
        let seen = server.seen();
        assert_eq!(seen.len(), if partition { 2 } else { 1 }, "{seen:?}");
        assert!(seen[0].is_poll_of(HANDLE));
        assert_passive_wire(&seen);
    }
}

/// 202 -> poll -> 200 with two extra partitions (one gzip), all over TLS:
/// the request contract on the wire, the assembled rows, the receipt.
#[test]
fn query_run_polls_and_streams_gzip_partitions_over_tls() {
    const HANDLE: &str = "01b2c3d4-0000-0000-0000-00000000f101";
    let cert = TestCert::mint();
    let server = MockServer::start(&cert, |request, before| {
        if request.is_submit() {
            return running(HANDLE);
        }
        if request.is_poll_of(HANDLE) {
            let polls = before.iter().filter(|seen| seen.is_poll_of(HANDLE)).count();
            return if polls == 0 {
                running(HANDLE)
            } else {
                completed_multi(HANDLE)
            };
        }
        match (
            request.path() == format!("{SUBMIT_PATH}/{HANDLE}"),
            request.query("partition"),
        ) {
            (true, Some("1")) => scenarios::gzip_partition(),
            (true, Some("2")) => {
                MockHttpResponse::json(200, br#"{"data":[["5","epsilon"]]}"#.to_vec())
            }
            _ => not_found(),
        }
    });
    let h = Harness::new("partitions", &cert);
    let sql = "select event_date, entity_id from events";
    let run = h.run(
        server.port,
        &["query", "run", "--profile", "sock", "--sql", sql, "--json"],
    );
    assert_eq!(run.exit, 0, "{}", run.context());
    let env = &run.envelope;
    assert_eq!(env["ok"], true, "{}", run.context());
    assert_eq!(env["data_source"], "live", "{}", run.context());
    // No signal, no cancel notice.
    assert!(
        !run.stderr.contains("cancelling the statement"),
        "{}",
        run.context()
    );
    assert_eq!(env["statement_handle"], HANDLE, "{}", run.context());
    assert!(env["receipt_hash"].is_string(), "{}", run.context());
    assert_eq!(env["data"]["row_count"], 5, "{}", run.context());
    // Inline partition 0 counts as fetched.
    assert_eq!(env["data"]["partition_count"], 3, "{}", run.context());
    assert_eq!(env["data"]["partitions_fetched"], 3, "{}", run.context());
    assert_eq!(
        env["budget_consumed"]["result_bytes"],
        completed_multi(HANDLE).body.len()
            + scenarios::PARTITION_1_PLAIN.len()
            + br#"{"data":[["5","epsilon"]]}"#.len(),
        "gzip bytes are charged after decompression: {}",
        run.context()
    );
    assert_eq!(env["budget_consumed"]["result_byte_cap"], 104_857_600);
    assert_eq!(
        env["data"]["rows"],
        serde_json::json!([
            ["2020-01-01", "ENTITY123"],
            ["2020-01-02", "ENTITY124"],
            ["1970-01-04", "gamma"],
            ["1970-01-05", "delta"],
            ["1970-01-06", "epsilon"]
        ]),
        "typed rows (DATE as ISO dates), in partition order: {}",
        run.context()
    );
    assert_eq!(env["data"]["row_encoding"], "typed.v1", "{}", run.context());
    assert_eq!(
        env["data"]["columns"][0]["json_repr"],
        "date",
        "{}",
        run.context()
    );

    let seen = server.seen();
    let submits: Vec<&Seen> = seen.iter().filter(|seen| seen.is_submit()).collect();
    assert_eq!(submits.len(), 1, "{seen:?}");
    let submit = submits[0];
    // The credential reaches the server, typed, and only in the header.
    assert_eq!(
        submit.header("Authorization"),
        Some(format!("Bearer {CANARY_PAT}").as_str())
    );
    assert_eq!(
        submit.header("X-Snowflake-Authorization-Token-Type"),
        Some("PROGRAMMATIC_ACCESS_TOKEN")
    );
    // The SQL API requires a User-Agent; this lane runs the CA-bundle
    // transport, which adds none of its own. Every request carries ours.
    for request in &seen {
        assert!(
            request
                .header("User-Agent")
                .is_some_and(|agent| agent.starts_with("franken-snowflake/")),
            "{request:?}"
        );
    }
    assert!(submit.query("requestId").is_some(), "{}", submit.target);
    let body = submit.body_json();
    assert_eq!(body["statement"], sql);
    assert_eq!(body["warehouse"], "SOCK_WH");
    assert_eq!(body["parameters"]["MULTI_STATEMENT_COUNT"], "1");
    assert!(
        body["parameters"]["QUERY_TAG"]
            .as_str()
            .is_some_and(|tag| tag.starts_with("fsnow:query.run:")),
        "{body}"
    );
    assert!(body["timeout"].as_u64().is_some_and(|t| t > 0), "{body}");
    assert_eq!(
        seen.iter().filter(|s| s.is_poll_of(HANDLE)).count(),
        2,
        "one 202 poll, then the 200: {seen:?}"
    );
    for partition in ["1", "2"] {
        let fetch = seen
            .iter()
            .find(|s| s.query("partition") == Some(partition))
            .unwrap_or_else(|| panic!("partition {partition} fetched: {seen:?}"));
        assert_eq!(fetch.method, "GET");
        assert!(
            fetch
                .header("Accept-Encoding")
                .is_some_and(|value| value.contains("gzip")),
            "{fetch:?}"
        );
        assert!(fetch.header("Authorization").is_some());
    }
    assert!(
        !seen.iter().any(|s| s.path().ends_with("/cancel")),
        "a completed statement is never cancelled: {seen:?}"
    );
}

/// A byte allowance is shared across partitions, including streaming exports.
/// The query and export settings are independent, and an exact budget succeeds.
#[test]
fn aggregate_result_byte_limits_bound_queries_and_exports_over_tls() {
    const HANDLE: &str = "01b2c3d4-0000-0000-0000-00000000f145";
    const LAST: &[u8] = br#"{"data":[["5","epsilon"]]}"#;
    let inline_bytes = completed_multi(HANDLE).body.len();
    let accepted = inline_bytes + scenarios::PARTITION_1_PLAIN.len();
    let total = accepted + LAST.len();
    for format in [None, Some("csv"), Some("jsonl")] {
        for fits in [false, true] {
            let cap = if fits { total } else { total - 1 };
            let cert = TestCert::mint();
            let server = MockServer::start(&cert, |request, _| {
                if request.is_submit() {
                    return completed_multi(HANDLE);
                }
                if request.path() == format!("{SUBMIT_PATH}/{HANDLE}/cancel") {
                    return cancelled(request);
                }
                if request.path() == format!("{SUBMIT_PATH}/{HANDLE}") {
                    return match request.query("partition") {
                        Some("1") => scenarios::gzip_partition(),
                        Some("2") => MockHttpResponse::json(200, LAST.to_vec()),
                        _ => not_found(),
                    };
                }
                not_found()
            });
            let h = Harness::new("result-byte-budget", &cert);
            let out = h.dir.join(format!("result.{}", format.unwrap_or("unused")));
            let out_arg = out.to_string_lossy().into_owned();
            let mut args = vec![
                if format.is_some() { "export" } else { "query" },
                "run",
                "--profile",
                "sock",
                "--sql",
                "select event_date, entity_id from events",
                "--json",
            ];
            if let Some(format) = format {
                args.extend_from_slice(&["--format", format, "--out", &out_arg]);
            }
            let mut command = h.command(server.port, &args);
            command.env("FRANKEN_SNOWFLAKE_SOCK_PARTITION_CONCURRENCY", "1");
            if format.is_some() {
                // The independent export budget must be allowed to exceed a
                // much smaller interactive query budget.
                command.env("FRANKEN_SNOWFLAKE_SOCK_MAX_RESULT_BYTES", "1");
                command.env("FRANKEN_SNOWFLAKE_SOCK_EXPORT_MAX_BYTES", cap.to_string());
            } else {
                command.env("FRANKEN_SNOWFLAKE_SOCK_MAX_RESULT_BYTES", cap.to_string());
            }
            let run = h.finish(&args, command.output().expect("spawn"));
            if fits {
                assert_eq!(run.exit, 0, "{}", run.context());
                assert_eq!(run.envelope["budget_consumed"]["result_bytes"], total);
                assert_eq!(run.envelope["budget_consumed"]["result_byte_cap"], cap);
                if format.is_some() {
                    assert!(out.exists(), "complete export is published");
                }
            } else {
                assert_eq!(run.exit, 2, "{}", run.context());
                assert_eq!(run.envelope["error"]["code"], "FSNOW-3005");
                assert_eq!(run.envelope["data"]["submission"]["result_bytes"], accepted);
                assert_eq!(run.envelope["data"]["submission"]["result_byte_cap"], cap);
                assert!(
                    run.envelope["receipt_hash"].is_string(),
                    "{}",
                    run.context()
                );
                assert!(!out.exists(), "failed export publishes no partial artifact");
            }
            let seen = server.seen();
            assert_eq!(seen.iter().filter(|request| request.is_submit()).count(), 1);
            assert_eq!(
                seen.iter()
                    .filter(|request| request.query("partition").is_some())
                    .count(),
                2,
                "each response fits individually; only the aggregate can fail: {seen:?}"
            );
            assert_eq!(
                seen.iter()
                    .any(|request| request.path().ends_with("/cancel")),
                !fits,
                "budget failures run remote cleanup: {seen:?}"
            );
        }
    }
}

/// Bead oj0.21: with FRANKEN_SNOWFLAKE_CAPTURE_DIR set, a real run over TLS
/// leaves one redacted transcript per exchange (no host, no credential, no
/// real statement handle), and replaying them drives the production driver to
/// the rows the CLI returned, taking every transcript. This is the path a
/// credentialed run takes to become a no-account regression fixture.
#[test]
fn a_captured_run_replays_through_the_production_driver() {
    use franken_snowflake_http::capture::ReplayHttp;
    use franken_snowflake_http::{
        AuthorizationDescriptor, SnowflakeAuthTokenType, SnowflakeEndpoint, SnowflakeHttpClient,
        TransportConfig,
    };
    use franken_snowflake_sqlapi::driver::run_statement;
    use franken_snowflake_sqlapi::lifecycle::PollPlan;
    use franken_snowflake_sqlapi::request::{SubmitQueryParams, SubmitStatementRequest};

    const HANDLE: &str = "01b2c3d4-0000-0000-0000-00000000f1b0";
    let cert = TestCert::mint();
    let server = MockServer::start(&cert, |request, before| {
        if request.is_submit() {
            return running(HANDLE);
        }
        if request.is_poll_of(HANDLE) {
            let polls = before.iter().filter(|seen| seen.is_poll_of(HANDLE)).count();
            return if polls == 0 {
                running(HANDLE)
            } else {
                completed_multi(HANDLE)
            };
        }
        match (
            request.path() == format!("{SUBMIT_PATH}/{HANDLE}"),
            request.query("partition"),
        ) {
            (true, Some("1")) => scenarios::gzip_partition(),
            (true, Some("2")) => {
                MockHttpResponse::json(200, br#"{"data":[["5","epsilon"]]}"#.to_vec())
            }
            _ => not_found(),
        }
    });
    let h = Harness::new("capture", &cert);
    let transcripts = h.dir.join("transcripts");
    let args = [
        "query",
        "run",
        "--profile",
        "sock",
        "--sql",
        "select event_date, entity_id from events",
        "--raw-cells",
        "--json",
    ];
    let output = h
        .command(server.port, &args)
        .env("FRANKEN_SNOWFLAKE_CAPTURE_DIR", &transcripts)
        .output()
        .expect("spawn");
    let run = h.finish(&args, output);
    assert_eq!(run.exit, 0, "{}", run.context());

    let mut routes = Vec::new();
    for entry in fs::read_dir(&transcripts).expect("transcripts") {
        let path = entry.expect("entry").path();
        let name = path.file_name().unwrap().to_string_lossy().into_owned();
        let text = fs::read_to_string(&path).expect("read transcript");
        assert!(!name.starts_with("refused"), "{name}: {text}");
        for forbidden in [CANARY_PAT, "127.0.0.1", HANDLE] {
            assert!(
                !text.contains(forbidden),
                "{name} holds {forbidden}: {text}"
            );
        }
        routes.push(
            name.split_once('-')
                .unwrap()
                .1
                .trim_end_matches(".json")
                .to_owned(),
        );
    }
    routes.sort();
    assert_eq!(
        routes,
        ["partition", "partition", "poll", "poll", "submit"],
        "one transcript per exchange"
    );

    let replay = ReplayHttp::from_dir(&transcripts).expect("load transcripts");
    let endpoint =
        SnowflakeEndpoint::parse("https://acme-replay.snowflakecomputing.com").expect("endpoint");
    let client = SnowflakeHttpClient::new(TransportConfig::new(endpoint), replay);
    let runtime = RuntimeBuilder::current_thread().build().expect("runtime");
    let replayed = runtime.block_on(async {
        let cx = asupersync::Cx::current().expect("cx");
        run_statement(
            &cx,
            &client,
            AuthorizationDescriptor::bearer(
                SnowflakeAuthTokenType::ProgrammaticAccessToken,
                "replay-token-not-a-secret",
                "replay",
            ),
            SubmitStatementRequest::new("select event_date, entity_id from events"),
            SubmitQueryParams {
                request_id: Some("replay-request".to_owned()),
                retry: true,
                asynchronous: false,
                nullable: None,
            },
            PollPlan::with_max_polls(5),
        )
        .await
    });
    let done = match replayed {
        asupersync::Outcome::Ok(done) => done,
        other => panic!("replay did not complete: {other:?}"),
    };
    let rows: Vec<Vec<Option<String>>> =
        serde_json::from_value(run.envelope["data"]["rows"].clone()).expect("cli rows");
    assert_eq!(
        done.rows, rows,
        "the replayed driver returns what the live run returned"
    );
    assert_eq!(done.rows.len(), 5);
}

/// A 429 without Retry-After is resubmitted with the SAME requestId and
/// `retry=true`, so Snowflake can deduplicate it.
#[test]
fn rate_limited_submit_is_resubmitted_with_the_same_request_id() {
    const HANDLE: &str = "01b2c3d4-0000-0000-0000-00000000f102";
    let cert = TestCert::mint();
    let server = MockServer::start(&cert, |request, before| {
        if request.is_submit() {
            return if before.iter().any(Seen::is_submit) {
                completed_single(HANDLE)
            } else {
                scenarios::rate_limited()
            };
        }
        not_found()
    });
    let h = Harness::new("ratelimit", &cert);
    let run = h.run(
        server.port,
        &[
            "query",
            "run",
            "--profile",
            "sock",
            "--sql",
            "select 1",
            "--json",
        ],
    );
    assert_eq!(run.exit, 0, "{}", run.context());
    assert_eq!(run.envelope["data"]["row_count"], 2, "{}", run.context());
    let seen = server.seen();
    let submits: Vec<&Seen> = seen.iter().filter(|s| s.is_submit()).collect();
    assert_eq!(submits.len(), 2, "{seen:?}");
    let first = submits[0].query("requestId").expect("requestId on submit");
    assert_eq!(submits[1].query("requestId"), Some(first), "{seen:?}");
    // Every submit carries the idempotent-resubmit contract, so the automatic
    // retry is allowed at all (a plain submit is never retried).
    assert_eq!(submits[1].query("retry"), Some("true"), "{seen:?}");
    assert_eq!(
        submits[0].body, submits[1].body,
        "a resubmit carries the identical statement"
    );
}

/// A 422 is a typed statement failure with the SQL error, not a transport
/// error, and nothing is cancelled.
#[test]
fn failed_statement_is_typed() {
    let cert = TestCert::mint();
    let server = MockServer::start(&cert, |request, _| {
        if request.is_submit() {
            return scenarios::statement_failed();
        }
        not_found()
    });
    let h = Harness::new("failed", &cert);
    let run = h.run(
        server.port,
        &[
            "query",
            "run",
            "--profile",
            "sock",
            "--sql",
            "select * from missing_table",
            "--json",
        ],
    );
    assert_eq!(run.exit, 4, "{}", run.context());
    assert_eq!(run.envelope["ok"], false);
    assert_eq!(
        run.envelope["error"]["code"],
        "FSNOW-4002",
        "{}",
        run.context()
    );
    assert!(
        run.envelope["error"]["message"]
            .as_str()
            .is_some_and(|message| message.contains("syntax error")),
        "{}",
        run.context()
    );
    assert_eq!(server.seen().len(), 1, "{:?}", server.seen());
}

/// Recovery must remain possible even if every unrelated execution/retrieval
/// setting is broken. The only request is an authenticated cancellation POST.
#[test]
fn query_cancel_ignores_unrelated_execution_and_retrieval_settings() {
    const HANDLE: &str = "01b2c3d4-0000-0000-0000-00000000f104";
    let cert = TestCert::mint();
    let server = MockServer::start(&cert, |request, _| {
        if request.method == "POST" && request.path() == format!("{SUBMIT_PATH}/{HANDLE}/cancel") {
            return cancelled(request);
        }
        not_found()
    });
    let h = Harness::new("cancel", &cert);
    let args = ["query", "cancel", HANDLE, "--profile", "sock", "--json"];
    let run = h.finish(
        &args,
        h.command(server.port, &args)
            .env_remove("FRANKEN_SNOWFLAKE_SOCK_WAREHOUSE")
            .env("FRANKEN_SNOWFLAKE_SOCK_DATABASE", "bad\ndatabase")
            .env("FRANKEN_SNOWFLAKE_SOCK_SCHEMA", "bad\nschema")
            .env("FRANKEN_SNOWFLAKE_SOCK_QUERY_TAG", "bad\ntag")
            .env("FRANKEN_SNOWFLAKE_SOCK_MAX_CREDITS", "invalid")
            .env(
                "FRANKEN_SNOWFLAKE_SOCK_WAREHOUSE_CREDITS_PER_HOUR",
                "invalid",
            )
            .env(
                "FRANKEN_SNOWFLAKE_SOCK_STATEMENT_TIMEOUT_SECONDS",
                "invalid",
            )
            .env("FRANKEN_SNOWFLAKE_SOCK_MAX_RESULT_BYTES", "invalid")
            .env("FRANKEN_SNOWFLAKE_SOCK_EXPORT_MAX_BYTES", "invalid")
            .env("FRANKEN_SNOWFLAKE_SOCK_MAX_POLLS", "invalid")
            .env("FRANKEN_SNOWFLAKE_SOCK_PARTITION_CONCURRENCY", "invalid")
            .output()
            .expect("cancel despite unrelated invalid settings"),
    );
    assert_eq!(run.exit, 0, "{}", run.context());
    assert_eq!(run.envelope["ok"], true, "{}", run.context());
    assert_eq!(run.envelope["data"]["acknowledged"], true);
    let seen = server.seen();
    assert_eq!(seen.len(), 1, "{seen:?}");
    assert_eq!(seen[0].method, "POST");
    assert_eq!(seen[0].path(), format!("{SUBMIT_PATH}/{HANDLE}/cancel"));
    assert!(
        seen[0].body.is_empty(),
        "cancel cannot submit SQL: {seen:?}"
    );
    assert_eq!(
        seen[0].header("Authorization"),
        Some(format!("Bearer {CANARY_PAT}").as_str())
    );
}

#[test]
fn query_cancel_requires_a_valid_acknowledgement_for_the_requested_statement() {
    const HANDLE: &str = "01b2c3d4-0000-0000-0000-00000000f258";
    const OTHER_HANDLE: &str = "01b2c3d4-0000-0000-0000-00000000f259";
    const OPAQUE_CANARY: &str = "R7vmpQ2nB9zW4cDx6HjT3kLf8sEa5uGq";
    let cert = TestCert::mint();
    for (scenario, http_status, body, acknowledged) in [
        (
            "matching-handle",
            200,
            scenarios::for_statement(scenarios::cancel(), HANDLE).body,
            true,
        ),
        ("zero-code", 200, br#"{"code":"0"}"#.to_vec(), true),
        ("empty-body", 200, Vec::new(), false),
        ("malformed-body", 200, CANARY_PAT.as_bytes().to_vec(), false),
        (
            "wrong-handle",
            200,
            serde_json::json!({
                "code": "000604", "statementHandle": OTHER_HANDLE, "message": CANARY_PAT,
            })
            .to_string()
            .into_bytes(),
            false,
        ),
        (
            "execution-code",
            200,
            serde_json::json!({
                "code": "090001", "statementHandle": HANDLE, "message": CANARY_PAT,
            })
            .to_string()
            .into_bytes(),
            false,
        ),
        (
            "opaque-success-message",
            200,
            serde_json::json!({
                "code": "000604", "statementHandle": HANDLE, "message": OPAQUE_CANARY,
            })
            .to_string()
            .into_bytes(),
            true,
        ),
        (
            "opaque-failure-message",
            422,
            serde_json::json!({
                "code": "000709", "statementHandle": OTHER_HANDLE, "message": OPAQUE_CANARY,
            })
            .to_string()
            .into_bytes(),
            false,
        ),
    ] {
        let server = MockServer::start(&cert, move |request, _| {
            if request.method == "POST"
                && request.path() == format!("{SUBMIT_PATH}/{HANDLE}/cancel")
            {
                return MockHttpResponse::json(http_status, body.clone());
            }
            not_found()
        });
        let h = Harness::new(&format!("cancel-acknowledgement-{scenario}"), &cert);
        let run = h.run(
            server.port,
            &["query", "cancel", HANDLE, "--profile", "sock", "--json"],
        );
        assert_eq!(
            run.exit,
            if acknowledged { 0 } else { 4 },
            "{}",
            run.context()
        );
        assert_eq!(run.envelope["ok"], acknowledged, "{}", run.context());
        assert_eq!(run.envelope["data"]["acknowledged"], acknowledged);
        assert_eq!(run.envelope["statement_handle"], HANDLE);
        if !acknowledged {
            assert_eq!(run.envelope["error"]["code"], "FSNOW-4001");
            assert!(
                run.envelope["error"]["message"]
                    .as_str()
                    .is_some_and(|message| message.contains("remote termination is unconfirmed"))
            );
        }
        let output = run.envelope.to_string();
        assert!(!output.contains(CANARY_PAT) && !run.stderr.contains(CANARY_PAT));
        assert!(!output.contains(OPAQUE_CANARY) && !run.stderr.contains(OPAQUE_CANARY));
        assert!(!output.contains(OTHER_HANDLE));
        assert!(run.envelope["data"]["audit_event_id"].is_string());
        let hash = run.envelope["receipt_hash"]
            .as_str()
            .expect("every cancellation attempt has durable evidence");
        let shown = h.run(server.port, &["receipt", "show", hash, "--json"]);
        assert_eq!(shown.exit, 0, "{}", shown.context());
        let state = if acknowledged {
            "cancellation_acknowledged"
        } else {
            "cancellation_unconfirmed"
        };
        assert_eq!(shown.envelope["data"]["receipt_state"], state);
        let receipt = &shown.envelope["data"]["receipt"];
        assert_eq!(receipt["receipt_state"], state);
        assert_eq!(receipt["operation"], "cancel");
        assert_eq!(receipt["acknowledged"], acknowledged);
        assert_eq!(receipt["statement_handle"], HANDLE);
        assert_eq!(receipt["statement_status"], "unknown");
        assert_eq!(receipt["identity_basis"], "existing_statement.v1");
        assert_eq!(receipt["passive"], false);
        assert_eq!(receipt["statements_submitted"], 0);
        assert_eq!(receipt["original_execution_time_known"], false);
        for field in [
            "sql_preview_redacted",
            "sql_api_request_id",
            "accepted_by_snowflake",
            "row_count",
        ] {
            assert!(
                receipt[field].is_null(),
                "{field} must remain unknown: {receipt}"
            );
        }
        if !acknowledged {
            assert_eq!(receipt["error"]["scope"], "cancellation");
        }
        let stored = receipt.to_string();
        assert!(!stored.contains(CANARY_PAT) && !stored.contains(OTHER_HANDLE));
        assert!(!stored.contains(OPAQUE_CANARY) && !shown.stderr.contains(OPAQUE_CANARY));
        let seen = server.seen();
        assert_eq!(
            seen.len(),
            1,
            "cancellation acknowledgement cannot trigger a retry"
        );
        assert_eq!(seen[0].method, "POST");
        assert_eq!(seen[0].path(), format!("{SUBMIT_PATH}/{HANDLE}/cancel"));
        assert!(seen[0].body.is_empty(), "cancel must never submit SQL");
    }
}

#[test]
fn query_cancel_still_requires_valid_credentials_endpoint_and_tls() {
    const HANDLE: &str = "01b2c3d4-0000-0000-0000-00000000f253";
    for (setting, value, code) in [
        ("AUTH", "unsupported", "FSNOW-2002"),
        ("PAT", "", "FSNOW-2003"),
        ("USER", "", "FSNOW-2003"),
        ("ACCOUNT", "http://untrusted.example", "FSNOW-2002"),
        ("CA_BUNDLE", "missing-cancel-ca-bundle.pem", "FSNOW-2002"),
    ] {
        let cert = TestCert::mint();
        let server = MockServer::start(&cert, |request, _| cancelled(request));
        let h = Harness::new("invalid-cancel-authority", &cert);
        let args = ["query", "cancel", HANDLE, "--profile", "sock", "--json"];
        let run = h.finish(
            &args,
            h.command(server.port, &args)
                .env(format!("FRANKEN_SNOWFLAKE_SOCK_{setting}"), value)
                .output()
                .expect("cancel with invalid authority or transport"),
        );
        assert_eq!(run.exit, 3, "{setting}: {}", run.context());
        assert_eq!(run.envelope["error"]["code"], code);
        assert!(
            server.seen().is_empty(),
            "invalid authority or transport must prevent cancel: {:?}",
            server.seen()
        );
    }
}

#[test]
fn query_cancel_does_not_retry_rejected_pat_or_oauth_credentials() {
    const HANDLE: &str = "01b2c3d4-0000-0000-0000-00000000f254";
    for (lane, setting, token_type) in [
        ("pat", "PAT", "PROGRAMMATIC_ACCESS_TOKEN"),
        ("oauth_bearer", "OAUTH_BEARER", "OAUTH"),
    ] {
        let cert = TestCert::mint();
        let server = MockServer::start(&cert, |request, _| {
            if request.method == "POST"
                && request.path() == format!("{SUBMIT_PATH}/{HANDLE}/cancel")
            {
                return json(
                    401,
                    &serde_json::json!({
                        "code": "390144",
                        "message": format!("rejected {CANARY_PAT}"),
                    }),
                );
            }
            not_found()
        });
        let h = Harness::new("cancel-rejected-bearer", &cert);
        let args = ["query", "cancel", HANDLE, "--profile", "sock", "--json"];
        let run = h.finish(
            &args,
            h.command(server.port, &args)
                .env_remove("FRANKEN_SNOWFLAKE_SOCK_PAT")
                .env("FRANKEN_SNOWFLAKE_SOCK_AUTH", lane)
                .env(format!("FRANKEN_SNOWFLAKE_SOCK_{setting}"), CANARY_PAT)
                .output()
                .expect("cancel with a rejected bearer"),
        );
        assert_eq!(run.exit, 3, "{lane}: {}", run.context());
        assert_eq!(run.envelope["ok"], false);
        assert_eq!(run.envelope["error"]["code"], "FSNOW-2004");
        assert_eq!(run.envelope["statement_handle"], HANDLE);
        assert_eq!(run.envelope["data"]["cancel_status"], "unauthorized");
        assert_eq!(run.envelope["data"]["acknowledged"], false);
        assert!(run.envelope["data"]["audit_event_id"].is_string());
        let seen = server.seen();
        assert_eq!(seen.len(), 1, "nonrefreshable credentials cannot retry");
        assert_eq!(seen[0].method, "POST");
        assert_eq!(seen[0].path(), format!("{SUBMIT_PATH}/{HANDLE}/cancel"));
        assert!(seen[0].body.is_empty(), "cancel must never submit SQL");
        assert_eq!(
            seen[0].header("X-Snowflake-Authorization-Token-Type"),
            Some(token_type)
        );
    }
}

#[test]
fn query_cancel_refreshes_jwt_at_most_once_on_unauthorized() {
    use rsa::pkcs8::{EncodePrivateKey, LineEnding};

    const HANDLE: &str = "01b2c3d4-0000-0000-0000-00000000f255";
    let key = rsa::PrivateKey::new(&mut rand::rng(), 2_048).expect("RSA key");
    let pem = key
        .to_pkcs8_pem(LineEnding::LF)
        .expect("PKCS#8 PEM")
        .to_string();
    for reject_retry in [false, true] {
        let cert = TestCert::mint();
        let server = MockServer::start(&cert, move |request, before| {
            if request.method == "POST"
                && request.path() == format!("{SUBMIT_PATH}/{HANDLE}/cancel")
            {
                return if before.is_empty() || reject_retry {
                    json(
                        401,
                        &serde_json::json!({"code": "390144", "message": "JWT token is invalid."}),
                    )
                } else {
                    cancelled(request)
                };
            }
            not_found()
        });
        let h = Harness::new("cancel-jwt-refresh", &cert);
        let args = ["query", "cancel", HANDLE, "--profile", "sock", "--json"];
        let run = h.finish(
            &args,
            h.command(server.port, &args)
                .env_remove("FRANKEN_SNOWFLAKE_SOCK_PAT")
                .env("FRANKEN_SNOWFLAKE_SOCK_AUTH", "key_pair_jwt")
                .env("FRANKEN_SNOWFLAKE_SOCK_PRIVATE_KEY_PEM", &pem)
                .output()
                .expect("cancel with one JWT refresh"),
        );
        assert_eq!(
            run.exit,
            if reject_retry { 3 } else { 0 },
            "{}",
            run.context()
        );
        assert_eq!(run.envelope["ok"], !reject_retry);
        if reject_retry {
            assert_eq!(run.envelope["error"]["code"], "FSNOW-2004");
            assert_eq!(run.envelope["statement_handle"], HANDLE);
            assert_eq!(run.envelope["data"]["cancel_status"], "unauthorized");
            assert_eq!(run.envelope["data"]["acknowledged"], false);
            assert!(run.envelope["data"]["audit_event_id"].is_string());
        } else {
            assert_eq!(run.envelope["data"]["acknowledged"], true);
        }
        let seen = server.seen();
        assert_eq!(seen.len(), 2, "one rejected POST and exactly one retry");
        assert_eq!(seen[0].target, seen[1].target);
        let output = run.envelope.to_string();
        assert!(!output.contains("PRIVATE KEY") && !run.stderr.contains("PRIVATE KEY"));
        for request in &seen {
            assert_eq!(request.method, "POST");
            assert_eq!(request.path(), format!("{SUBMIT_PATH}/{HANDLE}/cancel"));
            assert!(request.body.is_empty(), "refresh cannot submit SQL");
            assert_eq!(
                request.header("X-Snowflake-Authorization-Token-Type"),
                Some("KEYPAIR_JWT")
            );
            let bearer = request.header("Authorization").expect("JWT bearer");
            assert!(bearer.starts_with("Bearer ey"));
            let token = bearer.strip_prefix("Bearer ").expect("bearer prefix");
            assert!(!output.contains(token) && !run.stderr.contains(token));
            for file in files_under(&h.dir.join("store")) {
                let bytes = fs::read(&file).expect("persisted cancellation output");
                let text = String::from_utf8_lossy(&bytes);
                assert!(!text.contains(token) && !text.contains(&pem));
            }
        }
    }
}

/// Ctrl-C while a statement runs (reality-check bead E1): the binary fires the
/// SQL API cancel for the in-flight handle and reports `cancelled`.
#[cfg(unix)]
#[test]
fn sigint_cancels_the_statement_in_flight() {
    const HANDLE: &str = "01b2c3d4-0000-0000-0000-00000000f105";
    let cert = TestCert::mint();
    let server = MockServer::start(&cert, |request, _| {
        if request.is_submit() || request.is_poll_of(HANDLE) {
            return running(HANDLE);
        }
        if request.method == "POST" && request.path() == format!("{SUBMIT_PATH}/{HANDLE}/cancel") {
            return cancelled(request);
        }
        not_found()
    });
    let h = Harness::new("sigint", &cert);
    let args = [
        "query",
        "run",
        "--profile",
        "sock",
        "--sql",
        "select system$wait(600)",
        "--json",
    ];
    let child = h
        .command(server.port, &args)
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("spawn");
    server.wait_for("the first poll", |seen| {
        seen.iter().any(|s| s.is_poll_of(HANDLE))
    });
    let status = Command::new("kill")
        .args(["-INT", &child.id().to_string()])
        .status()
        .expect("send SIGINT");
    assert!(status.success());
    let output = child.wait_with_output().expect("binary exits after SIGINT");
    let run = h.finish(&args, output);
    let seen = server.seen();
    assert!(
        seen.iter()
            .any(|s| s.method == "POST" && s.path() == format!("{SUBMIT_PATH}/{HANDLE}/cancel")),
        "the in-flight statement was cancelled server-side: {seen:?}"
    );
    assert_eq!(run.envelope["ok"], false, "{}", run.context());
    assert_eq!(
        run.envelope["outcome_kind"],
        "cancelled",
        "{}",
        run.context()
    );
    // An interrupted command exits 130, as the shell expects.
    assert_eq!(run.exit, 130, "{}", run.context());
    // The person at the terminal is told the request and cleanup are stopping.
    assert!(
        run.stderr
            .contains("SIGINT: stopping the request and awaiting required cleanup")
            && run.stderr.contains("send it again to exit at once"),
        "{}",
        run.context()
    );
    assert_eq!(
        run.envelope["statement_handle"],
        HANDLE,
        "{}",
        run.context()
    );
    // The receipt says the statement was accepted and the cancel acknowledged.
    let receipt = run.envelope["receipt_hash"]
        .as_str()
        .expect("a cancelled run records a receipt")
        .to_owned();
    let show = h.run(server.port, &["receipt", "show", &receipt, "--json"]);
    let shown = show.envelope["data"].to_string();
    assert!(
        shown.contains(r#""accepted_by_snowflake":true"#)
            && shown.contains(r#""remote_cancel":{"acknowledged":true"#)
            && shown.contains(HANDLE),
        "{}",
        show.context()
    );
}

/// Ctrl-C while a read's synchronous submit is still unanswered (bead bsrp;
/// Snowflake answers one within 45 s, which the first live run waited out).
/// The binary does not wait: it asks for the handle by resubmitting the same
/// requestId with `retry=true&async=true`, cancels that statement, and exits.
#[cfg(unix)]
#[test]
fn sigint_mid_submit_cancels_a_read_without_waiting_for_the_answer() {
    const HANDLE: &str = "01b2c3d4-0000-0000-0000-00000000f1b5";
    let cert = TestCert::mint();
    let server = MockServer::start(&cert, |request, _| {
        if request.is_submit() {
            if request.query("async") == Some("true") {
                return running(HANDLE);
            }
            return unanswered();
        }
        if request.method == "POST" && request.path() == format!("{SUBMIT_PATH}/{HANDLE}/cancel") {
            return cancelled(request);
        }
        not_found()
    });
    let h = Harness::new("sigint-submit", &cert);
    let args = [
        "query",
        "run",
        "--profile",
        "sock",
        "--sql",
        "select system$wait(600)",
        "--json",
    ];
    let child = h
        .command(server.port, &args)
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("spawn");
    server.wait_for("the synchronous submit", |seen| {
        seen.iter().any(Seen::is_submit)
    });
    let interrupted = Instant::now();
    let status = Command::new("kill")
        .args(["-INT", &child.id().to_string()])
        .status()
        .expect("send SIGINT");
    assert!(status.success());
    let output = child.wait_with_output().expect("binary exits after SIGINT");
    let took = interrupted.elapsed();
    let run = h.finish(&args, output);
    assert!(
        took < Duration::from_secs(10),
        "exited {took:?} after SIGINT; {}",
        run.context()
    );
    let seen = server.seen();
    let submits: Vec<&Seen> = seen.iter().filter(|s| s.is_submit()).collect();
    assert_eq!(submits.len(), 2, "{seen:?}");
    assert_eq!(submits[0].query("async"), None, "{seen:?}");
    assert_eq!(submits[1].query("async"), Some("true"), "{seen:?}");
    assert_eq!(submits[1].query("retry"), Some("true"), "{seen:?}");
    assert!(
        submits[0].query("requestId").is_some()
            && submits[0].query("requestId") == submits[1].query("requestId"),
        "the resubmit names the same request: {seen:?}"
    );
    assert!(
        seen.iter()
            .any(|s| s.method == "POST" && s.path() == format!("{SUBMIT_PATH}/{HANDLE}/cancel")),
        "the statement the resubmit named was cancelled: {seen:?}"
    );
    assert_eq!(
        run.envelope["outcome_kind"],
        "cancelled",
        "{}",
        run.context()
    );
    assert_eq!(run.exit, 130, "{}", run.context());
    assert_eq!(
        run.envelope["statement_handle"],
        HANDLE,
        "{}",
        run.context()
    );
}

/// A failed handle-recovery request cannot prove that the original submit was
/// rejected. Preserve cancellation and the original idempotency key all the
/// way through the binary's response and durable receipt.
#[cfg(unix)]
#[test]
fn failed_cancel_recovery_records_unknown_acceptance_and_the_original_request_id() {
    for status_code in [401, 404] {
        let cert = TestCert::mint();
        let server = MockServer::start(&cert, move |request, _| {
            if request.is_submit() {
                if request.query("async") == Some("true") {
                    return json(
                        status_code,
                        &serde_json::json!({"code": "390001", "message": "recovery refused"}),
                    );
                }
                // The mock accepted the request, but its answer never arrived.
                return unanswered();
            }
            not_found()
        });
        let h = Harness::new(&format!("unconfirmed-submit-{status_code}"), &cert);
        let args = [
            "query",
            "run",
            "--profile",
            "sock",
            "--sql",
            "select system$wait(600)",
            "--query-tag",
            "unconfirmed-request-correlation",
            "--json",
        ];
        let child = h
            .command(server.port, &args)
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .expect("spawn");
        server.wait_for("the original accepted submit", |seen| {
            seen.iter().any(Seen::is_submit)
        });
        assert!(
            Command::new("kill")
                .args(["-INT", &child.id().to_string()])
                .status()
                .expect("send SIGINT")
                .success()
        );
        let run = h.finish(
            &args,
            child.wait_with_output().expect("cancelled binary exits"),
        );
        assert_eq!(run.exit, 130, "{}", run.context());
        assert_eq!(
            run.envelope["outcome_kind"],
            "cancelled",
            "{}",
            run.context()
        );
        let seen = server.seen();
        let submits: Vec<&Seen> = seen.iter().filter(|request| request.is_submit()).collect();
        assert!(submits.len() >= 2, "recovery was attempted: {seen:?}");
        let request_id = submits[0].query("requestId").expect("original request ID");
        assert!(submits.iter().all(|request| {
            request.body_json()["parameters"]["QUERY_TAG"] == "unconfirmed-request-correlation"
        }));
        assert!(
            submits
                .iter()
                .all(|request| request.query("requestId") == Some(request_id))
        );
        assert!(
            seen.iter()
                .all(|request| !request.path().ends_with("/cancel")),
            "an unknown handle must never be invented: {seen:?}"
        );
        let submission = &run.envelope["data"]["submission"];
        assert_eq!(
            submission["submission_status"],
            "unconfirmed",
            "{}",
            run.context()
        );
        assert!(
            submission["accepted_by_snowflake"].is_null(),
            "{}",
            run.context()
        );
        assert_eq!(
            submission["sql_api_request_id"],
            request_id,
            "{}",
            run.context()
        );
        assert!(
            run.envelope["warnings"]
                .to_string()
                .contains("may still be running")
        );

        let receipt_hash = run.envelope["receipt_hash"]
            .as_str()
            .expect("terminal receipt");
        let shown = h.run(server.port, &["receipt", "show", receipt_hash, "--json"]);
        let receipt = &shown.envelope["data"]["receipt"];
        assert_eq!(
            receipt["session"]["query_tag"],
            "unconfirmed-request-correlation",
            "retain the actual submitted tag for query-history reconciliation: {}",
            shown.context()
        );
        assert_eq!(
            receipt["sql_api_request_id"],
            request_id,
            "{}",
            shown.context()
        );
        assert_eq!(
            receipt["extra"]["submission_status"],
            "unconfirmed",
            "{}",
            shown.context()
        );
        assert!(
            receipt["extra"]["accepted_by_snowflake"].is_null(),
            "{}",
            shown.context()
        );
        assert_eq!(receipt["outcome_kind"], "cancelled", "{}", shown.context());
        assert!(receipt["statement_handle"].is_null(), "{}", shown.context());
        assert!(
            receipt["extra"].get("remote_cancel").is_none(),
            "{}",
            shown.context()
        );
    }
}

/// A caller can drop the driver future without cancelling its Cx, and its
/// runtime can disappear before the unanswered submit returns. Exercise the
/// production TLS transport directly so the detached requestId recovery must
/// run on its own runtime, learn the handle, and cancel it.
#[test]
fn dropped_read_submit_recovers_and_cancels_after_its_runtime_stops() {
    assert_abandoned_read_submit_cleanup(false);
}

/// An exchange deadline can return normally after the POST reached Snowflake.
/// That still leaves an unknown running statement; cleanup must survive the
/// caller's timeout outcome and runtime shutdown just as it survives drop.
#[test]
fn timed_out_read_submit_recovers_and_cancels_after_its_runtime_stops() {
    assert_abandoned_read_submit_cleanup(true);
}

fn assert_abandoned_read_submit_cleanup(await_timeout: bool) {
    use franken_snowflake_http::{
        AuthorizationDescriptor, SnowflakeAuthTokenType, SnowflakeEndpoint, SnowflakeHttpClient,
        TlsRootPolicy, TransportConfig,
    };
    use franken_snowflake_sqlapi::driver::run_statement_with_stats;
    use franken_snowflake_sqlapi::lifecycle::PollPlan;
    use franken_snowflake_sqlapi::request::{SubmitQueryParams, SubmitStatementRequest};
    use std::future::Future as _;

    const HANDLE: &str = "01b2c3d4-0000-0000-0000-00000000f1d0";
    const REQUEST_ID: &str = "01b2c3d4-0000-4000-8000-00000000f1d0";
    let cert = TestCert::mint();
    let server = MockServer::start(&cert, |request, _| {
        if request.is_submit() {
            return if request.query("async") == Some("true") {
                running(HANDLE)
            } else {
                unanswered()
            };
        }
        if request.method == "POST" && request.path() == format!("{SUBMIT_PATH}/{HANDLE}/cancel") {
            return cancelled(request);
        }
        not_found()
    });
    let h = Harness::new("dropped-submit", &cert);
    let runtime = RuntimeBuilder::current_thread()
        .build()
        .expect("caller runtime");
    runtime.block_on(async {
        let cx = asupersync::Cx::current().expect("caller context");
        let endpoint = SnowflakeEndpoint::parse_testkit_loopback(&format!(
            "https://127.0.0.1:{}",
            server.port
        ))
        .expect("loopback endpoint");
        let mut config = TransportConfig::new(endpoint);
        config.tls_roots = TlsRootPolicy::ExplicitPemBundle(h.ca_bundle.clone());
        if await_timeout {
            config.attempt_timeout = Some(Duration::from_secs(2));
        }
        let client = SnowflakeHttpClient::for_runtime(config).expect("trusted TLS client");
        let auth = AuthorizationDescriptor::bearer(
            SnowflakeAuthTokenType::ProgrammaticAccessToken,
            CANARY_PAT,
            "cred_drop_test",
        );
        let mut submitted = Box::pin(run_statement_with_stats(
            &cx,
            &client,
            auth,
            SubmitStatementRequest::new("select system$wait(600)"),
            SubmitQueryParams {
                request_id: Some(REQUEST_ID.to_owned()),
                retry: true,
                ..SubmitQueryParams::default()
            },
            PollPlan::default(),
        ));
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            let progress =
                std::future::poll_fn(|task| std::task::Poll::Ready(submitted.as_mut().poll(task)))
                    .await;
            assert!(progress.is_pending(), "the first POST remains unanswered");
            if server.seen().iter().any(Seen::is_submit) {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "the first POST must reach the server"
            );
            asupersync::time::sleep(asupersync::time::wall_now(), Duration::from_millis(5)).await;
        }
        assert!(
            !cx.is_cancel_requested(),
            "this is Future::drop, not Cx cancellation"
        );
        if await_timeout {
            let (outcome, _) = submitted.await;
            assert!(
                matches!(
                    outcome,
                    asupersync::Outcome::Cancelled(reason)
                        if reason.kind == asupersync::CancelKind::Deadline
                ),
                "the original exchange must report its deadline"
            );
        } else {
            drop(submitted);
        }
    });
    drop(runtime);
    server.wait_for("the recovered statement's cancel", |seen| {
        seen.iter().any(|request| {
            request.method == "POST" && request.path() == format!("{SUBMIT_PATH}/{HANDLE}/cancel")
        })
    });
    let seen = server.seen();
    let submits: Vec<&Seen> = seen.iter().filter(|request| request.is_submit()).collect();
    assert_eq!(submits.len(), 2, "{seen:?}");
    assert_eq!(submits[0].query("async"), None);
    assert_eq!(submits[1].query("async"), Some("true"));
    assert_eq!(submits[1].query("retry"), Some("true"));
    assert_eq!(submits[0].query("requestId"), Some(REQUEST_ID));
    assert_eq!(submits[1].query("requestId"), Some(REQUEST_ID));
    assert_eq!(submits[0].body, submits[1].body);
    assert_eq!(
        seen.iter()
            .filter(|request| request.path() == format!("{SUBMIT_PATH}/{HANDLE}/cancel"))
            .count(),
        1,
        "the unresolved submission is recovered and cancelled once: {seen:?}"
    );
}

/// Ctrl-C on Windows (reality-check bead E1, w0i.14): the binary runs in a
/// console of its own, and a helper attaches to that console and raises a real
/// CTRL_C_EVENT, which the C runtime delivers as SIGINT. The in-flight
/// statement is cancelled server-side and the run exits 130, as on Unix. The
/// helper is PowerShell with P/Invoke because this crate forbids unsafe code.
#[cfg(windows)]
#[test]
fn ctrl_c_cancels_the_statement_in_flight_on_windows() {
    use std::os::windows::process::CommandExt as _;
    const CREATE_NEW_CONSOLE: u32 = 0x0000_0010;
    const HANDLE: &str = "01b2c3d4-0000-0000-0000-00000000f1c0";
    let cert = TestCert::mint();
    let server = MockServer::start(&cert, |request, _| {
        if request.is_submit() || request.is_poll_of(HANDLE) {
            return running(HANDLE);
        }
        if request.method == "POST" && request.path() == format!("{SUBMIT_PATH}/{HANDLE}/cancel") {
            return cancelled(request);
        }
        not_found()
    });
    let h = Harness::new("ctrlc", &cert);
    let args = [
        "query",
        "run",
        "--profile",
        "sock",
        "--sql",
        "select system$wait(600)",
        "--json",
    ];
    let mut child = h
        .command(server.port, &args)
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .creation_flags(CREATE_NEW_CONSOLE)
        .spawn()
        .expect("spawn");
    server.wait_for("the first poll", |seen| {
        seen.iter().any(|s| s.is_poll_of(HANDLE))
    });
    let script = format!(
        "Add-Type -Name K -Namespace W -MemberDefinition '\
         [DllImport(\"kernel32.dll\")] public static extern bool FreeConsole();\
         [DllImport(\"kernel32.dll\")] public static extern bool AttachConsole(uint p);\
         [DllImport(\"kernel32.dll\")] public static extern bool SetConsoleCtrlHandler(System.IntPtr h, bool a);\
         [DllImport(\"kernel32.dll\")] public static extern bool GenerateConsoleCtrlEvent(uint e, uint g);';\
         [W.K]::FreeConsole() | Out-Null;\
         if (-not [W.K]::AttachConsole({pid})) {{ exit 2 }};\
         [W.K]::SetConsoleCtrlHandler([System.IntPtr]::Zero, $true) | Out-Null;\
         if (-not [W.K]::GenerateConsoleCtrlEvent(0, 0)) {{ exit 3 }};\
         exit 0",
        pid = child.id()
    );
    let sent = Command::new("powershell")
        .args(["-NoProfile", "-NonInteractive", "-Command", &script])
        .status()
        .expect("run the Ctrl-C helper");
    if !sent.success() {
        let _ = child.kill();
    }
    assert!(sent.success(), "the helper could not send Ctrl-C: {sent:?}");
    // Without the Ctrl-C the run would end only at its 65 s execution deadline.
    let output = child.wait_with_output().expect("binary exits after Ctrl-C");
    let run = h.finish(&args, output);
    let seen = server.seen();
    assert!(
        seen.iter()
            .any(|s| s.method == "POST" && s.path() == format!("{SUBMIT_PATH}/{HANDLE}/cancel")),
        "the in-flight statement was cancelled server-side: {seen:?}"
    );
    assert_eq!(
        run.envelope["outcome_kind"],
        "cancelled",
        "{}",
        run.context()
    );
    assert_eq!(run.exit, 130, "{}", run.context());
}

/// Reality-check bead E2: over `mcp serve --stdio`, a `notifications/cancelled`
/// for a running `query_run` cancels the statement server-side while the call
/// is still running, and the call answers `cancelled`.
#[cfg(feature = "mcp")]
#[test]
fn an_mcp_cancel_notification_cancels_the_running_statement() {
    use std::io::{BufRead as _, Write as _};
    const HANDLE: &str = "01b2c3d4-0000-0000-0000-00000000f160";
    let cert = TestCert::mint();
    let server = MockServer::start(&cert, |request, _| {
        if request.is_submit() || request.is_poll_of(HANDLE) {
            return running(HANDLE);
        }
        if request.method == "POST" && request.path() == format!("{SUBMIT_PATH}/{HANDLE}/cancel") {
            return cancelled(request);
        }
        not_found()
    });
    let h = Harness::new("mcpcancel", &cert);
    let mut child = KillOnDrop(
        h.command(server.port, &["mcp", "serve", "--stdio"])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .expect("spawn mcp serve --stdio"),
    );
    let stdout = child.stdout.take().expect("stdout");
    let (lines, received) = std::sync::mpsc::channel::<String>();
    std::thread::spawn(move || {
        for line in std::io::BufReader::new(stdout)
            .lines()
            .map_while(Result::ok)
        {
            if lines.send(line).is_err() {
                break;
            }
        }
    });
    let mut stdin = child.stdin.take().expect("stdin");
    let mut send = |line: &str| {
        stdin.write_all(line.as_bytes()).expect("write");
        stdin.write_all(b"\n").expect("newline");
        stdin.flush().expect("flush");
    };
    send(
        r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"fsnow-e2e","version":"0"}}}"#,
    );
    send(r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#);
    send(
        r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"query_run","arguments":{"profile":"sock","sql":"select system$wait(600)"}}}"#,
    );
    server.wait_for("the first poll", |seen| {
        seen.iter().any(|s| s.is_poll_of(HANDLE))
    });
    send(
        r#"{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":2,"reason":"user pressed stop"}}"#,
    );
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
    let mut answer = None;
    while answer.is_none() && std::time::Instant::now() < deadline {
        if let Ok(line) = received.recv_timeout(std::time::Duration::from_secs(1))
            && let Ok(value) = serde_json::from_str::<serde_json::Value>(&line)
            && value["id"] == 2
        {
            answer = Some(value);
        }
    }
    let is_cancel =
        |s: &Seen| s.method == "POST" && s.path() == format!("{SUBMIT_PATH}/{HANDLE}/cancel");
    assert_eq!(
        server.seen().iter().filter(|s| is_cancel(s)).count(),
        1,
        "the notification cancelled its statement: {:?}",
        server.seen()
    );
    // A client that closes its input mid-call cancels the call too.
    send(
        r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"query_run","arguments":{"profile":"sock","sql":"select system$wait(600)"}}}"#,
    );
    server.wait_for("the second call's first poll", |seen| {
        seen.iter().filter(|s| s.is_submit()).count() == 2
            && seen
                .iter()
                .rev()
                .take_while(|s| !s.is_submit())
                .any(|s| s.is_poll_of(HANDLE))
    });
    assert_eq!(
        server.seen().iter().filter(|s| is_cancel(s)).count(),
        1,
        "nothing cancels the second call before stdin closes"
    );
    drop(send);
    drop(stdin);
    server.wait_for("the cancel after stdin closed", |seen| {
        seen.iter().filter(|s| is_cancel(s)).count() == 2
    });
    let _ = child.kill();
    let _ = child.wait();
    let answer = answer.expect("the cancelled call answers");
    let text = answer.to_string();
    assert!(text.contains("cancelled"), "{text}");
    assert!(!text.contains(CANARY_PAT), "{text}");
}

/// Send one HTTP/1.1 request to `mcp serve --http` and return (status, body).
#[cfg(feature = "mcp")]
fn mcp_http_post(port: u16, token: &str, body: &str) -> (u16, String) {
    use std::io::{Read as _, Write as _};
    let mut stream = std::net::TcpStream::connect(("127.0.0.1", port)).expect("connect");
    stream
        .set_read_timeout(Some(std::time::Duration::from_secs(90)))
        .expect("read timeout");
    let request = format!(
        "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {token}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(request.as_bytes()).expect("write");
    let mut raw = Vec::new();
    let _ = stream.read_to_end(&mut raw);
    let text = String::from_utf8_lossy(&raw).into_owned();
    let (head, payload) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
    let status = head
        .split_whitespace()
        .nth(1)
        .and_then(|code| code.parse().ok())
        .unwrap_or(0);
    (status, payload.to_owned())
}

/// The CLI envelope inside an MCP `tools/call` answer, without the fields
/// that differ per invocation.
#[cfg(feature = "mcp")]
fn tool_envelope(answer: &str) -> serde_json::Value {
    let answer: serde_json::Value = serde_json::from_str(answer).expect("JSON-RPC answer");
    let text = answer["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or_else(|| panic!("tool text in {answer}"));
    stable_envelope(serde_json::from_str(text).expect("envelope JSON"))
}

/// Drop what legitimately differs between two runs of the same statement.
#[cfg(feature = "mcp")]
fn stable_envelope(mut envelope: serde_json::Value) -> serde_json::Value {
    if let Some(object) = envelope.as_object_mut() {
        for key in [
            "request_id",
            "receipt_hash",
            "safe_next_commands",
            "started_at",
            "finished_at",
            "duration_ms",
        ] {
            object.remove(key);
        }
    }
    if let Some(data) = envelope["data"].as_object_mut() {
        data.remove("sql_api_request_id");
    }
    // Measured per run, like `duration_ms`.
    if let Some(budget) = envelope["budget_consumed"].as_object_mut() {
        budget.remove("execution_ms");
    }
    envelope
}

/// A receipt with what differs between two runs of one statement removed:
/// ids of the invocation and the SQL API request, timestamps, the content
/// address (it hashes those), the generated query tag (it names the
/// invocation), and the audit trail (its own ids and times).
#[cfg(feature = "mcp")]
fn without_invocation_identity(mut value: serde_json::Value) -> serde_json::Value {
    const VOLATILE: &[&str] = &[
        "receipt_id",
        "trace_id",
        "sql_api_request_id",
        "request_id",
        "created_at_ms",
        "created_at",
        "content_address",
        "query_tag",
        "audit_events",
    ];
    match &mut value {
        serde_json::Value::Object(map) => {
            for key in VOLATILE {
                map.remove(*key);
            }
            for child in map.values_mut() {
                *child = without_invocation_identity(child.take());
            }
        }
        serde_json::Value::Array(items) => {
            for item in items.iter_mut() {
                *item = without_invocation_identity(item.take());
            }
        }
        _ => {}
    }
    value
}

/// Reality-check beads oj0.32 and E2 over `mcp serve --http` with the real
/// TLS transport: an authorized `query_run` answers the same envelope as the
/// CLI for the same statement (volatile fields aside), and a
/// `notifications/cancelled` sent on another connection while a call runs
/// cancels its statement server-side.
#[cfg(feature = "mcp")]
#[test]
fn mcp_over_http_matches_the_cli_and_a_cancel_notification_cancels_the_call() {
    use std::io::BufRead as _;
    const DONE: &str = "01b2c3d4-0000-0000-0000-00000000f170";
    const HELD: &str = "01b2c3d4-0000-0000-0000-00000000f171";
    const HUNG_UP: &str = "01b2c3d4-0000-0000-0000-00000000f172";
    const TOKEN: &str = "fsnow-socket-token-0123456789abcdef0123456789";
    let cert = TestCert::mint();
    let server = MockServer::start(&cert, |request, _| {
        if request.is_submit() {
            let statement = request.body_json()["statement"]
                .as_str()
                .unwrap_or_default()
                .to_owned();
            return if statement.contains("system$wait(601)") {
                running(HUNG_UP)
            } else if statement.contains("system$wait") {
                running(HELD)
            } else {
                completed_single(DONE)
            };
        }
        for handle in [HELD, HUNG_UP] {
            if request.is_poll_of(handle) {
                return running(handle);
            }
            if request.method == "POST"
                && request.path() == format!("{SUBMIT_PATH}/{handle}/cancel")
            {
                return cancelled(request);
            }
        }
        not_found()
    });
    let h = Harness::new("mcphttp", &cert);
    let cli = h.run(
        server.port,
        &[
            "query",
            "run",
            "--profile",
            "sock",
            "--sql",
            "select 1",
            "--json",
        ],
    );
    assert_eq!(cli.exit, 0, "{}", cli.context());

    let mut child = KillOnDrop(
        h.command(server.port, &["mcp", "serve", "--http", "127.0.0.1:0"])
            .env("FRANKEN_SNOWFLAKE_MCP_TOKEN", TOKEN)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .expect("spawn mcp serve --http"),
    );
    let stderr = child.stderr.take().expect("stderr");
    let (lines, received) = std::sync::mpsc::channel::<String>();
    std::thread::spawn(move || {
        for line in std::io::BufReader::new(stderr)
            .lines()
            .map_while(Result::ok)
        {
            if lines.send(line).is_err() {
                break;
            }
        }
    });
    let port: u16 = loop {
        let line = received
            .recv_timeout(std::time::Duration::from_secs(20))
            .expect("the server announces its address");
        if let Some(rest) = line.split("http://127.0.0.1:").nth(1)
            && let Some(port) = rest.split('/').next().and_then(|p| p.parse().ok())
        {
            break port;
        }
    };

    // The server refuses tools/call until the client has initialized.
    let (status, answer) = mcp_http_post(
        port,
        TOKEN,
        r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"fsnow-e2e","version":"0"}}}"#,
    );
    assert_eq!(status, 200, "{answer}");

    // Parity: the same statement through MCP answers the CLI's envelope.
    let (status, answer) = mcp_http_post(
        port,
        TOKEN,
        r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"query_run","arguments":{"profile":"sock","sql":"select 1"}}}"#,
    );
    assert_eq!(status, 200, "{answer}");
    assert_eq!(
        tool_envelope(&answer),
        stable_envelope(cli.envelope.clone()),
        "MCP and CLI envelopes differ"
    );
    // Receipts too (bead oj0.32): the MCP call recorded the same receipt as
    // the CLI run, invocation identity and timing aside.
    let answered: serde_json::Value = serde_json::from_str(&answer).expect("JSON-RPC answer");
    let mcp_envelope: serde_json::Value = serde_json::from_str(
        answered["result"]["content"][0]["text"]
            .as_str()
            .unwrap_or_default(),
    )
    .expect("envelope JSON");
    let receipt_of = |envelope: &serde_json::Value| {
        envelope["receipt_hash"]
            .as_str()
            .expect("a receipt hash")
            .to_owned()
    };
    let (cli_receipt, mcp_receipt) = (receipt_of(&cli.envelope), receipt_of(&mcp_envelope));
    assert_ne!(cli_receipt, mcp_receipt, "two runs, two receipts");
    let shown = |hash: &str| {
        let run = h.run(server.port, &["receipt", "show", hash, "--json"]);
        assert_eq!(run.exit, 0, "{}", run.context());
        without_invocation_identity(run.envelope["data"].clone())
    };
    assert_eq!(
        shown(&cli_receipt),
        shown(&mcp_receipt),
        "the MCP call's receipt differs from the CLI's"
    );

    // Cancellation: call on one connection, cancel on another.
    let call = std::thread::spawn(move || {
        mcp_http_post(
            port,
            TOKEN,
            r#"{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"query_run","arguments":{"profile":"sock","sql":"select system$wait(600)"}}}"#,
        )
    });
    server.wait_for("the held statement's first poll", |seen| {
        seen.iter().any(|s| s.is_poll_of(HELD))
    });
    let (status, _) = mcp_http_post(
        port,
        TOKEN,
        r#"{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":7,"reason":"user pressed stop"}}"#,
    );
    assert!(status == 200 || status == 202 || status == 204, "{status}");
    let (status, answer) = call.join().expect("the cancelled call returns");

    // Hang-up: a client that closes its connection mid-call, sending nothing
    // else, cancels its statement too.
    let is_hang_up_cancel =
        |s: &Seen| s.method == "POST" && s.path() == format!("{SUBMIT_PATH}/{HUNG_UP}/cancel");
    {
        use std::io::Write as _;
        let body = r#"{"jsonrpc":"2.0","id":8,"method":"tools/call","params":{"name":"query_run","arguments":{"profile":"sock","sql":"select system$wait(601)"}}}"#;
        let mut stream = std::net::TcpStream::connect(("127.0.0.1", port)).expect("connect");
        write!(
            stream,
            "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {TOKEN}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
        .expect("write");
        server.wait_for("the hung-up call's first poll", |seen| {
            seen.iter().any(|s| s.is_poll_of(HUNG_UP))
        });
        assert!(
            !server.seen().iter().any(is_hang_up_cancel),
            "nothing cancels the call while its client is connected"
        );
    }
    server.wait_for("the cancel after the hang-up", |seen| {
        seen.iter().any(is_hang_up_cancel)
    });
    let seen = server.seen();
    let _ = child.kill();
    let _ = child.wait();
    assert!(
        seen.iter()
            .any(|s| s.method == "POST" && s.path() == format!("{SUBMIT_PATH}/{HELD}/cancel")),
        "the running statement was cancelled server-side: {seen:?}"
    );
    assert!(!answer.contains(CANARY_PAT), "{answer}");
    assert!(
        status != 200 || answer.contains("cancel"),
        "the call answers as cancelled: {status} {answer}"
    );
}

/// Negative: a server whose certificate does not chain to the profile's CA
/// bundle gets no request at all; verification is real, not skipped.
#[test]
fn a_certificate_outside_the_ca_bundle_is_refused_before_any_request() {
    let served = TestCert::mint();
    let trusted = TestCert::mint();
    let server = MockServer::start(&served, |_, _| completed_single("never"));
    let h = Harness::new("foreign-ca", &trusted);
    let run = h.run(
        server.port,
        &[
            "query",
            "run",
            "--profile",
            "sock",
            "--sql",
            "select 1",
            "--json",
        ],
    );
    assert_eq!(run.envelope["ok"], false, "{}", run.context());
    assert_eq!(
        run.envelope["error"]["code"],
        "FSNOW-5001",
        "{}",
        run.context()
    );
    assert!(server.seen().is_empty(), "{:?}", server.seen());
}

/// Negative: without the runtime opt-in, the SAME binary refuses the loopback
/// endpoint as a profile error before any socket (the production host rule).
#[test]
fn loopback_endpoint_needs_the_testkit_opt_in() {
    let cert = TestCert::mint();
    let server = MockServer::start(&cert, |_, _| completed_single("never"));
    let h = Harness::new("no-opt-in", &cert);
    let args = [
        "query",
        "run",
        "--profile",
        "sock",
        "--sql",
        "select 1",
        "--json",
    ];
    let mut command = h.command(server.port, &args);
    command.env_remove("FRANKEN_SNOWFLAKE_TESTKIT_ENDPOINT");
    let run = h.finish(&args, command.output().expect("spawn"));
    assert_eq!(run.exit, 3, "{}", run.context());
    assert_eq!(
        run.envelope["error"]["code"],
        "FSNOW-2002",
        "{}",
        run.context()
    );
    assert!(server.seen().is_empty(), "{:?}", server.seen());
}

/// Negative: an unreadable CA bundle is a typed profile error, never a silent
/// fallback to the OS trust store.
#[test]
fn an_unreadable_ca_bundle_is_a_profile_error() {
    let cert = TestCert::mint();
    let server = MockServer::start(&cert, |_, _| completed_single("never"));
    let h = Harness::new("bad-bundle", &cert);
    let args = [
        "query",
        "run",
        "--profile",
        "sock",
        "--sql",
        "select 1",
        "--json",
    ];
    let mut command = h.command(server.port, &args);
    command.env("FRANKEN_SNOWFLAKE_SOCK_CA_BUNDLE", h.dir.join("absent.pem"));
    let run = h.finish(&args, command.output().expect("spawn"));
    assert_eq!(run.exit, 3, "{}", run.context());
    assert_eq!(
        run.envelope["error"]["code"],
        "FSNOW-2002",
        "{}",
        run.context()
    );
    assert!(server.seen().is_empty(), "{:?}", server.seen());
}

#[test]
fn exhausted_poll_receipts_include_http_retries_for_owned_and_existing_handles() {
    const HANDLE: &str = "01b2c3d4-0000-0000-0000-00000000f216";
    for verb in ["run", "fetch", "status"] {
        let cert = TestCert::mint();
        let server = MockServer::start(&cert, |request, _| {
            if request.is_submit() {
                running(HANDLE)
            } else if request.is_poll_of(HANDLE) {
                scenarios::rate_limited()
            } else if request.path().ends_with("/cancel") {
                cancelled(request)
            } else {
                not_found()
            }
        });
        let h = Harness::new(&format!("poll-receipt-{verb}"), &cert);
        let mut args = vec!["query", verb];
        if verb == "run" {
            args.extend(["--sql", "select 1"]);
        } else {
            args.push(HANDLE);
        }
        args.extend(["--profile", "sock", "--json"]);
        let run = h.finish(
            &args,
            h.command(server.port, &args)
                .env("FRANKEN_SNOWFLAKE_SOCK_MAX_POLLS", "2")
                .output()
                .expect("query"),
        );
        assert_eq!(run.exit, 5, "{}", run.context());
        assert_eq!(run.envelope["error"]["code"], "FSNOW-5004");
        let seen = server.seen();
        let gets = seen.iter().filter(|r| r.is_poll_of(HANDLE)).count();
        assert_eq!(gets, 2, "{seen:?}");
        if verb == "run" {
            assert_eq!(
                seen.iter()
                    .filter(|r| r.path().ends_with("/cancel"))
                    .count(),
                1
            );
        } else {
            assert_passive_wire(&seen);
        }
        let hash = run.envelope["receipt_hash"]
            .as_str()
            .expect("terminal receipt");
        let shown = h.run(server.port, &["receipt", "show", hash, "--json"]);
        assert_eq!(shown.exit, 0, "{}", shown.context());
        assert_eq!(
            shown.envelope["data"]["receipt"]["budget_consumed"]["polls"],
            gets
        );
    }
}

/// A 408 from a poll is the typed statement timeout (the server already
/// cancelled the statement), never a transport error.
#[test]
fn statement_timeout_on_poll_is_typed() {
    const HANDLE: &str = "01b2c3d4-0000-0000-0000-00000000f108";
    let cert = TestCert::mint();
    let server = MockServer::start(&cert, |request, _| {
        if request.is_submit() {
            return running(HANDLE);
        }
        if request.is_poll_of(HANDLE) {
            return scenarios::for_statement(scenarios::statement_timeout(), HANDLE);
        }
        if request.path().ends_with("/cancel") {
            return cancelled(request);
        }
        not_found()
    });
    let h = Harness::new("timeout", &cert);
    let run = h.run(
        server.port,
        &[
            "query",
            "run",
            "--profile",
            "sock",
            "--sql",
            "select 1",
            "--json",
        ],
    );
    assert_eq!(run.exit, 4, "{}", run.context());
    assert_eq!(
        run.envelope["error"]["code"],
        "FSNOW-4003",
        "{}",
        run.context()
    );
}

/// Reality-check bead E3: a statement the server never finishes is cancelled
/// by the client once `--statement-timeout` plus the client margin (5 s) has
/// passed: the SQL API cancel goes out and the run reads `timeout`, long before
/// the poll quota (120 polls at 1 s) would end it.
#[test]
fn a_statement_past_its_timeout_is_cancelled_by_the_client() {
    const HANDLE: &str = "01b2c3d4-0000-0000-0000-00000000f1a0";
    let cert = TestCert::mint();
    let server = MockServer::start(&cert, |request, _| {
        if request.is_submit() || request.is_poll_of(HANDLE) {
            return running(HANDLE);
        }
        if request.method == "POST" && request.path() == format!("{SUBMIT_PATH}/{HANDLE}/cancel") {
            return cancelled(request);
        }
        not_found()
    });
    let h = Harness::new("deadline", &cert);
    let started = Instant::now();
    let run = h.run(
        server.port,
        &[
            "query",
            "run",
            "--profile",
            "sock",
            "--sql",
            "select 1",
            "--statement-timeout",
            "1",
            "--json",
        ],
    );
    let elapsed = started.elapsed();
    assert_eq!(run.exit, 5, "{}", run.context());
    assert_eq!(run.envelope["outcome_kind"], "timeout", "{}", run.context());
    let seen = server.seen();
    assert!(
        seen.iter()
            .any(|s| s.method == "POST" && s.path() == format!("{SUBMIT_PATH}/{HANDLE}/cancel")),
        "the statement was cancelled server-side: {seen:?}"
    );
    assert!(
        elapsed >= Duration::from_secs(6) && elapsed < Duration::from_secs(40),
        "{elapsed:?}"
    );
}

/// Reality-check bead oj0.40: `FRANKEN_SNOWFLAKE_STORE=sqlite` imports the
/// JSONL store on first open and then keeps new receipts in FrankenSQLite: a
/// receipt written by the file store reads back through SQLite, and one
/// written through SQLite is absent from the JSONL logs.
#[cfg(feature = "sqlite-store")]
#[test]
fn the_sqlite_store_imports_the_file_store_and_keeps_new_receipts() {
    const FIRST: &str = "01b2c3d4-0000-0000-0000-00000000f1d0";
    let cert = TestCert::mint();
    let server = MockServer::start(&cert, |request, _| {
        if request.is_submit() {
            return completed_single(FIRST);
        }
        not_found()
    });
    let h = Harness::new("sqlitestore", &cert);
    let query = [
        "query",
        "run",
        "--profile",
        "sock",
        "--sql",
        "select 1",
        "--json",
    ];
    let with_store = |store: &str, args: &[&str]| {
        let output = h
            .command(server.port, args)
            .env("FRANKEN_SNOWFLAKE_STORE", store)
            .output()
            .expect("spawn");
        h.finish(args, output)
    };
    let hash = |run: &Run| {
        run.envelope["receipt_hash"]
            .as_str()
            .expect("receipt")
            .to_owned()
    };

    let on_file = with_store("file", &query);
    assert_eq!(on_file.exit, 0, "{}", on_file.context());
    let first = hash(&on_file);
    let shown = with_store("sqlite", &["receipt", "show", &first, "--json"]);
    assert_eq!(shown.exit, 0, "imported: {}", shown.context());

    let on_sqlite = with_store("sqlite", &query);
    assert_eq!(on_sqlite.exit, 0, "{}", on_sqlite.context());
    let second = hash(&on_sqlite);
    assert_ne!(first, second);
    let read_back = with_store("sqlite", &["receipt", "show", &second, "--json"]);
    assert_eq!(read_back.exit, 0, "{}", read_back.context());
    // Negative: the file store never saw the SQLite-era receipt.
    let from_file = with_store("file", &["receipt", "show", &second, "--json"]);
    assert_ne!(from_file.exit, 0, "{}", from_file.context());
}

/// Reality-check bead E3: a `SHOW WAREHOUSES` answer for the profile's warehouse.
fn show_warehouses(handle: &str, state: &str) -> MockHttpResponse {
    result_set(
        handle,
        &[
            ("name", "TEXT", None, None),
            ("state", "TEXT", None, None),
            ("type", "TEXT", None, None),
            ("size", "TEXT", None, None),
            ("generation", "TEXT", None, None),
        ],
        &[vec![
            Some("SOCK_WH"),
            Some(state),
            Some("STANDARD"),
            Some("X-Small"),
            Some("1"),
        ]],
    )
}

/// Reality-check bead E3: with `MAX_CREDITS` and a stated rate, a statement the
/// server never finishes is cancelled once its estimate reaches the cap
/// (0.001 credit at 1 credit/hour: 3.6 s), with the cost kind and the SQL API
/// cancel; the stated rate means no `SHOW WAREHOUSES`.
#[test]
fn a_credit_cap_cancels_a_statement_that_would_exceed_it() {
    const HANDLE: &str = "01b2c3d4-0000-0000-0000-00000000f1b0";
    let cert = TestCert::mint();
    let server = MockServer::start(&cert, |request, _| {
        if request.is_submit() || request.is_poll_of(HANDLE) {
            return running(HANDLE);
        }
        if request.method == "POST" && request.path() == format!("{SUBMIT_PATH}/{HANDLE}/cancel") {
            return cancelled(request);
        }
        not_found()
    });
    let h = Harness::new("creditcap", &cert);
    let args = [
        "query",
        "run",
        "--profile",
        "sock",
        "--sql",
        "select 1",
        "--json",
    ];
    let started = Instant::now();
    let output = h
        .command(server.port, &args)
        .env("FRANKEN_SNOWFLAKE_SOCK_MAX_CREDITS", "0.001")
        .env("FRANKEN_SNOWFLAKE_SOCK_WAREHOUSE_CREDITS_PER_HOUR", "1")
        .output()
        .expect("spawn");
    let elapsed = started.elapsed();
    let run = h.finish(&args, output);
    assert_eq!(run.exit, 2, "{}", run.context());
    assert_eq!(
        run.envelope["outcome_kind"],
        "cancelled",
        "{}",
        run.context()
    );
    assert!(
        run.envelope.to_string().contains("CostBudget"),
        "{}",
        run.context()
    );
    let seen = server.seen();
    assert!(
        seen.iter()
            .any(|s| s.method == "POST" && s.path() == format!("{SUBMIT_PATH}/{HANDLE}/cancel")),
        "the statement was cancelled server-side: {seen:?}"
    );
    assert_eq!(seen.iter().filter(|s| s.is_submit()).count(), 1, "{seen:?}");
    assert!(
        elapsed >= Duration::from_millis(3_600) && elapsed < Duration::from_secs(30),
        "{elapsed:?}"
    );
}

/// Budget expiry must wake an unanswered exchange, recover an unknown read
/// handle if necessary, and preserve the cancellation in a durable receipt.
#[test]
fn a_credit_cap_interrupts_unanswered_submit_and_poll_with_a_terminal_receipt() {
    const HANDLE: &str = "01b2c3d4-0000-0000-0000-00000000f1b8";
    for pending_submit in [true, false] {
        let cert = TestCert::mint();
        let server = MockServer::start(&cert, move |request, _| {
            if request.is_submit() {
                return if pending_submit && request.query("async") != Some("true") {
                    unanswered()
                } else {
                    running(HANDLE)
                };
            }
            if request.is_poll_of(HANDLE) {
                return unanswered();
            }
            if request.method == "POST"
                && request.path() == format!("{SUBMIT_PATH}/{HANDLE}/cancel")
            {
                return cancelled(request);
            }
            not_found()
        });
        let h = Harness::new("pending-creditcap", &cert);
        let args = [
            "query",
            "run",
            "--profile",
            "sock",
            "--sql",
            "select 1",
            "--json",
        ];
        let mut child = h
            .command(server.port, &args)
            .env("FRANKEN_SNOWFLAKE_SOCK_MAX_CREDITS", "0.001")
            .env("FRANKEN_SNOWFLAKE_SOCK_WAREHOUSE_CREDITS_PER_HOUR", "1.8")
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .expect("spawn bounded query");
        let deadline = Instant::now() + Duration::from_secs(30);
        while child.try_wait().expect("query status").is_none() {
            if Instant::now() >= deadline {
                let _ = child.kill();
                let output = child.wait_with_output().expect("reap unbounded query");
                panic!(
                    "pending query exceeded its two-second cap: {}",
                    String::from_utf8_lossy(&output.stderr)
                );
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        let run = h.finish(&args, child.wait_with_output().expect("query output"));
        assert_eq!(run.exit, 2, "{}", run.context());
        assert_eq!(
            run.envelope["outcome_kind"],
            "cancelled",
            "{}",
            run.context()
        );
        assert!(
            run.envelope.to_string().contains("CostBudget"),
            "{}",
            run.context()
        );
        let seen = server.seen();
        let submits: Vec<_> = seen.iter().filter(|request| request.is_submit()).collect();
        assert_eq!(
            submits.len(),
            if pending_submit { 2 } else { 1 },
            "{seen:?}"
        );
        let request_id = submits[0].query("requestId").expect("SQL API request ID");
        assert!(
            submits
                .iter()
                .all(|request| request.query("requestId") == Some(request_id))
        );
        if pending_submit {
            assert_eq!(submits[1].query("retry"), Some("true"));
            assert_eq!(submits[1].query("async"), Some("true"));
        } else {
            assert!(seen.iter().any(|request| request.is_poll_of(HANDLE)));
        }
        assert_eq!(
            seen.iter()
                .filter(|request| request.path().ends_with("/cancel"))
                .count(),
            1,
            "{seen:?}"
        );
        let hash = run.envelope["receipt_hash"]
            .as_str()
            .expect("terminal receipt");
        let shown = h.run(server.port, &["receipt", "show", hash, "--json"]);
        let receipt = &shown.envelope["data"]["receipt"];
        assert_eq!(receipt["outcome_kind"], "cancelled", "{}", shown.context());
        assert_eq!(
            receipt["sql_api_request_id"],
            request_id,
            "{}",
            shown.context()
        );
        assert_eq!(receipt["statement_handle"], HANDLE);
        assert_eq!(receipt["extra"]["accepted_by_snowflake"], true);
        assert_eq!(receipt["extra"]["remote_cancel"]["acknowledged"], true);
    }
}

/// Reality-check bead E3: a cap below what resuming a suspended warehouse is
/// billed (a minute at least: 1/60 credit for an X-Small) refuses the query
/// before it is submitted; only the `SHOW WAREHOUSES` lookup reaches the server.
#[test]
fn a_credit_cap_below_the_resume_minimum_submits_no_query() {
    const SHOW: &str = "01b2c3d4-0000-0000-0000-00000000f1b1";
    const QUERY: &str = "01b2c3d4-0000-0000-0000-00000000f1b2";
    let cert = TestCert::mint();
    let server = MockServer::start(&cert, |request, _| {
        if request.is_submit() {
            let statement = request.body_json()["statement"]
                .as_str()
                .unwrap_or_default()
                .to_owned();
            return if statement.starts_with("SHOW WAREHOUSES") {
                show_warehouses(SHOW, "SUSPENDED")
            } else {
                completed_single(QUERY)
            };
        }
        not_found()
    });
    let h = Harness::new("creditmin", &cert);
    let args = [
        "query",
        "run",
        "--profile",
        "sock",
        "--sql",
        "select 1",
        "--json",
    ];
    let output = h
        .command(server.port, &args)
        .env("FRANKEN_SNOWFLAKE_SOCK_MAX_CREDITS", "0.001")
        .output()
        .expect("spawn");
    let run = h.finish(&args, output);
    assert_eq!(run.exit, 2, "{}", run.context());
    assert_eq!(
        run.envelope["error"]["code"],
        "FSNOW-3005",
        "{}",
        run.context()
    );
    let submits: Vec<String> = server
        .seen()
        .iter()
        .filter(|s| s.is_submit())
        .map(|s| String::from_utf8_lossy(&s.body).into_owned())
        .collect();
    assert_eq!(submits.len(), 1, "{submits:?}");
    assert!(
        submits[0].contains("SHOW WAREHOUSES LIKE 'SOCK_WH'"),
        "{submits:?}"
    );
}

/// Reality-check bead E3: under a cap the running warehouse can afford, the
/// query completes and `budget_consumed` reports the rate `SHOW WAREHOUSES`
/// gave, the cap, and the estimate (millionths of a credit).
#[test]
fn a_credit_cap_reports_the_rate_and_the_estimate() {
    const SHOW: &str = "01b2c3d4-0000-0000-0000-00000000f1b3";
    const QUERY: &str = "01b2c3d4-0000-0000-0000-00000000f1b4";
    let cert = TestCert::mint();
    let server = MockServer::start(&cert, |request, _| {
        if request.is_submit() {
            let statement = request.body_json()["statement"]
                .as_str()
                .unwrap_or_default()
                .to_owned();
            return if statement.starts_with("SHOW WAREHOUSES") {
                show_warehouses(SHOW, "STARTED")
            } else {
                completed_single(QUERY)
            };
        }
        not_found()
    });
    let h = Harness::new("creditok", &cert);
    let args = [
        "query",
        "run",
        "--profile",
        "sock",
        "--sql",
        "select 1",
        "--json",
    ];
    let output = h
        .command(server.port, &args)
        .env("FRANKEN_SNOWFLAKE_SOCK_MAX_CREDITS", "0.5")
        .output()
        .expect("spawn");
    let run = h.finish(&args, output);
    assert_eq!(run.exit, 0, "{}", run.context());
    let budget = &run.envelope["budget_consumed"];
    assert_eq!(budget["microcredits_per_hour"], 1_000_000, "{budget}");
    assert_eq!(budget["max_microcredits"], 500_000, "{budget}");
    assert!(
        budget["estimated_microcredits"]
            .as_u64()
            .is_some_and(|estimate| estimate < 500_000),
        "{budget}"
    );
    assert!(budget["execution_ms"].as_u64().is_some(), "{budget}");
}

/// A partition that cannot be fetched fails the run AND cancels the
/// statement server-side (no orphan keeps the warehouse busy).
#[test]
fn a_failed_partition_fetch_cancels_the_statement() {
    const HANDLE: &str = "01b2c3d4-0000-0000-0000-00000000f109";
    let cert = TestCert::mint();
    let server = MockServer::start(&cert, |request, _| {
        if request.is_submit() {
            return completed_multi(HANDLE);
        }
        if request.method == "POST" && request.path() == format!("{SUBMIT_PATH}/{HANDLE}/cancel") {
            return cancelled(request);
        }
        match request.query("partition") {
            Some("1") => scenarios::gzip_partition(),
            _ => not_found(),
        }
    });
    let h = Harness::new("partition-error", &cert);
    let run = h.run(
        server.port,
        &[
            "query",
            "run",
            "--profile",
            "sock",
            "--sql",
            "select 1",
            "--json",
        ],
    );
    assert_eq!(run.envelope["ok"], false, "{}", run.context());
    assert!(
        run.envelope["error"]["code"]
            .as_str()
            .is_some_and(|code| code.starts_with("FSNOW-")),
        "{}",
        run.context()
    );
    let seen = server.seen();
    assert!(
        seen.iter()
            .any(|s| s.method == "POST" && s.path() == format!("{SUBMIT_PATH}/{HANDLE}/cancel")),
        "the failed run cancelled its statement: {seen:?}"
    );
}

/// `--limit` stops early: the inline rows satisfy the cap, so no partition
/// is downloaded at all.
#[test]
fn a_row_cap_satisfied_inline_fetches_no_partition() {
    const HANDLE: &str = "01b2c3d4-0000-0000-0000-00000000f110";
    let cert = TestCert::mint();
    let server = MockServer::start(&cert, |request, _| {
        if request.is_submit() {
            return completed_multi(HANDLE);
        }
        match request.query("partition") {
            Some("1") => scenarios::gzip_partition(),
            Some("2") => MockHttpResponse::json(200, br#"{"data":[["5","epsilon"]]}"#.to_vec()),
            _ => not_found(),
        }
    });
    let h = Harness::new("row-cap", &cert);
    let run = h.run(
        server.port,
        &[
            "query",
            "run",
            "--profile",
            "sock",
            "--sql",
            "select 1",
            "--limit",
            "2",
            "--json",
        ],
    );
    assert_eq!(run.exit, 0, "{}", run.context());
    assert_eq!(
        run.envelope["data"]["returned_rows"],
        2,
        "{}",
        run.context()
    );
    // Only the inline partition 0.
    assert_eq!(
        run.envelope["data"]["partitions_fetched"],
        1,
        "{}",
        run.context()
    );
    let seen = server.seen();
    assert!(
        !seen.iter().any(|s| s.query("partition").is_some()),
        "no partition download past the cap: {seen:?}"
    );
}

/// The DML result Snowflake returns for a one-row INSERT.
fn inserted_one(handle: &str) -> MockHttpResponse {
    json(
        200,
        &serde_json::json!({
            "resultSetMetaData": {
                "numRows": 1,
                "format": "jsonv2",
                "partitionInfo": [{"rowCount": 1, "uncompressedSize": 16}],
                "rowType": [{"name": "number of rows inserted", "type": "fixed",
                             "scale": 0, "precision": 19, "nullable": false}]
            },
            "data": [["1"]],
            "code": "090001",
            "sqlState": "00000",
            "statementHandle": handle,
            "statementStatusUrl": format!("{SUBMIT_PATH}/{handle}"),
            "message": "Statement executed successfully.",
            "stats": {"numRowsInserted": 1}
        }),
    )
}

/// The write ladder over the wire: a dry run issues a token, the confirmed
/// write submits the dry run's id as the SQL API requestId (so a replay is
/// deduplicated server-side), the audit ledger records the submission, and a
/// second use of the spent token never reaches the server.
#[test]
fn a_confirmed_write_submits_its_dry_run_id_and_is_single_use() {
    const HANDLE: &str = "01b2c3d4-0000-0000-0000-00000000f111";
    let cert = TestCert::mint();
    let server = MockServer::start(&cert, |request, _| {
        if request.is_submit() {
            return inserted_one(HANDLE);
        }
        not_found()
    });
    let h = Harness::new("write", &cert);
    let sql = "insert into t values (1)";
    let write = |extra: &[&str]| {
        let mut args = vec!["query", "write", "--profile", "sock", "--sql", sql];
        args.extend_from_slice(extra);
        args.push("--json");
        let mut command = h.command(server.port, &args);
        command
            .env("FRANKEN_SNOWFLAKE_SOCK_WRITE_ENABLED", "true")
            .env("FRANKEN_SNOWFLAKE_SOCK_WRITE_REQUIRE_CONFIRM", "true");
        h.finish(&args, command.output().expect("spawn"))
    };
    let dry = write(&["--dry-run"]);
    assert_eq!(dry.exit, 0, "{}", dry.context());
    assert!(server.seen().is_empty(), "a dry run never submits");
    let token = dry.envelope["data"]["required_confirmation_token"]
        .as_str()
        .expect("token")
        .to_owned();
    let id = token
        .strip_prefix("confirm:insert:")
        .expect("token shape")
        .to_owned();

    let confirmed = write(&["--confirm", token.as_str()]);
    assert_eq!(confirmed.exit, 0, "{}", confirmed.context());
    assert_eq!(confirmed.envelope["ok"], true, "{}", confirmed.context());
    let seen = server.seen();
    assert_eq!(seen.len(), 1, "{seen:?}");
    assert_eq!(seen[0].query("requestId"), Some(id.as_str()), "{seen:?}");
    assert_eq!(seen[0].query("retry"), Some("true"), "{seen:?}");
    assert_eq!(seen[0].body_json()["statement"], sql);
    assert_eq!(confirmed.envelope["data"]["idempotency_request_id"], id);
    assert_eq!(confirmed.envelope["data"]["sql_api_request_id"], id);
    assert_eq!(confirmed.envelope["data"]["rows_affected"], 1);
    let hash = confirmed.envelope["receipt_hash"]
        .as_str()
        .expect("receipt");
    let shown = h.run(server.port, &["receipt", "show", hash, "--json"]);
    assert_eq!(
        shown.envelope["data"]["receipt"]["extra"]["rows_affected"],
        1
    );
    let ledger = fs::read_to_string(h.dir.join("store").join("query_audit_log.jsonl"))
        .expect("audit ledger");
    assert!(ledger.contains("write_submitted"), "{ledger}");

    let replay = write(&["--confirm", token.as_str()]);
    assert_ne!(
        replay.exit,
        0,
        "a spent token is refused: {}",
        replay.context()
    );
    assert_eq!(
        server.seen().len(),
        1,
        "the replay never reached the server"
    );
}

/// The audit rung must succeed before a mutation reaches the socket. A
/// writable data directory alone says nothing about the audit log inside it.
#[test]
fn a_write_with_an_unwritable_audit_log_never_submits() {
    let cert = TestCert::mint();
    let server = MockServer::start(&cert, |request, _| {
        if request.is_submit() {
            return inserted_one("01b2c3d4-0000-0000-0000-00000000f114");
        }
        not_found()
    });
    let h = Harness::new("write-audit-failure", &cert);
    // A directory in place of the ledger fails on every platform, including
    // privileged test runners that can write through read-only permissions.
    fs::create_dir(h.dir.join("store").join("query_audit_log.jsonl"))
        .expect("plant an unwritable audit log");
    let args = [
        "query",
        "write",
        "--profile",
        "sock",
        "--sql",
        "insert into t values (1)",
        "--json",
    ];
    let output = h
        .command(server.port, &args)
        .env("FRANKEN_SNOWFLAKE_SOCK_WRITE_ENABLED", "true")
        .output()
        .expect("spawn");
    let run = h.finish(&args, output);
    assert_eq!(run.exit, 7, "{}", run.context());
    assert_eq!(run.envelope["ok"], false, "{}", run.context());
    assert_eq!(run.envelope["error"]["code"], "FSNOW-7001");
    assert!(
        run.envelope["error"]["message"]
            .as_str()
            .is_some_and(|message| message.contains("write not submitted")),
        "{}",
        run.context()
    );
    assert!(run.envelope["receipt_hash"].is_null());
    assert!(
        server.seen().is_empty(),
        "no mutation may reach the server without its required audit record"
    );
}

/// A bare write must use its ladder id on the wire and persist that exact id
/// before sending, so a lost response still leaves a usable submission record.
#[test]
fn a_bare_write_records_its_actual_request_id_before_submitting() {
    const HANDLE: &str = "01b2c3d4-0000-0000-0000-00000000f115";
    let cert = TestCert::mint();
    let h = Harness::new("write-audit-identity", &cert);
    let ledger_path = h.dir.join("store").join("query_audit_log.jsonl");
    let audit_at_submit = Arc::new(Mutex::new(None));
    let captured_audit = Arc::clone(&audit_at_submit);
    let server = MockServer::start(&cert, move |request, _| {
        if request.is_submit() {
            *captured_audit.lock().expect("audit capture") = fs::read_to_string(&ledger_path).ok();
            return json(
                200,
                &serde_json::json!({
                    "resultSetMetaData": {
                        "numRows": 1, "format": "jsonv2", "rowType": [
                            {"name": "number of rows updated", "type": "fixed", "nullable": false},
                            {"name": "number of multi-joined rows updated", "type": "fixed", "nullable": false}
                        ]
                    },
                    "data": [["5", "2"]], "code": "090001", "statementHandle": HANDLE,
                    "stats": {"numRowsUpdated": 5, "numDuplicateRowsUpdated": 2}
                }),
            );
        }
        not_found()
    });
    let args = [
        "query",
        "write",
        "--profile",
        "sock",
        "--sql",
        "update t set v = src.v from src where t.id = src.id",
        "--json",
    ];
    let output = h
        .command(server.port, &args)
        .env("FRANKEN_SNOWFLAKE_SOCK_WRITE_ENABLED", "true")
        .output()
        .expect("spawn");
    let run = h.finish(&args, output);
    assert_eq!(run.exit, 0, "{}", run.context());
    let seen = server.seen();
    assert_eq!(seen.len(), 1, "{seen:?}");
    let id = seen[0].query("requestId").expect("SQL API requestId");
    assert_eq!(seen[0].query("retry"), Some("true"));
    assert_eq!(run.envelope["data"]["rows_affected"], 5);
    assert_eq!(run.envelope["data"]["idempotency_request_id"], id);
    assert_eq!(run.envelope["data"]["sql_api_request_id"], id);

    let ledger = audit_at_submit
        .lock()
        .expect("audit capture")
        .clone()
        .expect("the ledger existed before the server received the write");
    let event = ledger
        .lines()
        .map(|line| serde_json::from_str::<serde_json::Value>(line).expect("audit record"))
        .find(|line| line["r"]["event_kind"] == "write_submitted")
        .expect("submission was recorded before transport");
    let payload: serde_json::Value =
        serde_json::from_str(event["r"]["event_json"].as_str().expect("event payload"))
            .expect("event JSON");
    assert_eq!(payload["idempotency_request_id"], id);
    assert_eq!(payload["sql_api_request_id"], id);

    let receipts = fs::read_to_string(h.dir.join("store").join("query_receipts.jsonl"))
        .expect("persisted receipt");
    let receipt: serde_json::Value =
        serde_json::from_str(receipts.lines().next().expect("receipt line")).expect("receipt JSON");
    assert_eq!(receipt["r"]["request_id"], id);
    assert_eq!(receipt["r"]["receipt_id"], run.envelope["receipt_hash"]);
    let hash = run.envelope["receipt_hash"].as_str().expect("receipt hash");
    let shown = h.run(server.port, &["receipt", "show", hash, "--json"]);
    assert_eq!(
        shown.envelope["data"]["receipt"]["extra"]["rows_affected"],
        5
    );
}

/// A completed COPY may have a large per-file report. Keep its affected-row
/// total and return the displayed prefix without downloading more partitions.
#[test]
fn a_completed_write_stops_fetching_after_the_report_prefix() {
    const HANDLE: &str = "01b2c3d4-0000-0000-0000-00000000f118";
    let cert = TestCert::mint();
    let h = Harness::new("write-result-cap", &cert);
    let server = MockServer::start(&cert, |request, _| {
        if request.is_submit() {
            let reports = vec![["1"]; 1_000];
            return json(
                200,
                &serde_json::json!({
                    "resultSetMetaData": {
                        "numRows": 1_001, "format": "jsonv2",
                        "rowType": [{"name":"rows_loaded", "type":"fixed", "nullable":false}],
                        "partitionInfo": [{"rowCount":1_000}, {"rowCount":1}]
                    },
                    "data": reports, "code": "090001", "statementHandle": HANDLE,
                    "stats": {"numRowsInserted": 1_004}
                }),
            );
        }
        not_found()
    });
    let args = [
        "query",
        "write",
        "--profile",
        "sock",
        "--sql",
        "copy into t from @input_stage",
        "--json",
    ];
    let output = h
        .command(server.port, &args)
        .env("FRANKEN_SNOWFLAKE_SOCK_WRITE_ENABLED", "true")
        .output()
        .expect("spawn");
    let run = h.finish(&args, output);
    assert_eq!(run.exit, 0, "{}", run.context());
    assert_eq!(server.seen().len(), 1, "only the write was needed");
    assert_eq!(run.envelope["outcome_kind"], "partial_success");
    let data = &run.envelope["data"];
    assert_eq!(data["result_row_count"], 1_001);
    assert_eq!(data["rows_affected"], 1_004);
    assert_eq!(data["returned_rows"], 1_000);
    assert_eq!(data["partitions_fetched"], 1);
    assert_eq!(data["truncated"], true);
    let hash = run.envelope["receipt_hash"]
        .as_str()
        .expect("write receipt");
    let shown = h.run(server.port, &["receipt", "show", hash, "--json"]);
    let receipt = &shown.envelope["data"]["receipt"];
    assert_eq!(receipt["outcome_kind"], "partial_success");
    assert_eq!(receipt["result_completeness"]["truncated"], true);
    assert_eq!(receipt["extra"]["rows_affected"], 1_004);
}

#[test]
fn mounted_bearers_retry_the_same_request_with_the_replacement_token() {
    const HANDLE: &str = "01b2c3d4-0000-0000-0000-00000000f118";
    const ROTATED: &str = "second-mounted-bearer";
    for (lane, suffix, kind) in [
        ("pat", "PAT_FILE", "PROGRAMMATIC_ACCESS_TOKEN"),
        ("oauth_bearer", "OAUTH_BEARER_FILE", "OAUTH"),
    ] {
        let cert = TestCert::mint();
        let h = Harness::new("mounted-bearer", &cert);
        let token = h.dir.join("projected-token");
        fs::write(&token, CANARY_PAT).expect("initial token");
        let mounted = token.clone();
        let server = MockServer::start(&cert, move |request, before| {
            if !request.is_submit() {
                return not_found();
            }
            if before.iter().any(Seen::is_submit) {
                return completed_single(HANDLE);
            }
            fs::write(&mounted, ROTATED).expect("rotated token");
            json(
                401,
                &serde_json::json!({"code":"390144","message":"Expired token"}),
            )
        });
        let args = [
            "query",
            "run",
            "--profile",
            "sock",
            "--sql",
            "select 1",
            "--json",
        ];
        let mut command = h.command(server.port, &args);
        command
            .env("FRANKEN_SNOWFLAKE_SOCK_AUTH", lane)
            .env_remove("FRANKEN_SNOWFLAKE_SOCK_PAT")
            .env(format!("FRANKEN_SNOWFLAKE_SOCK_{suffix}"), &token);
        let run = h.finish(&args, command.output().expect("spawn"));
        assert_eq!(run.exit, 0, "{}", run.context());
        let seen = server.seen();
        let submits: Vec<_> = seen.iter().filter(|r| r.is_submit()).collect();
        assert_eq!(submits.len(), 2);
        assert_eq!(
            submits[0].header("Authorization"),
            Some(format!("Bearer {CANARY_PAT}").as_str())
        );
        assert_eq!(
            submits[1].header("Authorization"),
            Some(format!("Bearer {ROTATED}").as_str())
        );
        assert_eq!(
            submits[1].header("X-Snowflake-Authorization-Token-Type"),
            Some(kind)
        );
        assert_eq!(submits[0].query("requestId"), submits[1].query("requestId"));
        assert!(!run.envelope.to_string().contains(ROTATED) && !run.stderr.contains(ROTATED));
    }
}

/// Key-pair JWT: a 401 on submit re-signs once and resubmits with the same
/// requestId; the token type header says KEYPAIR_JWT.
#[test]
fn a_401_on_submit_re_signs_the_jwt_once() {
    use rsa::pkcs8::{EncodePrivateKey, LineEnding};
    const HANDLE: &str = "01b2c3d4-0000-0000-0000-00000000f112";
    let key = rsa::PrivateKey::new(&mut rand::rng(), 2_048).expect("RSA key");
    let pem = key
        .to_pkcs8_pem(LineEnding::LF)
        .expect("PKCS#8 PEM")
        .to_string();
    let cert = TestCert::mint();
    let server = MockServer::start(&cert, |request, before| {
        if request.is_submit() {
            return if before.iter().any(Seen::is_submit) {
                completed_single(HANDLE)
            } else {
                json(
                    401,
                    &serde_json::json!({"code": "390144", "message": "JWT token is invalid."}),
                )
            };
        }
        not_found()
    });
    let h = Harness::new("jwt", &cert);
    let args = [
        "query",
        "run",
        "--profile",
        "sock",
        "--sql",
        "select 1",
        "--json",
    ];
    let mut command = h.command(server.port, &args);
    command
        .env("FRANKEN_SNOWFLAKE_SOCK_AUTH", "key_pair_jwt")
        .env_remove("FRANKEN_SNOWFLAKE_SOCK_PAT")
        .env("FRANKEN_SNOWFLAKE_SOCK_PRIVATE_KEY_PEM", &pem);
    let run = h.finish(&args, command.output().expect("spawn"));
    assert_eq!(run.exit, 0, "{}", run.context());
    let seen = server.seen();
    let submits: Vec<&Seen> = seen.iter().filter(|s| s.is_submit()).collect();
    assert_eq!(submits.len(), 2, "{seen:?}");
    for submit in &submits {
        assert_eq!(
            submit.header("X-Snowflake-Authorization-Token-Type"),
            Some("KEYPAIR_JWT")
        );
        assert!(
            submit
                .header("Authorization")
                .is_some_and(|value| value.starts_with("Bearer ey")),
            "{submit:?}"
        );
    }
    assert_eq!(submits[0].query("requestId"), submits[1].query("requestId"));
    assert!(
        !run.stderr.contains("PRIVATE KEY") && !run.envelope.to_string().contains("PRIVATE KEY")
    );
}

/// A partition larger than Asupersync's 16 MiB default body cap is read in
/// full: the transport reads up to the configured 64 MiB partition limit.
#[test]
fn a_partition_larger_than_16_mib_is_read() {
    const HANDLE: &str = "01b2c3d4-0000-0000-0000-00000000f113";
    const ROWS: usize = 17_500;
    let cell = "x".repeat(1_000);
    let mut big = String::from(r#"{"data":["#);
    for index in 0..ROWS {
        if index > 0 {
            big.push(',');
        }
        big.push_str(&format!(r#"["{index}","{cell}"]"#));
    }
    big.push_str("]}");
    assert!(big.len() > 16 * 1024 * 1024, "{} bytes", big.len());
    let big = big.into_bytes();
    let cert = TestCert::mint();
    let server = MockServer::start(&cert, move |request, _| {
        if request.is_submit() {
            let mut body: serde_json::Value =
                serde_json::from_slice(scenarios::RESP_200_MULTI).expect("200 golden");
            body["statementHandle"] = HANDLE.into();
            body["resultSetMetaData"]["numRows"] = (2 + ROWS).into();
            body["resultSetMetaData"]["partitionInfo"] = serde_json::json!([
                {"rowCount": 2, "uncompressedSize": 64},
                {"rowCount": ROWS, "uncompressedSize": big.len()}
            ]);
            return json(200, &body);
        }
        match request.query("partition") {
            Some("1") => MockHttpResponse::json(200, big.clone()),
            _ => not_found(),
        }
    });
    let h = Harness::new("big-partition", &cert);
    let run = h.run(
        server.port,
        &[
            "query",
            "run",
            "--profile",
            "sock",
            "--sql",
            "select 1",
            "--limit",
            "3",
            "--json",
        ],
    );
    assert_eq!(run.exit, 0, "{}", run.context());
    assert_eq!(
        run.envelope["data"]["partitions_fetched"],
        2,
        "{}",
        run.context()
    );
    assert_eq!(
        run.envelope["data"]["returned_rows"],
        3,
        "{}",
        run.context()
    );
    // The first partition-1 row: day 0 of the DATE column.
    assert_eq!(
        run.envelope["data"]["rows"][2][0],
        "1970-01-01",
        "{}",
        run.context()
    );
}

/// `--raw-cells` returns the SQL API wire strings (reality-check bead C1).
#[test]
fn raw_cells_returns_the_wire_strings() {
    const HANDLE: &str = "01b2c3d4-0000-0000-0000-00000000f114";
    let cert = TestCert::mint();
    let server = MockServer::start(&cert, |request, _| {
        if request.is_submit() {
            return completed_single(HANDLE);
        }
        not_found()
    });
    let h = Harness::new("raw-cells", &cert);
    let args = [
        "query",
        "run",
        "--profile",
        "sock",
        "--sql",
        "select 1",
        "--raw-cells",
        "--json",
    ];
    let run = h.run(server.port, &args);
    assert_eq!(run.exit, 0, "{}", run.context());
    let data = &run.envelope["data"];
    assert_eq!(data["row_encoding"], "jsonv2.wire", "{}", run.context());
    assert_eq!(data["rows"][0][0], "18262", "{}", run.context());
    assert_eq!(data["rows"][0][2], "1.50", "{}", run.context());
    assert_eq!(data["columns"][0]["json_repr"], "wire", "{}", run.context());
}

/// Date and time cells arrive in the SQL API's default encoding, which is the
/// one `typed.v1` decodes. The mock answers as Snowflake documents: a
/// `*_OUTPUT_FORMAT` set in the request body replaces the default encoding
/// ("Handling responses", consulted 2026-09-27:
/// <https://docs.snowflake.com/en/developer-guide/sql-api/handling-responses>),
/// so a CLI that pins one gets formatted strings its decoder cannot type.
#[test]
fn date_and_time_cells_keep_the_sql_api_default_encoding() {
    const HANDLE: &str = "01b2c3d4-0000-0000-0000-00000000f115";
    // (name, type, default wire encoding, what the pre-2026-09-27 pinned
    // formats rendered, typed.v1 value, json_repr)
    let cells = [
        ("D", "DATE", "18262", "2020-01-01", "2020-01-01", "date"),
        (
            "T",
            "TIME",
            "82919.000000000",
            "23:01:59.000000000",
            "23:01:59.000000000",
            "time",
        ),
        (
            "NTZ",
            "TIMESTAMP_NTZ",
            "1611871777.123456789",
            "2021-01-28 22:09:37.123456789",
            "2021-01-28T22:09:37.123456789",
            "timestamp_ntz",
        ),
        (
            "LTZ",
            "TIMESTAMP_LTZ",
            "1611871777.123456789",
            "2021-01-28 22:09:37.123456789 +0000",
            "2021-01-28T22:09:37.123456789Z",
            "timestamp_utc",
        ),
        (
            "TZ",
            "TIMESTAMP_TZ",
            "1616173619.000000000 1500",
            "2021-03-19 18:06:59.000000000 +0100",
            "2021-03-19T18:06:59.000000000+01:00",
            "timestamp_offset",
        ),
    ];
    let cert = TestCert::mint();
    let server = MockServer::start(&cert, move |request, _| {
        if !request.is_submit() {
            return not_found();
        }
        let parameters = request.body_json()["parameters"].clone();
        let pinned = |type_name: &str| {
            let own = format!("{type_name}_OUTPUT_FORMAT");
            parameters.get(own.as_str()).is_some()
                || (type_name.starts_with("TIMESTAMP")
                    && parameters.get("TIMESTAMP_OUTPUT_FORMAT").is_some())
        };
        let columns: Vec<(&str, &str, Option<i64>, Option<i64>)> = cells
            .iter()
            .map(|(name, kind, ..)| (*name, *kind, None, Some(9)))
            .collect();
        let row: Vec<Option<&str>> = cells
            .iter()
            .map(|(_, kind, default, formatted, ..)| {
                Some(if pinned(kind) { *formatted } else { *default })
            })
            .collect();
        result_set(HANDLE, &columns, &[row])
    });
    let h = Harness::new("date-time-encoding", &cert);
    let run = h.run(
        server.port,
        &[
            "query",
            "run",
            "--profile",
            "sock",
            "--sql",
            "select 1",
            "--json",
        ],
    );
    assert_eq!(run.exit, 0, "{}", run.context());
    let data = &run.envelope["data"];
    assert_eq!(data["row_encoding"], "typed.v1", "{}", run.context());
    for (index, (name, _, _, _, typed, repr)) in cells.iter().enumerate() {
        assert_eq!(
            data["columns"][index]["json_repr"],
            *repr,
            "{name}: {}",
            run.context()
        );
        assert_eq!(data["rows"][0][index], *typed, "{name}: {}", run.context());
    }
    assert!(
        !run.envelope["warnings"]
            .to_string()
            .contains("wire strings"),
        "{}",
        run.context()
    );
    let seen = server.seen();
    let submit = seen.iter().find(|seen| seen.is_submit()).expect("submit");
    // Session pins that do not change the encoding stay.
    assert_eq!(submit.body_json()["parameters"]["TIMEZONE"], "UTC");
}

/// Bootstrap a scan scope from real SHOW requests without configuring a
/// warehouse. Pagination's extra row is not skipped, and quoted names survive
/// discovery, the next command, and a subsequent INFORMATION_SCHEMA scan.
#[test]
fn catalog_navigation_pages_without_a_warehouse_and_reaches_a_quoted_scan_scope() {
    const DATABASE: &str = "O'Brien \"DB\"";
    const SCHEMA: &str = "Mixed Schema";
    const HANDLE: &str = "01b2c3d4-0000-0000-0000-00000000f110";
    let cert = TestCert::mint();
    let server = MockServer::start(&cert, |request, _| {
        if !request.is_submit() {
            return not_found();
        }
        let body = request.body_json();
        let sql = body["statement"].as_str().unwrap_or_default();
        let text = |name| (name, "TEXT", None, None);
        if sql == "SHOW DATABASES LIMIT ?" {
            return result_set(
                HANDLE,
                &[text("name"), text("comment"), text("kind")],
                &[
                    vec![Some("ANALYTICS"), None, Some("STANDARD")],
                    vec![Some(DATABASE), Some("quoted name"), Some("STANDARD")],
                    vec![Some("ZETA"), None, Some("STANDARD")],
                ],
            );
        }
        if sql == "SHOW DATABASES LIMIT ? FROM 'O''Brien \"DB\"'" {
            return result_set(HANDLE, &[text("name")], &[vec![Some("ZETA")]]);
        }
        if sql == "SHOW DATABASES LIMIT ? FROM 'ZETA'" {
            return result_set(HANDLE, &[text("name")], &[]);
        }
        if sql == "SHOW SCHEMAS IN DATABASE \"O'Brien \"\"DB\"\"\" LIMIT ?" {
            return result_set(
                HANDLE,
                &[text("name"), text("database_name"), text("comment")],
                &[vec![Some(SCHEMA), Some(DATABASE), None]],
            );
        }
        if sql.contains("INFORMATION_SCHEMA.TABLES") {
            return result_set(
                HANDLE,
                &[
                    text("TABLE_CATALOG"),
                    text("TABLE_SCHEMA"),
                    text("TABLE_NAME"),
                    text("TABLE_TYPE"),
                    text("COMMENT"),
                    ("ROW_COUNT", "FIXED", Some(38), Some(0)),
                    ("BYTES", "FIXED", Some(38), Some(0)),
                ],
                &[],
            );
        }
        if sql.contains("INFORMATION_SCHEMA.COLUMNS") {
            return result_set(
                HANDLE,
                &[
                    text("TABLE_CATALOG"),
                    text("TABLE_SCHEMA"),
                    text("TABLE_NAME"),
                    text("COLUMN_NAME"),
                    ("ORDINAL_POSITION", "FIXED", Some(9), Some(0)),
                    text("DATA_TYPE"),
                    ("NUMERIC_PRECISION", "FIXED", Some(9), Some(0)),
                    ("NUMERIC_SCALE", "FIXED", Some(9), Some(0)),
                    ("CHARACTER_MAXIMUM_LENGTH", "FIXED", Some(9), Some(0)),
                    text("IS_NULLABLE"),
                    text("COMMENT"),
                ],
                &[],
            );
        }
        if sql.starts_with("SHOW PRIMARY KEYS") {
            return result_set(
                HANDLE,
                &[
                    text("database_name"),
                    text("schema_name"),
                    text("table_name"),
                    text("column_name"),
                    ("key_sequence", "FIXED", Some(38), Some(0)),
                    text("constraint_name"),
                ],
                &[],
            );
        }
        if sql.starts_with("SHOW IMPORTED KEYS") {
            return result_set(
                HANDLE,
                &[
                    text("pk_database_name"),
                    text("pk_schema_name"),
                    text("pk_table_name"),
                    text("pk_column_name"),
                    text("fk_database_name"),
                    text("fk_schema_name"),
                    text("fk_table_name"),
                    text("fk_column_name"),
                    ("key_sequence", "FIXED", Some(38), Some(0)),
                    text("fk_name"),
                    text("pk_name"),
                ],
                &[],
            );
        }
        if sql.contains("INFORMATION_SCHEMA.TABLE_CONSTRAINTS") {
            return result_set(
                HANDLE,
                &[
                    text("CONSTRAINT_CATALOG"),
                    text("CONSTRAINT_SCHEMA"),
                    text("CONSTRAINT_NAME"),
                    text("TABLE_CATALOG"),
                    text("TABLE_SCHEMA"),
                    text("TABLE_NAME"),
                    text("CONSTRAINT_TYPE"),
                ],
                &[],
            );
        }
        if sql.contains("INFORMATION_SCHEMA.REFERENTIAL_CONSTRAINTS") {
            return result_set(
                HANDLE,
                &[
                    text("CONSTRAINT_CATALOG"),
                    text("CONSTRAINT_SCHEMA"),
                    text("CONSTRAINT_NAME"),
                    text("UNIQUE_CONSTRAINT_CATALOG"),
                    text("UNIQUE_CONSTRAINT_SCHEMA"),
                    text("UNIQUE_CONSTRAINT_NAME"),
                ],
                &[],
            );
        }
        if sql.contains("INFORMATION_SCHEMA.STAGES") {
            return result_set(
                HANDLE,
                &[
                    text("STAGE_CATALOG"),
                    text("STAGE_SCHEMA"),
                    text("STAGE_NAME"),
                ],
                &[],
            );
        }
        if sql.contains("INFORMATION_SCHEMA.FILE_FORMATS") {
            return result_set(
                HANDLE,
                &[
                    text("FILE_FORMAT_CATALOG"),
                    text("FILE_FORMAT_SCHEMA"),
                    text("FILE_FORMAT_NAME"),
                ],
                &[],
            );
        }
        not_found()
    });
    let h = Harness::new("catalog-navigation", &cert);
    let list = |args: &[&str]| {
        h.finish(
            args,
            h.command(server.port, args)
                .env_remove("FRANKEN_SNOWFLAKE_SOCK_WAREHOUSE")
                .env("FRANKEN_SNOWFLAKE_SOCK_DATABASE", "STALE_DATABASE")
                .env("FRANKEN_SNOWFLAKE_SOCK_SCHEMA", "STALE_SCHEMA")
                .env("FRANKEN_SNOWFLAKE_SOCK_ROLE", "METADATA_ROLE")
                .env("FRANKEN_SNOWFLAKE_SOCK_STATEMENT_TIMEOUT_SECONDS", "9")
                .env("FRANKEN_SNOWFLAKE_SOCK_MAX_CREDITS", "0.001")
                .env("FRANKEN_SNOWFLAKE_SOCK_QUERY_TAG", "off")
                .output()
                .expect("catalog navigation"),
        )
    };
    let first = list(&["catalog", "databases", "sock", "--limit", "2", "--json"]);
    assert_eq!(first.exit, 0, "{}", first.context());
    assert_eq!(first.envelope["data_source"], "live");
    assert_eq!(first.envelope["data"]["returned_count"], 2);
    assert_eq!(first.envelope["data"]["databases"][1]["name"], DATABASE);
    assert_eq!(first.envelope["data"]["page"]["has_more"], true);
    assert_eq!(first.envelope["data"]["page"]["next_cursor"], DATABASE);
    assert_eq!(
        first.envelope["data"]["next_page_command"],
        "franken-snowflake catalog databases sock --limit 2 --from 'O'\\''Brien \"DB\"' --json"
    );
    assert!(first.envelope["receipt_hash"].as_str().is_some());
    assert_eq!(
        first.envelope["budget_consumed"]["result_byte_cap"],
        8 * 1024 * 1024
    );

    let receipt = h.run(
        server.port,
        &[
            "receipt",
            "show",
            first.envelope["receipt_hash"].as_str().expect("receipt"),
            "--json",
        ],
    );
    assert_eq!(receipt.exit, 0, "{}", receipt.context());
    let session = &receipt.envelope["data"]["receipt"]["session"];
    assert!(session["warehouse"].is_null(), "{session}");
    assert!(session["database"].is_null(), "{session}");
    assert!(session["schema"].is_null(), "{session}");
    assert_eq!(session["role"], "METADATA_ROLE");
    assert_eq!(session["statement_timeout_seconds"], 9);

    let second = list(&[
        "catalog",
        "databases",
        "sock",
        "--limit",
        "2",
        "--from",
        DATABASE,
        "--json",
    ]);
    assert_eq!(second.exit, 0, "{}", second.context());
    assert_eq!(second.envelope["data"]["databases"][0]["name"], "ZETA");
    assert_eq!(second.envelope["data"]["page"]["has_more"], false);
    assert!(second.envelope["data"]["page"]["next_cursor"].is_null());

    let empty = list(&[
        "catalog",
        "databases",
        "sock",
        "--limit",
        "2",
        "--from",
        "ZETA",
        "--json",
    ]);
    assert_eq!(empty.exit, 0, "{}", empty.context());
    assert_eq!(empty.envelope["data"]["databases"], serde_json::json!([]));
    assert_eq!(empty.envelope["data"]["page"]["has_more"], false);

    let schemas = list(&[
        "catalog",
        "schemas",
        "sock",
        "--database",
        DATABASE,
        "--limit",
        "2",
        "--json",
    ]);
    assert_eq!(schemas.exit, 0, "{}", schemas.context());
    assert_eq!(schemas.envelope["data"]["schemas"][0]["name"], SCHEMA);
    assert_eq!(
        schemas.envelope["data"]["schemas"][0]["next_command"],
        "franken-snowflake catalog scan sock --database 'O'\\''Brien \"DB\"' --schema 'Mixed Schema' --json"
    );
    let submitted = server.seen();
    assert_eq!(submitted.len(), 4, "{submitted:?}");
    for request in &submitted {
        let body = request.body_json();
        assert!(request.is_submit(), "{request:?}");
        assert!(body.get("warehouse").is_none(), "{body}");
        assert!(body.get("database").is_none(), "{body}");
        assert!(body.get("schema").is_none(), "{body}");
        assert_eq!(body["role"], "METADATA_ROLE", "{body}");
        assert_eq!(body["timeout"], 9, "{body}");
        assert_eq!(body["bindings"]["1"]["type"], "FIXED");
        assert_eq!(body["bindings"]["1"]["value"], "3");
        assert_eq!(body["parameters"]["MULTI_STATEMENT_COUNT"], "1");
        assert!(body["parameters"].get("QUERY_TAG").is_none(), "{body}");
        assert!(
            !body["statement"]
                .as_str()
                .unwrap_or_default()
                .contains("WAREHOUSES")
        );
    }

    // A subsequent scan may use warehouse compute; the selected namespace
    // retains its exact bytes in the JSON session and bound metadata filters.
    let scan = h.run(
        server.port,
        &[
            "catalog",
            "scan",
            "sock",
            "--database",
            DATABASE,
            "--schema",
            SCHEMA,
            "--max-view-refs",
            "0",
            "--max-stage-refs",
            "0",
            "--json",
        ],
    );
    assert_eq!(scan.exit, 0, "{}", scan.context());
    assert_eq!(scan.envelope["data"]["database"], DATABASE);
    assert_eq!(scan.envelope["data"]["schema"], SCHEMA);
    assert_eq!(scan.envelope["data"]["store"]["persisted"], true);
    let requests = server.seen();
    let tables = requests
        .iter()
        .find(|request| {
            request.body_json()["statement"]
                .as_str()
                .is_some_and(|sql| sql.contains("INFORMATION_SCHEMA.TABLES"))
        })
        .expect("scope scan submitted");
    let body = tables.body_json();
    assert_eq!(body["database"], DATABASE);
    assert_eq!(body["schema"], SCHEMA);
    assert_eq!(body["bindings"]["1"]["value"], DATABASE);
    assert_eq!(body["bindings"]["2"]["value"], SCHEMA);

    // The receipt must retain the actual submitted tag as well as honoring
    // the explicit off policy above. Correlation defaults and fixed tags both
    // flow through the prepared request, not through re-inferred metadata.
    for configured_tag in [None, Some("metadata-navigation-fixed")] {
        let args = [
            "catalog",
            "databases",
            "sock",
            "--limit",
            "2",
            "--from",
            "ZETA",
            "--json",
        ];
        let mut command = h.command(server.port, &args);
        command.env_remove("FRANKEN_SNOWFLAKE_SOCK_WAREHOUSE");
        if let Some(tag) = configured_tag {
            command.env("FRANKEN_SNOWFLAKE_SOCK_QUERY_TAG", tag);
        }
        let tagged = h.finish(&args, command.output().expect("tagged metadata listing"));
        assert_eq!(tagged.exit, 0, "{}", tagged.context());
        let submitted = server.seen();
        let body = submitted.last().expect("tagged SHOW").body_json();
        let actual_tag = body["parameters"]["QUERY_TAG"].as_str().expect("query tag");
        match configured_tag {
            Some(expected) => assert_eq!(actual_tag, expected),
            None => assert_eq!(
                actual_tag,
                format!(
                    "fsnow:catalog.databases:{}",
                    tagged.envelope["request_id"].as_str().expect("trace id")
                )
            ),
        }
        let receipt = h.run(
            server.port,
            &[
                "receipt",
                "show",
                tagged.envelope["receipt_hash"].as_str().expect("receipt"),
                "--json",
            ],
        );
        assert_eq!(receipt.exit, 0, "{}", receipt.context());
        assert_eq!(
            receipt.envelope["data"]["receipt"]["session"]["query_tag"],
            actual_tag
        );
    }
}

#[test]
fn catalog_navigation_refuses_wrong_scope_and_cleans_up_owned_running_show() {
    const HANDLE: &str = "01b2c3d4-0000-0000-0000-00000000f111";
    let cert = TestCert::mint();
    let server = MockServer::start(&cert, |request, _| {
        if request.is_submit() {
            let body = request.body_json();
            if body["statement"]
                .as_str()
                .is_some_and(|sql| sql.starts_with("SHOW SCHEMAS"))
            {
                return result_set(
                    HANDLE,
                    &[
                        ("name", "TEXT", None, None),
                        ("database_name", "TEXT", None, None),
                    ],
                    &[vec![Some("PUBLIC"), Some("DIFFERENT_DATABASE")]],
                );
            }
            return running(HANDLE);
        }
        if request.is_poll_of(HANDLE) {
            return running(HANDLE);
        }
        if request.method == "POST" && request.path() == format!("{SUBMIT_PATH}/{HANDLE}/cancel") {
            return cancelled(request);
        }
        not_found()
    });
    let h = Harness::new("catalog-navigation-refusals", &cert);
    let schemas = ["catalog", "schemas", "sock", "--database", "DB", "--json"];
    let invalid = h.finish(
        &schemas,
        h.command(server.port, &schemas)
            .env_remove("FRANKEN_SNOWFLAKE_SOCK_WAREHOUSE")
            .output()
            .expect("wrong scope"),
    );
    assert_eq!(invalid.exit, 7, "{}", invalid.context());
    assert_eq!(invalid.envelope["error"]["code"], "FSNOW-7002");
    assert!(invalid.envelope["data"].get("schemas").is_none());
    assert!(invalid.envelope["receipt_hash"].as_str().is_some());
    assert_eq!(
        server.seen().len(),
        1,
        "completed malformed metadata is not cancelled"
    );

    let databases = ["catalog", "databases", "sock", "--json"];
    let exhausted = h.finish(
        &databases,
        h.command(server.port, &databases)
            .env_remove("FRANKEN_SNOWFLAKE_SOCK_WAREHOUSE")
            .env("FRANKEN_SNOWFLAKE_SOCK_MAX_POLLS", "1")
            .env("FRANKEN_SNOWFLAKE_SOCK_STATEMENT_TIMEOUT_SECONDS", "0")
            .output()
            .expect("bounded owned SHOW"),
    );
    assert_ne!(exhausted.exit, 0, "{}", exhausted.context());
    assert_eq!(exhausted.envelope["ok"], false);
    let requests = server.seen();
    let show = requests
        .iter()
        .rfind(|request| request.is_submit())
        .expect("owned SHOW request");
    assert!(
        show.body_json()["timeout"]
            .as_u64()
            .is_some_and(|timeout| timeout > 0)
    );
    assert_eq!(
        requests
            .iter()
            .filter(|request| {
                request.method == "POST"
                    && request.path() == format!("{SUBMIT_PATH}/{HANDLE}/cancel")
            })
            .count(),
        1,
        "owned SHOW must cancel after exhausting its poll budget: {requests:?}"
    );
}

/// The discovery-to-query path over the wire: `catalog scan` runs its
/// INFORMATION_SCHEMA statements (filters bound as parameters, never
/// interpolated) and its relation pass (keys, the view's dependencies,
/// stages, file formats), and persists a snapshot; `dataset inspect` reads it
/// offline; the graph verbs walk it; `query run --dataset` compiles and
/// submits the pushed-down SQL and returns typed rows. A second scan asking
/// for tags the role cannot read is `partial_success`, never a silent empty.
/// Return an empty, header-complete Snowflake SQL API result set for any
/// catalog relation or stage-description query so mocks accurately represent
/// an empty schema inventory without failing header completeness checks.
fn empty_catalog_relation_response(handle: &str, statement: &str) -> Option<MockHttpResponse> {
    let text = |name| (name, "TEXT", None, None);
    let fixed = |name| (name, "FIXED", Some(38), Some(0));
    if statement.starts_with("SHOW PRIMARY KEYS") {
        return Some(result_set(
            handle,
            &[
                text("created_on"),
                text("database_name"),
                text("schema_name"),
                text("table_name"),
                text("column_name"),
                fixed("key_sequence"),
                text("comment"),
                text("constraint_name"),
            ],
            &[],
        ));
    }
    if statement.starts_with("SHOW IMPORTED KEYS") {
        return Some(result_set(
            handle,
            &[
                text("pk_database_name"),
                text("pk_schema_name"),
                text("pk_table_name"),
                text("pk_column_name"),
                text("fk_database_name"),
                text("fk_schema_name"),
                text("fk_table_name"),
                text("fk_column_name"),
                fixed("key_sequence"),
                text("fk_name"),
                text("pk_name"),
            ],
            &[],
        ));
    }
    if statement.contains("INFORMATION_SCHEMA.TABLE_CONSTRAINTS") {
        return Some(result_set(
            handle,
            &[
                text("CONSTRAINT_CATALOG"),
                text("CONSTRAINT_SCHEMA"),
                text("CONSTRAINT_NAME"),
                text("TABLE_CATALOG"),
                text("TABLE_SCHEMA"),
                text("TABLE_NAME"),
                text("CONSTRAINT_TYPE"),
            ],
            &[],
        ));
    }
    if statement.contains("INFORMATION_SCHEMA.REFERENTIAL_CONSTRAINTS") {
        return Some(result_set(
            handle,
            &[
                text("CONSTRAINT_CATALOG"),
                text("CONSTRAINT_SCHEMA"),
                text("CONSTRAINT_NAME"),
                text("UNIQUE_CONSTRAINT_CATALOG"),
                text("UNIQUE_CONSTRAINT_SCHEMA"),
                text("UNIQUE_CONSTRAINT_NAME"),
            ],
            &[],
        ));
    }
    if statement.contains("INFORMATION_SCHEMA.STAGES") {
        return Some(result_set(
            handle,
            &[
                text("STAGE_CATALOG"),
                text("STAGE_SCHEMA"),
                text("STAGE_NAME"),
                text("STAGE_URL"),
                text("STAGE_REGION"),
                text("STAGE_TYPE"),
                text("COMMENT"),
            ],
            &[],
        ));
    }
    if statement.contains("INFORMATION_SCHEMA.FILE_FORMATS") {
        return Some(result_set(
            handle,
            &[
                text("FILE_FORMAT_CATALOG"),
                text("FILE_FORMAT_SCHEMA"),
                text("FILE_FORMAT_NAME"),
                text("FILE_FORMAT_TYPE"),
                text("COMMENT"),
            ],
            &[],
        ));
    }
    if statement.contains("INFORMATION_SCHEMA.EXTERNAL_TABLES") {
        return Some(result_set(
            handle,
            &[
                text("TABLE_CATALOG"),
                text("TABLE_SCHEMA"),
                text("TABLE_NAME"),
                text("LOCATION"),
                text("FILE_FORMAT_NAME"),
                text("FILE_FORMAT_TYPE"),
            ],
            &[],
        ));
    }
    if statement.starts_with("DESCRIBE STAGE") {
        return Some(result_set(
            handle,
            &[
                text("parent_property"),
                text("property"),
                text("property_value"),
            ],
            &[],
        ));
    }
    None
}

#[test]
fn catalog_scan_then_dataset_inspect_then_dataset_query() {
    const TABLES: &str = "01b2c3d4-0000-0000-0000-00000000f120";
    const COLUMNS: &str = "01b2c3d4-0000-0000-0000-00000000f121";
    const QUERY: &str = "01b2c3d4-0000-0000-0000-00000000f122";
    const RELATION: &str = "01b2c3d4-0000-0000-0000-00000000f123";
    let cert = TestCert::mint();
    let server = MockServer::start(&cert, |request, before| {
        if !request.is_submit() {
            return not_found();
        }
        let statement = request.body_json()["statement"]
            .as_str()
            .unwrap_or_default()
            .to_owned();
        let text = |name| (name, "TEXT", None, None);
        if statement.contains("INFORMATION_SCHEMA.TABLES") {
            // A rescan sees EVENTS' comment changed.
            let rescan = before.iter().any(|seen| {
                seen.is_submit()
                    && seen.body_json()["statement"]
                        .as_str()
                        .is_some_and(|sql| sql.contains("INFORMATION_SCHEMA.TABLES"))
            });
            let comment = if rescan {
                "daily events archive"
            } else {
                "daily events ledger"
            };
            return result_set(
                TABLES,
                &[
                    ("TABLE_CATALOG", "TEXT", None, None),
                    ("TABLE_SCHEMA", "TEXT", None, None),
                    ("TABLE_NAME", "TEXT", None, None),
                    ("TABLE_TYPE", "TEXT", None, None),
                    ("COMMENT", "TEXT", None, None),
                    ("ROW_COUNT", "FIXED", Some(38), Some(0)),
                    ("BYTES", "FIXED", Some(38), Some(0)),
                ],
                &[
                    vec![
                        Some("DB"),
                        Some("PUBLIC"),
                        Some("EVENTS"),
                        Some("BASE TABLE"),
                        Some(comment),
                        Some("3"),
                        Some("4096"),
                    ],
                    vec![
                        Some("DB"),
                        Some("PUBLIC"),
                        Some("EVENTS_DAILY"),
                        Some("VIEW"),
                        None,
                        None,
                        None,
                    ],
                ],
            );
        }
        if statement.starts_with("SHOW PRIMARY KEYS") {
            return result_set(
                RELATION,
                &[
                    text("created_on"),
                    text("database_name"),
                    text("schema_name"),
                    text("table_name"),
                    text("column_name"),
                    ("key_sequence", "FIXED", Some(38), Some(0)),
                    text("comment"),
                    text("constraint_name"),
                ],
                &[vec![
                    Some("2026-09-01"),
                    Some("DB"),
                    Some("PUBLIC"),
                    Some("EVENTS"),
                    Some("ENTITY_ID"),
                    Some("1"),
                    None,
                    Some("PK_EVENTS"),
                ]],
            );
        }
        if statement.starts_with("SHOW IMPORTED KEYS") {
            return result_set(
                RELATION,
                &[
                    text("pk_database_name"),
                    text("pk_schema_name"),
                    text("pk_table_name"),
                    text("pk_column_name"),
                    text("fk_database_name"),
                    text("fk_schema_name"),
                    text("fk_table_name"),
                    text("fk_column_name"),
                    ("key_sequence", "FIXED", Some(38), Some(0)),
                    text("fk_name"),
                    text("pk_name"),
                ],
                &[],
            );
        }
        if statement.contains("GET_OBJECT_REFERENCES") {
            return result_set(
                RELATION,
                &[
                    text("DATABASE_NAME"),
                    text("SCHEMA_NAME"),
                    text("VIEW_NAME"),
                    text("REFERENCED_DATABASE_NAME"),
                    text("REFERENCED_SCHEMA_NAME"),
                    text("REFERENCED_OBJECT_NAME"),
                    text("REFERENCED_OBJECT_TYPE"),
                ],
                &[vec![
                    Some("DB"),
                    Some("PUBLIC"),
                    Some("EVENTS_DAILY"),
                    Some("DB"),
                    Some("PUBLIC"),
                    Some("EVENTS"),
                    Some("TABLE"),
                ]],
            );
        }
        if statement.contains("INFORMATION_SCHEMA.STAGES") {
            return result_set(
                RELATION,
                &[
                    text("STAGE_CATALOG"),
                    text("STAGE_SCHEMA"),
                    text("STAGE_NAME"),
                    text("STAGE_URL"),
                    text("STAGE_REGION"),
                    text("STAGE_TYPE"),
                    text("COMMENT"),
                ],
                &[vec![
                    Some("DB"),
                    Some("PUBLIC"),
                    Some("LANDING"),
                    None,
                    None,
                    Some("Internal Named"),
                    None,
                ]],
            );
        }
        if statement.starts_with("DESCRIBE STAGE") {
            return result_set(
                RELATION,
                &[
                    text("parent_property"),
                    text("property"),
                    text("property_value"),
                ],
                &[vec![Some("STAGE_FILE_FORMAT"), Some("TYPE"), Some("CSV")]],
            );
        }
        if statement.contains("TAG_REFERENCES") {
            return scenarios::statement_failed();
        }
        if let Some(empty_relation) = empty_catalog_relation_response(RELATION, &statement) {
            return empty_relation;
        }
        if statement.contains("INFORMATION_SCHEMA.COLUMNS") {
            let column = |table, name, ordinal, kind, precision, scale| {
                vec![
                    Some("DB"),
                    Some("PUBLIC"),
                    Some(table),
                    Some(name),
                    Some(ordinal),
                    Some(kind),
                    precision,
                    scale,
                    None,
                    Some("YES"),
                    None,
                ]
            };
            return result_set(
                COLUMNS,
                &[
                    ("TABLE_CATALOG", "TEXT", None, None),
                    ("TABLE_SCHEMA", "TEXT", None, None),
                    ("TABLE_NAME", "TEXT", None, None),
                    ("COLUMN_NAME", "TEXT", None, None),
                    ("ORDINAL_POSITION", "FIXED", Some(9), Some(0)),
                    ("DATA_TYPE", "TEXT", None, None),
                    ("NUMERIC_PRECISION", "FIXED", Some(9), Some(0)),
                    ("NUMERIC_SCALE", "FIXED", Some(9), Some(0)),
                    ("CHARACTER_MAXIMUM_LENGTH", "FIXED", Some(9), Some(0)),
                    ("IS_NULLABLE", "TEXT", None, None),
                    ("COMMENT", "TEXT", None, None),
                ],
                &[
                    column("EVENTS", "EVENT_DATE", "1", "DATE", None, None),
                    column("EVENTS", "ENTITY_ID", "2", "TEXT", None, None),
                    column("EVENTS", "AMOUNT", "3", "NUMBER", Some("38"), Some("2")),
                    column("EVENTS_DAILY", "EVENT_DATE", "1", "DATE", None, None),
                ],
            );
        }
        result_set(
            QUERY,
            &[
                ("EVENT_DATE", "DATE", None, None),
                ("ENTITY_ID", "TEXT", None, None),
                ("AMOUNT", "FIXED", Some(38), Some(2)),
            ],
            &[vec![Some("18262"), Some("ENTITY123"), Some("12.50")]],
        )
    });
    let h = Harness::new("catalog", &cert);

    let scan = h.run(
        server.port,
        &[
            "catalog",
            "scan",
            "sock",
            "--database",
            "DB",
            "--schema",
            "PUBLIC",
            "--json",
        ],
    );
    assert_eq!(scan.exit, 0, "{}", scan.context());
    assert_eq!(
        scan.envelope["outcome_kind"],
        "success",
        "{}",
        scan.context()
    );
    let data = &scan.envelope["data"];
    assert_eq!(data["store"]["persisted"], true, "{}", scan.context());
    let dataset = &data["datasets"][0];
    assert_eq!(dataset["object"], "EVENTS", "{}", scan.context());
    assert_eq!(dataset["column_count"], 3, "{}", scan.context());
    assert_eq!(
        dataset["primary_key"],
        serde_json::json!(["ENTITY_ID"]),
        "{}",
        scan.context()
    );
    assert_eq!(
        data["relations"]["view_depends_on"],
        1,
        "{}",
        scan.context()
    );
    assert_eq!(data["relations"]["stage_count"], 1, "{}", scan.context());
    // Field roles inferred from the discovered column types.
    assert_eq!(dataset["roles"]["time_index"][0], "EVENT_DATE");
    assert_eq!(dataset["roles"]["entity_key"][0], "ENTITY_ID");
    let dataset_id = dataset["dataset_id"]
        .as_str()
        .expect("dataset id")
        .to_owned();
    // TABLES, COLUMNS, then the relation pass: both SHOW key listings, the two
    // constraint views, STAGES, FILE_FORMATS, one GET_OBJECT_REFERENCES for
    // the view, and one DESCRIBE STAGE for LANDING (no external table, tags
    // not requested).
    let discovery: Vec<Seen> = server.seen();
    assert_eq!(discovery.len(), 10, "{discovery:?}");
    for statement in &discovery {
        let body = statement.body_json();
        let sql = body["statement"].as_str().unwrap_or_default();
        assert!(
            !sql.contains("'DB'") && !sql.contains("'PUBLIC'"),
            "filters are bound, never interpolated: {sql}"
        );
        if sql.starts_with("SHOW") {
            assert!(
                matches!(
                    sql,
                    r#"SHOW PRIMARY KEYS IN SCHEMA "DB"."PUBLIC""#
                        | r#"SHOW IMPORTED KEYS IN SCHEMA "DB"."PUBLIC""#
                ),
                "{sql}"
            );
        } else if sql.starts_with("DESCRIBE STAGE") {
            assert_eq!(sql, r#"DESCRIBE STAGE "DB"."PUBLIC"."LANDING""#);
        } else if sql.contains("GET_OBJECT_REFERENCES") {
            assert_eq!(body["bindings"]["3"]["value"], "\"EVENTS_DAILY\"", "{body}");
        } else {
            assert_eq!(body["bindings"]["1"]["value"], "DB", "{body}");
        }
    }

    let inspect = h.run(server.port, &["dataset", "inspect", &dataset_id, "--json"]);
    assert_eq!(inspect.exit, 0, "{}", inspect.context());
    assert_eq!(server.seen().len(), 10, "inspect is offline");

    let query = h.run(
        server.port,
        &[
            "query",
            "run",
            "--dataset",
            &dataset_id,
            "--limit",
            "5",
            "--json",
        ],
    );
    assert_eq!(query.exit, 0, "{}", query.context());
    let seen = server.seen();
    assert_eq!(seen.len(), 11, "{seen:?}");
    let submitted = seen[10].body_json();
    let sql = submitted["statement"].as_str().unwrap_or_default();
    assert!(sql.contains("EVENTS"), "{sql}");
    assert_eq!(
        query.envelope["data"]["rows"],
        serde_json::json!([["2020-01-01", "ENTITY123", "12.50"]]),
        "{}",
        query.context()
    );

    // Reusing the same profile label with another principal or authority must
    // not submit SQL planned from the old catalog. Exercise persisted metadata,
    // the process boundary, and the actual live connection resolver.
    let rebound_out = h.dir.join("rebound.csv");
    let rebound_out_arg = rebound_out.to_str().expect("export destination");
    for (key, value) in [
        ("FRANKEN_SNOWFLAKE_SOCK_USER", "ANOTHER_USER"),
        ("FRANKEN_SNOWFLAKE_SOCK_ROLE", "ANOTHER_ROLE"),
        ("FRANKEN_SNOWFLAKE_SOCK_ACCOUNT", "another-account"),
    ] {
        for args in [
            vec!["query", "run", "--dataset", dataset_id.as_str(), "--json"],
            vec![
                "dataset",
                "profile",
                dataset_id.as_str(),
                "--execute",
                "--json",
            ],
            vec![
                "export",
                "run",
                "--dataset",
                dataset_id.as_str(),
                "--format",
                "csv",
                "--out",
                rebound_out_arg,
                "--json",
            ],
        ] {
            let rejected = h.finish(
                &args,
                h.command(server.port, &args)
                    .env(key, value)
                    .output()
                    .expect("spawn"),
            );
            assert_eq!(rejected.exit, 7, "{}", rejected.context());
            assert_eq!(rejected.envelope["error"]["code"], "FSNOW-7002");
            assert!(
                rejected.envelope["repair_commands"][0]
                    .as_str()
                    .is_some_and(|command| command.contains("catalog scan"))
            );
            assert_eq!(
                server.seen().len(),
                11,
                "changed catalog target must not submit"
            );
            assert!(
                !rebound_out.exists(),
                "refusal must not create an export artifact"
            );
        }
    }

    // Graph verbs over the persisted snapshot (reality-check bead oj0.34),
    // all offline: the mock sees no further request.
    let relates = h.run(
        server.port,
        &["catalog", "relates", "sock", "db.public.events", "--json"],
    );
    assert_eq!(relates.exit, 0, "{}", relates.context());
    let related: Vec<String> = relates.envelope["data"]["related"]
        .as_array()
        .map(|entries| {
            entries
                .iter()
                .filter_map(|entry| entry["node"]["qualified_name"].as_str().map(str::to_owned))
                .collect()
        })
        .unwrap_or_default();
    for expected in ["DB.PUBLIC", "DB.PUBLIC.EVENTS.AMOUNT", "DB"] {
        assert!(
            related.iter().any(|name| name == expected),
            "{expected}: {related:?}"
        );
    }
    // Lineage follows dependencies, not containment: the view reads the
    // table, and the table is read by the view and by its dataset.
    let up = h.run(
        server.port,
        &[
            "catalog",
            "lineage",
            "sock",
            "DB.PUBLIC.EVENTS_DAILY",
            "--up",
            "--json",
        ],
    );
    assert_eq!(up.exit, 0, "{}", up.context());
    assert_eq!(up.envelope["data"]["count"], 1, "{}", up.context());
    let source = &up.envelope["data"]["nodes"][0];
    assert_eq!(
        source["node"]["qualified_name"],
        "DB.PUBLIC.EVENTS",
        "{}",
        up.context()
    );
    assert_eq!(source["via"], "view_depends_on", "{}", up.context());
    let down = h.run(
        server.port,
        &[
            "catalog",
            "lineage",
            "sock",
            "DB.PUBLIC.EVENTS",
            "--down",
            "--json",
        ],
    );
    let dependents: Vec<String> = down.envelope["data"]["nodes"]
        .as_array()
        .map(|nodes| {
            nodes
                .iter()
                .map(|step| format!("{}:{}", step["via"], step["node"]["kind"]))
                .collect()
        })
        .unwrap_or_default();
    assert!(
        dependents.contains(&r#""view_depends_on":"object""#.to_owned())
            && dependents.contains(&r#""dataset_object":"dataset""#.to_owned()),
        "{dependents:?} {}",
        down.context()
    );
    assert!(
        !down.envelope["data"]["nodes"]
            .to_string()
            .contains("DB.PUBLIC.EVENTS.AMOUNT"),
        "columns are containment, not lineage: {}",
        down.context()
    );
    let cycles = h.run(server.port, &["catalog", "cycles", "sock", "--json"]);
    assert_eq!(cycles.exit, 0, "{}", cycles.context());
    assert_eq!(cycles.envelope["data"]["count"], 0, "{}", cycles.context());
    let unknown = h.run(
        server.port,
        &["catalog", "relates", "sock", "DB.PUBLIC.EVENTZ", "--json"],
    );
    assert_eq!(
        unknown.envelope["error"]["code"],
        "FSNOW-7002",
        "{}",
        unknown.context()
    );
    assert!(
        unknown.envelope["did_you_mean"]
            .to_string()
            .contains("DB.PUBLIC.EVENTS"),
        "{}",
        unknown.context()
    );
    // Search ranks by the query's words, offline; nothing matching is an
    // empty success, not an error (reality-check bead oj0.36).
    let search = h.run(
        server.port,
        &["catalog", "search", "sock", "daily events", "--json"],
    );
    assert_eq!(search.exit, 0, "{}", search.context());
    assert_eq!(
        search.envelope["data"]["hits"][0]["qualified_name"],
        "DB.PUBLIC.EVENTS_DAILY",
        "both words beat one: {}",
        search.context()
    );
    assert_eq!(search.envelope["data"]["count"], 2, "{}", search.context());
    let amount = h.run(
        server.port,
        &["catalog", "search", "sock", "amount", "--json"],
    );
    assert_eq!(
        amount.envelope["data"]["hits"][0]["matches"][0]["text"],
        "AMOUNT",
        "{}",
        amount.context()
    );
    let nothing = h.run(
        server.port,
        &["catalog", "search", "sock", "zebra", "--json"],
    );
    assert_eq!(nothing.exit, 0, "{}", nothing.context());
    assert_eq!(
        nothing.envelope["data"]["count"],
        0,
        "{}",
        nothing.context()
    );
    let ledger = h.run(
        server.port,
        &["catalog", "search", "sock", "ledger", "--json"],
    );
    assert_eq!(ledger.envelope["data"]["count"], 1, "{}", ledger.context());
    assert_eq!(
        server.seen().len(),
        11,
        "graph verbs and search are offline"
    );

    // Rescanning under the new role repairs its source binding. Tags the role
    // cannot read still yield partial_success with a warning naming the source.
    let tagged_args = [
        "catalog",
        "scan",
        "sock",
        "--database",
        "DB",
        "--schema",
        "PUBLIC",
        "--tags",
        "--json",
    ];
    let tagged = h.finish(
        &tagged_args,
        h.command(server.port, &tagged_args)
            .env("FRANKEN_SNOWFLAKE_SOCK_ROLE", "ANOTHER_ROLE")
            .output()
            .expect("spawn rescan"),
    );
    assert_eq!(tagged.exit, 1, "{}", tagged.context());
    assert_eq!(
        tagged.envelope["outcome_kind"],
        "partial_success",
        "{}",
        tagged.context()
    );
    assert_eq!(tagged.envelope["ok"], true, "{}", tagged.context());
    assert!(
        tagged.envelope["warnings"]
            .to_string()
            .contains("`tag_references` was refused"),
        "{}",
        tagged.context()
    );
    assert_eq!(
        tagged.envelope["data"]["relations"]["view_depends_on"],
        1,
        "{}",
        tagged.context()
    );
    // The rescan changed EVENTS' comment ("ledger" -> "archive"). Search reads
    // only the newest snapshot, so the superseded comment no longer matches.
    let archive = h.run(
        server.port,
        &["catalog", "search", "sock", "archive", "--json"],
    );
    assert_eq!(
        archive.envelope["data"]["hits"][0]["qualified_name"],
        "DB.PUBLIC.EVENTS",
        "{}",
        archive.context()
    );
    let superseded = h.run(
        server.port,
        &["catalog", "search", "sock", "ledger", "--json"],
    );
    assert_eq!(
        superseded.envelope["data"]["count"],
        0,
        "a superseded snapshot answered: {}",
        superseded.context()
    );

    // A matching explicit role now executes against the refreshed metadata.
    let repaired = h.run(
        server.port,
        &[
            "query",
            "run",
            "--dataset",
            &dataset_id,
            "--role",
            "ANOTHER_ROLE",
            "--json",
        ],
    );
    assert_eq!(repaired.exit, 0, "{}", repaired.context());
    assert_eq!(repaired.envelope["data"]["row_count"], 1);
    let requests = server.seen();
    assert_eq!(
        requests.last().expect("repaired query").body_json()["role"],
        "ANOTHER_ROLE"
    );
}

/// Bead acl8: `text index` runs a read statement over the wire and indexes the
/// named column with Frankensearch; `text search` ranks offline and maps each
/// hit back to its row, id and receipt. A rebuild replaces what search reads; a
/// mutation is refused before any request; an unknown column names the ones
/// the result has; a missing index is FSNOW-7002.
#[cfg(feature = "frankensearch")]
#[test]
fn text_index_then_text_search() {
    const NOTES: &str = "01b2c3d4-0000-0000-0000-00000000f1a0";
    const ARCHIVE: &str = "01b2c3d4-0000-0000-0000-00000000f1a1";
    let cert = TestCert::mint();
    let server = MockServer::start(&cert, |request, _| {
        if !request.is_submit() {
            return not_found();
        }
        let statement = request.body_json()["statement"]
            .as_str()
            .unwrap_or_default()
            .to_owned();
        let columns = [("ID", "TEXT", None, None), ("BODY", "TEXT", None, None)];
        if statement.contains("archive") {
            return result_set(
                ARCHIVE,
                &columns,
                &[vec![
                    Some("Z9"),
                    Some("invoice correction for the march batch"),
                ]],
            );
        }
        result_set(
            NOTES,
            &columns,
            &[
                vec![
                    Some("N1"),
                    Some("warehouse sizing memo for the platform team"),
                ],
                vec![
                    Some("N2"),
                    Some("customer asked about the refund policy twice"),
                ],
                vec![Some("N3"), None],
            ],
        )
    });
    let h = Harness::new("text-index", &cert);
    let index = |sql: &str, column: &str| {
        h.run(
            server.port,
            &[
                "text",
                "index",
                "--profile",
                "sock",
                "--sql",
                sql,
                "--column",
                column,
                "--id-column",
                "ID",
                "--name",
                "notes",
                "--json",
            ],
        )
    };
    let built = index("select id, body from notes", "body");
    assert_eq!(built.exit, 0, "{}", built.context());
    assert_eq!(built.envelope["data_source"], "live", "{}", built.context());
    let receipt = built.envelope["receipt_hash"]
        .as_str()
        .unwrap_or_default()
        .to_owned();
    assert_eq!(receipt.len(), 64, "{}", built.context());
    let source = &built.envelope["data"]["source"];
    assert_eq!(
        source["documents"],
        2,
        "the NULL cell is skipped: {}",
        built.context()
    );
    assert_eq!(source["rows"], 3, "{}", built.context());
    assert_eq!(
        source["columns"],
        serde_json::json!(["BODY"]),
        "{}",
        built.context()
    );
    assert_eq!(
        source["receipt_hash"],
        receipt.as_str(),
        "{}",
        built.context()
    );
    let first_version = source["version"].as_str().unwrap_or_default().to_owned();

    let search = |query: &str| h.run(server.port, &["text", "search", "notes", query, "--json"]);
    let refund = search("refund");
    assert_eq!(refund.exit, 0, "{}", refund.context());
    let top = &refund.envelope["data"]["hits"][0];
    assert_eq!(top["id"], "N2", "{}", refund.context());
    assert_eq!(top["row"], 1, "{}", refund.context());
    assert_eq!(top["column"], "BODY", "{}", refund.context());
    assert!(
        top["snippet"]
            .as_str()
            .is_some_and(|text| text.contains("refund policy")),
        "{}",
        refund.context()
    );
    assert_eq!(
        refund.envelope["data"]["source"]["receipt_hash"],
        receipt.as_str(),
        "{}",
        refund.context()
    );
    let nothing = search("zeppelin");
    assert_eq!(nothing.exit, 0, "{}", nothing.context());
    assert_eq!(
        nothing.envelope["data"]["count"],
        0,
        "{}",
        nothing.context()
    );

    // A rebuild of the same name replaces what search reads.
    let rebuilt = index("select id, body from archive", "BODY");
    assert_eq!(rebuilt.exit, 0, "{}", rebuilt.context());
    assert_eq!(
        rebuilt.envelope["data"]["replaced_version"],
        first_version.as_str(),
        "{}",
        rebuilt.context()
    );
    let stale = search("refund");
    assert_eq!(
        stale.envelope["data"]["count"],
        0,
        "a superseded version answered: {}",
        stale.context()
    );
    let invoice = search("invoice");
    assert_eq!(
        invoice.envelope["data"]["hits"][0]["id"],
        "Z9",
        "{}",
        invoice.context()
    );

    // Refusals: a mutation never reaches the server; an unknown column names
    // the result's columns and points at the receipt; a missing index is 7002.
    let requests = server.seen().len();
    let mutation = index("delete from notes", "BODY");
    assert_eq!(mutation.exit, 2, "{}", mutation.context());
    assert_eq!(
        mutation.envelope["error"]["code"],
        "FSNOW-3001",
        "{}",
        mutation.context()
    );
    assert_eq!(
        server.seen().len(),
        requests,
        "a refused mutation sent a request"
    );
    let unknown = index("select id, body from notes", "TITLE");
    assert_eq!(unknown.exit, 64, "{}", unknown.context());
    let message = unknown.envelope["error"]["message"]
        .as_str()
        .unwrap_or_default();
    assert!(
        message.contains("`TITLE`") && message.contains("ID, BODY"),
        "{}",
        unknown.context()
    );
    assert!(
        unknown.envelope["safe_next_commands"]
            .to_string()
            .contains("receipt refetch"),
        "{}",
        unknown.context()
    );
    let missing = h.run(
        server.port,
        &["text", "search", "nosuch", "refund", "--json"],
    );
    assert_eq!(missing.exit, 7, "{}", missing.context());
    assert_eq!(
        missing.envelope["error"]["code"],
        "FSNOW-7002",
        "{}",
        missing.context()
    );
    assert!(
        missing.envelope["safe_next_commands"]
            .to_string()
            .contains("text index"),
        "{}",
        missing.context()
    );
}

/// Reality-check bead oj0.42: text Snowflake controls (a table name, a comment,
/// a cell) carrying terminal escapes never reaches stdout or stderr raw, in any
/// output mode, with `NO_COLOR` and `CI` set and stdout piped; JSON keeps the
/// bytes as `\u001b` escapes, and `--toon` falls back to JSON for them.
#[test]
fn planted_terminal_escapes_never_reach_the_terminal() {
    const TABLES: &str = "01b2c3d4-0000-0000-0000-00000000f190";
    const COLUMNS: &str = "01b2c3d4-0000-0000-0000-00000000f191";
    const RELATION: &str = "01b2c3d4-0000-0000-0000-00000000f192";
    const QUERY: &str = "01b2c3d4-0000-0000-0000-00000000f193";
    // An OSC 52 clipboard write, a bell, a screen clear, and a C1 CSI.
    const HOSTILE: &str = "\u{1b}]52;c;cHduZWQ=\u{7}\u{1b}[2J\u{9b}";
    let cert = TestCert::mint();
    let server = MockServer::start(&cert, |request, _| {
        if !request.is_submit() {
            return not_found();
        }
        let statement = request.body_json()["statement"]
            .as_str()
            .unwrap_or_default()
            .to_owned();
        let table = format!("EV{HOSTILE}IL");
        let comment = format!("note {HOSTILE}");
        if statement.contains("INFORMATION_SCHEMA.TABLES") {
            return result_set(
                TABLES,
                &[
                    ("TABLE_CATALOG", "TEXT", None, None),
                    ("TABLE_SCHEMA", "TEXT", None, None),
                    ("TABLE_NAME", "TEXT", None, None),
                    ("TABLE_TYPE", "TEXT", None, None),
                    ("COMMENT", "TEXT", None, None),
                    ("ROW_COUNT", "FIXED", Some(38), Some(0)),
                    ("BYTES", "FIXED", Some(38), Some(0)),
                ],
                &[vec![
                    Some("DB"),
                    Some("PUBLIC"),
                    Some(table.as_str()),
                    Some("BASE TABLE"),
                    Some(comment.as_str()),
                    Some("1"),
                    Some("64"),
                ]],
            );
        }
        if statement.contains("INFORMATION_SCHEMA.COLUMNS") {
            return result_set(
                COLUMNS,
                &[
                    ("TABLE_CATALOG", "TEXT", None, None),
                    ("TABLE_SCHEMA", "TEXT", None, None),
                    ("TABLE_NAME", "TEXT", None, None),
                    ("COLUMN_NAME", "TEXT", None, None),
                    ("ORDINAL_POSITION", "FIXED", Some(9), Some(0)),
                    ("DATA_TYPE", "TEXT", None, None),
                    ("NUMERIC_PRECISION", "FIXED", Some(9), Some(0)),
                    ("NUMERIC_SCALE", "FIXED", Some(9), Some(0)),
                    ("CHARACTER_MAXIMUM_LENGTH", "FIXED", Some(9), Some(0)),
                    ("IS_NULLABLE", "TEXT", None, None),
                    ("COMMENT", "TEXT", None, None),
                ],
                &[vec![
                    Some("DB"),
                    Some("PUBLIC"),
                    Some(table.as_str()),
                    Some("NOTE"),
                    Some("1"),
                    Some("TEXT"),
                    None,
                    None,
                    None,
                    Some("YES"),
                    Some(comment.as_str()),
                ]],
            );
        }
        if let Some(empty_relation) = empty_catalog_relation_response(RELATION, &statement) {
            return empty_relation;
        }
        result_set(
            QUERY,
            &[("NOTE", "TEXT", None, None)],
            &[vec![Some(comment.as_str())]],
        )
    });
    let h = Harness::new("ansi", &cert);
    let run = |args: &[&str]| {
        let output = h
            .command(server.port, args)
            .env("NO_COLOR", "1")
            .env("CI", "1")
            .stdin(std::process::Stdio::null())
            .output()
            .expect("spawn");
        for (stream, bytes) in [("stdout", &output.stdout), ("stderr", &output.stderr)] {
            assert!(
                !bytes.iter().any(|byte| *byte == 0x1b || *byte == 0x07),
                "{args:?} wrote a raw escape to {stream}: {}",
                String::from_utf8_lossy(bytes)
            );
            let text = String::from_utf8_lossy(bytes);
            assert!(
                !text.contains('\u{9b}'),
                "{args:?} wrote a raw C1 control to {stream}: {text}"
            );
        }
        (
            output.status.code().unwrap_or(-1),
            String::from_utf8_lossy(&output.stdout).into_owned(),
        )
    };

    let scan = [
        "catalog",
        "scan",
        "sock",
        "--database",
        "DB",
        "--schema",
        "PUBLIC",
    ];
    let (exit, json) = run(&[&scan[..], &["--json"][..]].concat());
    assert_eq!(exit, 0, "{json}");
    assert!(
        json.contains("\\u001b"),
        "JSON keeps the byte as an escape: {json}"
    );
    let envelope: serde_json::Value = serde_json::from_str(&json).expect("scan JSON");
    let dataset_id = envelope["data"]["datasets"][0]["dataset_id"]
        .as_str()
        .expect("dataset id")
        .to_owned();
    let (exit, toon) = run(&[&scan[..], &["--toon"][..]].concat());
    assert_eq!(exit, 0, "{toon}");
    for format in ["--mermaid", "--svg", "--toon"] {
        let (exit, out) = run(&[
            "catalog",
            "graph",
            "sock",
            "--database",
            "DB",
            "--schema",
            "PUBLIC",
            format,
        ]);
        assert_eq!(exit, 0, "{format}: {out}");
        assert!(out.contains("EV"), "{format}: {out}");
    }
    let (exit, out) = run(&["dataset", "inspect", &dataset_id, "--toon"]);
    assert_eq!(exit, 0, "{out}");
    let (exit, out) = run(&[
        "query",
        "run",
        "--profile",
        "sock",
        "--sql",
        "select note from notes",
        "--toon",
    ]);
    assert_eq!(exit, 0, "{out}");
    let (exit, out) = run(&[
        "query",
        "run",
        "--profile",
        "sock",
        "--sql",
        "select note from notes",
        "--json",
    ]);
    assert_eq!(exit, 0, "{out}");
    assert!(out.contains("\\u001b]52"), "{out}");
}

/// Reality-check bead L1: `--allow-multiple-statements` sends ONE request with
/// `MULTI_STATEMENT_COUNT` = the batch size, then fetches each statement by the
/// handle the parent lists, in order; a count Snowflake disputes is a typed
/// failure; a batch holding a mutation, or bindings, never reaches the server.
#[test]
fn a_batch_of_reads_runs_as_one_multi_statement_request() {
    const PARENT: &str = "01b2c3d4-0000-0000-0000-00000000f180";
    const FIRST: &str = "01b2c3d4-0000-0000-0000-00000000f181";
    const SECOND: &str = "01b2c3d4-0000-0000-0000-00000000f182";
    let cert = TestCert::mint();
    let server = MockServer::start(&cert, |request, _| {
        if request.is_submit() {
            let statement = request.body_json()["statement"]
                .as_str()
                .unwrap_or_default()
                .to_owned();
            if statement.contains("disputed") {
                // The documented message; the docs give no error code, so the
                // code here is a placeholder.
                return json(
                    422,
                    &serde_json::json!({
                        "code": "000000",
                        "sqlState": "0A000",
                        "message": "Actual statement count 3 did not match the desired statement count 2.",
                        "statementHandle": PARENT,
                    }),
                );
            }
            return json(
                200,
                &serde_json::json!({
                    "resultSetMetaData": {
                        "numRows": 1,
                        "format": "jsonv2",
                        "rowType": [{ "name": "multiple statement execution", "type": "text", "nullable": false }]
                    },
                    "data": [["Multiple statements executed successfully."]],
                    "code": "090001",
                    "sqlState": "00000",
                    "message": "Statement executed successfully.",
                    "statementHandle": PARENT,
                    "statementStatusUrl": format!("{SUBMIT_PATH}/{PARENT}"),
                    "statementHandles": [FIRST, SECOND],
                }),
            );
        }
        if request.is_poll_of(FIRST) {
            return result_set(
                FIRST,
                &[("N", "FIXED", Some(9), Some(0))],
                &[vec![Some("1")]],
            );
        }
        if request.is_poll_of(SECOND) {
            return result_set(
                SECOND,
                &[("WORD", "TEXT", None, None)],
                &[vec![Some("two")], vec![Some("deux")]],
            );
        }
        not_found()
    });
    let h = Harness::new("batch", &cert);
    let batch = |sql: &str, extra: &[&str]| {
        let mut args = vec![
            "query",
            "run",
            "--profile",
            "sock",
            "--sql",
            sql,
            "--allow-multiple-statements",
            "--json",
        ];
        args.extend_from_slice(extra);
        h.run(server.port, &args)
    };

    let run = batch("select 1 as n; select word from words;", &[]);
    assert_eq!(run.exit, 0, "{}", run.context());
    let data = &run.envelope["data"];
    assert_eq!(data["statement_count"], 2, "{}", run.context());
    assert_eq!(data["statements"][0]["rows"], serde_json::json!([[1]]));
    assert_eq!(
        data["statements"][1]["rows"],
        serde_json::json!([["two"], ["deux"]])
    );
    assert_eq!(data["statements"][1]["statement_handle"], SECOND);
    assert_eq!(
        data["statements"][1]["sql_preview_redacted"],
        "select word from words"
    );
    assert_eq!(
        run.envelope["statement_handle"],
        PARENT,
        "{}",
        run.context()
    );
    let seen = server.seen();
    assert_eq!(
        seen.len(),
        3,
        "one submit, then one GET per statement: {seen:?}"
    );
    let submitted = seen[0].body_json();
    assert_eq!(
        submitted["parameters"]["MULTI_STATEMENT_COUNT"], "2",
        "{submitted}"
    );
    assert!(
        seen[1].is_poll_of(FIRST) && seen[2].is_poll_of(SECOND),
        "{seen:?}"
    );

    // Snowflake counts differently: a typed failure naming the counts.
    let disputed = batch("select 'disputed'; select 2", &[]);
    assert_ne!(disputed.exit, 0, "{}", disputed.context());
    assert!(
        disputed.envelope["error"]["message"]
            .as_str()
            .unwrap_or_default()
            .contains("did not match the desired statement count"),
        "{}",
        disputed.context()
    );
    let before = server.seen().len();

    // Refused before any request: a mutation anywhere in the batch, bindings.
    let mutation = batch("select 1; delete from events", &[]);
    assert_eq!(
        mutation.envelope["error"]["code"],
        "FSNOW-3001",
        "{}",
        mutation.context()
    );
    let bound = batch(
        "select ?; select 2",
        &["--bindings-env", "FSNOW_SOCKET_BINDINGS"],
    );
    assert_eq!(
        bound.envelope["error"]["code"],
        "FSNOW-1002",
        "{}",
        bound.context()
    );
    assert_eq!(
        server.seen().len(),
        before,
        "refused batches never reach the server"
    );

    // The same two reads may be detached. Even an immediate completed parent
    // hands off its child handles without retrieving either result.
    let detached = h.run(
        server.port,
        &[
            "query",
            "submit",
            "--profile",
            "sock",
            "--sql",
            "select 1 as n; select word from words;",
            "--allow-multiple-statements",
            "--json",
        ],
    );
    assert_eq!(detached.exit, 0, "{}", detached.context());
    assert_eq!(server.seen().len(), before + 1);
    let accepted = &detached.envelope["data"];
    assert_eq!(accepted["statement_handle"], PARENT);
    assert_eq!(accepted["statement_count"], 2);
    assert_eq!(
        accepted["statement_handles"],
        serde_json::json!([FIRST, SECOND])
    );
    assert_eq!(accepted["rows_included"], false);
    let request = server.seen().last().cloned().expect("one submission");
    assert!(request.is_submit());
    assert_eq!(
        request.body_json()["parameters"]["MULTI_STATEMENT_COUNT"],
        "2"
    );
}

/// Reality-check bead oj0.39: the local-store adapter conforms over the store
/// the real binary filled through TLS (a catalog scan, a dataset query, a CSV
/// export and, with `frankenpandas`, a frame), answering every operation
/// offline and naming the PAT only by its env handle.
#[test]
fn the_local_store_adapter_conforms_over_what_the_binary_persisted() {
    use franken_snowflake_cli::adapter::LocalStoreAdapter;
    use franken_snowflake_core::adapter::SnowflakeDataLakeAdapter;
    use franken_snowflake_core::adapter::conformance::{
        ConformanceProbe, check_adapter_conformance,
    };
    use franken_snowflake_core::ids::{DatasetId, ProfileName, ReceiptHash};
    use franken_snowflake_core::outcome::DataSource;

    const TABLES: &str = "01b2c3d4-0000-0000-0000-00000000f150";
    const COLUMNS: &str = "01b2c3d4-0000-0000-0000-00000000f151";
    const RELATION: &str = "01b2c3d4-0000-0000-0000-00000000f152";
    const QUERY: &str = "01b2c3d4-0000-0000-0000-00000000f153";
    let cert = TestCert::mint();
    let server = MockServer::start(&cert, |request, _| {
        if !request.is_submit() {
            return not_found();
        }
        let statement = request.body_json()["statement"]
            .as_str()
            .unwrap_or_default()
            .to_owned();
        if statement.contains("INFORMATION_SCHEMA.TABLES") {
            return result_set(
                TABLES,
                &[
                    ("TABLE_CATALOG", "TEXT", None, None),
                    ("TABLE_SCHEMA", "TEXT", None, None),
                    ("TABLE_NAME", "TEXT", None, None),
                    ("TABLE_TYPE", "TEXT", None, None),
                    ("COMMENT", "TEXT", None, None),
                    ("ROW_COUNT", "FIXED", Some(38), Some(0)),
                    ("BYTES", "FIXED", Some(38), Some(0)),
                ],
                &[vec![
                    Some("DB"),
                    Some("PUBLIC"),
                    Some("EVENTS"),
                    Some("BASE TABLE"),
                    None,
                    Some("1"),
                    Some("64"),
                ]],
            );
        }
        if statement.contains("INFORMATION_SCHEMA.COLUMNS") {
            let column = |name, ordinal, kind| {
                vec![
                    Some("DB"),
                    Some("PUBLIC"),
                    Some("EVENTS"),
                    Some(name),
                    Some(ordinal),
                    Some(kind),
                    None,
                    None,
                    None,
                    Some("YES"),
                    None,
                ]
            };
            return result_set(
                COLUMNS,
                &[
                    ("TABLE_CATALOG", "TEXT", None, None),
                    ("TABLE_SCHEMA", "TEXT", None, None),
                    ("TABLE_NAME", "TEXT", None, None),
                    ("COLUMN_NAME", "TEXT", None, None),
                    ("ORDINAL_POSITION", "FIXED", Some(9), Some(0)),
                    ("DATA_TYPE", "TEXT", None, None),
                    ("NUMERIC_PRECISION", "FIXED", Some(9), Some(0)),
                    ("NUMERIC_SCALE", "FIXED", Some(9), Some(0)),
                    ("CHARACTER_MAXIMUM_LENGTH", "FIXED", Some(9), Some(0)),
                    ("IS_NULLABLE", "TEXT", None, None),
                    ("COMMENT", "TEXT", None, None),
                ],
                &[
                    column("EVENT_DATE", "1", "DATE"),
                    column("ENTITY_ID", "2", "TEXT"),
                ],
            );
        }
        if let Some(empty_relation) = empty_catalog_relation_response(RELATION, &statement) {
            // The relation pass: no keys, constraints, stages or formats.
            return empty_relation;
        }
        result_set(
            QUERY,
            &[
                ("EVENT_DATE", "DATE", None, None),
                ("ENTITY_ID", "TEXT", None, None),
            ],
            &[vec![Some("18262"), Some("ENTITY123")]],
        )
    });
    let h = Harness::new("adapter", &cert);
    let scan = h.run(
        server.port,
        &[
            "catalog",
            "scan",
            "sock",
            "--database",
            "DB",
            "--schema",
            "PUBLIC",
            "--json",
        ],
    );
    assert_eq!(scan.exit, 0, "{}", scan.context());
    let dataset_id = scan.envelope["data"]["datasets"][0]["dataset_id"]
        .as_str()
        .expect("dataset id")
        .to_owned();
    let query = h.run(
        server.port,
        &["query", "run", "--dataset", &dataset_id, "--json"],
    );
    assert_eq!(query.exit, 0, "{}", query.context());
    let receipt = query.envelope["receipt_hash"]
        .as_str()
        .expect("receipt hash")
        .to_owned();
    let export = |format: &str, file: &str| {
        let out = h.dir.join(file).to_string_lossy().into_owned();
        let run = h.run(
            server.port,
            &[
                "export",
                "run",
                "--profile",
                "sock",
                "--sql",
                "select event_date, entity_id from events",
                "--format",
                format,
                "--out",
                &out,
                "--json",
            ],
        );
        assert_eq!(run.exit, 0, "{}", run.context());
        let data = &run.envelope["data"];
        let receipt: franken_snowflake_export::ExportReceipt =
            serde_json::from_value(data["export_receipt"].clone()).expect("export receipt");
        let bytes = fs::read(&out).expect("exported artifact");
        receipt.content_address.verify(&bytes).expect("exact bytes");
        assert_eq!(data["export_receipt"]["format"], format);
        let event: franken_snowflake_export::ExportLogEvent =
            serde_json::from_str(data["export_log_line"].as_str().expect("event line"))
                .expect("structured export log event");
        assert_eq!(
            event,
            franken_snowflake_export::ExportLogEvent::from_receipt(&receipt).expect("export event")
        );
        #[cfg(feature = "frankenpandas")]
        if format == "frame" {
            assert_eq!(data["export_receipt"]["kind"], "local_frame");
            let frame: franken_snowflake_frame::FrankenPandasFrame =
                serde_json::from_slice(&bytes).expect("single frame artifact");
            assert_eq!(receipt.row_count, Some(frame.row_count as u64));
            let metadata: Vec<_> = frame.columns.iter().map(|col| &col.metadata).collect();
            let expected = franken_snowflake_export::ContentAddress::blake3(
                &serde_json::to_vec(&metadata).expect("frame schema"),
            );
            assert_eq!(receipt.schema_hash, Some(expected.digest_hex));
        }
        receipt.export_id
    };
    let export_id = export("csv", "adapter.csv");
    let frame_id = cfg!(feature = "frankenpandas").then(|| export("frame", "adapter.frame.json"));
    let requests = server.seen().len();

    let adapter = LocalStoreAdapter::open_at(
        &h.dir.join("store"),
        Box::new(|name| {
            let value = match name.strip_prefix("FRANKEN_SNOWFLAKE_SOCK_")? {
                "ACCOUNT" => "https://127.0.0.1:1",
                "USER" => "SOCK_USER",
                "AUTH" => "pat",
                "WAREHOUSE" => "SOCK_WH",
                "PAT" => CANARY_PAT,
                _ => return None,
            };
            Some(value.to_owned())
        }),
    )
    .expect("open the store the binary wrote");
    let probe = ConformanceProbe {
        profile: ProfileName::new("sock"),
        dataset: DatasetId::new(dataset_id.clone()),
        receipt: ReceiptHash::new(receipt.clone()),
        export_id: Some(export_id),
        frame_id: frame_id.clone(),
        expected_data_source: DataSource::Live,
    };
    assert_eq!(
        check_adapter_conformance(&adapter, &probe),
        Vec::<String>::new()
    );
    let manifest = adapter
        .dataset_manifest(&DatasetId::new(dataset_id))
        .expect("the scanned dataset");
    assert_eq!(manifest.data.fields.len(), 2);
    assert_eq!(
        adapter
            .query_receipt(&ReceiptHash::new(receipt))
            .expect("the query receipt")
            .data
            .row_count,
        Some(1)
    );
    if let Some(frame_id) = frame_id {
        let frame = adapter.frame_ingest(&frame_id).expect("the frame");
        let names: Vec<&str> = frame
            .data
            .columns
            .iter()
            .map(|column| column.name.as_str())
            .collect();
        assert_eq!(names, ["EVENT_DATE", "ENTITY_ID"]);
    }
    let diagnostics = serde_json::to_string(
        &adapter
            .profile_diagnostics(&ProfileName::new("sock"))
            .expect("diagnostics"),
    )
    .expect("serialize");
    assert!(!diagnostics.contains(CANARY_PAT), "{diagnostics}");
    assert!(
        diagnostics.contains("FRANKEN_SNOWFLAKE_SOCK_PAT"),
        "{diagnostics}"
    );
    assert_eq!(server.seen().len(), requests, "the adapter is offline");
}

/// `receipt refetch` re-reads a completed statement's rows with RESULT_SCAN on
/// the query id its receipt recorded (reality-check bead L5); an unknown
/// receipt never reaches the server.
#[test]
fn receipt_refetch_reads_the_result_cache_by_query_id() {
    const HANDLE: &str = "01b2c3d4-0000-0000-0000-00000000f130";
    const REFETCH: &str = "01b2c3d4-0000-0000-0000-00000000f131";
    let cert = TestCert::mint();
    let server = MockServer::start(&cert, |request, _| {
        if !request.is_submit() {
            return not_found();
        }
        let statement = request.body_json()["statement"]
            .as_str()
            .unwrap_or_default()
            .to_owned();
        if statement.contains("RESULT_SCAN") {
            completed_single(REFETCH)
        } else {
            completed_single(HANDLE)
        }
    });
    let h = Harness::new("refetch", &cert);
    let first = h.run(
        server.port,
        &[
            "query",
            "run",
            "--profile",
            "sock",
            "--sql",
            "select 1",
            "--json",
        ],
    );
    assert_eq!(first.exit, 0, "{}", first.context());
    let receipt = first.envelope["receipt_hash"]
        .as_str()
        .expect("receipt hash")
        .to_owned();

    let refetch = h.run(server.port, &["receipt", "refetch", &receipt, "--json"]);
    assert_eq!(refetch.exit, 0, "{}", refetch.context());
    let data = &refetch.envelope["data"];
    assert_eq!(data["source_query_id"], HANDLE, "{}", refetch.context());
    assert_eq!(
        data["rows"],
        serde_json::json!([
            ["2020-01-01", "ENTITY123", "1.50"],
            ["2020-01-02", "ENTITY124", null]
        ]),
        "{}",
        refetch.context()
    );
    let seen = server.seen();
    assert_eq!(seen.len(), 2, "{seen:?}");
    assert_eq!(
        seen[1].body_json()["statement"],
        format!("SELECT * FROM TABLE(RESULT_SCAN('{HANDLE}'))")
    );

    let unknown = h.run(server.port, &["receipt", "refetch", "00", "--json"]);
    assert_ne!(unknown.exit, 0, "{}", unknown.context());
    assert_eq!(
        unknown.envelope["error"]["code"],
        "FSNOW-7002",
        "{}",
        unknown.context()
    );
    assert_eq!(
        server.seen().len(),
        2,
        "an unknown receipt reaches no server"
    );
}

/// The small real catalog used by semantic export tests. Its numeric precision
/// and inferred axes survive discovery, persistence, planning, and submission.
fn dataset_export_discovery(request: &Seen) -> Option<MockHttpResponse> {
    if !request.is_submit() {
        return None;
    }
    let body = request.body_json();
    let statement = body["statement"].as_str().unwrap_or_default();
    if statement.contains("INFORMATION_SCHEMA.TABLES") {
        return Some(result_set(
            "01b2c3d4-0000-0000-0000-00000000f160",
            &[
                ("TABLE_CATALOG", "TEXT", None, None),
                ("TABLE_SCHEMA", "TEXT", None, None),
                ("TABLE_NAME", "TEXT", None, None),
                ("TABLE_TYPE", "TEXT", None, None),
                ("COMMENT", "TEXT", None, None),
                ("ROW_COUNT", "FIXED", Some(38), Some(0)),
                ("BYTES", "FIXED", Some(38), Some(0)),
            ],
            &[vec![
                Some("DB"),
                Some("PUBLIC"),
                Some("EVENTS"),
                Some("BASE TABLE"),
                None,
                Some("3"),
                Some("256"),
            ]],
        ));
    }
    if statement.contains("INFORMATION_SCHEMA.COLUMNS") {
        let column = |name, ordinal, kind, precision, scale| {
            vec![
                Some("DB"),
                Some("PUBLIC"),
                Some("EVENTS"),
                Some(name),
                Some(ordinal),
                Some(kind),
                precision,
                scale,
                None,
                Some("YES"),
                None,
            ]
        };
        return Some(result_set(
            "01b2c3d4-0000-0000-0000-00000000f161",
            &[
                ("TABLE_CATALOG", "TEXT", None, None),
                ("TABLE_SCHEMA", "TEXT", None, None),
                ("TABLE_NAME", "TEXT", None, None),
                ("COLUMN_NAME", "TEXT", None, None),
                ("ORDINAL_POSITION", "FIXED", Some(9), Some(0)),
                ("DATA_TYPE", "TEXT", None, None),
                ("NUMERIC_PRECISION", "FIXED", Some(9), Some(0)),
                ("NUMERIC_SCALE", "FIXED", Some(9), Some(0)),
                ("CHARACTER_MAXIMUM_LENGTH", "FIXED", Some(9), Some(0)),
                ("IS_NULLABLE", "TEXT", None, None),
                ("COMMENT", "TEXT", None, None),
            ],
            &[
                column("EVENT_DATE", "1", "DATE", None, None),
                column("ENTITY_ID", "2", "TEXT", None, None),
                column("AMOUNT", "3", "NUMBER", Some("38"), Some("2")),
                column("ACTIVE", "4", "BOOLEAN", None, None),
            ],
        ));
    }
    if let Some(empty_relation) =
        empty_catalog_relation_response("01b2c3d4-0000-0000-0000-00000000f162", statement)
    {
        return Some(empty_relation);
    }
    None
}

#[test]
fn dataset_profile_tag_policy_and_timeout_match_preflight_over_tls() {
    let cert = TestCert::mint();
    let server = MockServer::start(&cert, |request, _| {
        if let Some(discovery) = dataset_export_discovery(request) {
            return discovery;
        }
        if request.is_submit() {
            return result_set(
                "01b2c3d4-0000-0000-0000-00000000f169",
                &[("ENTITY_ID", "TEXT", None, None)],
                &[vec![Some("ENTITY123")]],
            );
        }
        not_found()
    });
    let h = Harness::new("dataset-session-policy", &cert);
    let scan = h.run(
        server.port,
        &[
            "catalog",
            "scan",
            "sock",
            "--database",
            "DB",
            "--schema",
            "PUBLIC",
            "--json",
        ],
    );
    assert_eq!(scan.exit, 0, "{}", scan.context());
    let dataset_id = scan.envelope["data"]["datasets"][0]["dataset_id"]
        .as_str()
        .expect("scanned dataset id");
    for (profile_tag, flag_tag, expected_tag) in [
        ("off", None, None),
        ("profile-workload", None, Some("profile-workload")),
        ("off", Some("flag-workload"), Some("flag-workload")),
    ] {
        let mut args = vec![
            "query",
            "plan",
            "--dataset",
            dataset_id,
            "--select",
            "ENTITY_ID",
            "--limit",
            "5",
            "--json",
        ];
        if let Some(tag) = flag_tag {
            args.extend(["--query-tag", tag]);
        }
        let before_plan = server.seen().len();
        let planned = h.finish(
            &args,
            h.command(server.port, &args)
                .env("FRANKEN_SNOWFLAKE_SOCK_QUERY_TAG", profile_tag)
                .env("FRANKEN_SNOWFLAKE_SOCK_STATEMENT_TIMEOUT_SECONDS", "9")
                .env("FRANKEN_SNOWFLAKE_SOCK_WAREHOUSE", "POLICY_WH")
                .env_remove("FRANKEN_SNOWFLAKE_SOCK_ACCOUNT")
                .env_remove("FRANKEN_SNOWFLAKE_SOCK_USER")
                .env_remove("FRANKEN_SNOWFLAKE_SOCK_AUTH")
                .env_remove("FRANKEN_SNOWFLAKE_SOCK_PAT")
                .output()
                .expect("offline dataset preflight"),
        );
        assert_eq!(planned.exit, 0, "{}", planned.context());
        assert_eq!(
            server.seen().len(),
            before_plan,
            "preflight must stay offline"
        );
        assert_eq!(
            planned.envelope["data"]["guardrails"]["statement_timeout_seconds"],
            9
        );
        assert_eq!(
            planned.envelope["data"]["session"]["warehouse"],
            "POLICY_WH"
        );
        assert_eq!(
            planned.envelope["data"]["guardrails"]["query_tag"].as_str(),
            expected_tag
        );

        args[1] = "run";
        let executed = h.finish(
            &args,
            h.command(server.port, &args)
                .env("FRANKEN_SNOWFLAKE_SOCK_QUERY_TAG", profile_tag)
                .env("FRANKEN_SNOWFLAKE_SOCK_STATEMENT_TIMEOUT_SECONDS", "9")
                .env("FRANKEN_SNOWFLAKE_SOCK_WAREHOUSE", "POLICY_WH")
                .output()
                .expect("dataset execution"),
        );
        assert_eq!(executed.exit, 0, "{}", executed.context());
        assert_eq!(
            executed.envelope["data"]["plan_id"],
            planned.envelope["data"]["plan_id"]
        );
        let seen = server.seen();
        assert_eq!(seen.len(), before_plan + 1);
        let submitted = seen.last().expect("dataset submission").body_json();
        assert_eq!(submitted["statement"], planned.envelope["data"]["sql"]);
        assert_eq!(submitted["bindings"], planned.envelope["data"]["bindings"]);
        assert_eq!(submitted["warehouse"], "POLICY_WH");
        assert_eq!(submitted["timeout"], 9);
        assert_eq!(
            submitted["parameters"]
                .get("QUERY_TAG")
                .and_then(serde_json::Value::as_str),
            expected_tag
        );
        if expected_tag.is_none() {
            assert!(
                submitted["parameters"].get("QUERY_TAG").is_none(),
                "off must omit the tag entirely: {submitted}"
            );
        }
    }
}

fn scan_export_dataset(harness: &Harness, server: &MockServer) -> String {
    let scan = harness.run(
        server.port,
        &[
            "catalog",
            "scan",
            "sock",
            "--database",
            "DB",
            "--schema",
            "PUBLIC",
            "--json",
        ],
    );
    assert_eq!(scan.exit, 0, "{}", scan.context());
    let dataset = &scan.envelope["data"]["datasets"][0];
    assert_eq!(dataset["roles"]["time_index"][0], "EVENT_DATE");
    assert_eq!(dataset["roles"]["entity_key"][0], "ENTITY_ID");
    dataset["dataset_id"]
        .as_str()
        .expect("discovered dataset id")
        .to_owned()
}

#[test]
fn dataset_having_matches_the_offline_plan_and_refuses_source_only_columns() {
    const HANDLE: &str = "01b2c3d4-0000-0000-0000-00000000f259";
    let cert = TestCert::mint();
    let server = MockServer::start(&cert, |request, _| {
        if let Some(discovery) = dataset_export_discovery(request) {
            return discovery;
        }
        if request.is_submit() {
            return result_set(
                HANDLE,
                &[
                    ("ENTITY_ID", "TEXT", None, None),
                    ("n", "FIXED", Some(38), Some(0)),
                ],
                &[vec![Some("A"), Some("2")]],
            );
        }
        not_found()
    });
    let h = Harness::new("dataset-having", &cert);
    let dataset = scan_export_dataset(&h, &server);
    let before = server.seen().len();
    let summary = r#"{"group_by":["ENTITY_ID"],"metrics":[{"op":"count","as":"n"}],"having":{"column":"n","op":"gte","value":2}}"#;
    let mut args = [
        "query",
        "plan",
        "--dataset",
        &dataset,
        "--from",
        "2024-01-01",
        "--summarize",
        summary,
        "--order-by",
        r#"[{"column":"n","direction":"desc"}]"#,
        "--limit",
        "4",
        "--json",
    ];
    let plan = h.run(server.port, &args);
    assert_eq!(plan.exit, 0, "{}", plan.context());
    assert_eq!(server.seen().len(), before);
    args[1] = "run";
    let run = h.run(server.port, &args);
    assert_eq!(run.exit, 0, "{}", run.context());
    assert_eq!(run.envelope["data"]["row_count"], 1);
    let seen = server.seen();
    assert_eq!(seen.len(), before + 1);
    let body = seen[before].body_json();
    assert_eq!(body["statement"], plan.envelope["data"]["sql"]);
    assert_eq!(body["bindings"], plan.envelope["data"]["bindings"]);
    assert!(body["statement"].as_str().is_some_and(|sql| sql.ends_with(
        r#"WHERE "EVENT_DATE" >= ? GROUP BY "ENTITY_ID" HAVING COUNT(*) >= ? ORDER BY 2 DESC NULLS LAST LIMIT ?"#
    )));
    assert_eq!(
        body["bindings"]["2"],
        serde_json::json!({"type":"FIXED","value":"2"})
    );
    assert_eq!(body["bindings"]["3"]["value"], "4");

    // AMOUNT is in the source table but is neither grouped nor a metric alias.
    args[7] = r#"{"group_by":["ENTITY_ID"],"metrics":[{"op":"count","as":"n"}],"having":{"column":"AMOUNT","op":"gte","value":2}}"#;
    for operation in ["run", "submit"] {
        args[1] = operation;
        let refused = h.run(server.port, &args);
        assert_ne!(refused.exit, 0, "{}", refused.context());
        assert!(
            refused
                .envelope
                .to_string()
                .contains("FSNOW_COLUMN_UNKNOWN")
        );
        assert_eq!(server.seen().len(), before + 1);
    }
}

/// The persisted catalog and offline plan feed the actual async POST. Handoff
/// retains SQL bounds and provenance without polling or exposing bound values.
#[test]
fn dataset_submit_hands_off_the_exact_bounded_plan_over_tls() {
    const HANDLE: &str = "01b2c3d4-0000-0000-0000-00000000f257";
    const ENTITY: &str = "PRIVATE_SUBMISSION_ENTITY";
    let cert = TestCert::mint();
    let server = MockServer::start(&cert, |request, _| {
        if let Some(discovery) = dataset_export_discovery(request) {
            return discovery;
        }
        if request.is_submit() {
            return running(HANDLE);
        }
        if request.is_poll_of(HANDLE) {
            return result_set(
                HANDLE,
                &[
                    ("ENTITY_ID", "TEXT", None, None),
                    ("AMOUNT", "FIXED", Some(38), Some(2)),
                ],
                &[vec![Some("PUBLIC_RESULT"), Some("9.75")]],
            );
        }
        not_found()
    });
    let h = Harness::new("dataset-async-handoff", &cert);
    let dataset_id = scan_export_dataset(&h, &server);
    for (profile_tag, limit) in [(None, "2"), (Some("off"), "3"), (Some("async-team"), "7")] {
        let mut args = vec![
            "query",
            "plan",
            "--dataset",
            &dataset_id,
            "--entity",
            ENTITY,
            "--from",
            "2019-01-01",
            "--to",
            "2021-01-01",
            "--select",
            "ENTITY_ID,AMOUNT",
            "--limit",
            limit,
            "--statement-timeout",
            "9",
            "--warehouse",
            "ASYNC_WH",
            "--json",
        ];
        let command = |args: &[&str]| {
            let mut command = h.command(server.port, args);
            command
                .env("FRANKEN_SNOWFLAKE_DEFAULT_PROFILE", "wrong")
                .env("FRANKEN_SNOWFLAKE_SOCK_DATABASE", "WRONG_DB")
                .env("FRANKEN_SNOWFLAKE_SOCK_SCHEMA", "WRONG_SCHEMA")
                .env("FRANKEN_SNOWFLAKE_SOCK_STATEMENT_TIMEOUT_SECONDS", "120")
                .env("FRANKEN_SNOWFLAKE_SOCK_MAX_RESULT_BYTES", "65536");
            if let Some(tag) = profile_tag {
                command.env("FRANKEN_SNOWFLAKE_SOCK_QUERY_TAG", tag);
            }
            command
        };
        let before = server.seen().len();
        let planned = h.finish(
            &args,
            command(&args)
                .env_remove("FRANKEN_SNOWFLAKE_SOCK_ACCOUNT")
                .env_remove("FRANKEN_SNOWFLAKE_SOCK_USER")
                .env_remove("FRANKEN_SNOWFLAKE_SOCK_AUTH")
                .env_remove("FRANKEN_SNOWFLAKE_SOCK_PAT")
                .output()
                .expect("offline dataset plan"),
        );
        assert_eq!(planned.exit, 0, "{}", planned.context());
        assert_eq!(server.seen().len(), before, "planning stays offline");
        args[1] = "submit";
        args.push("--require-live");
        let run = h.finish(
            &args,
            command(&args).output().expect("async dataset handoff"),
        );
        assert_eq!(run.exit, 0, "{}", run.context());
        assert_eq!(run.envelope["ok"], true);
        assert_eq!(run.envelope["command_id"], "query.submit");
        assert_eq!(run.envelope["data_source"], "live");
        assert_eq!(run.envelope["profile_id"], "sock");
        assert_eq!(run.envelope["statement_handle"], HANDLE);
        let data = &run.envelope["data"];
        assert_eq!(data["dataset_id"], dataset_id);
        assert_eq!(data["plan_id"], planned.envelope["data"]["plan_id"]);
        assert_eq!(data["accepted_by_snowflake"], true);
        assert_eq!(data["execution_handed_off"], true);
        assert_eq!(data["statement_status"], "running");
        assert_eq!(data["rows_included"], false);
        assert_eq!(
            data["guardrails"]["result_row_cap"],
            limit.parse::<u64>().unwrap()
        );
        assert_eq!(data["guardrails"]["row_cap_enforcement"], "sql_limit");
        assert_eq!(data["guardrails"]["result_byte_cap"], 65536);
        assert_eq!(
            data["guardrails"]["result_byte_cap_scope"],
            "submission_response"
        );
        assert_eq!(run.envelope["budget_consumed"]["statements_submitted"], 1);
        assert_eq!(run.envelope["budget_consumed"]["polls"], 0);
        assert_eq!(run.envelope["budget_consumed"]["partitions_fetched"], 0);
        for field in ["rows", "sql", "bindings"] {
            assert!(data.get(field).is_none(), "handoff must not expose {field}");
        }
        assert!(!run.envelope.to_string().contains(ENTITY));

        let seen = server.seen();
        assert_eq!(seen.len(), before + 1, "one submit, no poll or cancel");
        let request = &seen[before];
        assert!(request.is_submit());
        assert_eq!(request.query("async"), Some("true"));
        assert_eq!(request.query("retry"), Some("true"));
        assert_eq!(
            request.query("requestId"),
            data["sql_api_request_id"].as_str()
        );
        let body = request.body_json();
        assert_eq!(body["statement"], planned.envelope["data"]["sql"]);
        assert_eq!(body["bindings"], planned.envelope["data"]["bindings"]);
        assert!(
            body["statement"]
                .as_str()
                .is_some_and(|sql| sql.ends_with(" LIMIT ?"))
        );
        assert_eq!(
            body["bindings"],
            serde_json::json!({
                "1": {"type": "TEXT", "value": ENTITY},
                "2": {"type": "TEXT", "value": "2019-01-01"},
                "3": {"type": "TEXT", "value": "2021-01-01"},
                "4": {"type": "FIXED", "value": limit},
            })
        );
        assert_eq!(body["database"], "DB");
        assert_eq!(body["schema"], "PUBLIC");
        assert_eq!(body["warehouse"], "ASYNC_WH");
        assert_eq!(body["timeout"], 9);
        let expected_tag = match profile_tag {
            Some("off") => None,
            Some(tag) => Some(tag.to_owned()),
            None => Some(format!(
                "fsnow:query.submit:{}",
                run.envelope["request_id"].as_str().expect("trace id")
            )),
        };
        assert_eq!(
            body["parameters"]["QUERY_TAG"].as_str(),
            expected_tag.as_deref()
        );
        if expected_tag.is_none() {
            assert!(body["parameters"].get("QUERY_TAG").is_none());
        }

        let hash = run.envelope["receipt_hash"]
            .as_str()
            .expect("submission receipt");
        let shown = h.run(server.port, &["receipt", "show", hash, "--json"]);
        assert_eq!(shown.exit, 0, "{}", shown.context());
        let receipt = &shown.envelope["data"]["receipt"];
        assert_eq!(receipt["receipt_state"], "running");
        assert_eq!(receipt["identity_basis"], "submitted_request.v1");
        assert_eq!(receipt["statement_handle"], HANDLE);
        assert!(receipt["row_count"].is_null());
        assert_eq!(receipt["extra"]["dataset"]["dataset_id"], dataset_id);
        assert_eq!(receipt["extra"]["dataset"]["plan_id"], data["plan_id"]);
        assert_eq!(
            receipt["extra"]["dataset"]["provenance"],
            data["provenance"]
        );
        assert_eq!(
            receipt["extra"]["dataset"]["guardrails"],
            data["guardrails"]
        );
        assert_eq!(
            receipt["session"]["query_tag"].as_str(),
            expected_tag.as_deref()
        );
        assert!(!receipt.to_string().contains(ENTITY));
        assert_eq!(
            server.seen().len(),
            before + 1,
            "receipt lookup stays offline"
        );

        let fetched = h.run(
            server.port,
            &["query", "fetch", HANDLE, "--profile", "sock", "--json"],
        );
        assert_eq!(fetched.exit, 0, "{}", fetched.context());
        assert_passive_handle_contract(&fetched, "fetch", HANDLE);
        let after_fetch = server.seen();
        assert_eq!(after_fetch.len(), before + 2);
        assert!(after_fetch[before + 1].is_poll_of(HANDLE));
        assert_passive_wire(&after_fetch[before + 1..]);
    }

    // Changed authority and an unmonitorable credit cap both refuse before
    // the handoff or any SHOW WAREHOUSES probe can reach the server.
    let args = [
        "query",
        "submit",
        "--dataset",
        &dataset_id,
        "--limit",
        "7",
        "--json",
    ];
    for (setting, value, code) in [
        ("USER", "DIFFERENT_USER", "FSNOW-7002"),
        ("MAX_CREDITS", "1", "FSNOW-3005"),
    ] {
        let before = server.seen().len();
        let refused = h.finish(
            &args,
            h.command(server.port, &args)
                .env(format!("FRANKEN_SNOWFLAKE_SOCK_{setting}"), value)
                .output()
                .expect("unsafe dataset handoff refuses"),
        );
        assert_ne!(refused.exit, 0, "{setting}: {}", refused.context());
        assert_eq!(refused.envelope["error"]["code"], code);
        assert_eq!(
            server.seen().len(),
            before,
            "refusal must precede all requests"
        );
    }
}

/// Semantic exports keep the catalog's profile, session, axes, projection,
/// time travel, typed bindings, and receipt identity across all streaming formats.
#[test]
fn dataset_export_streams_typed_plans_with_catalog_profile_and_receipts() {
    const HANDLE: &str = "01b2c3d4-0000-0000-0000-00000000f163";
    const ENTITY: &str = "ENTITY'123";
    const AMOUNT: &str = "9007199254740993.25";
    const FILTER: &str = r#"{"and":[{"column":"AMOUNT","op":"gte","value":"9007199254740993.25"},{"column":"ACTIVE","op":"eq","value":true}]}"#;
    let cert = TestCert::mint();
    let server = MockServer::start(&cert, |request, _| {
        if let Some(discovery) = dataset_export_discovery(request) {
            return discovery;
        }
        if request.is_submit() {
            return result_set(
                HANDLE,
                &[
                    ("EVENT_DATE", "DATE", None, None),
                    ("ENTITY_ID", "TEXT", None, None),
                    ("AMOUNT", "FIXED", Some(38), Some(2)),
                    ("ACTIVE", "BOOLEAN", None, None),
                ],
                &[vec![
                    Some("18262"),
                    Some(ENTITY),
                    Some(AMOUNT),
                    Some("true"),
                ]],
            );
        }
        not_found()
    });
    let h = Harness::new("dataset-export", &cert);
    let dataset_id = scan_export_dataset(&h, &server);
    for (format, compression, limit) in [
        ("csv", "gzip", Some("1")),
        ("jsonl", "gzip", None),
        ("parquet", "snappy", Some("1")),
    ] {
        let out = h.dir.join(format!("dataset.{format}"));
        let out_arg = out.to_string_lossy().into_owned();
        let mut args = vec![
            "export",
            "run",
            "--dataset",
            &dataset_id,
            "--entity",
            ENTITY,
            "--from",
            "2019-01-01",
            "--to",
            "2021-01-01",
            "--as-of",
            "2021-01-02T00:00:00Z",
            "--select",
            "EVENT_DATE,ENTITY_ID,AMOUNT,ACTIVE",
            "--filter",
            FILTER,
            "--format",
            format,
            "--compression",
            compression,
            "--out",
            &out_arg,
            "--json",
        ];
        if let Some(limit) = limit {
            args.extend_from_slice(&["--limit", limit]);
        }
        let before = server.seen().len();
        let mut command = h.command(server.port, &args);
        command
            .env("FRANKEN_SNOWFLAKE_DEFAULT_PROFILE", "wrong")
            .env("FRANKEN_SNOWFLAKE_WRONG_EXPORT_MAX_ROWS", "0")
            .env("FRANKEN_SNOWFLAKE_SOCK_EXPORT_MAX_ROWS", "2")
            .env("FRANKEN_SNOWFLAKE_SOCK_DATABASE", "WRONG_DB")
            .env("FRANKEN_SNOWFLAKE_SOCK_SCHEMA", "WRONG_SCHEMA")
            .env("FRANKEN_SNOWFLAKE_SOCK_STATEMENT_TIMEOUT_SECONDS", "120");
        let run = h.finish(&args, command.output().expect("spawn"));
        assert_eq!(run.exit, 0, "{format}: {}", run.context());
        assert_eq!(run.envelope["profile_id"], "sock");
        assert_eq!(run.envelope["data"]["dataset_id"], dataset_id);
        assert_eq!(run.envelope["data"]["max_rows"], 2);
        assert_eq!(
            run.envelope["data"]["dataset_limit"],
            serde_json::json!(limit.map(|_| 1))
        );
        assert_eq!(run.envelope["data"]["streamed"], true);
        assert!(
            run.envelope["data"]["dataset_plan_id"]
                .as_str()
                .is_some_and(|id| !id.is_empty()),
            "{}",
            run.context()
        );

        let seen = server.seen();
        assert_eq!(seen.len(), before + 1, "{seen:?}");
        let body = seen[before].body_json();
        let sql = body["statement"].as_str().expect("compiled statement");
        assert!(
            sql.starts_with(
                r#"SELECT "EVENT_DATE", "ENTITY_ID", "AMOUNT", "ACTIVE" FROM "DB"."PUBLIC"."EVENTS""#
            ),
            "{sql}"
        );
        for fragment in [
            " AT(TIMESTAMP => '2021-01-02T00:00:00Z'::TIMESTAMP_TZ)",
            r#""ENTITY_ID" = ?"#,
            r#""EVENT_DATE" >= ?"#,
            r#""EVENT_DATE" <= ?"#,
            r#""AMOUNT" >= ?"#,
            r#""ACTIVE" = ?"#,
        ] {
            assert!(sql.contains(fragment), "{sql}");
        }
        assert!(sql.ends_with(" LIMIT ?"), "{sql}");
        assert!(!sql.contains(ENTITY) && !sql.contains(AMOUNT), "{sql}");
        assert_eq!(
            body["bindings"],
            serde_json::json!({
                "1": {"type": "TEXT", "value": ENTITY},
                "2": {"type": "TEXT", "value": "2019-01-01"},
                "3": {"type": "TEXT", "value": "2021-01-01"},
                "4": {"type": "TEXT", "value": AMOUNT},
                "5": {"type": "BOOLEAN", "value": "true"},
                "6": {"type": "FIXED", "value": limit.unwrap_or("3")}
            }),
            "{body}"
        );
        assert_eq!(body["database"], "DB");
        assert_eq!(body["schema"], "PUBLIC");
        assert_eq!(body["warehouse"], "SOCK_WH");
        assert_eq!(body["timeout"], 120);
        assert_eq!(
            body["parameters"]["QUERY_TAG"],
            format!(
                "fsnow:export.run:{}",
                run.envelope["request_id"].as_str().expect("request id")
            ),
            "{body}"
        );

        let bytes = fs::read(&out).expect("export artifact");
        let receipt: franken_snowflake_export::ExportReceipt =
            serde_json::from_value(run.envelope["data"]["export_receipt"].clone())
                .expect("export receipt");
        receipt
            .content_address
            .verify(&bytes)
            .expect("artifact content hash");
        assert_eq!(receipt.row_count, Some(1));
        assert_eq!(run.envelope["data"]["bytes_written"], bytes.len());
        if format == "parquet" {
            assert_eq!(receipt.content_encoding, None);
            let input = franken_snowflake_export::read_parquet_records(&bytes)
                .expect("read typed Parquet artifact");
            assert_eq!(input.row_count(), 1);
            assert_eq!(
                input.partitions[0].rows[0],
                vec![
                    Some("2020-01-01".to_owned()),
                    Some(ENTITY.to_owned()),
                    Some(AMOUNT.to_owned()),
                    Some("true".to_owned()),
                ]
            );
        } else {
            assert_eq!(receipt.content_encoding.as_deref(), Some("gzip"));
            let decoded =
                franken_snowflake_export::gzip_decompress(&bytes).expect("complete gzip stream");
            let expected = if format == "csv" {
                "EVENT_DATE,ENTITY_ID,AMOUNT,ACTIVE\n2020-01-01,ENTITY'123,9007199254740993.25,true\n"
            } else {
                "{\"EVENT_DATE\":\"2020-01-01\",\"ENTITY_ID\":\"ENTITY'123\",\"AMOUNT\":9007199254740993.25,\"ACTIVE\":true}\n"
            };
            assert_eq!(decoded, expected.as_bytes(), "{format}");
        }
        let receipt_hash = run.envelope["receipt_hash"]
            .as_str()
            .expect("query receipt hash");
        let shown = h.run(server.port, &["receipt", "show", receipt_hash, "--json"]);
        assert_eq!(shown.exit, 0, "{}", shown.context());
        let query_receipt = &shown.envelope["data"]["receipt"];
        assert_eq!(query_receipt["extra"]["dataset_id"], dataset_id);
        assert_eq!(
            query_receipt["extra"]["dataset_plan_id"],
            run.envelope["data"]["dataset_plan_id"]
        );
        assert_eq!(
            query_receipt["session"]["query_tag"],
            body["parameters"]["QUERY_TAG"]
        );
        assert_eq!(server.seen().len(), seen.len(), "receipt lookup is offline");
    }
}

/// An omitted limit probes cap + 1 and refuses an oversized export atomically.
/// Invalid semantic requests refuse locally before opening or submitting work.
#[test]
fn dataset_export_probes_overflow_and_refuses_invalid_requests_before_submit() {
    const HANDLE: &str = "01b2c3d4-0000-0000-0000-00000000f164";
    let cert = TestCert::mint();
    let server = MockServer::start(&cert, |request, _| {
        if let Some(discovery) = dataset_export_discovery(request) {
            return discovery;
        }
        if request.is_submit() {
            return result_set(
                HANDLE,
                &[("ENTITY_ID", "TEXT", None, None)],
                &[vec![Some("A")], vec![Some("B")], vec![Some("C")]],
            );
        }
        if request.method == "POST" && request.path().ends_with("/cancel") {
            return cancelled(request);
        }
        not_found()
    });
    let h = Harness::new("dataset-export-refusal", &cert);
    let dataset_id = scan_export_dataset(&h, &server);
    for (format, compression, overwrite) in [("csv", "gzip", false), ("parquet", "snappy", true)] {
        let out = h.dir.join(format!("capped.{format}"));
        let out_arg = out.to_string_lossy().into_owned();
        if overwrite {
            fs::write(&out, b"previous complete artifact").expect("existing destination");
        }
        let mut args = vec![
            "export",
            "run",
            "--dataset",
            &dataset_id,
            "--select",
            "ENTITY_ID",
            "--format",
            format,
            "--compression",
            compression,
            "--out",
            &out_arg,
            "--max-rows",
            "2",
            "--json",
        ];
        if overwrite {
            args.push("--overwrite");
        }
        let before = server.seen().len();
        let refused = h.run(server.port, &args);
        assert_ne!(refused.exit, 0, "{}", refused.context());
        assert_eq!(
            refused.envelope["error"]["code"],
            "FSNOW-3004",
            "{}",
            refused.context()
        );
        let context = &refused.envelope["data"]["dataset"];
        assert_eq!(context["dataset_id"], dataset_id);
        assert_eq!(
            context["guardrails"]["result_byte_cap_scope"],
            "statement_result"
        );
        assert!(
            context["plan_id"]
                .as_str()
                .is_some_and(|id| id.starts_with("plan:"))
        );
        assert!(context.get("bindings").is_none());
        let receipt = refused.envelope["receipt_hash"]
            .as_str()
            .expect("failed export receipt");
        let shown = h.run(server.port, &["receipt", "show", receipt, "--json"]);
        assert_eq!(shown.exit, 0, "{}", shown.context());
        assert_eq!(
            &shown.envelope["data"]["receipt"]["extra"]["dataset"],
            context
        );
        let seen = server.seen();
        let submits: Vec<&Seen> = seen[before..]
            .iter()
            .filter(|request| request.is_submit())
            .collect();
        assert_eq!(submits.len(), 1, "{seen:?}");
        let body = submits[0].body_json();
        assert_eq!(
            body["bindings"],
            serde_json::json!({"1": {"type": "FIXED", "value": "3"}}),
            "{body}"
        );
        if overwrite {
            assert_eq!(
                fs::read(&out).expect("preserved destination"),
                b"previous complete artifact"
            );
        } else {
            assert!(!out.exists(), "oversized export publishes no artifact");
        }
    }

    let invalid: &[(&str, &[&str])] = &[
        ("mixed-sql", &["--sql", "select 1"]),
        ("mixed-query-id", &["--query-id", HANDLE]),
        (
            "filter",
            &[
                "--filter",
                r#"{"column":"AMOUNT","op":"eq","value":{"nested":1}}"#,
            ],
        ),
        ("profile", &["--profile", "wrong"]),
        ("limit", &["--limit", "3"]),
    ];
    for (label, extra) in invalid {
        let out = h.dir.join(format!("invalid-{label}.csv"));
        let out_arg = out.to_string_lossy().into_owned();
        let mut args = vec![
            "export",
            "run",
            "--dataset",
            &dataset_id,
            "--format",
            "csv",
            "--out",
            &out_arg,
            "--max-rows",
            "2",
            "--json",
        ];
        args.extend_from_slice(extra);
        let before = server.seen().len();
        let refused = h.run(server.port, &args);
        assert_ne!(refused.exit, 0, "{label}: {}", refused.context());
        assert_eq!(
            refused.envelope["error"]["code"],
            franken_snowflake_core::error::SnowflakeErrorCode::UsageError.stable_code(),
            "{label}: {}",
            refused.context()
        );
        if *label == "profile" {
            assert!(
                refused.envelope["error"]["message"]
                    .as_str()
                    .is_some_and(|message| message.contains("belongs to profile")),
                "{}",
                refused.context()
            );
        }
        if *label == "filter" {
            assert_eq!(
                refused.envelope["data"]["refusals"][0]["code"],
                "FSNOW_FILTER_VALUE",
                "{}",
                refused.context()
            );
        }
        assert_eq!(server.seen().len(), before, "{label} submitted a request");
        assert!(!out.exists(), "{label} created an artifact");
    }
    assert!(
        files_under(&h.dir)
            .iter()
            .all(|path| !path.to_string_lossy().contains("fsnow-tmp")),
        "refusals leave no temporary artifacts"
    );
}

/// `export run` streams CSV to the file over TLS (reality-check bead E5):
/// every partition's rows in order, temporal cells as typed text; `--max-rows`
/// refuses a larger result, cancels the statement and leaves no file.
#[test]
fn export_run_streams_csv_and_max_rows_refuses_without_a_file() {
    const HANDLE: &str = "01b2c3d4-0000-0000-0000-00000000f140";
    let cert = TestCert::mint();
    let server = MockServer::start(&cert, |request, _| {
        if request.is_submit() {
            return completed_multi(HANDLE);
        }
        if request.method == "POST" && request.path().ends_with("/cancel") {
            return cancelled(request);
        }
        match request.query("partition") {
            Some("1") => scenarios::gzip_partition(),
            Some("2") => MockHttpResponse::json(200, br#"{"data":[["5","epsilon"]]}"#.to_vec()),
            _ => not_found(),
        }
    });
    let h = Harness::new("export", &cert);
    let out = h.dir.join("events.csv");
    let out_arg = out.to_string_lossy().into_owned();
    let sql = "select event_date, entity_id from events";
    let run = h.run(
        server.port,
        &[
            "export",
            "run",
            "--profile",
            "sock",
            "--sql",
            sql,
            "--format",
            "csv",
            "--out",
            &out_arg,
            "--json",
        ],
    );
    assert_eq!(run.exit, 0, "{}", run.context());
    assert_eq!(run.envelope["data"]["streamed"], true, "{}", run.context());
    let written = fs::read_to_string(&out).expect("export file");
    assert_eq!(
        written,
        "EVENT_DATE,ENTITY_ID\n2020-01-01,ENTITY123\n2020-01-02,ENTITY124\n\
         1970-01-04,gamma\n1970-01-05,delta\n1970-01-06,epsilon\n"
    );
    assert_eq!(
        run.envelope["data"]["bytes_written"],
        written.len(),
        "{}",
        run.context()
    );

    let capped = h.dir.join("capped.csv");
    let capped_arg = capped.to_string_lossy().into_owned();
    let args = [
        "export",
        "run",
        "--profile",
        "sock",
        "--sql",
        sql,
        "--format",
        "csv",
        "--out",
        &capped_arg,
        "--max-rows",
        "3",
        "--json",
    ];
    let mut command = h.command(server.port, &args);
    // One partition per window, so the limit trips while the statement still
    // has partitions to fetch.
    command.env("FRANKEN_SNOWFLAKE_SOCK_PARTITION_CONCURRENCY", "1");
    let refused = h.finish(&args, command.output().expect("spawn"));
    assert_eq!(
        refused.envelope["error"]["code"],
        "FSNOW-3004",
        "{}",
        refused.context()
    );
    assert!(!capped.exists(), "a refused export leaves no file");
    let leftovers = fs::read_dir(&h.dir)
        .expect("harness dir")
        .flatten()
        .filter(|entry| entry.file_name().to_string_lossy().contains("fsnow-tmp"))
        .count();
    assert_eq!(leftovers, 0, "no temporary file is left behind");
    assert!(
        server
            .seen()
            .iter()
            .any(|s| s.method == "POST" && s.path() == format!("{SUBMIT_PATH}/{HANDLE}/cancel")),
        "the oversized statement was cancelled: {:?}",
        server.seen()
    );
}

#[test]
fn export_run_streams_gzip_text_and_records_its_content_encoding() {
    const HANDLE: &str = "01b2c3d4-0000-0000-0000-00000000f141";
    let cert = TestCert::mint();
    let server = MockServer::start(&cert, |request, _| {
        if request.is_submit() {
            return completed_multi(HANDLE);
        }
        match request.query("partition") {
            Some("1") => scenarios::gzip_partition(),
            Some("2") => MockHttpResponse::json(200, br#"{"data":[["5","epsilon"]]}"#.to_vec()),
            _ => not_found(),
        }
    });
    let h = Harness::new("gzip-export", &cert);
    for format in ["csv", "jsonl"] {
        let out = h.dir.join(format!("events.{format}.gz"));
        let out_arg = out.to_string_lossy().into_owned();
        let run = h.run(
            server.port,
            &[
                "export",
                "run",
                "--profile",
                "sock",
                "--sql",
                "select event_date, entity_id from events",
                "--format",
                format,
                "--compression",
                "gzip",
                "--out",
                &out_arg,
                "--json",
            ],
        );
        assert_eq!(run.exit, 0, "{}", run.context());
        assert_eq!(run.envelope["data"]["compression"], "gzip");
        assert_eq!(run.envelope["data"]["streamed"], true);
        let bytes = fs::read(&out).expect("gzip artifact");
        let decoded =
            franken_snowflake_export::gzip_decompress(&bytes).expect("complete gzip stream");
        let receipt: franken_snowflake_export::ExportReceipt =
            serde_json::from_value(run.envelope["data"]["export_receipt"].clone())
                .expect("export receipt");
        receipt
            .content_address
            .verify(&bytes)
            .expect("encoded-byte hash");
        assert_eq!(receipt.content_encoding.as_deref(), Some("gzip"));
        assert_eq!(receipt.row_count, Some(5));
        assert_eq!(run.envelope["data"]["bytes_written"], bytes.len());
        if format == "csv" {
            assert_eq!(decoded, b"EVENT_DATE,ENTITY_ID\n2020-01-01,ENTITY123\n2020-01-02,ENTITY124\n1970-01-04,gamma\n1970-01-05,delta\n1970-01-06,epsilon\n");
        } else {
            let rows: Vec<serde_json::Value> = String::from_utf8(decoded)
                .expect("utf8")
                .lines()
                .map(|line| serde_json::from_str(line).expect("JSON row"))
                .collect();
            assert_eq!(rows.len(), 5);
            assert_eq!(rows[0]["EVENT_DATE"], "2020-01-01");
            assert_eq!(rows[4]["ENTITY_ID"], "epsilon");
        }
        use franken_snowflake_core::adapter::SnowflakeDataLakeAdapter;
        let adapter = franken_snowflake_cli::adapter::LocalStoreAdapter::open_at(
            &h.dir.join("store"),
            Box::new(|_| None),
        )
        .expect("reopen store");
        let contract = adapter
            .content_export(&receipt.export_id)
            .expect("persisted export");
        assert_eq!(contract.data.content_encoding.as_deref(), Some("gzip"));
        assert_eq!(
            contract.data.content_address.digest_hex,
            receipt.content_address.digest_hex
        );
    }
}

/// `--progress` (reality-check bead E5): one JSON object per statement event
/// on stderr, while stdout stays the single envelope and the export is the
/// same bytes as without it.
#[test]
fn progress_events_go_to_stderr_and_change_nothing_else() {
    const HANDLE: &str = "01b2c3d4-0000-0000-0000-00000000f150";
    let cert = TestCert::mint();
    let server = MockServer::start(&cert, |request, before| {
        if request.is_submit() {
            return running(HANDLE);
        }
        if request.is_poll_of(HANDLE) {
            // Polls of this run only: the second export resubmits the handle.
            let polls = before
                .iter()
                .rev()
                .take_while(|seen| !seen.is_submit())
                .filter(|seen| seen.is_poll_of(HANDLE))
                .count();
            return if polls == 0 {
                running(HANDLE)
            } else {
                completed_multi(HANDLE)
            };
        }
        match request.query("partition") {
            Some("1") => scenarios::gzip_partition(),
            Some("2") => MockHttpResponse::json(200, br#"{"data":[["5","epsilon"]]}"#.to_vec()),
            _ => not_found(),
        }
    });
    let h = Harness::new("progress", &cert);
    let export = |name: &str, progress: bool| {
        let out = h.dir.join(name).to_string_lossy().into_owned();
        let mut args = vec![
            "export",
            "run",
            "--profile",
            "sock",
            "--sql",
            "select 1",
            "--format",
            "jsonl",
        ];
        if progress {
            args.push("--progress");
        }
        args.extend(["--out", out.as_str(), "--json"]);
        let run = h.run(server.port, &args);
        (run, fs::read(&out).unwrap_or_default())
    };
    let (quiet, quiet_bytes) = export("quiet.jsonl", false);
    let (loud, loud_bytes) = export("loud.jsonl", true);
    assert_eq!(quiet.exit, 0, "{}", quiet.context());
    assert_eq!(loud.exit, 0, "{}", loud.context());
    assert!(!quiet_bytes.is_empty());
    assert_eq!(
        quiet_bytes, loud_bytes,
        "--progress changes no output bytes"
    );
    assert!(
        quiet.stderr.trim().is_empty(),
        "no events unasked: {}",
        quiet.stderr
    );
    let events: Vec<serde_json::Value> = loud
        .stderr
        .lines()
        .map(|line| serde_json::from_str(line).expect("each stderr line is one JSON object"))
        .collect();
    let kinds: Vec<&str> = events
        .iter()
        .map(|event| event["event"].as_str().unwrap_or_default())
        .collect();
    assert_eq!(
        kinds,
        [
            "submitted",
            "polled",
            "polled",
            "partition_fetched",
            "partition_fetched",
            "partition_fetched",
            "completed"
        ],
        "{}",
        loud.stderr
    );
    assert_eq!(events[0]["running"], true);
    assert_eq!(events[0]["statement_handle"], HANDLE);
    assert_eq!(events[3]["index"], 0);
    assert_eq!(events[3]["rows"], 2);
    assert_eq!(events[4]["index"], 1);
    assert_eq!(events[4]["rows"], 2);
    assert_eq!(events[5]["index"], 2);
    assert_eq!(events[5]["rows"], 1);
    assert_eq!(events[6]["rows"], 5);
    assert_eq!(events[6]["partitions"], 3);
    assert!(events.iter().all(|event| event["elapsed_ms"].is_u64()));
}

mod workload_identity {
    use super::*;

    // Structurally valid, deliberately non-cryptographic JWTs for the loopback
    // mock only. The payloads expire in 2100; Snowflake, not this client, is
    // responsible for verifying a real provider's signature and identity.
    const TOKEN_FIRST: &str = concat!(
        "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.",
        "eyJleHAiOjQxMDI0NDQ4MDAsImlhdCI6MTcwMDAwMDAwMCwiaXNzIjoiaHR0cHM6Ly9pc3N1ZXIuaW52YWxpZCIsInN1YiI6InNvY2tldC13aWYtZmlyc3QiLCJhdWQiOiJzbm93Zmxha2Vjb21wdXRpbmcuY29tIn0.",
        "bm90LWEtcmVhbC1zaWduYXR1cmUtc29ja2V0LXdpZi10ZXN0"
    );
    const TOKEN_SECOND: &str = concat!(
        "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.",
        "eyJleHAiOjQxMDI0NDQ4MDAsImlhdCI6MTcwMDAwMDAwMSwiaXNzIjoiaHR0cHM6Ly9pc3N1ZXIuaW52YWxpZCIsInN1YiI6InNvY2tldC13aWYtc2Vjb25kIiwiYXVkIjoic25vd2ZsYWtlY29tcHV0aW5nLmNvbSJ9.",
        "bm90LWEtcmVhbC1zaWduYXR1cmUtc29ja2V0LXdpZi10ZXN0"
    );
    const TOKEN_EXPIRED: &str = concat!(
        "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.",
        "eyJleHAiOjEsImlhdCI6MCwiaXNzIjoiaHR0cHM6Ly9pc3N1ZXIuaW52YWxpZCIsInN1YiI6InNvY2tldC13aWYtZXhwaXJlZCJ9.",
        "bm90LWEtcmVhbC1zaWduYXR1cmUtc29ja2V0LXdpZi10ZXN0"
    );
    const TOKEN_WITHOUT_EXP: &str = concat!(
        "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.",
        "eyJzdWIiOiJzb2NrZXQtd2lmLW1pc3NpbmctZXhwIn0.",
        "bm90LWEtcmVhbC1zaWduYXR1cmUtc29ja2V0LXdpZi10ZXN0"
    );
    const TOKEN_TYPE: &str = "WORKLOAD_IDENTITY_FEDERATION";

    fn command(harness: &Harness, port: u16, args: &[&str]) -> Command {
        let mut command = harness.command(port, args);
        command
            .env("FRANKEN_SNOWFLAKE_SOCK_AUTH", "workload_identity")
            .env(
                "FRANKEN_SNOWFLAKE_CAPTURE_DIR",
                harness.dir.join("store").join("wif-transcripts"),
            )
            .env_remove("FRANKEN_SNOWFLAKE_SOCK_PAT");
        command
    }

    /// Check raw process output before the normal harness records artifacts or
    /// parses the envelope. Credential input files live outside the store;
    /// every receipt/cache/log file written by the binary is checked here.
    fn finish(harness: &Harness, args: &[&str], output: Output, secrets: &[&str]) -> Run {
        for secret in secrets.iter().filter(|secret| !secret.is_empty()) {
            assert!(
                !String::from_utf8_lossy(&output.stdout).contains(*secret),
                "workload identity credential leaked to stdout"
            );
            assert!(
                !String::from_utf8_lossy(&output.stderr).contains(*secret),
                "workload identity credential leaked to stderr"
            );
            for file in files_under(&harness.dir.join("store")) {
                let bytes = fs::read(&file).expect("read persisted WIF output");
                assert!(
                    !String::from_utf8_lossy(&bytes).contains(*secret),
                    "workload identity credential leaked into {}",
                    file.display()
                );
            }
        }
        harness.finish(args, output)
    }

    fn receipt(
        harness: &Harness,
        server: &MockServer,
        run: &Run,
        secrets: &[&str],
    ) -> serde_json::Value {
        let hash = run.envelope["receipt_hash"]
            .as_str()
            .expect("the executed query records a receipt");
        let before = server.seen().len();
        let args = ["receipt", "show", hash, "--json"];
        let shown = finish(
            harness,
            &args,
            harness
                .command(server.port, &args)
                .output()
                .expect("show the WIF query receipt"),
            secrets,
        );
        assert_eq!(shown.exit, 0, "{}", shown.context());
        assert_eq!(shown.envelope["ok"], true, "{}", shown.context());
        assert_eq!(server.seen().len(), before, "receipt lookup stays offline");
        let receipt = shown.envelope["data"]["receipt"].clone();
        assert!(receipt.is_object(), "{}", shown.context());
        receipt
    }

    fn assert_authorization(request: &Seen, provider: &str, token: &str) {
        assert_eq!(
            request.header("Authorization"),
            Some(format!("Bearer WIF.{provider}.{token}").as_str())
        );
        assert_eq!(
            request.header("X-Snowflake-Authorization-Token-Type"),
            Some(TOKEN_TYPE)
        );
        assert!(
            !String::from_utf8_lossy(&request.body).contains(token),
            "the provider token belongs only in the authorization header"
        );
        assert!(!request.target.contains(token));
    }

    fn unauthorized(request: &Seen) -> MockHttpResponse {
        // Even an upstream response echoing the rejected credential must not
        // copy it into the CLI's error, logs, receipt, or captured transcript.
        // Omit the Bearer/WIF prefix to exercise the active-token leak guard.
        let token = request
            .header("Authorization")
            .and_then(|value| value.strip_prefix("Bearer WIF."))
            .and_then(|value| value.split_once('.'))
            .map(|(_, token)| token)
            .unwrap_or("missing attestation");
        json(
            401,
            &serde_json::json!({
                "code": "390144",
                "message": format!("provider rejected {token}"),
            }),
        )
    }

    #[test]
    fn providers_send_documented_wif_headers_directly_to_the_sql_api() {
        const HANDLE: &str = "01b2c3d4-0000-0000-0000-00000000f161";
        let cert = TestCert::mint();
        for (provider, wire_provider, lane, source, refresh) in [
            ("aws", "AWS", "workload_identity", "WIF_TOKEN", "0"),
            ("azure", "AZURE", "oidc", "WIF_TOKEN_FILE", "3600"),
            (
                "gcp",
                "GCP",
                "workload_identity_federation",
                "OIDC_TOKEN",
                "60",
            ),
            ("oidc", "OIDC", "workload_identity", "OIDC_TOKEN_FILE", "60"),
        ] {
            let server = MockServer::start(&cert, |request, _| {
                if request.is_submit() {
                    completed_single(HANDLE)
                } else {
                    not_found()
                }
            });
            let harness = Harness::new(&format!("wif-{provider}"), &cert);
            let args = [
                "query",
                "run",
                "--profile",
                "sock",
                "--sql",
                "select 1",
                "--json",
            ];
            let mut invocation = command(&harness, server.port, &args);
            invocation
                .env("FRANKEN_SNOWFLAKE_SOCK_AUTH", lane)
                .env("FRANKEN_SNOWFLAKE_SOCK_WIF_PROVIDER", provider)
                .env(
                    "FRANKEN_SNOWFLAKE_SOCK_WIF_REFRESH_BEFORE_EXPIRY_SECONDS",
                    refresh,
                );
            let source_name = format!("FRANKEN_SNOWFLAKE_SOCK_{source}");
            if source.ends_with("_FILE") {
                let token_file = harness.dir.join("projected-wif.jwt");
                fs::write(&token_file, format!("{TOKEN_FIRST}\n")).expect("project token file");
                invocation.env(source_name, token_file);
            } else {
                invocation.env(source_name, TOKEN_FIRST);
            }
            let run = finish(
                &harness,
                &args,
                invocation.output().expect("run WIF query"),
                &[TOKEN_FIRST],
            );
            assert_eq!(run.exit, 0, "{provider}: {}", run.context());
            assert_eq!(run.envelope["data_source"], "live", "{}", run.context());
            assert_eq!(run.envelope["statement_handle"], HANDLE);
            assert!(
                files_under(&harness.dir.join("store").join("wif-transcripts"))
                    .iter()
                    .any(|path| path
                        .extension()
                        .is_some_and(|extension| extension == "json")),
                "the successful WIF request must produce a redacted transcript"
            );
            let seen = server.seen();
            assert_eq!(seen.len(), 1, "one direct SQL API request for {provider}");
            assert!(seen[0].is_submit(), "no token exchange is allowed");
            assert_authorization(&seen[0], wire_provider, TOKEN_FIRST);
            assert!(seen[0].query("requestId").is_some());
            let body = seen[0].body_json();
            assert_eq!(body["statement"], "select 1");
            assert_eq!(body["warehouse"], "SOCK_WH");
            assert_eq!(body["parameters"]["MULTI_STATEMENT_COUNT"], "1");
            for forbidden in ["assertion", "grant_type", "token", "client_id", "scope"] {
                assert!(
                    body.get(forbidden).is_none(),
                    "{forbidden} reached the SQL API body"
                );
            }
            let receipt = receipt(&harness, &server, &run, &[TOKEN_FIRST]);
            assert_eq!(receipt["statement_handle"], HANDLE);
        }
    }

    fn rotating_poll(reject_retry: bool) {
        const HANDLE: &str = "01b2c3d4-0000-0000-0000-00000000f162";
        let cert = TestCert::mint();
        let harness = Harness::new(
            if reject_retry {
                "wif-second-401"
            } else {
                "wif-rotation"
            },
            &cert,
        );
        let token_file = harness.dir.join("projected-wif.jwt");
        fs::write(&token_file, TOKEN_FIRST).expect("project the first provider token");
        let rotated_file = token_file.clone();
        let server = MockServer::start(&cert, move |request, before| {
            if request.is_submit() {
                return running(HANDLE);
            }
            if request.is_poll_of(HANDLE) {
                let polls = before.iter().filter(|seen| seen.is_poll_of(HANDLE)).count();
                if polls == 0 {
                    fs::write(&rotated_file, format!("{TOKEN_SECOND}\n"))
                        .expect("rotate the projected token before sending 401");
                    return unauthorized(request);
                }
                return if reject_retry {
                    unauthorized(request)
                } else {
                    completed_single(HANDLE)
                };
            }
            if request.method == "POST"
                && request.path() == format!("{SUBMIT_PATH}/{HANDLE}/cancel")
            {
                return cancelled(request);
            }
            not_found()
        });
        let args = [
            "query",
            "run",
            "--profile",
            "sock",
            "--sql",
            "select 1",
            "--json",
        ];
        let mut invocation = command(&harness, server.port, &args);
        invocation
            .env("FRANKEN_SNOWFLAKE_SOCK_WIF_PROVIDER", "oidc")
            .env("FRANKEN_SNOWFLAKE_SOCK_WIF_TOKEN_FILE", token_file)
            .env(
                "FRANKEN_SNOWFLAKE_SOCK_WIF_REFRESH_BEFORE_EXPIRY_SECONDS",
                "0",
            );
        let run = finish(
            &harness,
            &args,
            invocation
                .output()
                .expect("run with a rotating provider token"),
            &[TOKEN_FIRST, TOKEN_SECOND],
        );
        if reject_retry {
            assert_ne!(run.exit, 0, "{}", run.context());
            assert_eq!(run.envelope["ok"], false, "{}", run.context());
            assert_eq!(
                run.envelope["error"]["code"],
                "FSNOW-2004",
                "{}",
                run.context()
            );
            assert!(
                run.envelope["error"]["message"]
                    .as_str()
                    .is_some_and(|message| message.contains("rejected again")),
                "{}",
                run.context()
            );
        } else {
            assert_eq!(run.exit, 0, "{}", run.context());
            assert_eq!(run.envelope["ok"], true, "{}", run.context());
        }

        let seen = server.seen();
        let submits: Vec<_> = seen.iter().filter(|request| request.is_submit()).collect();
        let polls: Vec<_> = seen
            .iter()
            .filter(|request| request.is_poll_of(HANDLE))
            .collect();
        let cancels: Vec<_> = seen
            .iter()
            .filter(|request| request.path() == format!("{SUBMIT_PATH}/{HANDLE}/cancel"))
            .collect();
        assert_eq!(
            submits.len(),
            1,
            "refresh must never repeat the accepted submit"
        );
        assert_eq!(polls.len(), 2, "the rejected GET has exactly one retry");
        assert_authorization(submits[0], "OIDC", TOKEN_FIRST);
        assert_authorization(polls[0], "OIDC", TOKEN_FIRST);
        assert_authorization(polls[1], "OIDC", TOKEN_SECOND);
        assert_eq!(polls[0].target, polls[1].target);
        assert_eq!(cancels.len(), usize::from(reject_retry));
        for cancel in &cancels {
            assert_authorization(cancel, "OIDC", TOKEN_SECOND);
        }
        assert_eq!(
            seen.len(),
            submits.len() + polls.len() + cancels.len(),
            "WIF refresh must not call an OAuth or provider exchange endpoint"
        );
        let receipt = receipt(&harness, &server, &run, &[TOKEN_FIRST, TOKEN_SECOND]);
        assert_eq!(receipt["statement_handle"], HANDLE);
    }

    #[test]
    fn a_poll_401_rereads_the_rotated_token_file_without_resubmitting() {
        rotating_poll(false);
    }

    #[test]
    fn a_second_poll_401_refuses_and_cancels_the_accepted_statement() {
        rotating_poll(true);
    }

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum RefreshedCancel {
        Acknowledge,
        Reject,
        Stall,
    }

    fn rotating_cancel(response: RefreshedCancel) {
        const HANDLE: &str = "01b2c3d4-0000-0000-0000-00000000f256";
        let cert = TestCert::mint();
        let harness = Harness::new("wif-cancel-refresh", &cert);
        let token_file = harness.dir.join("projected-wif-cancel.jwt");
        fs::write(&token_file, TOKEN_FIRST).expect("project the first provider token");
        let rotated_file = token_file.clone();
        let server = MockServer::start(&cert, move |request, before| {
            if request.method != "POST"
                || request.path() != format!("{SUBMIT_PATH}/{HANDLE}/cancel")
            {
                return not_found();
            }
            if before.is_empty() {
                if response == RefreshedCancel::Stall {
                    // Spend most of the ten-second total bound before refresh.
                    // Restarting it for the second POST would take >=16 s.
                    std::thread::sleep(Duration::from_secs(6));
                }
                fs::write(&rotated_file, format!("{TOKEN_SECOND}\n"))
                    .expect("rotate the projected token before rejecting cancel");
                return unauthorized(request);
            }
            match response {
                RefreshedCancel::Acknowledge => cancelled(request),
                RefreshedCancel::Reject => unauthorized(request),
                RefreshedCancel::Stall => unanswered(),
            }
        });
        let args = ["query", "cancel", HANDLE, "--profile", "sock", "--json"];
        let started = Instant::now();
        let run = finish(
            &harness,
            &args,
            command(&harness, server.port, &args)
                .env("FRANKEN_SNOWFLAKE_SOCK_WIF_PROVIDER", "oidc")
                .env("FRANKEN_SNOWFLAKE_SOCK_WIF_TOKEN_FILE", token_file)
                .env(
                    "FRANKEN_SNOWFLAKE_SOCK_WIF_REFRESH_BEFORE_EXPIRY_SECONDS",
                    "0",
                )
                .output()
                .expect("cancel with a rotating provider token"),
            &[TOKEN_FIRST, TOKEN_SECOND],
        );
        match response {
            RefreshedCancel::Acknowledge => {
                assert_eq!(run.exit, 0, "{}", run.context());
                assert_eq!(run.envelope["ok"], true);
                assert_eq!(run.envelope["data"]["acknowledged"], true);
            }
            RefreshedCancel::Reject => {
                assert_eq!(run.exit, 3, "{}", run.context());
                assert_eq!(run.envelope["ok"], false);
                assert_eq!(run.envelope["error"]["code"], "FSNOW-2004");
                assert_eq!(run.envelope["statement_handle"], HANDLE);
                assert_eq!(run.envelope["data"]["cancel_status"], "unauthorized");
                assert_eq!(run.envelope["data"]["acknowledged"], false);
                assert!(run.envelope["data"]["audit_event_id"].is_string());
            }
            RefreshedCancel::Stall => {
                assert!(
                    started.elapsed() < Duration::from_secs(14),
                    "refresh must not restart the original ten-second bound"
                );
                assert_eq!(run.exit, 5, "{}", run.context());
                assert_eq!(run.envelope["ok"], false);
                assert_eq!(run.envelope["outcome_kind"], "timeout");
                assert_eq!(run.envelope["error"]["code"], "FSNOW-5004");
                assert_eq!(run.envelope["statement_handle"], HANDLE);
                assert_ne!(run.envelope["data"]["acknowledged"], true);
            }
        }
        let seen = server.seen();
        assert_eq!(seen.len(), 2, "only the rejected cancel and one retry");
        assert_authorization(&seen[0], "OIDC", TOKEN_FIRST);
        assert_authorization(&seen[1], "OIDC", TOKEN_SECOND);
        assert_eq!(seen[0].target, seen[1].target);
        for request in &seen {
            assert_eq!(request.method, "POST");
            assert_eq!(request.path(), format!("{SUBMIT_PATH}/{HANDLE}/cancel"));
            assert!(request.body.is_empty(), "refresh must never submit SQL");
        }
    }

    #[test]
    fn a_cancel_401_rereads_the_rotated_token_file_and_retries_the_same_handle() {
        rotating_cancel(RefreshedCancel::Acknowledge);
    }

    #[test]
    fn a_second_cancel_401_is_credential_expired_without_another_request() {
        rotating_cancel(RefreshedCancel::Reject);
    }

    #[test]
    fn a_cancel_refresh_shares_the_original_deadline_when_the_retry_stalls() {
        rotating_cancel(RefreshedCancel::Stall);
    }

    #[test]
    fn invalid_credentials_and_exchange_settings_refuse_before_network() {
        let cert = TestCert::mint();
        let server = MockServer::start(&cert, |_, _| completed_single("must-not-submit"));
        let harness = Harness::new("wif-preflight", &cert);
        let token_file = harness.dir.join("projected-wif.jwt");
        fs::write(&token_file, TOKEN_FIRST).expect("project a valid token");
        let token_path = token_file.to_string_lossy().into_owned();
        let parts: Vec<_> = TOKEN_FIRST.split('.').collect();
        let unsigned = format!(
            "eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.{}.{}",
            parts[1], parts[2]
        );
        let empty_signature = format!("{}.{}.", parts[0], parts[1]);
        type Case = (
            &'static str,
            Vec<(&'static str, Option<String>)>,
            Option<&'static str>,
        );
        let mut cases: Vec<Case> = vec![
            (
                "expired",
                vec![("WIF_TOKEN", Some(TOKEN_EXPIRED.to_owned()))],
                Some("FSNOW-2004"),
            ),
            (
                "malformed",
                vec![("WIF_TOKEN", Some("malformed-wif-secret-canary".to_owned()))],
                Some("FSNOW-2003"),
            ),
            (
                "unsigned",
                vec![("WIF_TOKEN", Some(unsigned))],
                Some("FSNOW-2003"),
            ),
            (
                "empty signature",
                vec![("WIF_TOKEN", Some(empty_signature))],
                Some("FSNOW-2003"),
            ),
            (
                "missing expiry",
                vec![("WIF_TOKEN", Some(TOKEN_WITHOUT_EXP.to_owned()))],
                Some("FSNOW-2003"),
            ),
            (
                "missing provider",
                vec![("WIF_PROVIDER", None)],
                Some("FSNOW-2002"),
            ),
            (
                "unknown provider",
                vec![("WIF_PROVIDER", Some("unknown".to_owned()))],
                Some("FSNOW-2002"),
            ),
            (
                "missing token",
                vec![("WIF_TOKEN", None)],
                Some("FSNOW-2003"),
            ),
            (
                "env and file",
                vec![("WIF_TOKEN_FILE", Some(token_path.clone()))],
                Some("FSNOW-2002"),
            ),
            (
                "two env aliases",
                vec![("OIDC_TOKEN", Some(TOKEN_SECOND.to_owned()))],
                Some("FSNOW-2002"),
            ),
            (
                "env and file alias",
                vec![("OIDC_TOKEN_FILE", Some(token_path.clone()))],
                Some("FSNOW-2002"),
            ),
            (
                "two file aliases",
                vec![
                    ("WIF_TOKEN", None),
                    ("WIF_TOKEN_FILE", Some(token_path.clone())),
                    ("OIDC_TOKEN_FILE", Some(token_path)),
                ],
                Some("FSNOW-2002"),
            ),
        ];
        for field in [
            "OIDC_TOKEN_URL",
            "TOKEN_URL",
            "OIDC_SCOPE",
            "OIDC_CLIENT_ID",
            "OIDC_REFRESH_BEFORE_EXPIRY_SECONDS",
        ] {
            let value = if field.ends_with("TOKEN_URL") {
                format!(
                    "https://127.0.0.1:{}/oauth/token-request?canary=wif-exchange-secret-canary",
                    server.port
                )
            } else if field.ends_with("SECONDS") {
                "60".to_owned()
            } else {
                "wif-exchange-secret-canary".to_owned()
            };
            cases.push((field, vec![(field, Some(value))], Some("FSNOW-2002")));
        }
        for (label, value) in [
            ("negative refresh window", "-1"),
            ("excessive refresh window", "3601"),
            ("non-numeric refresh window", "not-a-number"),
        ] {
            cases.push((
                label,
                vec![("WIF_REFRESH_BEFORE_EXPIRY_SECONDS", Some(value.to_owned()))],
                Some("FSNOW-2002"),
            ));
        }
        let args = [
            "query",
            "run",
            "--profile",
            "sock",
            "--sql",
            "select 1",
            "--json",
        ];
        for (label, settings, expected_code) in cases {
            let mut invocation = command(&harness, server.port, &args);
            invocation
                .env("FRANKEN_SNOWFLAKE_SOCK_WIF_PROVIDER", "oidc")
                .env("FRANKEN_SNOWFLAKE_SOCK_WIF_TOKEN", TOKEN_FIRST);
            for (suffix, value) in &settings {
                let name = format!("FRANKEN_SNOWFLAKE_SOCK_{suffix}");
                if let Some(value) = value {
                    invocation.env(name, value);
                } else {
                    invocation.env_remove(name);
                }
            }
            let mut secrets = vec![
                TOKEN_FIRST,
                TOKEN_SECOND,
                TOKEN_EXPIRED,
                TOKEN_WITHOUT_EXP,
                "wif-exchange-secret-canary",
            ];
            secrets.extend(settings.iter().filter_map(|(suffix, value)| {
                suffix
                    .ends_with("_TOKEN")
                    .then_some(value.as_deref())
                    .flatten()
            }));
            let run = finish(
                &harness,
                &args,
                invocation.output().expect("run invalid WIF configuration"),
                &secrets,
            );
            assert_ne!(run.exit, 0, "{label}: {}", run.context());
            assert_eq!(run.envelope["ok"], false, "{label}: {}", run.context());
            if let Some(code) = expected_code {
                assert_eq!(
                    run.envelope["error"]["code"],
                    code,
                    "{label}: {}",
                    run.context()
                );
            } else {
                assert!(
                    run.envelope["error"]["code"]
                        .as_str()
                        .is_some_and(|code| code.starts_with("FSNOW-2")),
                    "{label}: {}",
                    run.context()
                );
            }
            assert!(
                server.seen().is_empty(),
                "{label} must be refused before any SQL API or token-exchange request"
            );
            assert_eq!(
                server.accepted_connections(),
                0,
                "{label} must be refused before opening a TCP connection"
            );
        }
    }
}
