//! Receipt-backed recovery through the real CLI, HTTP client, TLS, and store.
//! The mock models request-ID deduplication; this is offline wire evidence,
//! not a claim that a credentialed Snowflake account was exercised.

#![cfg(all(feature = "testkit-endpoint", unix))]
#![allow(clippy::expect_used, clippy::unwrap_used, clippy::panic)]

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::atomic::{AtomicU8, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use asupersync::http::h1::server::{HostPolicy, Http1Config, Http1Server};
use asupersync::http::{Request, Response};
use asupersync::net::TcpListener;
use asupersync::runtime::RuntimeBuilder;
use asupersync::tls::{CertificateChain, PrivateKey, TlsAcceptorBuilder};
use franken_snowflake_cache::{CacheBackend, FileCache};
use franken_snowflake_testkit::mock::scenarios;

const BIN: &str = env!("CARGO_BIN_EXE_franken-snowflake");
const PATH: &str = "/api/v2/statements";
const HANDLE: &str = "01b2c3d4-0000-0000-0000-000000000002";
const PAT: &str = "sfpat_recoveryCanaryToken0123456789";
const BINDING: &str = "recovery-bind-value-must-stay-private-8675309";

#[derive(Clone)]
struct Seen {
    method: String,
    target: String,
    body: Vec<u8>,
}

impl Seen {
    fn query(&self, key: &str) -> Option<&str> {
        self.target.split_once('?')?.1.split('&').find_map(|part| {
            let (name, value) = part.split_once('=')?;
            (name == key).then_some(value)
        })
    }

    fn submit(&self) -> bool {
        self.method == "POST" && self.target.split('?').next() == Some(PATH)
    }
}

struct Harness {
    port: u16,
    dir: PathBuf,
    ca: PathBuf,
    phase: Arc<AtomicU8>,
    seen: Arc<Mutex<Vec<Seen>>>,
    executions: Arc<Mutex<BTreeSet<String>>>,
}

impl Harness {
    fn new(batch: bool) -> Self {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "fsnow-recovery-{}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed),
        ));
        fs::create_dir_all(dir.join("store")).unwrap();
        let cert = rcgen::generate_simple_self_signed(vec!["127.0.0.1".to_owned()]).unwrap();
        let ca = dir.join("ca.pem");
        fs::write(&ca, cert.cert.pem()).unwrap();
        let acceptor = Arc::new(
            TlsAcceptorBuilder::new(
                CertificateChain::from_pem(cert.cert.pem().as_bytes()).unwrap(),
                PrivateKey::from_pem(cert.signing_key.serialize_pem().as_bytes()).unwrap(),
            )
            .alpn_protocols(vec![b"http/1.1".to_vec()])
            .build()
            .unwrap(),
        );
        let phase = Arc::new(AtomicU8::new(0));
        let seen = Arc::new(Mutex::new(Vec::<Seen>::new()));
        let executions = Arc::new(Mutex::new(BTreeSet::new()));
        let server_phase = Arc::clone(&phase);
        let log = Arc::clone(&seen);
        let accepted_ids = Arc::clone(&executions);
        let (send, receive) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let runtime = RuntimeBuilder::current_thread().build().unwrap();
            let tasks = runtime.handle();
            runtime.block_on(async move {
                let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
                let port = listener.local_addr().unwrap().port();
                send.send(port).unwrap();
                while let Ok((tcp, _)) = listener.accept().await {
                    let acceptor = Arc::clone(&acceptor);
                    let phase = Arc::clone(&server_phase);
                    let log = Arc::clone(&log);
                    let accepted_ids = Arc::clone(&accepted_ids);
                    drop(tasks.spawn_local(async move {
                        let Ok(tls) = acceptor.accept(tcp).await else { return; };
                        let handler = move |request: Request| {
                            let seen = Seen { method: request.method.as_str().to_owned(), target: request.uri, body: request.body };
                            let current = phase.load(Ordering::SeqCst);
                            let mut response = if !seen.submit() {
                                Some(Response::new(404, "Not Found", b"{}".to_vec()))
                            } else if current < 2 && seen.query("async") == Some("true") {
                                // The bounded recovery of the lost initial response
                                // also cannot learn a handle. Phase 1 repeats that
                                // failure for the explicit recovery command.
                                Some(Response::new(404, "Not Found", b"{\"code\":\"390001\",\"message\":\"temporarily unavailable\"}".to_vec()))
                            } else {
                                accepted_ids.lock().unwrap().insert(seen.query("requestId").unwrap().to_owned());
                                if current == 0 {
                                    None // accepted, but its response never arrives
                                } else {
                                    let mut body: serde_json::Value = serde_json::from_slice(
                                        if batch { scenarios::RESP_200_MULTI_STATEMENT } else { scenarios::RESP_202_RUNNING }
                                    ).unwrap();
                                    body["statementHandle"] = HANDLE.into();
                                    body["statementStatusUrl"] = format!("{PATH}/{HANDLE}").into();
                                    if batch {
                                        body["statementHandles"] = serde_json::json!([
                                            "01b2c3d4-0000-0000-0000-000000000003",
                                            "01b2c3d4-0000-0000-0000-000000000004",
                                        ]);
                                    }
                                    Some(Response::new(if batch { 200 } else { 202 }, "OK", body.to_string().into_bytes()))
                                }
                            };
                            log.lock().unwrap().push(seen);
                            std::future::poll_fn(move |_| response.take().map_or(std::task::Poll::Pending, std::task::Poll::Ready))
                        };
                        let config = Http1Config::default().keep_alive(false)
                            .host_policy(HostPolicy::allow_list(vec![format!("127.0.0.1:{port}"), "127.0.0.1".to_owned()]));
                        let _ = Http1Server::with_config(handler, config).serve(tls).await;
                    }));
                }
            });
        });
        let port = receive.recv_timeout(Duration::from_secs(30)).unwrap();
        Self {
            port,
            dir,
            ca,
            phase,
            seen,
            executions,
        }
    }

    fn command(&self, args: &[&str]) -> Command {
        let mut command = Command::new(BIN);
        command
            .args(args)
            .env_clear()
            .env("FRANKEN_SNOWFLAKE_DATA_DIR", self.dir.join("store"))
            .env("FRANKEN_SNOWFLAKE_TESTKIT_ENDPOINT", "1")
            .env(
                "FRANKEN_SNOWFLAKE_REC_ACCOUNT",
                format!("https://127.0.0.1:{}", self.port),
            )
            .env("FRANKEN_SNOWFLAKE_REC_USER", "REC_USER")
            .env("FRANKEN_SNOWFLAKE_REC_AUTH", "pat")
            .env("FRANKEN_SNOWFLAKE_REC_WAREHOUSE", "REC_WH")
            .env("FRANKEN_SNOWFLAKE_REC_DATABASE", "DB")
            .env("FRANKEN_SNOWFLAKE_REC_SCHEMA", "PUBLIC")
            .env("FRANKEN_SNOWFLAKE_REC_ROLE", "READER")
            .env("FRANKEN_SNOWFLAKE_REC_PAT", PAT)
            .env("FRANKEN_SNOWFLAKE_REC_CA_BUNDLE", &self.ca)
            .env(
                "REC_BINDINGS",
                serde_json::json!({"1": {"type": "TEXT", "value": BINDING}}).to_string(),
            );
        command
    }

    fn finish(&self, output: Output) -> serde_json::Value {
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        for secret in [PAT, BINDING] {
            assert!(
                !stdout.contains(secret) && !stderr.contains(secret),
                "a secret appeared in process output"
            );
            assert_private(&self.dir.join("store"), secret);
        }
        let envelope: serde_json::Value = serde_json::from_str(&stdout)
            .unwrap_or_else(|error| panic!("invalid envelope ({error}): {stdout}\n{stderr}"));
        if envelope["ok"] == true {
            assert_eq!(output.status.code(), Some(0), "{envelope}");
        }
        envelope
    }

    fn run(&self, args: &[&str]) -> serde_json::Value {
        self.finish(self.command(args).output().unwrap())
    }

    fn receipt(&self, hash: &str) -> serde_json::Value {
        let shown = self.run(&["receipt", "show", hash, "--json"]);
        assert_eq!(shown["ok"], true, "{shown}");
        shown["data"]["receipt"].clone()
    }

    fn lose_response(&self, sql: &str, batch: bool) -> String {
        let mut args = vec![
            "query",
            "run",
            "--profile",
            "rec",
            "--sql",
            sql,
            "--query-tag",
            "original-recovery-query-tag",
            "--json",
        ];
        args.extend(if batch {
            vec!["--allow-multiple-statements"]
        } else {
            vec!["--bindings-env", "REC_BINDINGS"]
        });
        let child = self
            .command(&args)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let mut child = ChildGuard(Some(child));
        let deadline = Instant::now() + Duration::from_secs(20);
        while self.seen.lock().unwrap().is_empty() {
            assert!(Instant::now() < deadline, "initial submit did not arrive");
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(
            Command::new("kill")
                .args(["-INT", &child.0.as_ref().unwrap().id().to_string()])
                .status()
                .unwrap()
                .success()
        );
        let output = child.0.take().unwrap().wait_with_output().unwrap();
        assert_eq!(output.status.code(), Some(130));
        let result = self.finish(output);
        assert_eq!(result["outcome_kind"], "cancelled", "{result}");
        assert_eq!(
            result["data"]["submission"]["submission_status"], "unconfirmed",
            "{result}"
        );
        assert!(result["data"]["submission"]["accepted_by_snowflake"].is_null());
        let receipt_hash = result["receipt_hash"].as_str().unwrap().to_owned();
        let hint = result["safe_next_commands"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(serde_json::Value::as_str)
            .find(|command| command.contains("query recover"))
            .expect("uncertain raw read points to receipt-backed recovery");
        assert!(hint.contains(&receipt_hash));
        assert!(hint.contains("--sql '<original-sql>'"));
        assert!(hint.contains("--statement-timeout 60"));
        assert!(hint.contains("--role READER"));
        assert!(hint.contains("--warehouse REC_WH"));
        assert_eq!(hint.contains("--allow-multiple-statements"), batch);
        assert_eq!(
            hint.contains("--bindings-env '<original-bindings-env>'"),
            !batch
        );
        receipt_hash
    }
}

struct ChildGuard(Option<Child>);
impl Drop for ChildGuard {
    fn drop(&mut self) {
        if let Some(child) = &mut self.0 {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

fn assert_private(path: &Path, secret: &str) {
    if path.is_dir() {
        for entry in fs::read_dir(path).unwrap() {
            assert_private(&entry.unwrap().path(), secret);
        }
    } else {
        assert!(
            !String::from_utf8_lossy(&fs::read(path).unwrap()).contains(secret),
            "secret leaked into {}",
            path.display()
        );
    }
}

#[test]
fn lost_response_reads_and_batches_recover_the_original_request_without_polling() {
    for batch in [false, true] {
        let harness = Harness::new(batch);
        let sql = if batch {
            "SELECT 1; SELECT 2"
        } else {
            "SELECT ?"
        };
        let source_hash = harness.lose_response(sql, batch);
        let source = harness.receipt(&source_hash);
        harness.phase.store(2, Ordering::SeqCst);
        let mut args = vec![
            "query",
            "recover",
            &source_hash,
            "--profile",
            "rec",
            "--sql",
            sql,
            "--json",
        ];
        args.extend(if batch {
            vec!["--allow-multiple-statements"]
        } else {
            vec!["--bindings-env", "REC_BINDINGS"]
        });
        let recovered = harness.run(&args);
        assert_eq!(recovered["ok"], true, "{recovered}");
        assert_eq!(recovered["command_id"], "query.recover");
        assert_eq!(recovered["data"]["source_receipt_id"], source_hash);
        assert_eq!(recovered["data"]["request_id_reused"], true);
        assert_eq!(recovered["data"]["rows_included"], false);
        assert_eq!(
            recovered["data"]["statement_status"],
            if batch { "completed" } else { "running" }
        );
        assert_eq!(
            recovered["data"]["sql_api_request_id"],
            source["sql_api_request_id"]
        );
        assert_eq!(
            recovered["data"]["statement_count"],
            if batch { 2 } else { 1 }
        );
        let receipt = harness.receipt(recovered["receipt_hash"].as_str().unwrap());
        assert_eq!(receipt["extra"]["source_receipt_id"], source_hash);
        assert_eq!(
            receipt["request_fingerprint"],
            source["request_fingerprint"]
        );
        assert_eq!(receipt["session"], source["session"]);
        let seen = harness.seen.lock().unwrap();
        assert!(
            seen.len() >= 3,
            "original, bounded recovery, and explicit recovery"
        );
        assert!(
            seen.iter().all(Seen::submit),
            "handoff must not poll, fetch, or cancel"
        );
        assert!(seen.iter().all(|request| request.body == seen[0].body));
        assert!(
            seen.iter()
                .all(|request| request.query("requestId") == seen[0].query("requestId"))
        );
        let last = seen.last().unwrap();
        assert_eq!(last.query("retry"), Some("true"));
        assert_eq!(last.query("async"), Some("true"));
        assert_eq!(harness.executions.lock().unwrap().len(), 1);
    }
}

#[test]
fn failed_recovery_receipts_keep_the_source_link_and_can_be_recovered_again() {
    let harness = Harness::new(false);
    let source = harness.lose_response("SELECT ?", false);
    harness.phase.store(1, Ordering::SeqCst);
    let failed = harness.run(&[
        "query",
        "recover",
        &source,
        "--profile",
        "rec",
        "--sql",
        "SELECT ?",
        "--bindings-env",
        "REC_BINDINGS",
        "--json",
    ]);
    assert_eq!(failed["ok"], false, "{failed}");
    assert_eq!(failed["data"]["source_receipt_id"], source);
    assert_eq!(
        failed["data"]["submission"]["submission_status"],
        "unconfirmed"
    );
    let failure_hash = failed["receipt_hash"].as_str().unwrap();
    assert!(
        failed["safe_next_commands"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(serde_json::Value::as_str)
            .any(|command| command.contains("query recover") && command.contains(failure_hash))
    );
    let receipt = harness.receipt(failure_hash);
    assert_eq!(receipt["command_id"], "query.recover");
    assert_eq!(receipt["extra"]["source_receipt_id"], source);
    assert!(receipt["extra"]["accepted_by_snowflake"].is_null());
    harness.phase.store(2, Ordering::SeqCst);
    let recovered = harness.run(&[
        "query",
        "recover",
        failure_hash,
        "--profile",
        "rec",
        "--sql",
        "SELECT ?",
        "--bindings-env",
        "REC_BINDINGS",
        "--json",
    ]);
    assert_eq!(recovered["ok"], true, "{recovered}");
    assert_eq!(recovered["data"]["source_receipt_id"], failure_hash);
    assert_eq!(
        recovered["data"]["sql_api_request_id"],
        receipt["sql_api_request_id"]
    );
    assert_eq!(harness.executions.lock().unwrap().len(), 1);
}

#[test]
fn recovery_rejects_changed_inputs_before_credential_resolution_or_provider_io() {
    let harness = Harness::new(false);
    let source = harness.lose_response("SELECT ?", false);
    harness.phase.store(2, Ordering::SeqCst);
    let base = [
        "query",
        "recover",
        &source,
        "--profile",
        "rec",
        "--sql",
        "SELECT ?",
        "--bindings-env",
        "REC_BINDINGS",
        "--json",
    ];
    let requests_before = harness.seen.lock().unwrap().len();
    for (key, value) in [
        (
            "REC_BINDINGS",
            r#"{"1":{"type":"TEXT","value":"different"}}"#,
        ),
        ("REC_BINDINGS", r#"{"1":{"type":"FIXED","value":"42"}}"#),
        (
            "FRANKEN_SNOWFLAKE_REC_ACCOUNT",
            "different-account.snowflakecomputing.com",
        ),
        ("FRANKEN_SNOWFLAKE_REC_USER", "DIFFERENT_USER"),
        ("FRANKEN_SNOWFLAKE_REC_DATABASE", "OTHER_DB"),
        ("FRANKEN_SNOWFLAKE_REC_SCHEMA", "OTHER_SCHEMA"),
        ("FRANKEN_SNOWFLAKE_REC_ROLE", "OTHER_ROLE"),
        ("FRANKEN_SNOWFLAKE_REC_WAREHOUSE", "OTHER_WH"),
        ("FRANKEN_SNOWFLAKE_REC_STATEMENT_TIMEOUT_SECONDS", "61"),
    ] {
        let output = harness
            .command(&base)
            .env(key, value)
            .env("FRANKEN_SNOWFLAKE_REC_AUTH", "invalid-auth-lane")
            .env_remove("FRANKEN_SNOWFLAKE_REC_PAT")
            .output()
            .unwrap();
        let denied = harness.finish(output);
        assert_eq!(denied["ok"], false, "{key}: {denied}");
        assert!(
            denied["error"]
                .to_string()
                .contains("does not match the source receipt"),
            "{key}: {denied}"
        );
        assert!(denied["receipt_hash"].is_null());
    }
    for extra in [
        vec!["--role", "OTHER_ROLE"],
        vec!["--warehouse", "OTHER_WH"],
        vec!["--statement-timeout", "61"],
    ] {
        let denied = harness.finish(
            harness
                .command(&base)
                .args(extra)
                .env_remove("FRANKEN_SNOWFLAKE_REC_PAT")
                .output()
                .unwrap(),
        );
        assert_eq!(denied["ok"], false, "{denied}");
        assert!(
            denied["error"]
                .to_string()
                .contains("does not match the source receipt"),
            "{denied}"
        );
    }
    let mut changed_sql = base.to_vec();
    changed_sql[6] = "SELECT  ?";
    let denied = harness.run(&changed_sql);
    assert_eq!(denied["ok"], false, "{denied}");
    assert_eq!(harness.seen.lock().unwrap().len(), requests_before);

    // An accepted handoff is observable by its known handle, not eligible for
    // another receipt-backed retry of an unknown submission.
    let accepted = harness.run(&base);
    assert_eq!(accepted["ok"], true, "{accepted}");
    let known_hash = accepted["receipt_hash"].as_str().unwrap();
    let requests_before = harness.seen.lock().unwrap().len();
    let refused = harness.run(&[
        "query",
        "recover",
        known_hash,
        "--profile",
        "rec",
        "--sql",
        "SELECT ?",
        "--bindings-env",
        "REC_BINDINGS",
        "--json",
    ]);
    assert_eq!(refused["ok"], false, "{refused}");
    assert_eq!(harness.seen.lock().unwrap().len(), requests_before);
    let cache = FileCache::open(harness.dir.join("store")).unwrap();
    assert_eq!(
        cache
            .query_receipt(known_hash)
            .unwrap()
            .unwrap()
            .receipt_state,
        "running"
    );
}
