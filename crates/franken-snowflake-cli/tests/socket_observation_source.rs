//! The real CLI follows its own accepted handle through a verified source
//! receipt, without issuing another submission or adopting cancellation.
//! The provider is a local TLS server; no Snowflake account is exercised.

#![cfg(all(feature = "testkit-endpoint", unix))]
#![allow(clippy::expect_used, clippy::unwrap_used, clippy::panic)]

use std::fs;
use std::path::PathBuf;
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use asupersync::http::h1::server::{HostPolicy, Http1Config, Http1Server};
use asupersync::http::{Request, Response};
use asupersync::net::TcpListener;
use asupersync::runtime::RuntimeBuilder;
use asupersync::tls::{CertificateChain, PrivateKey, TlsAcceptorBuilder};
use franken_snowflake_testkit::mock::scenarios;
use serde_json::{Value, json};

const BIN: &str = env!("CARGO_BIN_EXE_franken-snowflake");
const SUBMIT_PATH: &str = "/api/v2/statements";
const HANDLE: &str = "01b2c3d4-0000-0000-0000-000000000002";
const OTHER_HANDLE: &str = "01b2c3d4-0000-0000-0000-000000000003";
const PAT: &str = "sfpat_observationSourceCanary0123456789";

#[derive(Clone)]
struct Seen {
    method: String,
    target: String,
    body: Vec<u8>,
}

struct Harness {
    port: u16,
    dir: PathBuf,
    ca: PathBuf,
    seen: Arc<Mutex<Vec<Seen>>>,
}

impl Harness {
    fn new() -> Self {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "fsnow-observation-source-{}-{}",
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
        let seen = Arc::new(Mutex::new(Vec::<Seen>::new()));
        let log = Arc::clone(&seen);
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
                    let log = Arc::clone(&log);
                    drop(tasks.spawn_local(async move {
                        let Ok(tls) = acceptor.accept(tcp).await else {
                            return;
                        };
                        let handler = move |request: Request| {
                            let request = Seen {
                                method: request.method.as_str().to_owned(),
                                target: request.uri,
                                body: request.body,
                            };
                            let path = request.target.split('?').next().unwrap_or_default();
                            let (status, body) = if request.method == "POST" && path == SUBMIT_PATH
                            {
                                let mut body: Value =
                                    serde_json::from_slice(scenarios::RESP_202_RUNNING).unwrap();
                                body["statementHandle"] = HANDLE.into();
                                body["statementStatusUrl"] =
                                    format!("{SUBMIT_PATH}/{HANDLE}").into();
                                (202, body)
                            } else if request.method == "GET"
                                && path == format!("{SUBMIT_PATH}/{HANDLE}")
                            {
                                (200, completed())
                            } else {
                                (404, json!({"code": "390404", "message": "not found"}))
                            };
                            log.lock().unwrap().push(request);
                            std::future::ready(Response::new(
                                status,
                                "OK",
                                body.to_string().into_bytes(),
                            ))
                        };
                        let config = Http1Config::default().keep_alive(false).host_policy(
                            HostPolicy::allow_list(vec![
                                format!("127.0.0.1:{port}"),
                                "127.0.0.1".to_owned(),
                            ]),
                        );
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
            seen,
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
                "FRANKEN_SNOWFLAKE_OBS_ACCOUNT",
                format!("https://127.0.0.1:{}", self.port),
            )
            .env("FRANKEN_SNOWFLAKE_OBS_USER", "OBS_USER")
            .env("FRANKEN_SNOWFLAKE_OBS_AUTH", "pat")
            .env("FRANKEN_SNOWFLAKE_OBS_WAREHOUSE", "OBS_WH")
            .env("FRANKEN_SNOWFLAKE_OBS_DATABASE", "DB")
            .env("FRANKEN_SNOWFLAKE_OBS_SCHEMA", "PUBLIC")
            .env("FRANKEN_SNOWFLAKE_OBS_ROLE", "READER")
            .env("FRANKEN_SNOWFLAKE_OBS_PAT", PAT)
            .env("FRANKEN_SNOWFLAKE_OBS_CA_BUNDLE", &self.ca);
        command
    }

    fn finish(&self, output: Output) -> Value {
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(!stdout.contains(PAT) && !stderr.contains(PAT));
        let envelope: Value = serde_json::from_str(&stdout)
            .unwrap_or_else(|error| panic!("invalid envelope ({error}): {stdout}\n{stderr}"));
        if envelope["ok"] == true {
            assert_eq!(output.status.code(), Some(0), "{envelope}");
        } else {
            assert!(!output.status.success(), "{envelope}");
        }
        envelope
    }

    fn run(&self, args: &[&str]) -> Value {
        self.finish(self.command(args).output().unwrap())
    }

    fn receipt(&self, hash: &str) -> Value {
        let shown = self.run(&["receipt", "show", hash, "--json"]);
        assert_eq!(shown["ok"], true, "{shown}");
        shown["data"]["receipt"].clone()
    }
}

fn completed() -> Value {
    json!({
        "resultSetMetaData": {
            "numRows": 2,
            "format": "jsonv2",
            "partitionInfo": [{"rowCount": 2, "uncompressedSize": 256}],
            "rowType": [
                {"name": "D", "type": "date", "nullable": true},
                {"name": "B", "type": "binary", "nullable": true},
            ],
        },
        "data": [["18262", "0A"], ["18263", "FF"]],
        "code": "090001",
        "sqlState": "00000",
        "statementHandle": HANDLE,
        "statementStatusUrl": format!("{SUBMIT_PATH}/{HANDLE}"),
        "message": "Statement executed successfully.",
    })
}

#[test]
fn source_receipt_survives_cli_status_fetch_and_page_continuation_with_gets_only() {
    let h = Harness::new();
    let submitted = h.run(&[
        "query",
        "submit",
        "--profile",
        "obs",
        "--sql",
        "SELECT D, B FROM events",
        "--json",
    ]);
    assert_eq!(submitted["ok"], true, "{submitted}");
    assert_eq!(submitted["data"]["statement_handle"], HANDLE);
    let source_hash = submitted["receipt_hash"].as_str().unwrap();
    let original = h.receipt(source_hash);
    assert_eq!(original["identity_basis"], "submitted_request.v1");
    assert_eq!(
        original["observation_context"]["output_format_contract"],
        "fsnow.jsonv2.utc_hex.v1",
    );

    // A handle without verified source evidence retains its original wire
    // strings, including binary values that happen to look like valid hex.
    let independent = h.run(&["query", "fetch", HANDLE, "--profile", "obs", "--json"]);
    assert_eq!(independent["ok"], true, "{independent}");
    assert_eq!(independent["data"]["rows"][0][0], "18262");
    assert_eq!(independent["data"]["columns"][0]["json_repr"], "wire");
    assert_eq!(independent["data"]["columns"][1]["json_repr"], "wire");
    assert!(independent["data"]["source_submission"].is_null());

    let status_args = [
        "query",
        "status",
        HANDLE,
        "--profile",
        "obs",
        "--source-receipt",
        source_hash,
        "--json",
    ];
    // A passive GET does not adopt the original execution role or session.
    let status = h.finish(
        h.command(&status_args)
            .env("FRANKEN_SNOWFLAKE_OBS_ROLE", "ANOTHER_ROLE")
            .env("FRANKEN_SNOWFLAKE_OBS_DATABASE", "ANOTHER_DB")
            .output()
            .unwrap(),
    );
    assert_eq!(status["ok"], true, "{status}");
    assert_eq!(status["data"]["status"], "completed");
    assert_eq!(status["data"]["rows_included"], false);
    assert!(status["data"]["rows"].is_null());
    assert_eq!(
        status["data"]["source_submission"]["session"]["role"],
        "READER"
    );
    assert_eq!(
        status["data"]["source_submission"]["session"]["database"],
        "DB"
    );

    let fetch_args = [
        "query",
        "fetch",
        HANDLE,
        "--profile",
        "obs",
        "--source-receipt",
        source_hash,
        "--json",
    ];
    let fetched = h.run(&fetch_args);
    assert_eq!(fetched["ok"], true, "{fetched}");
    assert_eq!(fetched["data"]["rows"][0][0], "2020-01-01");
    assert_eq!(fetched["data"]["rows"][1][0], "2020-01-02");
    assert_eq!(fetched["data"]["columns"][0]["json_repr"], "date");
    assert_eq!(fetched["data"]["columns"][1]["json_repr"], "hex");
    assert_eq!(fetched["data"]["source_receipt_id"], source_hash);
    let source = &fetched["data"]["source_submission"];
    assert_eq!(
        source["request_fingerprint"],
        original["request_fingerprint"]
    );
    assert_eq!(
        source["normalized_sql_hash"],
        original["normalized_sql_hash"]
    );
    assert_eq!(source["sql_api_request_id"], original["sql_api_request_id"]);
    assert_eq!(source["known_output_formats"], true);
    assert_eq!(fetched["data"]["passive"], true);
    assert_eq!(fetched["data"]["statements_submitted"], 0);
    assert_eq!(fetched["data"]["remote_cancel_attempted"], false);
    assert!(fetched["data"]["sql_api_request_id"].is_null());
    assert!(fetched["data"]["original_session"].is_null());
    let observed = h.receipt(fetched["receipt_hash"].as_str().unwrap());
    assert_eq!(observed["identity_basis"], "existing_statement.v1");
    assert_eq!(observed["extra"]["source_submission"], *source);
    assert!(observed["sql_api_request_id"].is_null());
    assert!(observed["observation_context"].is_null());

    let mut page_args = fetch_args.to_vec();
    page_args.extend(["--offset", "0", "--limit", "1"]);
    let page = h.run(&page_args);
    assert_eq!(page["ok"], true, "{page}");
    assert_eq!(page["data"]["rows"], json!([["2020-01-01", "0A"]]));
    let continuation = page["safe_next_commands"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(Value::as_str)
        .find(|command| command.contains("--offset 1"))
        .expect("next page is offered");
    assert!(continuation.contains(&format!("--source-receipt {source_hash}")));
    let next_args: Vec<&str> = continuation.split_whitespace().skip(1).collect();
    let next = h.run(&next_args);
    assert_eq!(next["ok"], true, "{next}");
    assert_eq!(next["data"]["rows"], json!([["2020-01-02", "FF"]]));
    assert_eq!(next["data"]["page"]["has_more"], false);
    assert_eq!(next["data"]["source_submission"], *source);

    let mut raw_args = fetch_args.to_vec();
    raw_args.push("--raw-cells");
    let raw = h.run(&raw_args);
    assert_eq!(raw["ok"], true, "{raw}");
    assert_eq!(raw["data"]["row_encoding"], "jsonv2.wire");
    assert_eq!(raw["data"]["rows"][0][0], "18262");

    // A bad explicit source is a refusal, never a reason to silently proceed
    // as an independent observation. These all fail before contacting TLS.
    let before_refusals = h.seen.lock().unwrap().len();
    for args in [
        vec![
            "query",
            "fetch",
            OTHER_HANDLE,
            "--profile",
            "obs",
            "--source-receipt",
            source_hash,
            "--json",
        ],
        vec![
            "query",
            "fetch",
            HANDLE,
            "--profile",
            "obs",
            "--source-receipt",
            "not-a-hash",
            "--json",
        ],
        vec![
            "query",
            "fetch",
            HANDLE,
            "--profile",
            "other",
            "--source-receipt",
            source_hash,
            "--json",
        ],
    ] {
        let refused = h.run(&args);
        assert_eq!(refused["ok"], false, "{refused}");
    }
    for (name, value) in [
        ("FRANKEN_SNOWFLAKE_OBS_USER", "ANOTHER_USER"),
        ("FRANKEN_SNOWFLAKE_OBS_ACCOUNT", "another-account"),
    ] {
        let refused = h.finish(h.command(&fetch_args).env(name, value).output().unwrap());
        assert_eq!(refused["ok"], false, "{refused}");
    }
    assert_eq!(h.seen.lock().unwrap().len(), before_refusals);

    let seen = h.seen.lock().unwrap();
    assert_eq!(seen[0].method, "POST");
    assert_eq!(seen[0].target.split('?').next(), Some(SUBMIT_PATH));
    let submitted_body: Value = serde_json::from_slice(&seen[0].body).unwrap();
    assert_eq!(submitted_body["parameters"]["TIMEZONE"], "UTC");
    assert_eq!(submitted_body["parameters"]["BINARY_OUTPUT_FORMAT"], "HEX");
    assert_eq!(seen.len(), 7, "one submission and six observation GETs");
    for request in &seen[1..] {
        assert_eq!(request.method, "GET");
        assert_eq!(
            request.target.split('?').next(),
            Some(format!("{SUBMIT_PATH}/{HANDLE}").as_str())
        );
        assert!(request.body.is_empty());
    }
}
