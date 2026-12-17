//! End-to-end proof that drives the REAL `franken-snowflake` binary through the
//! README command set with a clean environment, a temporary local store, and
//! planted canary secrets. This is the lane that catches envelope drift, exit
//! code drift, silently-dropped flags, and secret leaks that in-process unit
//! tests cannot see.
//!
//! Every assertion is against observable process behavior: exit code, stdout
//! JSON, stderr text, and files in the temp data directory. No live account is
//! contacted: the planted profile points at a loopback URL that the transport
//! refuses as a non-canonical Snowflake host before any socket is opened.

// Integration-test crate: panicking on an unexpected process result IS the
// failure mechanism, so the production panic/expect bans do not apply here.
#![allow(clippy::expect_used, clippy::unwrap_used, clippy::panic)]

use std::collections::BTreeSet;
use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

const BIN: &str = env!("CARGO_BIN_EXE_franken-snowflake");
const FSNOW_BIN: &str = env!("CARGO_BIN_EXE_fsnow");

/// Planted secret values. Every one must be absent from all output.
const CANARY_PAT: &str = "sfpat_e2eCanaryPatValue0123456789";
const CANARY_OAUTH: &str = "eyJhbGciOiJSUzI1NiJ9.e2eCanaryOauth.sig";
const CANARY_PEM: &str = "-----BEGIN PRIVATE KEY-----\ne2eCanaryKeyBody\n-----END PRIVATE KEY-----";

const ENVELOPE_KEYS: [&str; 22] = [
    "ok",
    "outcome_kind",
    "command_id",
    "output_contract_id",
    "schema_version",
    "data_source",
    "profile_id",
    "request_id",
    "query_id",
    "statement_handle",
    "receipt_hash",
    "started_at",
    "finished_at",
    "duration_ms",
    "warnings",
    "safe_next_commands",
    "repair_commands",
    "did_you_mean",
    "budget_consumed",
    "redactions_applied",
    "data",
    "error",
];

struct Run {
    exit: i32,
    stdout: String,
    stderr: String,
}

impl Run {
    fn json(&self) -> serde_json::Value {
        serde_json::from_str(&self.stdout)
            .unwrap_or_else(|error| panic!("stdout is not JSON ({error}): {}", self.stdout))
    }

    fn code(&self) -> String {
        self.json()["error"]["code"]
            .as_str()
            .unwrap_or("")
            .to_string()
    }
}

struct Harness {
    data_dir: PathBuf,
}

impl Harness {
    fn new(label: &str) -> Self {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let nonce = COUNTER.fetch_add(1, Ordering::Relaxed);
        let data_dir =
            std::env::temp_dir().join(format!("fsnow-e2e-{label}-{}-{nonce}", std::process::id()));
        fs::create_dir_all(&data_dir).expect("temp data dir");
        Self { data_dir }
    }

    /// Persist the same three-column catalog shape used by the planner tests.
    /// Child processes must resolve the real verified file store, rather than
    /// obtaining a plan from an in-process mock or a live Snowflake account.
    fn seed_dataset(&self, dataset_id: &str) {
        use franken_snowflake_cache::{
            CacheBackend, CatalogSnapshotRecord, ContentAddress, DatasetManifestRecord, FileCache,
            VerifiedPayload,
        };
        use franken_snowflake_catalog::model::{
            CatalogSnapshot, ColumnCatalogEntry, DataSourceClass, DatasetField, DatasetKind,
            DatasetManifest, DtypeClass, FieldRole, Provenance, ProvenanceSource, RightsClass,
            RoleConfidence,
        };
        use franken_snowflake_catalog::operator::built_in_operator_catalog;

        let provenance = Provenance {
            source: ProvenanceSource::Fixture,
            data_source: DataSourceClass::Fixture,
            snapshot_id: format!("snap-{dataset_id}"),
            discovered_at: "2026-01-01T00:00:00Z".to_owned(),
            profile_fingerprint: "profile:e2e".to_owned(),
            object_fingerprint: "snowflake-object:DB.PUBLIC.EVENTS".to_owned(),
            command_id: "catalog.scan".to_owned(),
            trace_id: "cli-e2e-fixture".to_owned(),
            redactions_applied: Vec::new(),
        };
        let definitions = [
            ("EVENT_DATE", FieldRole::TimeIndex, DtypeClass::Date, "DATE"),
            (
                "ENTITY_ID",
                FieldRole::EntityKey,
                DtypeClass::String,
                "TEXT",
            ),
            ("VALUE", FieldRole::Feature, DtypeClass::Number, "FIXED"),
        ];
        let manifest = DatasetManifest {
            id: dataset_id.to_owned(),
            profile: "e2e".to_owned(),
            database: "DB".to_owned(),
            schema: "PUBLIC".to_owned(),
            object: "EVENTS".to_owned(),
            kind: DatasetKind::Table,
            rights_class: RightsClass::Restricted,
            default_limit: 1000,
            max_rows_without_export: 50_000,
            approx_row_count: Some(42),
            bytes: Some(4096),
            description: None,
            provenance: provenance.clone(),
            fields: definitions
                .iter()
                .map(|(column, role, dtype, _)| DatasetField {
                    column: (*column).to_owned(),
                    role: *role,
                    dtype: *dtype,
                    required: matches!(role, FieldRole::EntityKey | FieldRole::TimeIndex),
                    role_confidence: RoleConfidence::Confirmed,
                })
                .collect(),
        };
        let mut snapshot = CatalogSnapshot::empty(provenance.clone());
        snapshot.datasets.push(manifest.clone());
        snapshot.columns = definitions
            .iter()
            .enumerate()
            .map(
                |(index, (column, _, dtype, snowflake_type))| ColumnCatalogEntry {
                    dataset_id: dataset_id.to_owned(),
                    database: "DB".to_owned(),
                    schema: "PUBLIC".to_owned(),
                    object: "EVENTS".to_owned(),
                    column: (*column).to_owned(),
                    ordinal: u32::try_from(index + 1).expect("three column ordinals fit u32"),
                    snowflake_type: (*snowflake_type).to_owned(),
                    dtype_class: *dtype,
                    nullable: true,
                    precision: None,
                    scale: None,
                    length: None,
                    aliases: Vec::new(),
                    comment: None,
                    tags: Vec::new(),
                    provenance: Some(provenance.clone()),
                },
            )
            .collect();
        snapshot.operators = built_in_operator_catalog();
        let cache = FileCache::open(&self.data_dir).expect("file catalog store");
        let canonical = serde_json::to_string(&snapshot).expect("snapshot JSON");
        cache
            .insert_catalog_snapshot(CatalogSnapshotRecord {
                snapshot_id: provenance.snapshot_id.clone(),
                profile_id: "e2e".to_owned(),
                source_kind: "fixture".to_owned(),
                database_name: Some("DB".to_owned()),
                schema_name: Some("PUBLIC".to_owned()),
                captured_at_ms: 1,
                payload: VerifiedPayload {
                    address: ContentAddress::blake3(canonical.as_bytes()),
                    canonical,
                },
            })
            .expect("persist snapshot");
        let canonical = serde_json::to_string(&manifest).expect("manifest JSON");
        cache
            .upsert_dataset_manifest(DatasetManifestRecord {
                dataset_id: dataset_id.to_owned(),
                profile_id: "e2e".to_owned(),
                snapshot_id: Some(provenance.snapshot_id),
                database_name: "DB".to_owned(),
                schema_name: "PUBLIC".to_owned(),
                object_name: "EVENTS".to_owned(),
                rights_class: "restricted".to_owned(),
                default_limit: 1000,
                max_rows_without_export: 50_000,
                manifest: VerifiedPayload {
                    address: ContentAddress::blake3(canonical.as_bytes()),
                    canonical,
                },
                created_at_ms: 1,
            })
            .expect("persist manifest");
    }

    /// Run the binary with a scrubbed environment: only the store override, a
    /// HOME under the temp dir, and the planted profile handles.
    fn run(&self, args: &[&str]) -> Run {
        self.run_with(args, &[])
    }

    /// Like [`Harness::run`], with extra env vars applied last (they override
    /// the planted defaults). Only for offline commands: overriding the account
    /// with a canonical Snowflake host must never reach a live command.
    fn run_with(&self, args: &[&str], extra_env: &[(&str, &str)]) -> Run {
        let mut command = self.command(args);
        for (key, value) in extra_env {
            command.env(key, value);
        }
        let output = command.output().expect("spawn franken-snowflake");
        let run = Run {
            exit: output.status.code().unwrap_or(-1),
            stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
        };
        for canary in [CANARY_PAT, CANARY_OAUTH, "e2eCanaryKeyBody"] {
            assert!(
                !run.stdout.contains(canary) && !run.stderr.contains(canary),
                "canary secret leaked by {args:?}: stdout={} stderr={}",
                run.stdout,
                run.stderr
            );
        }
        run
    }

    fn command(&self, args: &[&str]) -> Command {
        let mut command = Command::new(BIN);
        command
            .args(args)
            .env_clear()
            .env("HOME", &self.data_dir)
            .env("FRANKEN_SNOWFLAKE_DATA_DIR", &self.data_dir)
            // Planted profile `e2e`: complete handle set, loopback account so
            // the live build refuses before any network I/O (FSNOW-2002).
            .env("FRANKEN_SNOWFLAKE_E2E_ACCOUNT", "https://127.0.0.1:9")
            .env("FRANKEN_SNOWFLAKE_E2E_USER", "E2E_USER")
            .env("FRANKEN_SNOWFLAKE_E2E_AUTH", "pat")
            .env("FRANKEN_SNOWFLAKE_E2E_WAREHOUSE", "E2E_WH")
            .env("FRANKEN_SNOWFLAKE_E2E_PAT", CANARY_PAT)
            .env("FRANKEN_SNOWFLAKE_E2E_OAUTH_BEARER", CANARY_OAUTH)
            .env("FRANKEN_SNOWFLAKE_E2E_PRIVATE_KEY_PEM", CANARY_PEM)
            .env("FRANKEN_SNOWFLAKE_E2E_WRITE_ENABLED", "true");
        command
    }
}

impl Drop for Harness {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.data_dir);
    }
}

fn assert_envelope(run: &Run, command_id: &str) -> serde_json::Value {
    let value = run.json();
    let object = value.as_object().expect("envelope object");
    let missing: Vec<&str> = ENVELOPE_KEYS
        .iter()
        .copied()
        .filter(|key| !object.contains_key(*key))
        .collect();
    assert!(missing.is_empty(), "missing envelope keys {missing:?}");
    assert_eq!(value["schema_version"], "fsnow.envelope.v1");
    assert_eq!(value["command_id"], command_id, "{}", run.stdout);
    let request_id = value["request_id"].as_str().expect("request_id string");
    assert_eq!(request_id.len(), 36, "request_id must be UUID-shaped");
    let started = value["started_at"].as_str().expect("started_at");
    assert!(
        started.len() == 20 && started.ends_with('Z') && started.starts_with("20"),
        "started_at must be RFC 3339 UTC, got {started}"
    );
    assert!(value["duration_ms"].as_i64().unwrap_or(-1) >= 0);
    if value["ok"] == false {
        assert!(
            value["error"]["code"]
                .as_str()
                .is_some_and(|c| c.starts_with("FSNOW-")),
            "error envelopes carry a stable FSNOW code: {}",
            run.stdout
        );
        assert!(
            run.stderr.contains("FSNOW-"),
            "stderr carries the diagnostic line: {}",
            run.stderr
        );
    } else {
        assert!(
            run.stderr.is_empty(),
            "stdout is data, stderr is diagnostics: {}",
            run.stderr
        );
    }
    value
}

#[test]
fn discovery_commands_run_offline_with_exit_zero() {
    let h = Harness::new("discovery");
    for (args, command_id) in [
        (vec!["onboard", "--json"], "onboard"),
        (vec!["capabilities", "--json"], "capabilities"),
        (vec!["agent-handbook", "--json"], "agent-handbook"),
        (vec!["robot-docs", "guide"], "robot-docs.guide"),
        (vec!["help"], "help"),
        (vec!["doctor", "--json"], "doctor"),
        (vec!["selftest", "--json"], "selftest"),
    ] {
        let run = h.run(&args);
        assert_eq!(run.exit, 0, "{args:?}: {} {}", run.stdout, run.stderr);
        let value = assert_envelope(&run, command_id);
        assert_eq!(value["ok"], true);
    }
    // doctor and selftest execute real checks: nothing may be a literal "not_checked"
    // in selftest, and doctor must report the temp data dir it probed.
    let doctor = h.run(&["doctor", "--json"]).json();
    let checks = doctor["data"]["checks"].as_array().unwrap();
    let data_dir_check = checks
        .iter()
        .find(|c| c["name"] == "data_dir")
        .expect("data_dir check");
    assert_eq!(data_dir_check["status"], "pass");
    assert!(
        data_dir_check["detail"]
            .as_str()
            .unwrap()
            .contains(h.data_dir.to_str().unwrap()),
        "doctor probes the overridden data dir"
    );
    let selftest = h.run(&["selftest", "--json"]).json();
    let fixtures = selftest["data"]["fixtures"].as_array().unwrap();
    assert!(fixtures.len() >= 9);
    // A fixture whose subject is not compiled in says `skipped` (reality-check
    // bead C4); every other fixture really passes.
    let expected = |name: &str| {
        let uncompiled = (name == "frame_codec_mapping" && !cfg!(feature = "frankenpandas"))
            || (name == "text_indexing_provenance" && !cfg!(feature = "frankensearch"));
        if uncompiled { "skipped" } else { "pass" }
    };
    for fixture in fixtures {
        let name = fixture["name"].as_str().unwrap_or_default();
        assert_eq!(fixture["status"], expected(name), "{name}: {selftest}");
    }
    assert!(fixtures.iter().any(|f| f["name"] == "frame_codec_mapping"));
    assert!(
        fixtures
            .iter()
            .any(|f| f["name"] == "text_indexing_provenance")
    );
}

#[test]
fn raw_query_plan_preserves_sql_and_reports_effective_run_options() {
    let h = Harness::new("raw-execution-plan");
    let sql = "SELECT 'a  b', ? -- keep the newline\nFROM events";
    let args = [
        "query",
        "plan",
        "--profile",
        "e2e",
        "--sql",
        sql,
        "--limit",
        "7",
        "--role",
        "ANALYST",
        "--warehouse",
        "PLAN_WH",
        "--statement-timeout",
        "23",
        "--query-tag",
        "planned-run",
        "--bindings-env",
        "PLAN_BINDS",
        "--json",
    ];
    let env = [
        (
            "PLAN_BINDS",
            r#"{"1":{"type":"TEXT","value":"private-filter-canary"}}"#,
        ),
        ("FRANKEN_SNOWFLAKE_E2E_STATEMENT_TIMEOUT_SECONDS", "300"),
    ];
    let run = h.run_with(&args, &env);
    assert_eq!(run.exit, 0, "{} {}", run.stdout, run.stderr);
    let result = assert_envelope(&run, "query.plan");
    let plan = &result["data"];
    assert_eq!(plan["sql"], sql);
    assert_eq!(plan["normalized_sql_preview"], sql);
    assert_eq!(plan["guardrails"]["row_emit_cap"], 7);
    assert_eq!(plan["guardrails"]["partition_fetch_target_rows"], 7);
    assert_eq!(plan["guardrails"]["statement_timeout_seconds"], 23);
    assert_eq!(plan["guardrails"]["row_limit_pushed_down"], false);
    assert_eq!(plan["session"]["warehouse"], "PLAN_WH");
    assert_eq!(plan["session"]["role"], "ANALYST");
    assert_eq!(plan["query_tag"]["value"], "planned-run");
    assert_eq!(plan["binding_count"], 1);
    assert_eq!(plan["bindings"]["1"]["type"], "TEXT");
    assert_eq!(plan["bindings"]["1"]["value_redacted"], true);
    assert_eq!(plan["provider_network"], false);
    assert_eq!(plan["credentials_checked"], false);
    assert!(!run.stdout.contains("private-filter-canary"));
    let next = result["safe_next_commands"][0].as_str().expect("run hint");
    for flag in [
        "--limit",
        "--role",
        "--warehouse",
        "--statement-timeout",
        "--bindings-env",
        "--query-tag",
    ] {
        assert!(next.contains(flag), "{next}");
    }
    let repeated = h.run_with(&args, &env).json();
    assert_ne!(result["request_id"], repeated["request_id"]);
    assert_eq!(plan["plan_id"], repeated["data"]["plan_id"]);
}

#[test]
fn async_submit_is_discoverable_and_refuses_unsafe_or_unconsumed_options_before_credentials() {
    let h = Harness::new("async-submit");
    let capabilities = h.run(&["capabilities", "--json"]).json();
    let command = capabilities["data"]["commands"]
        .as_array()
        .expect("commands")
        .iter()
        .find(|command| command["command_id"] == "query.submit")
        .expect("query.submit is discoverable");
    assert_eq!(command["output_contract_id"], "fsnow.query.submit.v1");
    assert_eq!(command["safety"]["read_only"], true);
    assert_eq!(command["safety"]["mutates_local_state"], true);
    assert_eq!(
        command["input_schema"]["properties"]["statement_timeout"]["type"],
        "integer"
    );
    for key in [
        "dataset", "entity", "from", "to", "as_of", "select", "filter",
    ] {
        assert_eq!(
            command["input_schema"]["properties"][key]["type"], "string",
            "{key}"
        );
    }
    assert_eq!(
        command["input_schema"]["properties"]["limit"]["type"],
        "integer"
    );
    assert!(
        !command["input_schema"]["required"]
            .as_array()
            .expect("required inputs")
            .iter()
            .any(|input| input == "sql" || input == "dataset")
    );
    assert_eq!(
        command["input_schema"]["properties"]["allow_multiple_statements"]["type"],
        "boolean"
    );
    for key in ["raw_cells", "wait_timeout"] {
        assert!(
            command["input_schema"]["properties"].get(key).is_none(),
            "{key}"
        );
    }

    for (sql, code) in [
        ("DELETE FROM events", "FSNOW-3001"),
        ("SELECT event_seq.NEXTVAL", "FSNOW-3001"),
        ("SELECT 1; SELECT 2", "FSNOW-3002"),
        ("SELECT 1;;", "FSNOW-3002"),
        ("SELECT 'unterminated", "FSNOW-3002"),
    ] {
        let run = h.run(&[
            "query",
            "submit",
            "--profile",
            "e2e",
            "--sql",
            sql,
            "--bindings-env",
            "MISSING_ASYNC_BINDINGS",
            "--json",
        ]);
        assert_eq!(run.exit, 2, "{sql}: {}", run.stdout);
        assert_eq!(run.code(), code, "{sql}: {}", run.stdout);
        assert_eq!(run.json()["command_id"], "query.submit");
        assert_eq!(run.json()["output_contract_id"], "fsnow.query.submit.v1");
        assert!(
            !run.stdout.contains("MISSING_ASYNC_BINDINGS"),
            "guard must run before binding lookup"
        );
    }

    for extra in [
        vec!["--dataset", "never-scanned"],
        vec!["--entity", "E1"],
        vec!["--limit", "10"],
        vec!["--raw-cells"],
        vec!["--wait-timeout", "10"],
        vec!["--dry-run"],
    ] {
        let mut args = vec![
            "query",
            "submit",
            "--profile",
            "e2e",
            "--sql",
            "SELECT 1",
            "--json",
        ];
        args.extend(extra);
        let run = h.run(&args);
        assert_eq!(run.exit, 64, "{args:?}: {}", run.stdout);
        assert_eq!(run.json()["command_id"], "query.submit");
    }

    for sql in [
        "SELECT ';'",
        "-- leading ; comment\nSELECT 1",
        "WITH q AS (SELECT 1) SELECT * FROM q",
    ] {
        let run = h.run_with(
            &["query", "submit", "--sql", sql, "--json"],
            &[("FRANKEN_SNOWFLAKE_DEFAULT_PROFILE", "e2e")],
        );
        // A valid read reaches only the feature/auth gate in this no-account
        // harness, whose live account points to a rejected loopback URL.
        assert_eq!(run.json()["command_id"], "query.submit");
        assert_eq!(run.json()["profile_id"], "e2e");
        #[cfg(feature = "live")]
        assert_eq!(run.code(), "FSNOW-2002", "{}", run.stdout);
        #[cfg(not(feature = "live"))]
        assert_eq!(run.code(), "FSNOW-3003", "{}", run.stdout);
        assert!(run.json()["statement_handle"].is_null());
    }
}

#[test]
fn dataset_async_submit_validates_source_and_planner_options_before_credentials() {
    let h = Harness::new("dataset-async-preflight");
    for (extra, expected) in [
        (
            vec!["--bindings-env", "UNSET_DATASET_SUBMIT_BINDINGS"],
            "require raw --sql mode",
        ),
        (vec!["--limit", "0"], "--limit must be a positive row count"),
        (
            vec!["--filter", "invalid-json"],
            "--filter must be a predicate JSON object",
        ),
        (
            vec!["--select", ", ,"],
            "--select must name at least one dataset column",
        ),
    ] {
        let mut args = vec!["query", "submit", "--dataset", "never-scanned", "--json"];
        args.extend(extra);
        let run = h.run(&args);
        assert_eq!(run.exit, 64, "{args:?}: {}", run.stdout);
        let value = run.json();
        assert_eq!(value["command_id"], "query.submit");
        assert_eq!(value["error"]["code"], "FSNOW-1002");
        assert!(
            value["error"]["message"]
                .as_str()
                .unwrap()
                .contains(expected),
            "{value}"
        );
        assert!(!run.stdout.contains("UNSET_DATASET_SUBMIT_BINDINGS"));
        assert!(value["statement_handle"].is_null());
    }
}

#[test]
fn dataset_submit_validates_source_and_selection_before_catalog_or_binding_reads() {
    let h = Harness::new("dataset-submit-preflight");
    for (extra, message) in [
        (vec!["--sql", "SELECT 1"], "not both"),
        (
            vec!["--bindings-env", "UNSET_DATASET_BINDINGS"],
            "require raw --sql mode",
        ),
        (vec!["--limit", "0"], "--limit must be a positive row count"),
        (
            vec!["--limit", "not-a-limit"],
            "--limit must be a positive row count",
        ),
        (
            vec!["--filter", "{broken"],
            "--filter must be a predicate JSON object",
        ),
        (
            vec!["--select", ","],
            "--select must name at least one dataset column",
        ),
    ] {
        let mut args = vec!["query", "submit", "--dataset", "never_scanned", "--json"];
        args.extend(extra);
        let run = h.run_with(
            &args,
            &[("FRANKEN_SNOWFLAKE_STORE", "invalid-store-canary")],
        );
        assert_eq!(run.exit, 64, "{args:?}: {}", run.stdout);
        let value = assert_envelope(&run, "query.submit");
        assert_eq!(value["output_contract_id"], "fsnow.query.submit.v1");
        assert_eq!(value["error"]["code"], "FSNOW-1002");
        assert!(
            value["error"]["message"]
                .as_str()
                .unwrap()
                .contains(message),
            "{value}"
        );
        assert!(!run.stdout.contains("UNSET_DATASET_BINDINGS"), "{value}");
        assert!(!run.stdout.contains("invalid-store-canary"), "{value}");
    }

    for extra in [
        vec!["--entity", "E1"],
        vec!["--from", "2024-01-01"],
        vec!["--to", "2024-01-31"],
        vec!["--as-of", "2024-02-01T00:00:00Z"],
        vec!["--select", "VALUE"],
        vec!["--filter", r#"{"column":"VALUE","op":"gt","value":10}"#],
        vec!["--limit", "7"],
    ] {
        let mut args = vec![
            "query",
            "submit",
            "--profile",
            "e2e",
            "--sql",
            "SELECT 1",
            "--bindings-env",
            "UNSET_DATASET_BINDINGS",
            "--json",
        ];
        args.extend(extra);
        let run = h.run(&args);
        assert_eq!(run.exit, 64, "{args:?}: {}", run.stdout);
        let value = assert_envelope(&run, "query.submit");
        assert_eq!(value["error"]["code"], "FSNOW-1002");
        assert!(
            value["error"]["message"]
                .as_str()
                .unwrap()
                .contains("--dataset"),
            "{value}"
        );
        assert!(!run.stdout.contains("UNSET_DATASET_BINDINGS"));
    }

    let missing_source = h.run(&["query", "submit", "--profile", "e2e", "--json"]);
    assert_eq!(missing_source.exit, 64, "{}", missing_source.stdout);
    assert_eq!(missing_source.code(), "FSNOW-1002");
    let missing_dataset = h.run(&[
        "query",
        "submit",
        "--dataset",
        "never_scanned",
        "--entity",
        "E1",
        "--limit",
        "7",
        "--statement-timeout",
        "23",
        "--json",
    ]);
    let value = assert_envelope(&missing_dataset, "query.submit");
    assert_eq!(missing_dataset.exit, 7, "{}", missing_dataset.stdout);
    assert_eq!(value["output_contract_id"], "fsnow.query.submit.v1");
    assert_eq!(value["error"]["code"], "FSNOW-7002");
    assert!(value.to_string().contains("catalog scan"), "{value}");
    assert!(value["statement_handle"].is_null());
}

#[test]
fn dataset_profile_compiles_only_the_requested_columns() {
    let h = Harness::new("targeted-profile");
    let dataset = "db_public_events_b3_profile";
    h.seed_dataset(dataset);
    let run = h.run(&[
        "dataset",
        "profile",
        dataset,
        "--columns",
        r#"["value","EVENT_DATE"]"#,
        "--json",
    ]);
    let result = assert_envelope(&run, "dataset.profile");
    assert_eq!(run.exit, 0, "{result}");
    assert_eq!(
        result["data"]["profiled_columns"],
        serde_json::json!(["VALUE", "EVENT_DATE"])
    );
    assert_eq!(result["data"]["skipped_columns"], serde_json::json!([]));
    assert!(
        result["safe_next_commands"][0]
            .as_str()
            .unwrap()
            .contains("--columns")
    );
    let invalid = h.run(&[
        "dataset",
        "profile",
        dataset,
        "--columns",
        r#"["VALUE","value"]"#,
        "--json",
    ]);
    assert_eq!(invalid.exit, 64, "{}", invalid.stdout);
}

#[test]
fn dataset_submit_preserves_the_persisted_plan_and_truthfully_refuses_without_transport() {
    let h = Harness::new("dataset-submit-context");
    let dataset_id = "db_public_events_b3_async_context";
    h.seed_dataset(dataset_id);
    let selection = [
        "--dataset",
        dataset_id,
        "--entity",
        "dataset-submit-bound-canary",
        "--from",
        "2024-01-01",
        "--to",
        "2024-01-31",
        "--as-of",
        "2024-02-01T00:00:00Z",
        "--select",
        "EVENT_DATE,VALUE",
        "--filter",
        r#"{"column":"VALUE","op":"gt","value":10}"#,
        "--limit",
        "7",
        "--role",
        "ANALYST",
        "--warehouse",
        "ASYNC_WH",
        "--statement-timeout",
        "23",
        "--query-tag",
        "dataset-async-context",
        "--json",
    ];
    let environment = [
        ("FRANKEN_SNOWFLAKE_DEFAULT_PROFILE", "unrelated-default"),
        ("FRANKEN_SNOWFLAKE_E2E_DATABASE", "IGNORED_DB"),
        ("FRANKEN_SNOWFLAKE_E2E_SCHEMA", "IGNORED_SCHEMA"),
        ("FRANKEN_SNOWFLAKE_E2E_MAX_RESULT_BYTES", "4096"),
    ];
    let mut args = vec!["query", "plan"];
    args.extend(selection);
    let plan_run = h.run_with(&args, &environment);
    assert_eq!(plan_run.exit, 0, "{} {}", plan_run.stdout, plan_run.stderr);
    let plan = assert_envelope(&plan_run, "query.plan");
    assert!(plan["data"]["sql"].as_str().unwrap().contains("LIMIT ?"));
    assert_eq!(plan["data"]["guardrails"]["result_row_cap"], 7);

    args[1] = "submit";
    args.push("--require-live");
    let run = h.run_with(&args, &environment);
    let value = assert_envelope(&run, "query.submit");
    assert_eq!(value["output_contract_id"], "fsnow.query.submit.v1");
    assert_eq!(value["ok"], false);
    assert_eq!(
        value["profile_id"], "e2e",
        "catalog profile wins over the global default"
    );
    for key in ["dataset_id", "plan_id", "profile_id", "session"] {
        assert_eq!(value["data"][key], plan["data"][key], "{key}: {value}");
    }
    assert_eq!(
        value["data"]["provenance"]["snapshot_id"],
        format!("snap-{dataset_id}")
    );
    assert_eq!(
        value["data"]["provenance"]["profile_fingerprint"],
        "profile:e2e"
    );
    assert_eq!(
        value["data"]["provenance"]["object_fingerprint"],
        "snowflake-object:DB.PUBLIC.EVENTS"
    );
    assert_eq!(value["data"]["provenance"]["source"], "fixture");
    assert_eq!(value["data"]["mode"], "dataset");
    assert_eq!(value["data"]["session"]["database"], "DB");
    assert_eq!(value["data"]["session"]["schema"], "PUBLIC");
    assert_eq!(value["data"]["session"]["warehouse"], "ASYNC_WH");
    assert_eq!(value["data"]["session"]["role"], "ANALYST");
    let guardrails = &value["data"]["guardrails"];
    assert_eq!(guardrails["statement_timeout_seconds"], 23);
    assert_eq!(guardrails["statement_timeout_source"], "flag");
    assert_eq!(guardrails["result_row_cap"], 7);
    assert_eq!(guardrails["row_cap_enforcement"], "sql_limit");
    assert_eq!(guardrails["result_byte_cap"], 4096);
    assert_eq!(guardrails["result_byte_cap_scope"], "submission_response");
    assert_eq!(guardrails["query_tag"], "dataset-async-context");
    for key in ["sql", "bindings", "rows"] {
        assert!(value["data"].get(key).is_none(), "{key}: {value}");
    }
    assert!(!run.stdout.contains("dataset-submit-bound-canary"));
    assert!(!run.stderr.contains("dataset-submit-bound-canary"));
    assert!(value["statement_handle"].is_null());
    assert!(value["query_id"].is_null());
    assert!(value["receipt_hash"].is_null());
    #[cfg(feature = "live")]
    {
        // The planned context survives the real profile/endpoint refusal;
        // this harness never opts in to the testkit loopback transport.
        assert_eq!(run.exit, 3, "{}", run.stdout);
        assert_eq!(run.code(), "FSNOW-2002");
    }
    #[cfg(not(feature = "live"))]
    {
        assert_eq!(run.exit, 2, "{}", run.stdout);
        assert_eq!(run.code(), "FSNOW-3003");
        assert_eq!(value["data"]["sql_accepted_by_local_safety_check"], true);
        assert_eq!(value["data"]["accepted_by_snowflake"], false);
        assert_eq!(value["data"]["execution_handed_off"], false);
        assert_eq!(value["data"]["rows_included"], false);
        assert_eq!(value["data"]["require_live"], true);
    }

    let mut mismatch = vec!["query", "submit", "--profile", "unrelated-default"];
    mismatch.extend(selection);
    let run = h.run(&mismatch);
    assert_eq!(run.exit, 64, "{}", run.stdout);
    assert_eq!(run.code(), "FSNOW-1002");
    assert!(run.stdout.contains("belongs to profile `e2e`"));
}

#[test]
fn dataset_operand_refusals_precede_live_resolution_for_plan_run_and_submit() {
    let h = Harness::new("dataset-operand-refusal");
    let dataset = "db_public_events_b3_operand_refusal";
    h.seed_dataset(dataset);
    let cases = [
        ("--filter", r#"{"column":"VALUE","op":"eq","value":true}"#),
        (
            "--filter",
            r#"{"column":"VALUE","op":"in","value":[1,"invalid-numeric-bound-canary"]}"#,
        ),
        (
            "--filter",
            r#"{"column":"EVENT_DATE","op":"eq","value":false}"#,
        ),
        (
            "--summarize",
            r#"{"metrics":[{"op":"count","as":"rows"}],"having":{"column":"rows","op":"gte","value":"invalid-numeric-bound-canary"}}"#,
        ),
    ];
    for verb in ["plan", "run", "submit"] {
        for (flag, value) in cases {
            let run = h.run(&["query", verb, "--dataset", dataset, flag, value, "--json"]);
            let envelope = assert_envelope(&run, &format!("query.{verb}"));
            assert_eq!(run.exit, 64, "{verb} {flag}: {envelope}");
            assert_eq!(envelope["error"]["code"], "FSNOW-1002");
            assert!(
                envelope["data"]["refusals"]
                    .as_array()
                    .expect("typed planner refusals")
                    .iter()
                    .any(|refusal| refusal["code"] == "FSNOW_FILTER_VALUE"),
                "{envelope}"
            );
            for key in ["statement_handle", "query_id", "receipt_hash"] {
                assert!(envelope[key].is_null(), "{key}: {envelope}");
            }
            assert!(!run.stdout.contains("invalid-numeric-bound-canary"));
            assert!(!run.stderr.contains("invalid-numeric-bound-canary"));
        }
    }

    let exact = "12345678901234567890.123456789012345678";
    let filter = serde_json::json!({"column":"VALUE","op":"gte","value":exact}).to_string();
    let run = h.run(&[
        "query",
        "plan",
        "--dataset",
        dataset,
        "--from",
        "2024-01-01",
        "--filter",
        &filter,
        "--limit",
        "7",
        "--json",
    ]);
    let plan = assert_envelope(&run, "query.plan");
    assert_eq!(run.exit, 0, "{plan}");
    assert_eq!(plan["data"]["bindings"]["1"]["value"], "2024-01-01");
    assert_eq!(plan["data"]["bindings"]["2"]["value"], exact);
    assert_eq!(plan["data"]["guardrails"]["result_row_cap"], 7);
}

#[test]
fn raw_batch_plan_uses_execution_guards_and_counts_only_real_statements() {
    let h = Harness::new("raw-batch-plan");
    let sql = "SELECT ';' AS \"semi;colon\"; -- keep this ; comment\nSELECT $$literal;value$$; SHOW TABLES";
    let args = [
        "query",
        "plan",
        "--profile",
        "e2e",
        "--sql",
        sql,
        "--allow-multiple-statements",
        "--limit",
        "7",
        "--statement-timeout",
        "23",
        "--json",
    ];
    let run = h.run(&args);
    assert_eq!(run.exit, 0, "{} {}", run.stdout, run.stderr);
    let result = assert_envelope(&run, "query.plan");
    let plan = &result["data"];
    assert_eq!(plan["sql"], sql);
    assert_eq!(plan["statement_count"], 3);
    assert_eq!(plan["guardrails"]["multi_statement_count"], 3);
    assert_eq!(plan["guardrails"]["row_emit_cap"], 7);
    assert_eq!(plan["guardrails"]["row_limit_scope"], "per_statement");
    assert_eq!(
        plan["guardrails"]["result_byte_limit_scope"],
        "entire_request"
    );
    assert_eq!(plan["guardrails"]["statement_timeout_seconds"], 23);
    assert_eq!(plan["statements"].as_array().unwrap().len(), 3);
    assert_eq!(plan["statements"][2]["index"], 3);
    assert_eq!(plan["statements"][2]["sql"], "SHOW TABLES");
    assert_eq!(plan["provider_network"], false);
    assert_eq!(plan["credentials_checked"], false);
    assert!(
        result["safe_next_commands"][0]
            .as_str()
            .unwrap()
            .contains("--allow-multiple-statements")
    );
    assert_eq!(plan["plan_id"], h.run(&args).json()["data"]["plan_id"]);

    let refused = h.run(&["query", "plan", "--profile", "e2e", "--sql", sql]);
    assert_eq!(refused.exit, 2, "{}", refused.stdout);
    assert!(refused.stderr.contains("--allow-multiple-statements"));

    // Every invalid batch must fail at the same safety boundary as execution,
    // before either path could inspect a credential or contact Snowflake.
    for sql in [
        "SELECT 1; DELETE FROM events",
        "SELECT 1; SELECT sequence_name.NEXTVAL",
        "SELECT 1;; SELECT 2",
        "SELECT 1; SELECT 'unterminated",
    ] {
        let invoke = |verb| {
            h.run(&[
                "query",
                verb,
                "--profile",
                "e2e",
                "--sql",
                sql,
                "--allow-multiple-statements",
                "--json",
            ])
        };
        let planned = invoke("plan");
        let executed = invoke("run");
        assert_ne!(planned.exit, 0, "{sql}: {}", planned.stdout);
        assert_eq!(
            planned.json()["error"]["code"],
            executed.json()["error"]["code"],
            "{sql}"
        );
    }
    let bound = h.run(&[
        "query",
        "plan",
        "--profile",
        "e2e",
        "--sql",
        "SELECT ?; SELECT 2",
        "--allow-multiple-statements",
        "--bindings-env",
        "UNSET_BATCH_BINDINGS",
    ]);
    assert_ne!(bound.exit, 0, "{}", bound.stdout);
    assert!(
        bound.stderr.contains("does not support bindings"),
        "{}",
        bound.stderr
    );
    let dataset = h.run(&[
        "query",
        "plan",
        "--dataset",
        "not_scanned",
        "--allow-multiple-statements",
    ]);
    assert_eq!(dataset.exit, 64, "{}", dataset.stdout);
    assert!(dataset.stderr.contains("require raw --sql mode"));
}

#[cfg(feature = "mcp")]
#[test]
fn dataset_operand_refusals_match_cli_over_mcp_stdio() {
    use std::io::{BufRead, BufReader, Write};
    use std::process::Stdio;
    use std::sync::mpsc;
    use std::time::{Duration, Instant};

    let h = Harness::new("dataset-operand-mcp");
    let dataset = "db_public_events_b3_operand_mcp";
    h.seed_dataset(dataset);
    let filter = r#"{"column":"VALUE","op":"eq","value":"invalid-numeric-bound-canary"}"#;
    let summary = r#"{"metrics":[{"op":"count","as":"rows"}],"having":{"column":"rows","op":"gte","value":false}}"#;
    let cases = [
        ("plan", "filter", filter),
        ("run", "filter", filter),
        ("submit", "filter", filter),
        ("plan", "summarize", summary),
        ("submit", "summarize", summary),
    ];
    let mut child = h
        .command(&["mcp", "serve", "--stdio"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn MCP stdio server");
    let stdout = child.stdout.take().expect("MCP stdout");
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        for line in BufReader::new(stdout).lines() {
            let Ok(line) = line else { break };
            if tx.send(line).is_err() {
                break;
            }
        }
    });
    {
        let stdin = child.stdin.as_mut().expect("MCP stdin");
        writeln!(
            stdin,
            "{}",
            serde_json::json!({
                "jsonrpc":"2.0","id":1,"method":"initialize",
                "params":{"protocolVersion":"2024-11-05","capabilities":{},
                    "clientInfo":{"name":"dataset-operand-test","version":"1"}}
            })
        )
        .expect("initialize");
        writeln!(
            stdin,
            "{}",
            serde_json::json!({
                "jsonrpc":"2.0","method":"notifications/initialized"
            })
        )
        .expect("initialized notification");
        for (index, (verb, flag, value)) in cases.iter().enumerate() {
            let mut arguments = serde_json::json!({"dataset_id":dataset});
            arguments[*flag] = serde_json::Value::String((*value).to_owned());
            writeln!(
                stdin,
                "{}",
                serde_json::json!({
                    "jsonrpc":"2.0","id":index + 2,"method":"tools/call",
                    "params":{"name":format!("query_{verb}"),"arguments":arguments}
                })
            )
            .expect("tool call");
        }
        stdin.flush().expect("flush MCP requests");
    }
    let mut responses = std::collections::BTreeMap::new();
    let deadline = Instant::now() + Duration::from_secs(30);
    while responses.len() < cases.len() + 1 && Instant::now() < deadline {
        match rx.recv_timeout(Duration::from_secs(1)) {
            Ok(line) => {
                if let Ok(value) = serde_json::from_str::<serde_json::Value>(&line)
                    && let Some(id) = value["id"].as_u64()
                {
                    responses.insert(id, value);
                }
            }
            Err(mpsc::RecvTimeoutError::Timeout) => continue,
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
        }
    }
    let _ = child.kill();
    let output = child.wait_with_output().expect("reap MCP server");
    assert_eq!(responses.len(), cases.len() + 1, "{responses:?}");
    let stable = |mut envelope: serde_json::Value| {
        for key in ["request_id", "started_at", "finished_at", "duration_ms"] {
            envelope.as_object_mut().expect("envelope").remove(key);
        }
        envelope
    };
    for (index, (verb, flag, value)) in cases.iter().enumerate() {
        let response = &responses[&(index as u64 + 2)];
        let text = response["result"]["content"][0]["text"]
            .as_str()
            .expect("tool envelope");
        let via_mcp: serde_json::Value = serde_json::from_str(text).expect("MCP envelope JSON");
        let cli = h.run(&[
            "query",
            verb,
            "--dataset",
            dataset,
            &format!("--{flag}"),
            value,
            "--json",
        ]);
        assert_eq!(cli.exit, 64, "{}", cli.stdout);
        assert_eq!(stable(via_mcp), stable(cli.json()));
        for canary in [
            CANARY_PAT,
            CANARY_OAUTH,
            "e2eCanaryKeyBody",
            "invalid-numeric-bound-canary",
        ] {
            assert!(!text.contains(canary));
            assert!(!String::from_utf8_lossy(&output.stderr).contains(canary));
        }
    }
}

#[test]
fn handle_export_is_discoverable_and_rejects_unsupported_inputs_before_io() {
    let h = Harness::new("handle-export-preflight");
    let caps = h.run(&["capabilities", "--json"]).json();
    let spec = caps["data"]["commands"]
        .as_array()
        .expect("commands")
        .iter()
        .find(|spec| spec["command_id"] == "export.fetch")
        .expect("export.fetch is discoverable");
    assert_eq!(spec["output_contract_id"], "fsnow.export.fetch.v1");
    assert_eq!(spec["safety"]["read_only"], false);
    assert_eq!(spec["safety"]["provider_network"], true);
    assert_eq!(spec["safety"]["mutates_local_state"], true);
    let properties = &spec["input_schema"]["properties"];
    assert_eq!(properties["statement_handle"]["type"], "string");
    assert_eq!(properties["wait_timeout"]["type"], "integer");
    assert_eq!(properties["max_rows"]["type"], "integer");
    for unsupported in [
        "sql",
        "dataset",
        "query_id",
        "role",
        "warehouse",
        "limit",
        "statement_timeout",
    ] {
        assert!(properties.get(unsupported).is_none(), "{unsupported}");
    }
    let path = h.data_dir.join("must-not-be-written.csv");
    let out = path.to_str().expect("UTF-8 path");
    for handle in [
        "../escape",
        "h?partition=1",
        "h/path",
        "https://host/h",
        "h\nheader",
        "",
    ] {
        let run = h.run(&[
            "export",
            "fetch",
            handle,
            "--profile",
            "e2e",
            "--out",
            out,
            "--json",
        ]);
        assert_eq!(run.exit, 64, "{handle:?}: {}", run.stdout);
        assert_eq!(run.json()["command_id"], "export.fetch");
    }
    for extra in [
        vec!["--sql", "SELECT 1"],
        vec!["--query-id", "another-query"],
        vec!["--dataset", "never-scanned"],
        vec!["--role", "ADMIN"],
        vec!["--warehouse", "WH"],
        vec!["--bindings-env", "SECRET_BINDINGS"],
        vec!["--statement-timeout", "10"],
        vec!["--limit", "10"],
        vec!["--raw-cells"],
        vec!["--allow-multiple-statements"],
        vec!["--dry-run"],
        vec!["--wait-timeout", "0"],
        vec!["--wait-timeout", "86401"],
        vec!["--max-rows", "0"],
        vec!["--max-rows", "many"],
        vec!["--format", "frame"],
        vec!["--format", "orc"],
        vec!["--format", "csv", "--compression", "snappy"],
        vec!["--format", "parquet", "--compression", "brotli"],
        vec!["--overwrite=false"],
        vec!["--progress=false"],
        vec!["--profile", "other-profile"],
        vec!["another-handle"],
    ] {
        let mut args = vec![
            "export",
            "fetch",
            "h1",
            "--profile",
            "e2e",
            "--out",
            out,
            "--json",
        ];
        args.extend(extra);
        let run = h.run(&args);
        assert_eq!(run.exit, 64, "{args:?}: {}", run.stdout);
        assert_eq!(run.json()["command_id"], "export.fetch");
        assert_eq!(run.json()["output_contract_id"], "fsnow.export.fetch.v1");
    }
    let missing = h.run(&["export", "fetch", "h1", "--profile", "e2e", "--json"]);
    assert_eq!(missing.exit, 64, "{}", missing.stdout);
    assert!(
        !path.exists(),
        "preflight refusals must not create an artifact"
    );
    assert!(
        !h.data_dir.join("exports").exists(),
        "preflight must not create the output sandbox"
    );
}

#[test]
fn handle_export_uses_default_profile_and_refuses_unavailable_transport_truthfully() {
    let h = Harness::new("handle-export-default-profile");
    for (format, compression) in [("csv", "gzip"), ("jsonl", "none"), ("parquet", "snappy")] {
        let path = h.data_dir.join(format!("result.{format}"));
        let run = h.run_with(
            &[
                "export",
                "fetch",
                "h1",
                "--out",
                path.to_str().expect("UTF-8 path"),
                "--format",
                format,
                "--compression",
                compression,
                "--max-rows",
                "2000",
                "--wait-timeout",
                "12",
                "--require-live",
                "--json",
            ],
            &[("FRANKEN_SNOWFLAKE_DEFAULT_PROFILE", "e2e")],
        );
        let value = assert_envelope(&run, "export.fetch");
        assert_eq!(value["output_contract_id"], "fsnow.export.fetch.v1");
        assert_eq!(value["profile_id"], "e2e");
        assert_eq!(value["ok"], false);
        #[cfg(feature = "live")]
        assert_eq!(run.code(), "FSNOW-2002", "{}", run.stdout);
        #[cfg(not(feature = "live"))]
        {
            assert_eq!(run.code(), "FSNOW-3003", "{}", run.stdout);
            assert_eq!(value["data"]["require_live"], true);
            assert_eq!(value["data"]["passive"], true);
            assert_eq!(value["data"]["statements_submitted"], 0);
            assert_eq!(value["data"]["artifact_published"], false);
            assert_eq!(value["data"]["format"], format);
            assert_eq!(value["data"]["compression"], compression);
            assert_eq!(value["data"]["max_rows"], "2000");
            assert_eq!(value["data"]["wait_timeout"], "12");
        }
        assert!(!path.exists(), "no-account refusal must leave no artifact");
    }
}

#[test]
fn raw_query_plan_refuses_invalid_limits_and_keeps_all_read_statement_kinds() {
    let h = Harness::new("raw-plan-validation");
    for limit in ["0", "100001", "no-limit"] {
        let run = h.run(&[
            "query",
            "plan",
            "--profile",
            "e2e",
            "--sql",
            "SELECT 1",
            "--limit",
            limit,
        ]);
        assert_eq!(run.exit, 64, "{limit}: {}", run.stdout);
        assert!(run.stderr.contains("--limit"));
    }
    for sql in [
        "SELECT 1",
        "WITH c AS (SELECT 1 AS n) SELECT n FROM c",
        "SHOW TABLES",
        "DESCRIBE TABLE events",
        "EXPLAIN SELECT 1",
    ] {
        let run = h.run(&["query", "plan", "--profile", "e2e", "--sql", sql]);
        assert_eq!(run.exit, 0, "{sql}: {}", run.stdout);
        assert_eq!(run.json()["data"]["sql"], sql);
    }
    let dataset = h.run(&[
        "query",
        "plan",
        "--dataset",
        "not_scanned",
        "--bindings-env",
        "UNSET_DATASET_BINDINGS",
    ]);
    assert_eq!(dataset.exit, 64, "{}", dataset.stdout);
    assert!(dataset.stderr.contains("require raw --sql mode"));
}

#[test]
fn dataset_query_plan_and_run_refuse_raw_only_options_before_catalog_or_credentials() {
    let h = Harness::new("dataset-raw-only-options");
    for verb in ["plan", "run"] {
        for extra in [
            vec!["--bindings-env", "UNSET_DATASET_BINDINGS"],
            vec!["--allow-multiple-statements"],
        ] {
            let mut args = vec!["query", verb, "--dataset", "never_scanned", "--json"];
            args.extend(extra);
            let run = h.run(&args);
            assert_eq!(run.exit, 64, "{args:?}: {}", run.stdout);
            let value = run.json();
            assert_eq!(value["error"]["code"], "FSNOW-1002");
            assert!(
                value["error"]["message"].as_str().is_some_and(|message| {
                    message.contains("require raw --sql mode")
                        && !message.contains("UNSET_DATASET_BINDINGS")
                }),
                "{value}"
            );
        }
    }
}

#[test]
fn receipt_list_recovers_a_submitted_handle_without_its_receipt_hash() {
    use franken_snowflake_cache::{
        CacheBackend, ContentAddress, FileCache, QueryReceiptRecord, VerifiedPayload,
    };
    let h = Harness::new("receipt-list");
    let cache = FileCache::open(&h.data_dir).expect("file receipt store");
    let payload = "{\"private_sql_preview\":\"private-history-marker\"}".to_owned();
    let address = ContentAddress::blake3(payload.as_bytes());
    let receipt_id = address.digest_hex.clone();
    cache
        .append_query_receipt(QueryReceiptRecord {
            receipt_id: receipt_id.clone(),
            plan_id: "plan".to_owned(),
            profile_id: "history".to_owned(),
            command_id: "query.submit".to_owned(),
            trace_id: "trace".to_owned(),
            outcome_kind: "ok".to_owned(),
            receipt_state: "submitted".to_owned(),
            statement_handle: Some("accepted-handle".to_owned()),
            snowflake_query_id: Some("accepted-handle".to_owned()),
            request_id: Some("request".to_owned()),
            row_count: None,
            receipt: VerifiedPayload {
                canonical: payload,
                address,
            },
            created_at_ms: 200,
        })
        .expect("seed accepted receipt");
    let list = h.run(&[
        "receipt",
        "list",
        "--profile",
        "history",
        "--command-id",
        "query.submit",
        "--limit",
        "1",
    ]);
    assert_eq!(list.exit, 0, "{}", list.stdout);
    assert!(!list.stdout.contains("private-history-marker"));
    let result = list.json();
    assert_eq!(result["data_source"], "cache");
    let first = &result["data"]["receipts"][0];
    assert_eq!(first["receipt_id"], receipt_id);
    assert_eq!(first["statement_handle"], "accepted-handle");
    let shown = h
        .run(&["receipt", "show", first["receipt_id"].as_str().unwrap()])
        .json();
    assert_eq!(
        shown["safe_next_commands"][0],
        "franken-snowflake query status accepted-handle --profile history --json"
    );
    for args in [
        vec!["receipt", "show", "--trace-id=trace"],
        vec!["receipt", "show", "--trace-id", "trace"],
    ] {
        let replayed = h.run(&args);
        assert_eq!(replayed.exit, 0, "{}", replayed.stdout);
        assert_eq!(replayed.json()["data"], shown["data"]);
    }
    assert_ne!(h.run(&["receipt", "show", "--trace-id=missing"]).exit, 0);
    assert_ne!(
        h.run(&["receipt", "show", &receipt_id, "--trace-id=trace"])
            .exit,
        0
    );
    let mut other = cache.query_receipt(&receipt_id).unwrap().unwrap();
    let canonical = r#"{"second":true}"#.to_owned();
    other.receipt = VerifiedPayload {
        address: ContentAddress::blake3(canonical.as_bytes()),
        canonical,
    };
    other.receipt_id = other.receipt.address.digest_hex.clone();
    let second_hash = other.receipt_id.clone();
    cache.append_query_receipt(other).unwrap();
    let ambiguous = h.run(&["receipt", "show", "--trace-id=trace"]);
    assert_ne!(ambiguous.exit, 0);
    let mut candidates = vec![receipt_id.clone(), second_hash];
    candidates.sort();
    assert_eq!(
        ambiguous.json()["error"]["evidence"][0]["receipt_ids"],
        serde_json::json!(candidates)
    );
    let history = h
        .run(&[
            "receipt",
            "list",
            "--profile",
            "history",
            "--statement-handle=accepted-handle",
        ])
        .json();
    assert_eq!(history["data"]["receipts"].as_array().unwrap().len(), 2);
    assert_eq!(
        history["data"]["statement_handle_filter"],
        "accepted-handle"
    );
    assert_eq!(
        h.run(&[
            "receipt",
            "list",
            "--profile",
            "history",
            "--statement-handle=unrelated"
        ])
        .json()["data"]["receipts"],
        serde_json::json!([])
    );
    let empty = h.run(&["receipt", "list", "--profile", "other"]);
    assert_eq!(empty.exit, 0);
    assert_eq!(empty.json()["data"]["receipts"], serde_json::json!([]));
    assert_ne!(
        h.run(&["receipt", "list", "--profile", "history", "--limit", "101"])
            .exit,
        0
    );
    assert_ne!(h.run(&["receipt", "list"]).exit, 0);
}

#[test]
fn capabilities_registry_documents_every_command_with_input_schemas() {
    let h = Harness::new("capabilities");
    let value = h.run(&["capabilities", "--json"]).json();
    let commands = value["data"]["commands"].as_array().unwrap();
    let ids: BTreeSet<&str> = commands
        .iter()
        .map(|c| c["command_id"].as_str().unwrap())
        .collect();
    for expected in [
        "onboard",
        "capabilities",
        "doctor",
        "selftest",
        "profile.validate",
        "profile.doctor",
        "catalog.scan",
        "catalog.graph",
        "catalog.diff",
        "dataset.inspect",
        "dataset.profile",
        "dataset.describe_operator",
        "dataset.validate_manifest",
        "catalog.search",
        "query.plan",
        "query.run",
        "query.write",
        "query.cancel",
        "receipt.list",
        "receipt.show",
        "export.plan",
        "export.run",
        "export.fetch",
        "mcp.serve",
        "tui",
    ] {
        assert!(ids.contains(expected), "missing {expected}");
    }
    for command in commands {
        let schema = &command["input_schema"];
        assert_eq!(
            schema["$schema"],
            "https://json-schema.org/draft/2020-12/schema"
        );
        assert!(!schema["properties"].as_object().unwrap().is_empty());
    }
    let flags = &value["data"]["feature_flags"];
    assert_eq!(flags["live"], cfg!(feature = "live"));
    assert_eq!(flags["mcp"], cfg!(feature = "mcp"));
    assert_eq!(flags["tui"], cfg!(feature = "tui"));
    assert_eq!(flags["frankenpandas"], cfg!(feature = "frankenpandas"));
    assert_eq!(flags["frankensearch"], cfg!(feature = "frankensearch"));

    // TOON is an alternate encoding of the same envelope.
    let toon = h.run(&["capabilities", "--toon"]);
    assert_eq!(toon.exit, 0);
    assert!(toon.stdout.starts_with("ok: true"));
}

#[test]
fn profile_validate_reports_handle_presence_by_name_only() {
    let h = Harness::new("profile");
    // Offline validation only: a canonical account overrides the planted
    // loopback one for this single command.
    let canonical = [("FRANKEN_SNOWFLAKE_E2E_ACCOUNT", "xy12345.us-east-1")];
    let complete = h.run_with(&["profile", "validate", "e2e", "--json"], &canonical);
    assert_eq!(complete.exit, 0, "{}", complete.stdout);
    let value = assert_envelope(&complete, "profile.validate");
    assert_eq!(value["data"]["status"], "validated");
    assert_eq!(value["data"]["auth_lane"], "pat");
    let handles = value["data"]["env_handles"].as_array().unwrap();
    let pat = handles
        .iter()
        .find(|h| h["name"] == "FRANKEN_SNOWFLAKE_E2E_PAT")
        .expect("PAT handle listed");
    assert_eq!(pat["present"], true);
    assert_eq!(pat["secret"], true);

    let missing = h.run(&["profile", "validate", "unset-profile", "--json"]);
    assert_eq!(missing.exit, 1);
    let value = assert_envelope(&missing, "profile.validate");
    assert_eq!(value["outcome_kind"], "partial_success");
    let repairs = value["repair_commands"].as_array().unwrap();
    assert!(
        repairs.iter().any(
            |r| r.as_str().unwrap() == "export FRANKEN_SNOWFLAKE_UNSET_PROFILE_ACCOUNT=<value>"
        )
    );

    let doctor = h.run(&["profile", "doctor", "e2e", "--json"]);
    assert_eq!(doctor.exit, 1, "offline doctor is a partial result");
    assert_envelope(&doctor, "profile.doctor");
}

/// Reality-check bead C5: `profile validate` must not bless a profile that
/// every live command refuses. The planted loopback account (the live path
/// refuses it with FSNOW-2002 before any socket), an unknown lane, or incomplete
/// workload identity configuration are errors, exit 3.
#[test]
fn profile_validate_refuses_unusable_profiles() {
    let h = Harness::new("profile-unusable");
    let loopback = h.run(&["profile", "validate", "e2e", "--json"]);
    assert_eq!(loopback.exit, 3, "{}", loopback.stdout);
    let value = assert_envelope(&loopback, "profile.validate");
    assert_eq!(value["outcome_kind"], "error");
    assert_eq!(loopback.code(), "FSNOW-2002");
    assert_eq!(value["data"]["status"], "invalid");
    assert!(
        value["data"]["checks"]
            .as_array()
            .unwrap()
            .iter()
            .any(|c| c["name"] == "account_endpoint" && c["status"] == "fail"),
        "{}",
        loopback.stdout
    );
    for (account, lane) in [
        ("https://x.snowflakecomputing.com.evil.com", "pat"),
        ("xy12345.us-east-1", "bogus_lane"),
        ("xy12345.us-east-1", "workload_identity"),
    ] {
        let run = h.run_with(
            &["profile", "validate", "e2e", "--json"],
            &[
                ("FRANKEN_SNOWFLAKE_E2E_ACCOUNT", account),
                ("FRANKEN_SNOWFLAKE_E2E_AUTH", lane),
                ("FRANKEN_SNOWFLAKE_E2E_OIDC_TOKEN", "x"),
            ],
        );
        assert_eq!(run.exit, 3, "{account}/{lane}: {}", run.stdout);
        assert_eq!(run.code(), "FSNOW-2002", "{account}/{lane}");
    }
}

#[test]
fn every_operator_has_a_schema_and_typos_get_suggestions() {
    let h = Harness::new("operators");
    for op in [
        "eq",
        "neq",
        "lt",
        "lte",
        "gt",
        "gte",
        "between",
        "in",
        "is_null",
        "is_not_null",
        "contains",
    ] {
        let run = h.run(&["dataset", "describe-operator", op, "--jsonschema"]);
        assert_eq!(run.exit, 0, "{op}: {}", run.stderr);
        let value = assert_envelope(&run, "dataset.describe_operator");
        assert_eq!(value["data"]["operator"], op);
        assert_eq!(
            value["data"]["json_schema"]["$schema"],
            "https://json-schema.org/draft/2020-12/schema"
        );
    }
    let typo = h.run(&["dataset", "describe-operator", "betwen"]);
    assert_eq!(typo.exit, 64);
    let value = assert_envelope(&typo, "dataset.describe_operator");
    assert_eq!(value["did_you_mean"][0], "between");
}

/// Bead acl8: without `frankensearch` both text verbs are a typed refusal that
/// names the rebuild; with it, searching an index that was never built is
/// FSNOW-7002 naming `text index`. An unknown `text` verb is a usage error with
/// a suggestion, and a name that is not one path component is refused.
#[test]
fn text_verbs_refuse_or_explain_offline() {
    let h = Harness::new("text");
    let search = h.run(&["text", "search", "notes", "refund", "--json"]);
    let fetch = h.run(&[
        "text",
        "fetch",
        "notes",
        "fsnow-text:v1:query:receipt:BODY:0",
        "--version",
        "v1",
        "--max-chars",
        "400",
        "--json",
    ]);
    let index = h.run(&[
        "text",
        "index",
        "--profile",
        "e2e",
        "--sql",
        "select 1",
        "--column",
        "BODY",
        "--name",
        "notes",
        "--json",
    ]);
    if cfg!(feature = "frankensearch") {
        assert_eq!(search.exit, 7, "{}", search.stdout);
        assert_eq!(search.code(), "FSNOW-7002");
        assert_eq!(fetch.exit, 7, "{}", fetch.stdout);
        assert_eq!(fetch.code(), "FSNOW-7002");
        assert!(search.stdout.contains("text index"), "{}", search.stdout);
        let traversal = h.run(&["text", "search", "../x", "refund", "--json"]);
        assert_eq!(traversal.exit, 64, "{}", traversal.stdout);
    } else {
        for (run, command) in [
            (&search, "text.search"),
            (&index, "text.index"),
            (&fetch, "text.fetch"),
        ] {
            assert_eq!(run.exit, 64, "{}", run.stdout);
            let value = assert_envelope(run, command);
            assert_eq!(value["outcome_kind"], "refusal", "{value}");
            assert!(
                value.to_string().contains("--features frankensearch"),
                "{value}"
            );
        }
    }
    let typo = h.run(&["text", "serch", "--json"]);
    assert_eq!(typo.exit, 64, "{}", typo.stdout);
    assert_eq!(typo.json()["did_you_mean"][0], "search");
}

/// Reality-check bead oj0.36: `catalog search` with no snapshot is a typed
/// FSNOW-7002 naming the scan to run; a query with no words is a usage error.
#[test]
fn catalog_search_needs_a_snapshot_and_words() {
    let h = Harness::new("search");
    let missing = h.run(&["catalog", "search", "e2e", "revenue", "--json"]);
    assert_eq!(missing.exit, 7, "{}", missing.stdout);
    assert_eq!(missing.code(), "FSNOW-7002");
    assert!(
        missing.stdout.contains("catalog scan e2e"),
        "{}",
        missing.stdout
    );
    let wordless = h.run(&["catalog", "search", "e2e", "::", "--json"]);
    assert_eq!(wordless.exit, 64, "{}", wordless.stdout);
    let no_query = h.run(&["catalog", "search", "e2e", "--json"]);
    assert_eq!(no_query.exit, 64, "{}", no_query.stdout);
}

/// Catalog scope discovery validates its bounds before credential resolution,
/// and unavailable live transport never becomes a fabricated empty inventory.
#[test]
fn catalog_navigation_validates_locally_and_refuses_unavailable_live_data() {
    let h = Harness::new("catalog-navigation");
    for args in [
        vec!["catalog", "databases", "missing", "--limit", "0", "--json"],
        vec![
            "catalog",
            "databases",
            "missing",
            "--limit",
            "1001",
            "--json",
        ],
        vec![
            "catalog",
            "databases",
            "missing",
            "--limit",
            "NaN",
            "--json",
        ],
        vec!["catalog", "databases", "missing", "--from", "", "--json"],
        vec!["catalog", "schemas", "missing", "--database", "", "--json"],
        vec![
            "catalog",
            "schemas",
            "missing",
            "--database",
            "DB\nX",
            "--json",
        ],
        vec!["catalog", "schemas", "missing", "--json"],
        vec![
            "catalog",
            "databases",
            "missing",
            "--warehouse",
            "WH",
            "--json",
        ],
    ] {
        let result = h.run(&args);
        assert_eq!(result.exit, 64, "{}", result.stdout);
        assert_eq!(result.code(), "FSNOW-1002", "{}", result.stdout);
    }
    for (command_id, args) in [
        (
            "catalog.databases",
            vec!["catalog", "databases", "missing", "--limit", "2", "--json"],
        ),
        (
            "catalog.schemas",
            vec![
                "catalog",
                "schemas",
                "missing",
                "--database",
                "O'Brien \"DB\"",
                "--from",
                "Mixed Schema",
                "--json",
            ],
        ),
        (
            "catalog.schemas",
            vec![
                "catalog",
                "schemas",
                "missing",
                "--database=--json",
                "--from=--toon",
                "--json",
            ],
        ),
    ] {
        let result = h.run(&args);
        let value = assert_envelope(&result, command_id);
        assert_eq!(value["ok"], false);
        assert!(value["data"].get("databases").is_none(), "{value}");
        assert!(value["data"].get("schemas").is_none(), "{value}");
        assert!(value["statement_handle"].is_null(), "{value}");
        #[cfg(feature = "live")]
        {
            assert_eq!(result.exit, 3, "{}", result.stdout);
            assert_eq!(result.code(), "FSNOW-2003");
            assert!(!value["error"]["message"].to_string().contains("WAREHOUSE"));
        }
        #[cfg(not(feature = "live"))]
        {
            assert_eq!(value["outcome_kind"], "refusal");
            assert_eq!(value["data"]["statements_submitted"], 0);
            assert!(value.to_string().contains("--features live"));
        }
    }
}

/// Reality-check bead oj0.35: `dataset validate-manifest` reads the overlay
/// named by FRANKEN_SNOWFLAKE_MANIFEST offline. No file is an empty success; a
/// valid file lists its entries (unscanned ones as warnings); a
/// credential-like key is refused without echoing its value; a missing
/// explicit file is an error, never a silent default.
#[test]
fn validate_manifest_reads_the_overlay_offline() {
    let h = Harness::new("overlay");
    let none = h.run(&["dataset", "validate-manifest", "--json"]);
    assert_eq!(none.exit, 0, "{}", none.stderr);
    let value = assert_envelope(&none, "dataset.validate_manifest");
    assert_eq!(value["data"]["present"], false);

    let path = h.data_dir.join("overlay.toml");
    let path_text = path.to_string_lossy().into_owned();
    fs::write(
        &path,
        "[[datasets]]\ndatabase = \"ANALYTICS\"\nschema = \"PUBLIC\"\nobject = \"EVENTS\"\ndefault_limit = 10\n\n[[datasets.fields]]\ncolumn = \"ACCOUNT_REF\"\nrole = \"entity_key\"\n",
    )
    .expect("write overlay");
    let env = [("FRANKEN_SNOWFLAKE_MANIFEST", path_text.as_str())];
    let valid = h.run_with(&["dataset", "validate-manifest", "--json"], &env);
    assert_eq!(valid.exit, 0, "{}", valid.stdout);
    let value = assert_envelope(&valid, "dataset.validate_manifest");
    assert_eq!(value["data"]["present"], true);
    assert_eq!(value["data"]["entry_count"], 1);
    assert_eq!(
        value["data"]["entries"][0]["target"],
        "ANALYTICS.PUBLIC.EVENTS"
    );
    assert!(
        value["warnings"].to_string().contains("matches no dataset"),
        "{}",
        valid.stdout
    );

    fs::write(
        &path,
        "[[datasets]]\nid = \"x\"\nsnowflake_password = \"hunter2-canary\"\n",
    )
    .expect("write overlay");
    let secret = h.run_with(&["dataset", "validate-manifest", "--json"], &env);
    assert_eq!(secret.exit, 64, "{}", secret.stdout);
    assert_eq!(secret.code(), "FSNOW-1002");
    assert!(secret.stdout.contains("snowflake_password"));
    assert!(
        !secret.stdout.contains("hunter2-canary"),
        "{}",
        secret.stdout
    );
    assert!(
        !secret.stderr.contains("hunter2-canary"),
        "{}",
        secret.stderr
    );

    let missing = h.run_with(
        &["dataset", "validate-manifest", "--json"],
        &[(
            "FRANKEN_SNOWFLAKE_MANIFEST",
            "/nonexistent/fsnow-overlay.toml",
        )],
    );
    assert_eq!(missing.exit, 64, "{}", missing.stdout);
}

#[test]
fn query_plan_and_write_ladder_behave_offline() {
    let h = Harness::new("query");
    let plan = h.run(&[
        "query",
        "plan",
        "--profile",
        "e2e",
        "--sql",
        "select 1",
        "--json",
    ]);
    assert_eq!(plan.exit, 0);
    let value = assert_envelope(&plan, "query.plan");
    assert_eq!(value["data"]["statement_kind"], "read");

    let mutation = h.run(&[
        "query",
        "plan",
        "--profile",
        "e2e",
        "--sql",
        "delete from t",
        "--json",
    ]);
    assert_eq!(mutation.exit, 2);
    assert_eq!(mutation.code(), "FSNOW-3001");

    let hidden = h.run(&[
        "query",
        "plan",
        "--profile",
        "e2e",
        "--sql",
        "/* /* nested */ select 1 */ delete from t",
        "--json",
    ]);
    assert_eq!(
        hidden.exit, 2,
        "mutation behind a nested comment must be refused"
    );

    // Dataset-mode flags are refused loudly, never silently dropped.
    let dataset_flag = h.run(&[
        "query",
        "run",
        "--profile",
        "e2e",
        "--sql",
        "select 1",
        "--from",
        "2024-01-01",
        "--json",
    ]);
    assert_eq!(dataset_flag.exit, 64);
    assert!(dataset_flag.stdout.contains("--from"));

    // Write ladder: dry run plans a token bound to (profile, SQL).
    let dry = h.run(&[
        "query",
        "write",
        "--profile",
        "e2e",
        "--sql",
        "insert into t values (1)",
        "--dry-run",
        "--json",
    ]);
    assert_eq!(dry.exit, 0, "{}", dry.stdout);
    let value = assert_envelope(&dry, "query.write");
    let token = value["data"]["required_confirmation_token"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(token.starts_with("confirm:insert:"));
    assert_eq!(value["data"]["will_submit"], false);

    // Writes are disabled for a profile without WRITE_ENABLED and the refusal
    // lands on the append-only audit ledger in the temp store.
    let refused = h.run(&[
        "query",
        "write",
        "--profile",
        "unset-profile",
        "--sql",
        "insert into t values (1)",
        "--json",
    ]);
    assert_eq!(refused.exit, 2);
    assert_eq!(refused.code(), "FSNOW-3007");
    let ledger =
        fs::read_to_string(h.data_dir.join("query_audit_log.jsonl")).expect("audit ledger");
    assert!(ledger.contains("write_refused"), "{ledger}");
    assert!(!ledger.contains(CANARY_PAT));
}

#[test]
fn live_surfaces_refuse_cleanly_without_transport_or_before_any_socket() {
    let h = Harness::new("live");
    let live = cfg!(feature = "live");
    // (args, command_id, expected exit without live, expected exit with live)
    let cases: Vec<(Vec<&str>, &str, i32, i32)> = vec![
        (
            vec![
                "query",
                "run",
                "--profile",
                "e2e",
                "--sql",
                "select 1",
                "--json",
            ],
            "query.run",
            2,
            3,
        ),
        (
            vec![
                "catalog",
                "scan",
                "e2e",
                "--database",
                "DB",
                "--schema",
                "PUBLIC",
                "--json",
            ],
            "catalog.scan",
            2,
            3,
        ),
        (
            vec!["query", "cancel", "01aa-0000", "--profile", "e2e", "--json"],
            "query.cancel",
            2,
            3,
        ),
        (
            vec![
                "query",
                "write",
                "--profile",
                "e2e",
                "--sql",
                "insert into t values (1)",
                "--json",
            ],
            "query.write",
            2,
            3,
        ),
        (
            vec![
                "export",
                "run",
                "--profile",
                "e2e",
                "--sql",
                "select 1",
                "--out",
                "x.csv",
                "--json",
            ],
            "export.run",
            2,
            3,
        ),
        (
            vec![
                "export",
                "run",
                "--profile",
                "e2e",
                "--sql",
                "select 1",
                "--format",
                "frame",
                "--out",
                "x.ipc",
                "--json",
            ],
            "export.run",
            2,
            if cfg!(feature = "frankenpandas") {
                3
            } else {
                64
            },
        ),
        (
            vec![
                "export",
                "run",
                "--profile",
                "e2e",
                "--sql",
                "select 1",
                "--format",
                "jsonl",
                "--out",
                "x.jsonl",
                "--json",
            ],
            "export.run",
            2,
            3,
        ),
        (
            vec!["profile", "doctor", "e2e", "--online", "--json"],
            "profile.doctor",
            1,
            3,
        ),
    ];
    for (args, command_id, without, with) in cases {
        let run = h.run(&args);
        let expected = if live { with } else { without };
        assert_eq!(
            run.exit, expected,
            "{args:?}: {} {}",
            run.stdout, run.stderr
        );
        let value = assert_envelope(&run, command_id);
        if live && expected == 3 {
            // The loopback account is rejected as a non-canonical Snowflake host
            // before any network I/O; nothing was submitted.
            assert_eq!(value["error"]["code"], "FSNOW-2002", "{}", run.stdout);
        }
        if live && expected == 64 {
            assert_eq!(value["error"]["code"], "FSNOW-1002", "{}", run.stdout);
        }
        assert_ne!(
            value["data_source"], "live",
            "no live provenance without a live result"
        );
    }
}

#[test]
fn store_backed_lookups_are_typed_misses_on_a_fresh_store() {
    let h = Harness::new("store");
    for (args, command_id) in [
        (
            vec!["dataset", "inspect", "nope_b3_ffff", "--json"],
            "dataset.inspect",
        ),
        (
            vec!["dataset", "profile", "nope_b3_ffff", "--json"],
            "dataset.profile",
        ),
        (vec!["receipt", "show", "0000", "--json"], "receipt.show"),
        (
            vec!["catalog", "diff", "e2e", "--database", "DB", "--json"],
            "catalog.diff",
        ),
    ] {
        let run = h.run(&args);
        assert_eq!(run.exit, 7, "{args:?}: {}", run.stdout);
        let value = assert_envelope(&run, command_id);
        assert_eq!(value["error"]["code"], "FSNOW-7002");
    }
    let graph = h.run(&["catalog", "graph", "e2e", "--database", "DB", "--json"]);
    if cfg!(feature = "live") {
        assert_eq!(
            graph.exit, 3,
            "live build falls through to a scan: {}",
            graph.stdout
        );
    } else {
        assert_eq!(graph.exit, 7, "{}", graph.stdout);
        assert!(graph.stdout.contains("catalog scan e2e --database DB"));
    }
    let graph_mermaid = h.run(&["catalog", "graph", "e2e", "--database", "DB", "--mermaid"]);
    if cfg!(feature = "live") {
        assert_eq!(
            graph_mermaid.exit, 3,
            "live build falls through to a scan: {}",
            graph_mermaid.stdout
        );
    } else {
        assert_eq!(graph_mermaid.exit, 7, "{}", graph_mermaid.stdout);
        assert!(
            graph_mermaid
                .stdout
                .contains("catalog scan e2e --database DB")
        );
    }
}

#[test]
fn export_plan_renders_copy_into_and_hands_off_to_query_write() {
    let h = Harness::new("export");
    let source = "/* export */ SELECT 7 AS \"Event ID\", NULL AS \"optional\"; -- source end";
    let run = h.run(&[
        "export",
        "plan",
        "--profile",
        "e2e",
        "--sql",
        source,
        "--location",
        "@my_stage/exports/run_001",
        "--format",
        "jsonl",
        "--compression",
        "gzip",
        "--json",
    ]);
    assert_eq!(run.exit, 0, "{}", run.stderr);
    let value = assert_envelope(&run, "export.plan");
    let sql = value["data"]["plan_sql"].as_str().unwrap();
    assert!(sql.starts_with("COPY INTO @my_stage/exports/run_001 FROM (SELECT OBJECT_CONSTRUCT_KEEP_NULL(*) FROM (SELECT 7 AS \"Event ID\", NULL AS \"optional\"))"));
    assert!(sql.contains("TYPE = JSON COMPRESSION = GZIP"));
    assert_eq!(value["data"]["plan_hash"].as_str().unwrap().len(), 64);
    assert!(
        value["data"]["execute_with"]["command"]
            .as_str()
            .unwrap()
            .starts_with("franken-snowflake query write --profile e2e --sql")
    );
    let handoff = h.run(&[
        "query",
        "write",
        "--profile",
        "e2e",
        "--sql",
        sql,
        "--dry-run",
        "--json",
    ]);
    assert_eq!(handoff.exit, 0, "{}", handoff.stdout);
    assert_eq!(
        assert_envelope(&handoff, "query.write")["data"]["will_submit"],
        false
    );

    let run_csv = h.run(&[
        "export",
        "plan",
        "--profile",
        "e2e",
        "--sql",
        "select * from events",
        "--location",
        "@my_stage/exports/run_002",
        "--format",
        "csv",
        "--json",
    ]);
    assert_eq!(run_csv.exit, 0, "{}", run_csv.stderr);
    let value_csv = assert_envelope(&run_csv, "export.plan");
    let sql_csv = value_csv["data"]["plan_sql"].as_str().unwrap();
    assert!(sql_csv.starts_with("COPY INTO @my_stage/exports/run_002 FROM (select * from events)"));
    assert!(sql_csv.contains("TYPE = CSV"));

    let injected = h.run(&[
        "export",
        "plan",
        "--sql",
        "select 1",
        "--location",
        "@stg/x; drop",
        "--json",
    ]);
    assert_eq!(injected.exit, 64);
    assert!(injected.stdout.contains("export plan refused"));

    let missing = h.run(&["export", "plan", "--json"]);
    assert_eq!(missing.exit, 64);
}

#[test]
fn export_plan_result_scan_and_parquet_options_reach_the_rendered_sql() {
    let h = Harness::new("export-formats");
    let query_id = "01bcaafe-0000-0000-0000-000000000001";
    let jsonl = h.run(&[
        "export",
        "plan",
        "--profile",
        "e2e",
        "--query-id",
        query_id,
        "--location",
        "@exports/result",
        "--format",
        "jsonl",
        "--json",
    ]);
    assert_eq!(jsonl.exit, 0, "{}", jsonl.stdout);
    let value = assert_envelope(&jsonl, "export.plan");
    let sql = value["data"]["plan_sql"].as_str().unwrap();
    assert!(sql.contains("FROM (SELECT OBJECT_CONSTRUCT_KEEP_NULL(*) FROM (SELECT * FROM TABLE(RESULT_SCAN('01bcaafe-0000-0000-0000-000000000001'))))"));
    assert_eq!(value["data"]["source"]["query_id"], query_id);
    assert_eq!(value["data"]["will_submit"], false);

    let mut hashes = Vec::new();
    for header in ["true", "false"] {
        let run = h.run(&[
            "export",
            "plan",
            "--profile",
            "e2e",
            "--query-id",
            query_id,
            "--location",
            "@exports/result",
            "--format",
            "parquet",
            "--compression",
            "snappy",
            "--header",
            header,
            "--json",
        ]);
        assert_eq!(run.exit, 0, "{}", run.stdout);
        let value = assert_envelope(&run, "export.plan");
        let sql = value["data"]["plan_sql"].as_str().unwrap();
        assert!(sql.contains("FILE_FORMAT = (TYPE = PARQUET COMPRESSION = SNAPPY)"));
        assert!(sql.contains(&format!(" HEADER = {} ", header.to_ascii_uppercase())));
        assert!(!sql.contains("OBJECT_CONSTRUCT"));
        hashes.push(value["data"]["plan_hash"].clone());
    }
    assert_ne!(hashes[0], hashes[1]);
}

#[test]
fn export_plan_refuses_incompatible_server_codecs_before_handoff() {
    let h = Harness::new("export-codecs");
    for (format, compression) in [("csv", "snappy"), ("jsonl", "snappy"), ("parquet", "gzip")] {
        let run = h.run(&[
            "export",
            "plan",
            "--profile",
            "e2e",
            "--sql",
            "SELECT 1 AS ID",
            "--location",
            "@exports/result",
            "--format",
            format,
            "--compression",
            compression,
            "--json",
        ]);
        assert_eq!(run.exit, 64, "{}", run.stdout);
        let value = assert_envelope(&run, "export.plan");
        assert_eq!(value["error"]["code"], "FSNOW-1002");
        assert!(
            value["error"]["message"]
                .as_str()
                .unwrap()
                .contains("does not support")
        );
        assert!(value["data"].get("plan_sql").is_none());
        assert!(value["data"].get("execute_with").is_none());
    }
}

#[test]
fn unknown_commands_and_flags_are_usage_errors_with_suggestions() {
    let h = Harness::new("usage");
    let typo = h.run(&["querry", "--sql", "select 1"]);
    assert_eq!(typo.exit, 64);
    let value = assert_envelope(&typo, "help");
    assert_eq!(value["error"]["code"], "FSNOW-1001");
    assert_eq!(value["did_you_mean"][0], "query");

    let flag = h.run(&["capabilities", "--jsno"]);
    assert_eq!(flag.exit, 64);
    assert_eq!(flag.json()["error"]["code"], "FSNOW-1002");

    let graph_conflict = h.run(&[
        "catalog",
        "graph",
        "e2e",
        "--database",
        "DB",
        "--json",
        "--mermaid",
    ]);
    assert_eq!(graph_conflict.exit, 64);
    assert_eq!(graph_conflict.json()["error"]["code"], "FSNOW-1002");
    assert!(
        graph_conflict.json()["error"]["message"]
            .as_str()
            .unwrap()
            .contains("Conflicting catalog graph output formats")
    );

    // Without the feature `tui` is a typed feature refusal; with it, a profile
    // that was never scanned is a typed metadata error that names the scan.
    // Either way the child exits instead of waiting for keys.
    let tui = h.run(&["tui", "--profile", "e2e"]);
    if cfg!(feature = "tui") {
        assert_ne!(tui.exit, 0);
        let value = tui.json();
        assert_eq!(value["ok"], false);
        assert!(
            value["error"]["message"]
                .as_str()
                .unwrap_or("")
                .contains("no catalog snapshot"),
            "{value}"
        );
        assert!(value.to_string().contains("catalog scan e2e"), "{value}");
    } else {
        assert_eq!(tui.exit, 64);
        assert_eq!(tui.json()["error"]["code"], "FSNOW-1002");
    }

    let mcp_no_sub = h.run(&["mcp"]);
    assert_eq!(mcp_no_sub.exit, 64);
    assert_eq!(mcp_no_sub.json()["command_id"], "mcp.serve");
    assert!(
        mcp_no_sub.json()["error"]["message"]
            .as_str()
            .unwrap()
            .contains("Expected `franken-snowflake mcp serve")
    );

    let mcp_typo = h.run(&["mcp", "servve"]);
    assert_eq!(mcp_typo.exit, 64);
    assert_eq!(mcp_typo.json()["did_you_mean"][0], "serve");

    let mcp_conflict = h.run(&["mcp", "serve", "--stdio", "--http", "127.0.0.1:3000"]);
    assert_eq!(mcp_conflict.exit, 64);
    assert!(
        mcp_conflict.json()["error"]["message"]
            .as_str()
            .unwrap()
            .contains("Conflicting MCP serve modes")
    );

    let mcp_missing_addr = h.run(&["mcp", "serve", "--http"]);
    assert_eq!(mcp_missing_addr.exit, 64);
    assert!(
        mcp_missing_addr.json()["error"]["message"]
            .as_str()
            .unwrap()
            .contains("Missing address for `mcp serve --http`")
    );

    if !cfg!(feature = "mcp") {
        let mcp = h.run(&["mcp", "serve", "--stdio"]);
        assert_eq!(mcp.exit, 64);
    }
}

#[test]
fn fsnow_alias_binary_runs_and_shares_contract() {
    let output = Command::new(FSNOW_BIN)
        .args(["capabilities", "--json"])
        .output()
        .expect("run fsnow");
    assert!(output.status.success());
    let value: serde_json::Value = serde_json::from_slice(&output.stdout).expect("parse json");
    assert_eq!(value["command_id"], "capabilities");
    assert_eq!(value["ok"], true);
}

/// Reality-check bead H1: the binary names the commit it was built from, and
/// `--with-exe-hash` self-reports the SHA-256 of the file actually executing,
/// so a proof harness can check it ran the build it meant to.
#[test]
fn capabilities_reports_build_identity_and_self_hash() {
    use sha2::{Digest, Sha256};
    let h = Harness::new("build-identity");
    let run = h.run(&["capabilities", "--with-exe-hash", "--json"]);
    assert_eq!(run.exit, 0, "{}", run.stdout);
    let value = assert_envelope(&run, "capabilities");
    let build = &value["data"]["build"];
    assert_eq!(build["version"], env!("CARGO_PKG_VERSION"));
    for key in ["git_sha", "target", "profile", "rustc"] {
        assert!(
            build[key].as_str().is_some_and(|text| !text.is_empty()),
            "build.{key} missing: {build}"
        );
    }
    assert!(build["features"].is_array(), "{build}");
    let expected: String = Sha256::digest(fs::read(BIN).expect("read the test binary"))
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    assert_eq!(build["exe_sha256"], expected.as_str(), "{build}");
    // The source digest uses the exact recipe the live-proof scripts
    // recompute from the working tree, so a stale .git on a build worker
    // cannot make a binary look like a build of these sources.
    let digest = build["source_digest"]
        .as_str()
        .unwrap_or_default()
        .to_owned();
    assert_eq!(digest.len(), 64, "{build}");
    if cfg!(unix) && Command::new("sha256sum").arg("--version").output().is_ok() {
        let root = concat!(env!("CARGO_MANIFEST_DIR"), "/../..");
        let recipe = "{ find crates -type f \\( -name '*.rs' -o -name Cargo.toml \\) -not -path '*/target/*'; echo Cargo.toml; echo Cargo.lock; } | LC_ALL=C sort | xargs sha256sum | sha256sum | cut -d' ' -f1";
        let out = Command::new("sh")
            .args(["-c", recipe])
            .current_dir(root)
            .output()
            .expect("run the digest recipe");
        let tree = String::from_utf8_lossy(&out.stdout).trim().to_owned();
        assert_eq!(
            digest, tree,
            "build.rs and the scripts must agree on the recipe"
        );
    }
    // Hashing reads the whole binary, so it is opt-in.
    let plain = h.run(&["capabilities", "--json"]);
    let plain = assert_envelope(&plain, "capabilities");
    assert!(plain["data"]["build"].get("exe_sha256").is_none());
    assert_eq!(plain["data"]["build"]["git_sha"], build["git_sha"]);
}

/// Every file under `dir`, recursively (the harness's private data dir).
fn files_under(dir: &std::path::Path) -> Vec<PathBuf> {
    let mut files = Vec::new();
    let mut pending = vec![dir.to_path_buf()];
    while let Some(next) = pending.pop() {
        for entry in fs::read_dir(&next).into_iter().flatten().flatten() {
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

/// Reality-check bead B5: the string value of a secret-bearing SQL parameter
/// never reaches stdout, stderr, or the append-only local store, on the
/// refusal path, the dry-run path, and the confirm path; and a suggested
/// command never embeds a redacted copy that would run with `[REDACTED]`.
#[test]
fn secret_sql_literals_never_leave_the_process() {
    let h = Harness::new("sql-secrets");
    let corpus = [
        (
            "alter user u1 set password = 'cnry_pw_7f3a'",
            "cnry_pw_7f3a",
        ),
        (
            "create stage s1 url = 's3://b/p' credentials = (aws_key_id = 'cnry_akid_51e2' aws_secret_key = 'cnry_sk_9c0d')",
            "cnry_sk_9c0d",
        ),
        (
            "copy into @s1/x from t1 credentials = (azure_sas_token = 'cnry_sas_8b1f')",
            "cnry_sas_8b1f",
        ),
        (
            "create secret s2 type = generic_string secret_string = 'cnry_ss_e19b'",
            "cnry_ss_e19b",
        ),
        (
            "create api integration a2 api_provider = aws_api_gateway api_key = 'cnry_ak_2b9c'",
            "cnry_ak_2b9c",
        ),
    ];
    let ddl = [("FRANKEN_SNOWFLAKE_E2E_WRITE_ALLOW_DDL", "true")];
    let mut runs = Vec::new();
    for (sql, _) in corpus {
        // Default profile: DDL is refused (COPY INTO proceeds to the live
        // path, which refuses the loopback account before any socket).
        runs.push(h.run(&["query", "write", "--profile", "e2e", "--sql", sql, "--json"]));
        // DDL allowed: the dry-run plan, then the confirm path with its token.
        let plan = h.run_with(
            &[
                "query",
                "write",
                "--profile",
                "e2e",
                "--sql",
                sql,
                "--dry-run",
                "--json",
            ],
            &ddl,
        );
        let value = plan.json();
        assert_eq!(plan.exit, 0, "{}", plan.stdout);
        let preview = value["data"]["redacted_sql_preview"]
            .as_str()
            .unwrap_or_default();
        assert!(preview.contains("'[REDACTED]'"), "{preview}");
        let confirm = value["data"]["confirm_command"]
            .as_str()
            .unwrap_or_default()
            .to_owned();
        assert!(
            !confirm.contains("[REDACTED]"),
            "runnable with a redacted value: {confirm}"
        );
        let token = value["data"]["required_confirmation_token"]
            .as_str()
            .unwrap_or_default()
            .to_owned();
        runs.push(plan);
        runs.push(h.run_with(
            &[
                "query",
                "write",
                "--profile",
                "e2e",
                "--sql",
                sql,
                "--confirm",
                &token,
                "--json",
            ],
            &ddl,
        ));
    }
    let stored: Vec<(PathBuf, String)> = files_under(&h.data_dir)
        .into_iter()
        .map(|path| {
            let text = String::from_utf8_lossy(&fs::read(&path).unwrap_or_default()).into_owned();
            (path, text)
        })
        .collect();
    assert!(
        !stored.is_empty(),
        "the refusals were expected to reach the audit log"
    );
    for (_, canary) in corpus {
        for run in &runs {
            assert!(
                !run.stdout.contains(canary) && !run.stderr.contains(canary),
                "{canary} leaked: {} {}",
                run.stdout,
                run.stderr
            );
        }
        for (path, text) in &stored {
            assert!(
                !text.contains(canary),
                "{canary} persisted in {}",
                path.display()
            );
        }
    }
}

/// Reality-check bead B4 (first rung): a supplied `--confirm` is checked even
/// in the frictionless default; a token for other SQL is refused, not ignored.
#[test]
fn a_mismatched_confirm_token_is_refused_in_the_default_mode() {
    let h = Harness::new("confirm-mismatch");
    let plan = h.run(&[
        "query",
        "write",
        "--profile",
        "e2e",
        "--sql",
        "insert into t values (1)",
        "--dry-run",
        "--json",
    ]);
    let token = plan.json()["data"]["required_confirmation_token"]
        .as_str()
        .unwrap_or_default()
        .to_owned();
    let other = h.run(&[
        "query",
        "write",
        "--profile",
        "e2e",
        "--sql",
        "insert into t values (2)",
        "--confirm",
        &token,
        "--json",
    ]);
    assert_eq!(other.exit, 2, "{}", other.stdout);
    assert_eq!(other.code(), "FSNOW-3008", "{}", other.stdout);
    // The matching token passes the ladder (the live path then refuses the
    // loopback account, FSNOW-2002, before any socket).
    let same = h.run(&[
        "query",
        "write",
        "--profile",
        "e2e",
        "--sql",
        "insert into t values (1)",
        "--confirm",
        &token,
        "--json",
    ]);
    assert_ne!(same.code(), "FSNOW-3008", "{}", same.stdout);
}

/// Legacy exchange controls cannot redirect a provider token to another host.
#[test]
fn workload_identity_exchange_settings_are_refused_before_any_request() {
    let h = Harness::new("wif-legacy");
    let run = h.run_with(
        &[
            "query",
            "run",
            "--profile",
            "e2e",
            "--sql",
            "select 1",
            "--json",
        ],
        &[
            ("FRANKEN_SNOWFLAKE_E2E_AUTH", "workload_identity"),
            ("FRANKEN_SNOWFLAKE_E2E_WIF_PROVIDER", "oidc"),
            ("FRANKEN_SNOWFLAKE_E2E_OIDC_TOKEN", "e2e.oidc.assertion"),
            (
                "FRANKEN_SNOWFLAKE_E2E_OIDC_TOKEN_URL",
                "https://untrusted.invalid/token",
            ),
        ],
    );
    assert_ne!(run.exit, 0, "{}", run.stdout);
    if cfg!(feature = "live") {
        assert_eq!(run.exit, 3, "{}", run.stdout);
        assert_eq!(run.code(), "FSNOW-2002", "{}", run.stdout);
        assert!(
            run.stdout.contains("legacy token-exchange setting"),
            "{}",
            run.stdout
        );
        assert!(!run.stdout.contains("not canonical"), "{}", run.stdout);
    }
    assert!(
        !run.stdout.contains("https://untrusted.invalid/token"),
        "{}",
        run.stdout
    );
    assert!(!run.stdout.contains("e2e.oidc.assertion"), "{}", run.stdout);
}

#[test]
fn workload_identity_profile_validation_checks_handles_without_reading_tokens() {
    let h = Harness::new("wif-profile");
    for provider in ["aws", "azure", "gcp", "oidc"] {
        let run = h.run_with(
            &["profile", "validate", "e2e", "--json"],
            &[
                ("FRANKEN_SNOWFLAKE_E2E_ACCOUNT", "org-account"),
                ("FRANKEN_SNOWFLAKE_E2E_AUTH", "workload_identity"),
                ("FRANKEN_SNOWFLAKE_E2E_WIF_PROVIDER", provider),
                (
                    "FRANKEN_SNOWFLAKE_E2E_WIF_TOKEN",
                    "not-read-by-offline-validation",
                ),
            ],
        );
        assert_eq!(run.exit, 0, "{provider}: {}", run.stdout);
        assert!(
            run.stdout.contains("provider token from environment"),
            "{}",
            run.stdout
        );
        assert!(
            !run.stdout.contains("not-read-by-offline-validation"),
            "{}",
            run.stdout
        );
    }
}

/// Reality-check bead B4: confirmation tokens are random per dry run (never
/// derived from the SQL), bound in the store to one statement and profile,
/// and expire; a forged or foreign token is refused.
#[test]
fn confirmation_tokens_are_random_bound_and_expiring() {
    let h = Harness::new("confirm-bound");
    let sql = "insert into t values (1)";
    let token = |run: &Run| {
        run.json()["data"]["required_confirmation_token"]
            .as_str()
            .unwrap_or_default()
            .to_owned()
    };
    let dry = || {
        h.run(&[
            "query",
            "write",
            "--profile",
            "e2e",
            "--sql",
            sql,
            "--dry-run",
            "--json",
        ])
    };
    let (first, second) = (dry(), dry());
    let (t1, t2) = (token(&first), token(&second));
    assert!(t1.starts_with("confirm:insert:"), "{}", first.stdout);
    assert_ne!(t1, t2, "tokens are random, not a hash of the statement");
    let confirm = |token: &str, profile: &str, env: &[(&str, &str)]| {
        h.run_with(
            &[
                "query",
                "write",
                "--profile",
                profile,
                "--sql",
                sql,
                "--confirm",
                token,
                "--json",
            ],
            env,
        )
    };
    // The matching token passes the ladder (the transport then refuses the
    // loopback account, or the build has no live transport).
    let ok = confirm(&t1, "e2e", &[]);
    assert_ne!(ok.code(), "FSNOW-3008", "{}", ok.stdout);
    if cfg!(feature = "live") {
        // Authorized but never submitted (the loopback account is refused
        // before any socket): still an attempt on the ledger.
        let ledger: String = files_under(&h.data_dir)
            .iter()
            .map(|path| String::from_utf8_lossy(&fs::read(path).unwrap_or_default()).into_owned())
            .collect();
        assert!(ledger.contains("write_not_submitted"), "{}", ok.stdout);
        assert!(ledger.contains("write_dry_run"), "{}", ok.stdout);
    }
    let forged = confirm(
        "confirm:insert:00000000-0000-4000-8000-000000000000",
        "e2e",
        &[],
    );
    assert_eq!(forged.code(), "FSNOW-3008", "{}", forged.stdout);
    assert!(
        forged.stdout.contains("names no dry run"),
        "{}",
        forged.stdout
    );
    let other = confirm(
        &t1,
        "other",
        &[("FRANKEN_SNOWFLAKE_OTHER_WRITE_ENABLED", "true")],
    );
    assert_eq!(other.code(), "FSNOW-3008", "{}", other.stdout);
    assert!(
        other
            .stdout
            .contains("different statement, bindings, profile, or execution target/session"),
        "{}",
        other.stdout
    );
    let expired = confirm(
        &t2,
        "e2e",
        &[("FRANKEN_SNOWFLAKE_E2E_WRITE_TOKEN_TTL_SECONDS", "0")],
    );
    assert_eq!(expired.code(), "FSNOW-3008", "{}", expired.stdout);
    assert!(expired.stdout.contains("expired"), "{}", expired.stdout);
}

/// Reality-check bead B4: statements the SQL API cannot run alone are refused
/// typed (FSNOW-3010); procedures and external unloads need their own opt-in
/// (FSNOW-3011); a profile kind allowlist is enforced and parsed strictly.
#[test]
fn write_ladder_gates_unsupported_procedure_and_external_statements() {
    let h = Harness::new("write-gates");
    let write = |sql: &str, env: &[(&str, &str)]| {
        h.run_with(
            &["query", "write", "--profile", "e2e", "--sql", sql, "--json"],
            env,
        )
    };
    for sql in [
        "put file:///etc/hosts @s",
        "get @s file:///tmp/",
        "use role accountadmin",
        "alter session set query_tag = 'x'",
        "begin",
        "set v = 1",
    ] {
        let run = write(sql, &[]);
        assert_eq!(run.exit, 2, "{sql}: {}", run.stdout);
        assert_eq!(run.code(), "FSNOW-3010", "{sql}: {}", run.stdout);
    }
    let call = write("call my_proc()", &[]);
    assert_eq!(call.code(), "FSNOW-3011", "{}", call.stdout);
    assert!(
        call.stdout.contains("WRITE_ALLOW_PROCEDURES"),
        "{}",
        call.stdout
    );
    let allowed = write(
        "call my_proc()",
        &[("FRANKEN_SNOWFLAKE_E2E_WRITE_ALLOW_PROCEDURES", "true")],
    );
    assert_ne!(allowed.code(), "FSNOW-3011", "{}", allowed.stdout);
    let unload = write(
        "copy into 's3://bucket/x' from t credentials = (aws_key_id = 'e2e_key_id')",
        &[],
    );
    assert_eq!(unload.code(), "FSNOW-3011", "{}", unload.stdout);
    assert!(
        unload.stdout.contains("WRITE_ALLOW_EXTERNAL"),
        "{}",
        unload.stdout
    );
    // Inline cloud keys are flagged, and never echoed.
    assert!(
        unload.stdout.contains("STORAGE INTEGRATION"),
        "{}",
        unload.stdout
    );
    assert!(!unload.stdout.contains("e2e_key_id"), "{}", unload.stdout);
    let not_listed = write(
        "delete from t",
        &[("FRANKEN_SNOWFLAKE_E2E_WRITE_ALLOWED_KINDS", "insert")],
    );
    assert_eq!(not_listed.code(), "FSNOW-3001", "{}", not_listed.stdout);
    let bad_list = write(
        "insert into t values (1)",
        &[("FRANKEN_SNOWFLAKE_E2E_WRITE_ALLOWED_KINDS", "insert,upsert")],
    );
    assert_eq!(bad_list.code(), "FSNOW-2002", "{}", bad_list.stdout);
    assert!(bad_list.stdout.contains("upsert"), "{}", bad_list.stdout);
}

#[test]
fn doctor_live_proof_check_warns_on_stale_state_or_sha_mismatch() {
    let h = Harness::new("doctor-live-proof");
    let caps = h.run(&["capabilities", "--json"]).json();
    let git_sha = caps["data"]["build"]["git_sha"]
        .as_str()
        .unwrap_or("unknown");
    let today_ymd = caps["started_at"]
        .as_str()
        .and_then(|ts| ts.get(..10))
        .expect("YYYY-MM-DD prefix from started_at");

    // 1. Fresh state matching the running binary's git_sha passes (exit 0).
    let fresh_path = h.data_dir.join("fresh_live_proof_state.json");
    fs::write(
        &fresh_path,
        format!(
            r#"{{"schema":"franken_snowflake.live_proof_state.v1","last_pass_date":"{today_ymd}","last_pass_sha":"{git_sha}","max_age_days":14,"steps":{{"query_run_small":{{"date":"{today_ymd}","sha":"{git_sha}","status":"pass"}}}}}}"#
        ),
    )
    .expect("write fresh state");
    let fresh_run = h.run_with(
        &["doctor", "--json"],
        &[(
            "FRANKEN_SNOWFLAKE_LIVE_PROOF_STATE",
            fresh_path.to_str().unwrap(),
        )],
    );
    assert_eq!(fresh_run.exit, 0, "{}", fresh_run.stdout);
    let fresh_json = fresh_run.json();
    let fresh_check = fresh_json["data"]["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["name"] == "live_proof")
        .expect("live_proof check");
    assert_eq!(fresh_check["status"], "pass", "{fresh_check}");

    // 2. Deliberately stale state (> 14 days old) makes doctor warn (exit 1).
    let stale_path = h.data_dir.join("stale_live_proof_state.json");
    fs::write(
        &stale_path,
        format!(
            r#"{{"schema":"franken_snowflake.live_proof_state.v1","last_pass_date":"2020-01-01","last_pass_sha":"{git_sha}","max_age_days":14,"steps":{{}}}}"#
        ),
    )
    .expect("write stale state");
    let stale_run = h.run_with(
        &["doctor", "--json"],
        &[(
            "FRANKEN_SNOWFLAKE_LIVE_PROOF_STATE",
            stale_path.to_str().unwrap(),
        )],
    );
    assert_eq!(stale_run.exit, 1, "{}", stale_run.stdout);
    let stale_json = stale_run.json();
    let stale_check = stale_json["data"]["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["name"] == "live_proof")
        .expect("live_proof check");
    assert_eq!(stale_check["status"], "warn", "{stale_check}");
    assert!(
        stale_check["detail"]
            .as_str()
            .unwrap_or("")
            .contains("exceeds 14d"),
        "{stale_check}"
    );
}

#[test]
fn export_verify_checks_stored_bytes_from_the_cli() {
    use franken_snowflake_cache::{
        CacheBackend, ContentAddress, ExportKind, ExportRecord, FileCache,
    };
    let h = Harness::new("verify-artifact");
    let exports = h.data_dir.join("exports");
    fs::create_dir_all(&exports).expect("exports");
    let bytes = b"id,name\n1,snow\n";
    let address = ContentAddress::blake3(bytes);
    let id = format!("fsnow-export-{}", address.digest_hex);
    let cache = FileCache::open(&h.data_dir).expect("export store");
    cache
        .append_export(ExportRecord {
            export_id: id.clone(),
            receipt_id: "original-export".into(),
            export_kind: ExportKind::LocalCsv,
            target_uri_redacted: "previous-name.csv".into(),
            content_address: address,
            row_count: Some(1),
            created_at_ms: 1,
        })
        .expect("record export");

    let file = exports.join("moved.csv");
    let args = [
        "export",
        "verify",
        &id,
        "--file=moved.csv",
        "--sandbox-in",
        "--json",
    ];
    fs::write(&file, bytes).expect("artifact");
    let matched = h.run(&args);
    assert_eq!(matched.exit, 0, "{:?}", matched.json());
    assert_eq!(matched.json()["command_id"], "export.verify");
    assert_eq!(matched.json()["data"]["verified"], true);
    assert_eq!(matched.json()["data"]["export_id"], id);

    fs::write(&file, vec![b'x'; bytes.len()]).expect("change content");
    let mismatch = h.run(&args);
    assert_ne!(mismatch.exit, 0);
    assert_eq!(mismatch.json()["data"]["verified"], false);
    assert!(
        mismatch.json()["error"]["message"]
            .as_str()
            .expect("message")
            .contains("BLAKE3")
    );
    fs::remove_file(&file).expect("remove file");
    let missing = h.run(&args);
    assert_ne!(missing.exit, 0);
    assert!(!file.exists());
}

#[test]
fn semantic_server_copy_plans_full_selection_and_confirms_exact_bound_request() {
    let h = Harness::new("dataset-copy");
    h.seed_dataset("events-copy");
    let source = [
        "--dataset",
        "events-copy",
        "--entity",
        "tenant-copy-sensitive-value",
        "--from",
        "2024-01-01",
        "--filter",
        r#"{"column":"VALUE","op":"gte","value":"9007199254740993.01"}"#,
        "--location",
        "@exports/semantic",
        "--format",
        "jsonl",
        "--compression",
        "gzip",
        "--statement-timeout",
        "600",
    ];
    let mut args = vec!["export", "plan"];
    args.extend(source);
    args.push("--json");
    let planned = h.run(&args);
    assert_eq!(planned.exit, 0, "{}", planned.stdout);
    let plan = assert_envelope(&planned, "export.plan");
    assert_eq!(plan["profile_id"], "e2e");
    let sql = plan["data"]["plan_sql"].as_str().unwrap();
    assert!(
        sql.starts_with("COPY INTO @exports/semantic FROM (SELECT OBJECT_CONSTRUCT_KEEP_NULL(*)"),
        "{sql}"
    );
    assert!(
        !sql.contains(" LIMIT "),
        "interactive limits must not truncate staged data: {sql}"
    );
    assert!(!sql.contains("tenant-copy-sensitive-value"));
    assert!(!sql.contains("9007199254740993.01"));
    assert_eq!(plan["data"]["binding_values_included"], false);
    assert_eq!(plan["data"]["will_submit"], false);
    assert!(
        plan["data"]["execute_with"]["command"]
            .as_str()
            .unwrap()
            .contains("export copy")
    );

    args[1] = "copy";
    args.push("--dry-run");
    let preview = h.run(&args);
    assert_eq!(preview.exit, 0, "{}", preview.stdout);
    let preview = assert_envelope(&preview, "export.copy");
    assert_eq!(preview["data"]["copy_plan_hash"], plan["data"]["plan_hash"]);
    assert_eq!(preview["data"]["copy_completed"], false);
    let token = preview["data"]["required_confirmation_token"]
        .as_str()
        .unwrap();
    let command = preview["data"]["confirm_command"].as_str().unwrap();
    assert!(
        command.contains("export copy") && command.contains("--dataset events-copy"),
        "{command}"
    );
    assert!(!command.contains("planner-generated-bindings"), "{command}");
    assert!(command.contains(token));
    args.pop();
    args.extend(["--confirm", token]);
    // Every variant must fail the persisted confirmation before touching the
    // loopback profile's credentials or HTTP transport.
    for (flag, changed) in [
        ("--entity", "other-tenant"),
        ("--location", "@exports/other"),
        ("--statement-timeout", "601"),
        ("--format", "csv"),
    ] {
        let mut changed_args = args.clone();
        let index = changed_args.iter().position(|arg| *arg == flag).unwrap();
        changed_args[index + 1] = changed;
        let refused = h.run(&changed_args);
        let envelope = assert_envelope(&refused, "export.copy");
        assert_eq!(envelope["ok"], false, "{}", refused.stdout);
        assert_eq!(
            envelope["error"]["code"], "FSNOW-3008",
            "{}",
            refused.stdout
        );
    }
    let bounded = h.run(&[
        "export",
        "plan",
        "--dataset",
        "events-copy",
        "--limit",
        "2000000",
        "--location",
        "@exports/bounded",
        "--json",
    ]);
    assert_eq!(bounded.exit, 0, "{}", bounded.stdout);
    assert!(
        bounded.json()["data"]["plan_sql"]
            .as_str()
            .unwrap()
            .contains(" LIMIT ?")
    );
}

#[test]
fn bound_server_copy_refuses_disabled_writes_and_keeps_confirmation_values_private() {
    let h = Harness::new("bound-copy");
    let bindings = r#"{"1":{"type":"TEXT","value":"private-copy-bind-value"}}"#;
    let args = [
        "export",
        "copy",
        "--profile",
        "e2e",
        "--sql",
        "SELECT VALUE FROM DB.PUBLIC.T WHERE ID = ?",
        "--bindings-env",
        "COPY_VALUES",
        "--location",
        "@exports/bound",
        "--json",
    ];
    let refused = h.run_with(
        &args,
        &[
            ("COPY_VALUES", bindings),
            ("FRANKEN_SNOWFLAKE_E2E_WRITE_ENABLED", "false"),
        ],
    );
    let envelope = assert_envelope(&refused, "export.copy");
    assert_eq!(envelope["ok"], false);
    assert_eq!(
        envelope["error"]["code"], "FSNOW-3007",
        "{}",
        refused.stdout
    );
    let mut dry = args.to_vec();
    dry.push("--dry-run");
    let preview = h.run_with(&dry, &[("COPY_VALUES", bindings)]);
    assert_eq!(preview.exit, 0, "{}", preview.stdout);
    let value = assert_envelope(&preview, "export.copy");
    assert_eq!(value["data"]["copy_completed"], false);
    assert!(!preview.stdout.contains("private-copy-bind-value"));
    assert!(
        value["data"]["confirm_command"]
            .as_str()
            .unwrap()
            .contains("--bindings-env COPY_VALUES")
    );
    let token = value["data"]["required_confirmation_token"]
        .as_str()
        .unwrap();
    let mut confirm = args.to_vec();
    confirm.extend(["--confirm", token]);
    let changed = h.run_with(
        &confirm,
        &[(
            "COPY_VALUES",
            r#"{"1":{"type":"TEXT","value":"different-copy-value"}}"#,
        )],
    );
    assert_eq!(
        changed.json()["error"]["code"],
        "FSNOW-3008",
        "{}",
        changed.stdout
    );
}
