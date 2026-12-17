//! Spawns the real binary as an MCP stdio server, performs the JSON-RPC
//! handshake, lists the tools, calls them, and proves CLI/MCP parity:
//! the tool result is byte-for-byte the CLI envelope for the same verb
//! (modulo the per-invocation request id and timing).
#![cfg(feature = "mcp")]
// Integration-test crate: panicking on an unexpected process result IS the
// failure mechanism, so the production panic/expect bans do not apply here.
#![allow(clippy::expect_used, clippy::unwrap_used, clippy::panic)]

use std::io::{BufRead, BufReader, Write};
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::time::Duration;

const BIN: &str = env!("CARGO_BIN_EXE_franken-snowflake");
const NUMERIC_BINDS: &str = r#"{"1":{"type":"DECFLOAT","value":"1.2345678901234567890123456789012345678e1000"},"2":{"type":"DECFLOAT","value":"-1e-1000"},"3":{"type":"REAL","value":"NaN"},"4":{"type":"REAL","value":"inf"},"5":{"type":"REAL","value":"-inf"}}"#;
const INVALID_DECFLOAT_BIND: &str = r#"{"1":{"type":"DECFLOAT","value":"NaN"}}"#;

const STAGE_COPY_ENV: [(&str, &str); 6] = [
    ("FRANKEN_SNOWFLAKE_STAGECOPY_ACCOUNT", "example-account"),
    ("FRANKEN_SNOWFLAKE_STAGECOPY_USER", "fixture-reader"),
    ("FRANKEN_SNOWFLAKE_STAGECOPY_WAREHOUSE", "COPY_WH"),
    ("FRANKEN_SNOWFLAKE_STAGECOPY_DATABASE", "DB"),
    ("FRANKEN_SNOWFLAKE_STAGECOPY_SCHEMA", "PUBLIC"),
    ("FRANKEN_SNOWFLAKE_STAGECOPY_ROLE", "ANALYST"),
];

fn temp_dir(label: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("fsnow-mcp-{label}-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("temp dir");
    dir
}

/// Strip the fields that legitimately differ between two invocations.
fn stable(mut value: serde_json::Value) -> serde_json::Value {
    if let Some(object) = value.as_object_mut() {
        for key in ["request_id", "started_at", "finished_at", "duration_ms"] {
            object.remove(key);
        }
    }
    value
}

/// Seed competing receipts so dropping any one of the three tool arguments
/// changes the result or its size.
fn seed_receipt_history(dir: &std::path::Path) {
    use franken_snowflake_cache::{
        CacheBackend, ContentAddress, FileCache, QueryReceiptRecord, VerifiedPayload,
    };
    let cache = FileCache::open(dir).expect("receipt store");
    for (profile, command, handle, date) in [
        ("history", "query.submit", "old-handle", 1),
        ("history", "query.submit", "recover-me", 2),
        ("history", "query.status", "newer-observation", 3),
        ("other", "query.submit", "other-account", 4),
    ] {
        let canonical = serde_json::json!({"statement_handle": handle}).to_string();
        let address = ContentAddress::blake3(canonical.as_bytes());
        cache
            .append_query_receipt(QueryReceiptRecord {
                receipt_id: address.digest_hex.clone(),
                plan_id: "plan".to_owned(),
                profile_id: profile.to_owned(),
                command_id: command.to_owned(),
                trace_id: format!("trace-{handle}"),
                outcome_kind: "ok".to_owned(),
                receipt_state: "submitted".to_owned(),
                statement_handle: Some(handle.to_owned()),
                snowflake_query_id: Some(handle.to_owned()),
                request_id: None,
                row_count: None,
                receipt: VerifiedPayload { canonical, address },
                created_at_ms: date,
            })
            .expect("seed receipt");
    }
}

/// All snapshots are fixtures. Matching authority/scope is still required before
/// the shared handler may describe one fixture as schema drift from another.
fn seed_catalog_diff_history(dir: &std::path::Path) {
    use franken_snowflake_cache::{
        CacheBackend, CatalogSnapshotRecord, ContentAddress, FileCache, VerifiedPayload,
    };
    use franken_snowflake_catalog::model::{
        CatalogDiscoveryScope, CatalogSnapshot, DataSourceClass, Provenance, ProvenanceSource,
    };
    let cache = FileCache::open(dir).expect("catalog diff store");
    for (index, (id, profile, authority, schema)) in [
        ("diff-base", "catalog-diff", "authority-a", "PUBLIC"),
        ("diff-target", "catalog-diff", "authority-a", "PUBLIC"),
        (
            "diff-other-profile",
            "other-profile",
            "authority-a",
            "PUBLIC",
        ),
        (
            "diff-other-authority",
            "catalog-diff",
            "authority-b",
            "PUBLIC",
        ),
        ("diff-other-scope", "catalog-diff", "authority-a", "OTHER"),
    ]
    .into_iter()
    .enumerate()
    {
        let mut snapshot = CatalogSnapshot::empty(Provenance {
            source: ProvenanceSource::Fixture,
            data_source: DataSourceClass::Fixture,
            snapshot_id: id.to_owned(),
            discovered_at: "2026-12-14T00:00:00Z".to_owned(),
            profile_fingerprint: authority.to_owned(),
            object_fingerprint: "catalog-diff-fixture".to_owned(),
            command_id: "catalog.scan".to_owned(),
            trace_id: id.to_owned(),
            redactions_applied: Vec::new(),
        });
        snapshot.discovery_scope = Some(CatalogDiscoveryScope {
            database: Some("DB".to_owned()),
            schema: Some(schema.to_owned()),
            object: None,
            tables_complete: true,
            columns_complete: Some(true),
        });
        let canonical = serde_json::to_string(&snapshot).expect("snapshot JSON");
        cache
            .insert_catalog_snapshot(CatalogSnapshotRecord {
                snapshot_id: id.to_owned(),
                profile_id: profile.to_owned(),
                source_kind: "information_schema".to_owned(),
                database_name: Some("DB".to_owned()),
                schema_name: Some(schema.to_owned()),
                captured_at_ms: index as u64,
                payload: VerifiedPayload {
                    address: ContentAddress::blake3(canonical.as_bytes()),
                    canonical,
                },
            })
            .expect("seed catalog snapshot");
    }
}

fn seed_column_lineage(dir: &std::path::Path) {
    use franken_snowflake_cache::FileCache;
    use franken_snowflake_catalog::discovery::{CatalogDiscoveryInput, persist_snapshot};
    use franken_snowflake_catalog::model::{
        CatalogDiscoveryScope, CatalogSnapshot, DataSourceClass, DatasetKind, DatasetManifest,
        ForeignKey, ForeignKeyColumnPair, ObjectRef, RightsClass,
    };
    let cache = FileCache::open(dir).expect("column lineage store");
    let input = CatalogDiscoveryInput {
        profile_id: "column-lineage".to_owned(),
        profile_fingerprint: "column-lineage-authority".to_owned(),
        database: Some("DB".to_owned()),
        schema: Some("PUBLIC".to_owned()),
        object: None,
        snapshot_id: "column-lineage-snapshot".to_owned(),
        discovered_at: "2026-12-14T00:00:00Z".to_owned(),
        data_source: DataSourceClass::Fixture,
        command_id: "catalog.scan".to_owned(),
        trace_id: "column-lineage-fixture".to_owned(),
        redactions_applied: Vec::new(),
    };
    let mut snapshot = CatalogSnapshot::empty(input.provenance());
    snapshot.discovery_scope = Some(CatalogDiscoveryScope {
        database: input.database.clone(),
        schema: input.schema.clone(),
        object: None,
        tables_complete: true,
        columns_complete: Some(false),
    });
    snapshot.datasets.push(DatasetManifest {
        id: "lineage-events".to_owned(),
        profile: input.profile_id.clone(),
        database: "DB".to_owned(),
        schema: "PUBLIC".to_owned(),
        object: "EVENTS".to_owned(),
        kind: DatasetKind::Table,
        rights_class: RightsClass::Restricted,
        default_limit: 1_000,
        max_rows_without_export: 50_000,
        approx_row_count: None,
        bytes: None,
        description: None,
        provenance: input.provenance(),
        fields: Vec::new(),
    });
    snapshot.relations_discovered = true;
    snapshot.foreign_keys.push(ForeignKey {
        from: ObjectRef::new("DB", "PUBLIC", "EVENTS"),
        to: ObjectRef::new("REFERENCE", "PUBLIC", "PEOPLE"),
        constraint: "FK_EVENT_OWNER".to_owned(),
        referenced_constraint: None,
        columns: vec![ForeignKeyColumnPair {
            from_column: "OWNER_ID".to_owned(),
            to_column: "ID".to_owned(),
        }],
    });
    persist_snapshot(&cache, &input, &snapshot, 1).expect("seed column mappings");
}

/// A complete no-account catalog source for stage planning. The matching
/// authority fingerprint contains only synthetic account/user/role labels.
fn seed_stage_copy_dataset(dir: &std::path::Path) {
    use franken_snowflake_cache::{ContentAddress, FileCache};
    use franken_snowflake_catalog::discovery::{CatalogDiscoveryInput, persist_snapshot};
    use franken_snowflake_catalog::model::{
        CatalogDiscoveryScope, CatalogSnapshot, ColumnCatalogEntry, DataSourceClass, DatasetField,
        DatasetKind, DatasetManifest, DtypeClass, FieldRole, RightsClass, RoleConfidence,
    };
    use franken_snowflake_catalog::operator::built_in_operator_catalog;

    let cache = FileCache::open(dir).expect("stage COPY catalog");
    let authority = serde_json::json!([
        "fsnow.catalog_target.v1",
        "example-account",
        "fixture-reader",
        "ANALYST",
    ])
    .to_string();
    let input = CatalogDiscoveryInput {
        profile_id: "stagecopy".to_owned(),
        profile_fingerprint: format!(
            "catalog-target-v1:{}",
            ContentAddress::blake3(authority.as_bytes()).digest_hex,
        ),
        database: Some("DB".to_owned()),
        schema: Some("PUBLIC".to_owned()),
        object: None,
        snapshot_id: "stagecopy-snapshot".to_owned(),
        discovered_at: "2026-12-14T00:00:00Z".to_owned(),
        data_source: DataSourceClass::Fixture,
        command_id: "catalog.scan".to_owned(),
        trace_id: "stagecopy-fixture".to_owned(),
        redactions_applied: Vec::new(),
    };
    let field = |column: &str, role: FieldRole, dtype: DtypeClass| DatasetField {
        column: column.to_owned(),
        role,
        dtype,
        required: matches!(role, FieldRole::EntityKey | FieldRole::TimeIndex),
        role_confidence: RoleConfidence::Confirmed,
    };
    let mut snapshot = CatalogSnapshot::empty(input.provenance());
    snapshot.discovery_scope = Some(CatalogDiscoveryScope {
        database: input.database.clone(),
        schema: input.schema.clone(),
        object: None,
        tables_complete: true,
        columns_complete: Some(true),
    });
    snapshot.datasets.push(DatasetManifest {
        id: "stagecopy-events".to_owned(),
        profile: input.profile_id.clone(),
        database: "DB".to_owned(),
        schema: "PUBLIC".to_owned(),
        object: "EVENTS".to_owned(),
        kind: DatasetKind::Table,
        rights_class: RightsClass::Restricted,
        default_limit: 1_000,
        max_rows_without_export: 50_000,
        approx_row_count: Some(100_000),
        bytes: Some(8_000_000),
        description: None,
        provenance: input.provenance(),
        fields: vec![
            field("EVENT_DATE", FieldRole::TimeIndex, DtypeClass::Date),
            field("ENTITY_ID", FieldRole::EntityKey, DtypeClass::String),
            field("VALUE", FieldRole::Feature, DtypeClass::Number),
        ],
    });
    snapshot.columns = [
        ("EVENT_DATE", "DATE", DtypeClass::Date),
        ("ENTITY_ID", "TEXT", DtypeClass::String),
        ("VALUE", "NUMBER", DtypeClass::Number),
    ]
    .into_iter()
    .enumerate()
    .map(
        |(index, (column, snowflake_type, dtype_class))| ColumnCatalogEntry {
            dataset_id: "stagecopy-events".to_owned(),
            database: "DB".to_owned(),
            schema: "PUBLIC".to_owned(),
            object: "EVENTS".to_owned(),
            column: column.to_owned(),
            ordinal: index as u32 + 1,
            snowflake_type: snowflake_type.to_owned(),
            dtype_class,
            nullable: false,
            precision: if dtype_class == DtypeClass::Number {
                Some(38)
            } else {
                None
            },
            scale: if dtype_class == DtypeClass::Number {
                Some(3)
            } else {
                None
            },
            length: None,
            aliases: Vec::new(),
            comment: None,
            tags: Vec::new(),
            provenance: Some(input.provenance()),
        },
    )
    .collect();
    snapshot.operators = built_in_operator_catalog();
    persist_snapshot(&cache, &input, &snapshot, 2).expect("seed stage COPY dataset");
}

#[test]
fn mcp_stdio_handshake_lists_tools_and_returns_cli_envelopes() {
    let data_dir = temp_dir("stdio");
    seed_receipt_history(&data_dir);
    seed_catalog_diff_history(&data_dir);
    seed_column_lineage(&data_dir);
    seed_stage_copy_dataset(&data_dir);
    let history_receipt = format!(
        "blake3:{}",
        franken_snowflake_cache::ContentAddress::blake3(
            serde_json::json!({"statement_handle": "recover-me"})
                .to_string()
                .as_bytes(),
        )
        .digest_hex,
    );
    let receipt_without_profile = |id, name, export| {
        let mut arguments = serde_json::json!({
            "statement_handle": "recover-me",
            "source_receipt": history_receipt,
        });
        if export {
            arguments["out"] = serde_json::json!("receipt-without-profile.csv");
        }
        serde_json::json!({
            "jsonrpc": "2.0", "id": id, "method": "tools/call",
            "params": {"name": name, "arguments": arguments},
        })
        .to_string()
    };
    let fetch_without_profile = receipt_without_profile(212, "query_fetch", false);
    let status_without_profile = receipt_without_profile(213, "query_status", false);
    let export_without_profile = receipt_without_profile(214, "export_fetch", true);
    let mut child = Command::new(BIN)
        .args(["mcp", "serve", "--stdio"])
        .env_clear()
        .env("HOME", &data_dir)
        .env("FRANKEN_SNOWFLAKE_DATA_DIR", &data_dir)
        .env(
            "PLAN_BINDS",
            r#"{"1":{"type":"TEXT","value":"raw-plan-bind-canary"}}"#,
        )
        .env("NUMERIC_BINDS", NUMERIC_BINDS)
        .env("INVALID_DECFLOAT_BIND", INVALID_DECFLOAT_BIND)
        .envs(STAGE_COPY_ENV)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn mcp serve --stdio");

    let stdout = child.stdout.take().expect("stdout");
    let (tx, rx) = mpsc::channel::<String>();
    std::thread::spawn(move || {
        for line in BufReader::new(stdout).lines() {
            match line {
                Ok(line) => {
                    if tx.send(line).is_err() {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
    });

    let requests = [
        r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"fsnow-e2e","version":"0"}}}"#,
        r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
        r#"{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}"#,
        r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"capabilities","arguments":{}}}"#,
        r#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"dataset_describe_operator","arguments":{"operator":"between"}}}"#,
        r#"{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"export_plan","arguments":{"profile":"demo","sql":"select * from events","location":"@my_stage/exports/run_001","format":"jsonl"}}}"#,
        r#"{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"query_plan","arguments":{"dataset_id":"never_scanned_b3_0000","entity":"E1"}}}"#,
        r#"{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"catalog_diff","arguments":{"profile":"demo"}}}"#,
        r#"{"jsonrpc":"2.0","id":8,"method":"tools/call","params":{"name":"query_plan","arguments":{"profile":"demo","sql":"select ?","limit":"7","role":"ANALYST","warehouse":"PLAN_WH","statement_timeout":"23","query_tag":"planned-run","bindings_env":"PLAN_BINDS"}}}"#,
        r#"{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"query_plan","arguments":{"dataset_id":"never_scanned_b3_0000","bindings_env":"UNSET_DATASET_BINDINGS"}}}"#,
        r#"{"jsonrpc":"2.0","id":10,"method":"tools/call","params":{"name":"query_plan","arguments":{"profile":"demo","sql":"SELECT ';'; SELECT 2","allow_multiple_statements":true,"limit":"7"}}}"#,
        r#"{"jsonrpc":"2.0","id":11,"method":"tools/call","params":{"name":"query_plan","arguments":{"profile":"demo","sql":"SELECT 1; DELETE FROM events","allow_multiple_statements":true}}}"#,
        r#"{"jsonrpc":"2.0","id":12,"method":"tools/call","params":{"name":"query_plan","arguments":{"dataset_id":"never_scanned_b3_0000","allow_multiple_statements":true}}}"#,
        r#"{"jsonrpc":"2.0","id":13,"method":"tools/call","params":{"name":"query_submit","arguments":{"profile":"demo","sql":"SELECT event_seq.NEXTVAL","bindings_env":"MISSING_ASYNC_BINDINGS"}}}"#,
        r#"{"jsonrpc":"2.0","id":14,"method":"tools/call","params":{"name":"query_submit","arguments":{"profile":"demo","sql":"SELECT 1","statement_timeout":120}}}"#,
        r#"{"jsonrpc":"2.0","id":15,"method":"tools/call","params":{"name":"query_run","arguments":{"dataset_id":"never_scanned_b3_0000","bindings_env":"UNSET_DATASET_BINDINGS"}}}"#,
        r#"{"jsonrpc":"2.0","id":16,"method":"tools/call","params":{"name":"query_run","arguments":{"dataset_id":"never_scanned_b3_0000","allow_multiple_statements":true}}}"#,
        r#"{"jsonrpc":"2.0","id":17,"method":"tools/call","params":{"name":"export_fetch","arguments":{"statement_handle":"../invalid","profile":"demo","out":"download.csv"}}}"#,
        r#"{"jsonrpc":"2.0","id":18,"method":"tools/call","params":{"name":"export_fetch","arguments":{"statement_handle":"accepted-handle","profile":"demo","out":"download.parquet","format":"parquet","wait_timeout":120}}}"#,
        r#"{"jsonrpc":"2.0","id":19,"method":"tools/call","params":{"name":"catalog_databases","arguments":{"profile":"demo","limit":2}}}"#,
        r#"{"jsonrpc":"2.0","id":20,"method":"tools/call","params":{"name":"catalog_schemas","arguments":{"profile":"demo","database":"--json","from":"--toon"}}}"#,
        r#"{"jsonrpc":"2.0","id":21,"method":"tools/call","params":{"name":"query_submit","arguments":{"dataset_id":"never_scanned_b3_0000","entity":"dataset-submit-bind-canary","from":"2024-01-01","to":"2024-01-31","as_of":"2024-02-01T00:00:00Z","select":"EVENT_DATE,VALUE","filter":"{\"column\":\"VALUE\",\"op\":\"gt\",\"value\":10}","limit":"7","role":"ANALYST","warehouse":"PLAN_WH","statement_timeout":23,"query_tag":"dataset-async-submit","require_live":true,"progress":true}}}"#,
        r#"{"jsonrpc":"2.0","id":22,"method":"tools/call","params":{"name":"query_submit","arguments":{"dataset_id":"never_scanned_b3_0000","bindings_env":"UNSET_DATASET_BINDINGS"}}}"#,
        r#"{"jsonrpc":"2.0","id":23,"method":"tools/call","params":{"name":"query_submit","arguments":{"dataset_id":"never_scanned_b3_0000","sql":"SELECT 1","bindings_env":"MISSING_ASYNC_BINDINGS"}}}"#,
        r#"{"jsonrpc":"2.0","id":24,"method":"tools/call","params":{"name":"query_submit","arguments":{"profile":"demo","bindings_env":"MISSING_ASYNC_BINDINGS"}}}"#,
        r#"{"jsonrpc":"2.0","id":25,"method":"tools/call","params":{"name":"query_submit","arguments":{"profile":"demo","sql":"SELECT 1","entity":"E1","bindings_env":"MISSING_ASYNC_BINDINGS"}}}"#,
        r#"{"jsonrpc":"2.0","id":26,"method":"tools/call","params":{"name":"query_submit","arguments":{"profile":"demo","sql":"SELECT 1","limit":"7","bindings_env":"MISSING_ASYNC_BINDINGS"}}}"#,
        r#"{"jsonrpc":"2.0","id":27,"method":"tools/call","params":{"name":"query_submit","arguments":{"dataset_id":"never_scanned_b3_0000","statement_timeout":"23"}}}"#,
        r#"{"jsonrpc":"2.0","id":28,"method":"tools/call","params":{"name":"query_submit","arguments":{"dataset_id":"never_scanned_b3_0000","limit":7}}}"#,
        r#"{"jsonrpc":"2.0","id":29,"method":"tools/call","params":{"name":"query_submit","arguments":{"dataset_id":"never_scanned_b3_0000","limit":"0"}}}"#,
        r#"{"jsonrpc":"2.0","id":30,"method":"tools/call","params":{"name":"query_submit","arguments":{"dataset_id":"never_scanned_b3_0000","filter":"{broken"}}}"#,
        r#"{"jsonrpc":"2.0","id":31,"method":"tools/call","params":{"name":"query_submit","arguments":{"dataset_id":"never_scanned_b3_0000","select":","}}}"#,
        r#"{"jsonrpc":"2.0","id":32,"method":"tools/call","params":{"name":"query_submit","arguments":{"dataset_id":"never_scanned_b3_0000","statement_timeout":0}}}"#,
        r#"{"jsonrpc":"2.0","id":33,"method":"tools/call","params":{"name":"receipt_list","arguments":{"profile":"history","command_id":"query.submit","limit":1}}}"#,
        r#"{"jsonrpc":"2.0","id":34,"method":"tools/call","params":{"name":"catalog_diff","arguments":{"profile":"catalog-diff","base_snapshot":"diff-base","target_snapshot":"diff-target"}}}"#,
        r#"{"jsonrpc":"2.0","id":35,"method":"tools/call","params":{"name":"catalog_diff","arguments":{"profile":"catalog-diff","base_snapshot":"diff-base","target_snapshot":"diff-other-profile"}}}"#,
        r#"{"jsonrpc":"2.0","id":36,"method":"tools/call","params":{"name":"catalog_diff","arguments":{"profile":"catalog-diff","base_snapshot":"diff-base","target_snapshot":"diff-other-authority"}}}"#,
        r#"{"jsonrpc":"2.0","id":37,"method":"tools/call","params":{"name":"catalog_diff","arguments":{"profile":"catalog-diff","base_snapshot":"diff-base","target_snapshot":"diff-other-scope"}}}"#,
        r#"{"jsonrpc":"2.0","id":38,"method":"tools/call","params":{"name":"catalog_diff","arguments":{"profile":"catalog-diff","database":"WRONG","base_snapshot":"diff-base","target_snapshot":"diff-target"}}}"#,
        r#"{"jsonrpc":"2.0","id":39,"method":"tools/call","params":{"name":"query_plan","arguments":{"profile":"demo","sql":"SELECT ?, ?, ?, ?, ?","bindings_env":"NUMERIC_BINDS"}}}"#,
        r#"{"jsonrpc":"2.0","id":40,"method":"tools/call","params":{"name":"query_plan","arguments":{"profile":"demo","sql":"SELECT ?","bindings_env":"INVALID_DECFLOAT_BIND"}}}"#,
        r#"{"jsonrpc":"2.0","id":201,"method":"tools/call","params":{"name":"catalog_lineage","arguments":{"profile":"column-lineage","object":"DB.PUBLIC.EVENTS.OWNER_ID","direction":"up"}}}"#,
        r#"{"jsonrpc":"2.0","id":202,"method":"tools/call","params":{"name":"catalog_lineage","arguments":{"profile":"column-lineage","object":"REFERENCE.PUBLIC.PEOPLE.ID","direction":"down"}}}"#,
        r#"{"jsonrpc":"2.0","id":203,"method":"tools/call","params":{"name":"text_fetch","arguments":{"index":"notes","handle":"fsnow-text:v1:query:receipt:BODY:0","version":"v1","max_chars":400}}}"#,
        r#"{"jsonrpc":"2.0","id":204,"method":"tools/call","params":{"name":"query_recover","arguments":{"receipt_hash":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","profile":"demo","sql":"SELECT event_seq.NEXTVAL","bindings_env":"MISSING_RECOVERY_BINDINGS"}}}"#,
        r#"{"jsonrpc":"2.0","id":205,"method":"tools/call","params":{"name":"query_recover","arguments":{"receipt_hash":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","profile":"demo","sql":"SELECT 1","require_live":true}}}"#,
        r#"{"jsonrpc":"2.0","id":206,"method":"tools/call","params":{"name":"export_plan","arguments":{"dataset_id":"stagecopy-events","entity":"stage-copy-entity-canary","from":"2024-01-01","to":"2024-12-31","as_of":"2025-01-01T00:00:00Z","select":"EVENT_DATE,VALUE","filter":"{\"column\":\"VALUE\",\"op\":\"gte\",\"value\":\"100.125\"}","order_by":"[{\"column\":\"EVENT_DATE\",\"direction\":\"desc\"}]","limit":"17","location":"@exports/events","format":"csv","compression":"gzip","header":"false","max_file_size":"2000000","role":"ANALYST","warehouse":"COPY_WH","statement_timeout":97,"query_tag":"mcp-copy-parity"}}}"#,
        r#"{"jsonrpc":"2.0","id":207,"method":"tools/call","params":{"name":"export_copy","arguments":{"dataset_id":"stagecopy-events","entity":"stage-copy-entity-canary","from":"2024-01-01","to":"2024-12-31","as_of":"2025-01-01T00:00:00Z","select":"EVENT_DATE,VALUE","filter":"{\"column\":\"VALUE\",\"op\":\"gte\",\"value\":\"100.125\"}","order_by":"[{\"column\":\"EVENT_DATE\",\"direction\":\"desc\"}]","limit":"17","location":"@exports/events","format":"csv","compression":"gzip","header":"false","max_file_size":"2000000","role":"ANALYST","warehouse":"COPY_WH","statement_timeout":97,"query_tag":"mcp-copy-parity"}}}"#,
        r#"{"jsonrpc":"2.0","id":208,"method":"tools/call","params":{"name":"export_copy","arguments":{"profile":"demo","sql":"SELECT 1","location":"@exports/dry-refusal","dry_run":true}}}"#,
        r#"{"jsonrpc":"2.0","id":209,"method":"tools/call","params":{"name":"query_fetch","arguments":{"statement_handle":"accepted-handle","profile":"demo","source_receipt":"--profile=other"}}}"#,
        r#"{"jsonrpc":"2.0","id":210,"method":"tools/call","params":{"name":"query_status","arguments":{"statement_handle":"accepted-handle","profile":"demo","source_receipt":"--profile=other"}}}"#,
        r#"{"jsonrpc":"2.0","id":211,"method":"tools/call","params":{"name":"export_fetch","arguments":{"statement_handle":"accepted-handle","profile":"demo","source_receipt":"--profile=other","out":"receipt-invalid.csv"}}}"#,
        fetch_without_profile.as_str(),
        status_without_profile.as_str(),
        export_without_profile.as_str(),
    ];
    {
        let stdin = child.stdin.as_mut().expect("stdin");
        for request in requests {
            stdin.write_all(request.as_bytes()).expect("write request");
            stdin.write_all(b"\n").expect("newline");
        }
        stdin.flush().expect("flush");
    }

    let mut responses = std::collections::BTreeMap::<u64, serde_json::Value>::new();
    let deadline = std::time::Instant::now() + Duration::from_secs(60);
    // The initialized notification is the sole message without a response.
    let expected_responses = requests.len() - 1;
    while responses.len() < expected_responses && std::time::Instant::now() < deadline {
        match rx.recv_timeout(Duration::from_secs(5)) {
            Ok(line) => {
                if let Ok(value) = serde_json::from_str::<serde_json::Value>(&line)
                    && let Some(id) = value.get("id").and_then(serde_json::Value::as_u64)
                {
                    responses.insert(id, value);
                }
            }
            Err(mpsc::RecvTimeoutError::Timeout) => continue,
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
        }
    }
    let _ = child.kill();
    let _ = child.wait();
    for (id, object, direction, expected) in [
        (
            201,
            "DB.PUBLIC.EVENTS.OWNER_ID",
            "--up",
            "REFERENCE.PUBLIC.PEOPLE.ID",
        ),
        (
            202,
            "REFERENCE.PUBLIC.PEOPLE.ID",
            "--down",
            "DB.PUBLIC.EVENTS.OWNER_ID",
        ),
    ] {
        let text = responses[&id]["result"]["content"][0]["text"]
            .as_str()
            .expect("column lineage envelope");
        let via_mcp: serde_json::Value = serde_json::from_str(text).expect("MCP lineage JSON");
        let cli = Command::new(BIN)
            .args([
                "catalog",
                "lineage",
                "column-lineage",
                object,
                direction,
                "--json",
            ])
            .env_clear()
            .env("HOME", &data_dir)
            .env("FRANKEN_SNOWFLAKE_DATA_DIR", &data_dir)
            .output()
            .expect("CLI column lineage");
        let via_cli: serde_json::Value =
            serde_json::from_slice(&cli.stdout).expect("CLI lineage JSON");
        assert!(cli.status.success(), "{via_cli}");
        let nodes = via_cli["data"]["nodes"].as_array().expect("lineage nodes");
        assert_eq!(nodes.len(), 1);
        assert_eq!(nodes[0]["node"]["qualified_name"], expected);
        assert_eq!(nodes[0]["via"], "foreign_key");
        assert_eq!(stable(via_mcp), stable(via_cli));
    }
    let fetch_cli = Command::new(BIN)
        .args([
            "text",
            "fetch",
            "notes",
            "fsnow-text:v1:query:receipt:BODY:0",
            "--version=v1",
            "--max-chars=400",
            "--json",
        ])
        .env_clear()
        .env("HOME", &data_dir)
        .env("FRANKEN_SNOWFLAKE_DATA_DIR", &data_dir)
        .output()
        .expect("CLI text fetch");
    let via_cli: serde_json::Value =
        serde_json::from_slice(&fetch_cli.stdout).expect("CLI text fetch JSON");
    assert_eq!(
        fetch_cli.status.code(),
        Some(if cfg!(feature = "frankensearch") {
            7
        } else {
            64
        })
    );
    assert_eq!(via_cli["command_id"], "text.fetch");
    let via_mcp: serde_json::Value = serde_json::from_str(
        responses[&203]["result"]["content"][0]["text"]
            .as_str()
            .expect("text fetch shared envelope"),
    )
    .expect("MCP text fetch JSON");
    assert_eq!(stable(via_mcp), stable(via_cli));
    for (id, sql, options) in [
        (
            204,
            "SELECT event_seq.NEXTVAL",
            vec!["--bindings-env", "MISSING_RECOVERY_BINDINGS"],
        ),
        (205, "SELECT 1", vec!["--require-live"]),
    ] {
        let mut args = vec![
            "query",
            "recover",
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "--profile",
            "demo",
            "--sql",
            sql,
            "--json",
        ];
        args.extend(options);
        let cli = Command::new(BIN)
            .args(args)
            .env_clear()
            .env("HOME", &data_dir)
            .env("FRANKEN_SNOWFLAKE_DATA_DIR", &data_dir)
            .output()
            .expect("CLI receipt recovery");
        let via_cli: serde_json::Value =
            serde_json::from_slice(&cli.stdout).expect("recovery JSON");
        assert!(!cli.status.success(), "{via_cli}");
        assert_eq!(via_cli["command_id"], "query.recover");
        assert_eq!(via_cli["output_contract_id"], "fsnow.query.recover.v1");
        if id == 204 {
            assert_eq!(via_cli["error"]["code"], "FSNOW-3001");
            assert!(!String::from_utf8_lossy(&cli.stdout).contains("MISSING_RECOVERY_BINDINGS"));
        }
        let via_mcp: serde_json::Value = serde_json::from_str(
            responses[&id]["result"]["content"][0]["text"]
                .as_str()
                .expect("MCP recovery envelope"),
        )
        .expect("MCP recovery JSON");
        assert_eq!(stable(via_mcp), stable(via_cli));
    }
    // The new stage surface keeps semantic source planning and write refusal
    // identical through the real MCP server and separate CLI invocations.
    let dataset_copy_args = [
        "--dataset",
        "stagecopy-events",
        "--entity",
        "stage-copy-entity-canary",
        "--from",
        "2024-01-01",
        "--to",
        "2024-12-31",
        "--as-of",
        "2025-01-01T00:00:00Z",
        "--select",
        "EVENT_DATE,VALUE",
        "--filter",
        r#"{"column":"VALUE","op":"gte","value":"100.125"}"#,
        "--order-by",
        r#"[{"column":"EVENT_DATE","direction":"desc"}]"#,
        "--limit",
        "17",
        "--location",
        "@exports/events",
        "--format",
        "csv",
        "--compression",
        "gzip",
        "--header",
        "false",
        "--max-file-size",
        "2000000",
        "--role",
        "ANALYST",
        "--warehouse",
        "COPY_WH",
        "--statement-timeout",
        "97",
        "--query-tag",
        "mcp-copy-parity",
    ];
    for (id, verb, source) in [
        (206, "plan", dataset_copy_args.to_vec()),
        (207, "copy", dataset_copy_args.to_vec()),
        (
            208,
            "copy",
            vec![
                "--profile",
                "demo",
                "--sql",
                "SELECT 1",
                "--location",
                "@exports/dry-refusal",
                "--dry-run",
            ],
        ),
    ] {
        let mut args = vec!["export", verb];
        args.extend(source);
        args.push("--json");
        let cli = Command::new(BIN)
            .args(args)
            .env_clear()
            .env("HOME", &data_dir)
            .env("FRANKEN_SNOWFLAKE_DATA_DIR", &data_dir)
            .envs(STAGE_COPY_ENV)
            .output()
            .expect("CLI stage export");
        let via_cli: serde_json::Value =
            serde_json::from_slice(&cli.stdout).expect("CLI stage export envelope");
        let text = responses[&id]["result"]["content"][0]["text"]
            .as_str()
            .expect("MCP stage export shared envelope");
        let via_mcp: serde_json::Value = serde_json::from_str(text).expect("MCP stage export JSON");
        assert_eq!(via_cli["command_id"], format!("export.{verb}"));
        assert_eq!(
            via_cli["output_contract_id"],
            format!("fsnow.export.{verb}.v1")
        );
        assert_eq!(via_cli["data"]["execution_enabled"], false);
        assert!(via_cli["statement_handle"].is_null());
        if id == 206 {
            assert!(cli.status.success(), "{via_cli}");
            assert_eq!(via_cli["ok"], true);
            assert_eq!(via_cli["profile_id"], "stagecopy");
            assert_eq!(via_cli["data"]["will_submit"], false);
            let sql = via_cli["data"]["plan_sql"]
                .as_str()
                .expect("COPY source SQL");
            assert!(sql.contains("COPY INTO"), "{sql}");
            assert!(sql.contains(r#""DB"."PUBLIC"."EVENTS""#), "{sql}");
            assert!(sql.contains("LIMIT ?"), "{sql}");
            assert_eq!(via_cli["data"]["source_context"]["source_row_limit"], 17);
            assert!(sql.contains('?'), "{sql}");
            assert!(
                !sql.contains("stage-copy-entity-canary"),
                "values must remain bound"
            );
            assert!(!sql.contains("100.125"), "decimal values must remain bound");
            let plan_hash = via_cli["data"]["plan_hash"]
                .as_str()
                .expect("content-addressed COPY identity");
            assert_eq!(plan_hash.len(), 64);
            assert_eq!(via_cli["data"]["copy_plan_hash"], plan_hash);
            assert_eq!(
                via_cli["data"]["source_context"]["dataset_id"],
                "stagecopy-events"
            );
        } else {
            assert!(!cli.status.success(), "{via_cli}");
            assert_eq!(via_cli["ok"], false);
            assert_eq!(via_cli["error"]["code"], "FSNOW-3007", "{via_cli}");
            assert_eq!(responses[&id]["result"]["isError"], true);
            assert_ne!(via_cli["data_source"], "live");
        }
        let stable_plan = |value| {
            let mut value = stable(value);
            if let Some(receipt) = value
                .get_mut("data")
                .and_then(|data| data.get_mut("receipt"))
                .and_then(serde_json::Value::as_object_mut)
            {
                // Plan receipts identify the same immutable content but record
                // the local instant at which each caller requested the plan.
                receipt.remove("created_at_ms");
            }
            value
        };
        assert_eq!(
            stable_plan(via_mcp),
            stable_plan(via_cli),
            "stage export request {id}"
        );
    }

    // Source receipts supplement a caller-selected profile. Malformed option
    // values stay data, and even a stored receipt cannot choose a profile.
    for (id, domain, verb, missing_profile) in [
        (209, "query", "fetch", false),
        (210, "query", "status", false),
        (211, "export", "fetch", false),
        (212, "query", "fetch", true),
        (213, "query", "status", true),
        (214, "export", "fetch", true),
    ] {
        let handle = if missing_profile {
            "recover-me"
        } else {
            "accepted-handle"
        };
        let receipt = if missing_profile {
            history_receipt.as_str()
        } else {
            "--profile=other"
        };
        let mut args = [domain, verb, handle].map(str::to_owned).to_vec();
        if !missing_profile {
            args.extend(["--profile", "demo"].map(str::to_owned));
        }
        args.push(format!("--source-receipt={receipt}"));
        if domain == "export" {
            args.extend([
                "--out".to_owned(),
                if missing_profile {
                    "receipt-without-profile.csv"
                } else {
                    "receipt-invalid.csv"
                }
                .to_owned(),
                "--sandbox-out".to_owned(),
            ]);
        }
        args.push("--json".to_owned());
        let cli = Command::new(BIN)
            .args(args)
            .env_clear()
            .env("HOME", &data_dir)
            .env("FRANKEN_SNOWFLAKE_DATA_DIR", &data_dir)
            .output()
            .expect("CLI receipt-backed observation refusal");
        let via_cli: serde_json::Value =
            serde_json::from_slice(&cli.stdout).expect("CLI observation JSON");
        let via_mcp: serde_json::Value = serde_json::from_str(
            responses[&id]["result"]["content"][0]["text"]
                .as_str()
                .expect("MCP observation shares the CLI refusal"),
        )
        .expect("MCP observation JSON");
        assert!(!cli.status.success(), "{via_cli}");
        assert_eq!(via_cli["ok"], false);
        assert_eq!(via_cli["command_id"], format!("{domain}.{verb}"));
        assert_eq!(
            via_cli["output_contract_id"],
            format!("fsnow.{domain}.{verb}.v1")
        );
        assert_eq!(responses[&id]["result"]["isError"], true);
        assert_ne!(via_cli["data_source"], "live");
        if missing_profile {
            assert_eq!(via_cli["error"]["code"], "FSNOW-1002", "{via_cli}");
            assert!(via_cli["profile_id"].is_null(), "{via_cli}");
            assert!(
                via_cli["error"]["message"]
                    .as_str()
                    .expect("missing profile message")
                    .contains("Missing --profile"),
                "{via_cli}",
            );
        } else {
            assert_eq!(via_cli["error"]["code"], "FSNOW-7002", "{via_cli}");
            assert_eq!(via_cli["profile_id"], "demo");
            assert!(
                via_cli["error"]["message"]
                    .as_str()
                    .expect("invalid receipt message")
                    .contains("--source-receipt"),
                "{via_cli}",
            );
        }
        assert_eq!(stable(via_mcp), stable(via_cli), "observation request {id}");
    }
    assert!(!data_dir.join("exports/receipt-invalid.csv").exists());
    assert!(
        !data_dir
            .join("exports/receipt-without-profile.csv")
            .exists()
    );

    for (id, target, database, expected_exit) in [
        (34, "diff-target", None, 0),
        (35, "diff-other-profile", None, 7),
        (36, "diff-other-authority", None, 7),
        (37, "diff-other-scope", None, 7),
        (38, "diff-target", Some("WRONG"), 7),
    ] {
        let text = responses[&id]["result"]["content"][0]["text"]
            .as_str()
            .expect("catalog_diff carries the shared CLI envelope");
        let via_mcp: serde_json::Value = serde_json::from_str(text).expect("MCP diff JSON");
        let mut args = vec![
            "catalog",
            "diff",
            "catalog-diff",
            "--base",
            "diff-base",
            "--target",
            target,
            "--json",
        ];
        if let Some(database) = database {
            args.extend(["--database", database]);
        }
        let cli = Command::new(BIN)
            .args(args)
            .env_clear()
            .env("HOME", &data_dir)
            .env("FRANKEN_SNOWFLAKE_DATA_DIR", &data_dir)
            .output()
            .expect("CLI catalog diff");
        let via_cli: serde_json::Value =
            serde_json::from_slice(&cli.stdout).expect("CLI diff JSON");
        assert_eq!(cli.status.code(), Some(expected_exit), "{via_cli}");
        assert_eq!(
            stable(via_mcp),
            stable(via_cli.clone()),
            "catalog diff request {id}"
        );
        if expected_exit == 0 {
            assert_eq!(via_cli["data"]["base_snapshot_id"], "diff-base");
            assert_eq!(via_cli["data"]["target_snapshot_id"], "diff-target");
        } else {
            assert_eq!(via_cli["error"]["code"], "FSNOW-7002");
            assert!(via_cli["data"].get("is_breaking").is_none(), "{via_cli}");
        }
    }
    let receipt_cli = Command::new(BIN)
        .args([
            "receipt",
            "list",
            "--profile",
            "history",
            "--command-id",
            "query.submit",
            "--limit",
            "1",
            "--json",
        ])
        .env_clear()
        .env("HOME", &data_dir)
        .env("FRANKEN_SNOWFLAKE_DATA_DIR", &data_dir)
        .output()
        .expect("cli receipt list");

    assert_eq!(
        responses.len(),
        expected_responses,
        "response inventory: {responses:?}"
    );

    let history = responses[&33]["result"]["content"][0]["text"]
        .as_str()
        .expect("receipt list envelope");
    let via_mcp: serde_json::Value = serde_json::from_str(history).expect("receipt list JSON");
    assert_eq!(via_mcp["ok"], true);
    assert_eq!(via_mcp["command_id"], "receipt.list");
    assert_eq!(via_mcp["profile_id"], "history");
    assert_eq!(via_mcp["data_source"], "cache");
    assert_eq!(via_mcp["data"]["command_id_filter"], "query.submit");
    assert_eq!(via_mcp["data"]["limit"], 1);
    let receipts = via_mcp["data"]["receipts"].as_array().expect("receipts");
    assert_eq!(receipts.len(), 1);
    assert_eq!(receipts[0]["statement_handle"], "recover-me");
    assert!(receipt_cli.status.success(), "{receipt_cli:?}");
    let via_cli = serde_json::from_slice(&receipt_cli.stdout).expect("cli receipt list JSON");
    assert_eq!(stable(via_mcp), stable(via_cli));

    let init = &responses[&1]["result"];
    assert_eq!(
        init["serverInfo"]["name"], "franken-snowflake",
        "{:?}",
        responses[&1]
    );
    assert_eq!(init["serverInfo"]["version"], env!("CARGO_PKG_VERSION"));
    // The client asked for 2025-03-26; the server answers with the version it
    // serves (MCP version negotiation) instead of refusing the handshake.
    assert_eq!(init["protocolVersion"], "2024-11-05");

    let tools = responses[&2]["result"]["tools"]
        .as_array()
        .expect("tools array");
    let names: Vec<&str> = tools
        .iter()
        .map(|tool| tool["name"].as_str().unwrap())
        .collect();
    let expected_names = [
        "capabilities",
        "onboard",
        "doctor",
        "agent_handbook",
        "robot_docs_guide",
        "selftest",
        "profile_validate",
        "catalog_databases",
        "catalog_schemas",
        "catalog_scan",
        "catalog_graph",
        "catalog_diff",
        "catalog_search",
        "catalog_relates",
        "catalog_lineage",
        "catalog_cycles",
        "dataset_inspect",
        "dataset_describe_operator",
        "dataset_validate_manifest",
        "query_plan",
        "query_run",
        "query_submit",
        "query_recover",
        "query_fetch",
        "query_status",
        "query_cancel",
        "receipt_list",
        "receipt_show",
        "receipt_refetch",
        "export_plan",
        "export_copy",
        "export_run",
        "export_fetch",
        "export_verify",
        "dataset_profile",
        "profile_doctor",
        "text_index",
        "text_search",
        "text_fetch",
    ];
    assert_eq!(tools.len(), expected_names.len(), "{names:?}");
    for expected in expected_names {
        assert!(names.contains(&expected), "missing tool {expected}");
    }

    // Hints follow the MCP schema: `openWorldHint` is a boolean, true only for
    // the tools that can reach Snowflake.
    let hint = |name: &str, key: &str| {
        tools
            .iter()
            .find(|tool| tool["name"] == name)
            .map(|tool| tool["annotations"][key].clone())
    };
    assert_eq!(hint("capabilities", "openWorldHint"), Some(false.into()));
    assert_eq!(hint("query_run", "openWorldHint"), Some(true.into()));
    assert_eq!(hint("query_run", "readOnlyHint"), Some(true.into()));
    assert_eq!(hint("query_submit", "readOnlyHint"), Some(true.into()));
    assert_eq!(hint("query_submit", "idempotentHint"), Some(false.into()));
    assert_eq!(hint("export_plan", "readOnlyHint"), Some(true.into()));
    assert_eq!(hint("export_plan", "openWorldHint"), Some(false.into()));
    assert_eq!(hint("export_copy", "readOnlyHint"), Some(false.into()));
    assert_eq!(hint("export_copy", "openWorldHint"), Some(true.into()));
    assert_eq!(hint("export_copy", "idempotentHint"), Some(false.into()));
    assert_eq!(hint("export_copy", "destructiveHint"), Some(true.into()));
    assert_eq!(hint("export_run", "destructiveHint"), Some(true.into()));
    assert_eq!(hint("export_fetch", "readOnlyHint"), Some(false.into()));
    assert_eq!(hint("export_fetch", "destructiveHint"), Some(true.into()));
    assert_eq!(hint("export_fetch", "idempotentHint"), Some(false.into()));
    assert_eq!(hint("text_index", "destructiveHint"), Some(true.into()));
    assert_eq!(hint("text_search", "readOnlyHint"), Some(true.into()));
    assert_eq!(hint("text_fetch", "readOnlyHint"), Some(true.into()));
    assert_eq!(hint("text_fetch", "openWorldHint"), Some(false.into()));

    for name in ["query_fetch", "query_status", "export_fetch"] {
        let schema = &tools
            .iter()
            .find(|tool| tool["name"] == name)
            .expect("receipt-aware observation tool")["inputSchema"];
        assert_eq!(schema["properties"]["source_receipt"]["type"], "string");
        assert!(
            !schema["required"]
                .as_array()
                .expect("required parameter list")
                .iter()
                .any(|required| required == "source_receipt"),
            "{name} must still observe by handle alone",
        );
        assert!(
            schema["properties"]["source_receipt"]["description"]
                .as_str()
                .expect("receipt authority contract")
                .contains("never selects or overrides a profile"),
            "{name}",
        );
    }

    // Catalog navigation reaches the same credential boundary through MCP.
    // Flag-like exact names stay values, and neither path fabricates inventory.
    for (id, command_id, args) in [
        (
            19,
            "catalog.databases",
            vec!["catalog", "databases", "demo", "--limit", "2", "--json"],
        ),
        (
            20,
            "catalog.schemas",
            vec![
                "catalog",
                "schemas",
                "demo",
                "--database=--json",
                "--from=--toon",
                "--json",
            ],
        ),
    ] {
        let text = responses[&id]["result"]["content"][0]["text"]
            .as_str()
            .expect("catalog navigation refusal envelope");
        let via_mcp: serde_json::Value = serde_json::from_str(text).expect("catalog JSON");
        assert_eq!(via_mcp["command_id"], command_id);
        assert_eq!(via_mcp["ok"], false);
        assert!(via_mcp["data"].get("databases").is_none());
        assert!(via_mcp["data"].get("schemas").is_none());
        let cli = Command::new(BIN)
            .args(args)
            .env_clear()
            .env("HOME", &data_dir)
            .env("FRANKEN_SNOWFLAKE_DATA_DIR", &data_dir)
            .output()
            .expect("CLI catalog navigation");
        let via_cli: serde_json::Value =
            serde_json::from_slice(&cli.stdout).expect("CLI catalog JSON");
        assert_eq!(stable(via_mcp), stable(via_cli));
    }

    let submit_schema = &tools
        .iter()
        .find(|tool| tool["name"] == "query_submit")
        .expect("query_submit tool")["inputSchema"];
    for key in [
        "sql",
        "dataset_id",
        "entity",
        "from",
        "to",
        "as_of",
        "select",
        "filter",
        "limit",
    ] {
        assert_eq!(submit_schema["properties"][key]["type"], "string", "{key}");
    }
    assert_eq!(
        submit_schema["properties"]["statement_timeout"]["type"],
        "integer"
    );
    assert_eq!(
        submit_schema["properties"]["statement_timeout"]["minimum"],
        1
    );
    assert_eq!(
        submit_schema["properties"]["statement_timeout"]["maximum"],
        86_400
    );
    assert_eq!(submit_schema["additionalProperties"], false);
    assert!(
        !submit_schema["required"]
            .as_array()
            .is_some_and(|required| required
                .iter()
                .any(|key| key == "sql" || key == "dataset_id")),
        "the source is selected per call: {submit_schema}"
    );
    assert_eq!(
        submit_schema["properties"]["allow_multiple_statements"]["type"],
        "boolean"
    );
    for key in ["raw_cells", "wait_timeout"] {
        assert!(submit_schema["properties"].get(key).is_none(), "{key}");
    }

    // Parity: the tool result IS the CLI envelope for the same verb.
    let text = responses[&3]["result"]["content"][0]["text"]
        .as_str()
        .expect("tool result text");
    let via_mcp: serde_json::Value = serde_json::from_str(text).expect("envelope JSON");
    assert_eq!(via_mcp["command_id"], "capabilities");
    let cli = Command::new(BIN)
        .args(["capabilities", "--json"])
        .env_clear()
        .env("FRANKEN_SNOWFLAKE_DATA_DIR", &data_dir)
        .output()
        .expect("cli capabilities");
    let via_cli: serde_json::Value =
        serde_json::from_slice(&cli.stdout).expect("cli envelope JSON");
    assert_eq!(
        stable(via_mcp),
        stable(via_cli),
        "MCP and CLI envelopes must not drift"
    );

    let describe = responses[&4]["result"]["content"][0]["text"]
        .as_str()
        .expect("describe-operator text");
    let describe: serde_json::Value = serde_json::from_str(describe).expect("envelope JSON");
    assert_eq!(describe["command_id"], "dataset.describe_operator");
    assert_eq!(describe["data"]["operator"], "between");

    // export_plan carries every flag through to the CLI: a real COPY INTO plan
    // comes back as the CLI envelope (the old zero-parameter tool could only
    // produce a usage error).
    let export = responses[&5]["result"]["content"][0]["text"]
        .as_str()
        .expect("export_plan text");
    let export: serde_json::Value = serde_json::from_str(export).expect("envelope JSON");
    assert_eq!(export["ok"], true, "{export}");
    assert_eq!(export["command_id"], "export.plan");
    assert!(
        export.to_string().contains("COPY INTO"),
        "plan should carry the COPY INTO statement: {export}"
    );

    // Dataset mode reaches the CLI planner: an unknown dataset is the CLI's
    // typed FSNOW-7002 error, returned verbatim as the tool's envelope text
    // (only exit-2 refusals become JSON-RPC tool errors).
    let dataset = responses[&6]["result"]["content"][0]["text"]
        .as_str()
        .expect("dataset-mode tool result carries the CLI envelope");
    let envelope: serde_json::Value = serde_json::from_str(dataset).expect("envelope JSON");
    assert_eq!(envelope["ok"], false, "{envelope}");
    assert_eq!(envelope["command_id"], "query.plan", "{envelope}");
    assert_eq!(envelope["error"]["code"], "FSNOW-7002", "{envelope}");
    assert!(
        envelope.to_string().contains("catalog scan"),
        "the repair command names the scan: {envelope}"
    );

    let diff = responses[&7]["result"]["content"][0]["text"]
        .as_str()
        .expect("catalog_diff tool result carries the CLI envelope");
    let diff_envelope: serde_json::Value = serde_json::from_str(diff).expect("envelope JSON");
    assert_eq!(diff_envelope["ok"], false, "{diff_envelope}");
    assert_eq!(
        diff_envelope["command_id"], "catalog.diff",
        "{diff_envelope}"
    );
    assert_eq!(
        diff_envelope["error"]["code"], "FSNOW-7002",
        "{diff_envelope}"
    );
    assert!(
        diff_envelope
            .to_string()
            .contains("no catalog snapshot for profile `demo`"),
        "{diff_envelope}"
    );

    // The raw plan passes session and binding flags through the real MCP
    // process, and returns the same effective settings and stable plan id.
    let text = responses[&8]["result"]["content"][0]["text"]
        .as_str()
        .expect("raw query plan envelope");
    let via_mcp: serde_json::Value = serde_json::from_str(text).expect("raw plan JSON");
    assert_eq!(via_mcp["ok"], true, "{via_mcp}");
    assert_eq!(via_mcp["data"]["guardrails"]["row_emit_cap"], 7);
    assert_eq!(
        via_mcp["data"]["guardrails"]["statement_timeout_seconds"],
        23
    );
    assert_eq!(via_mcp["data"]["bindings"]["1"]["type"], "TEXT");
    assert!(!text.contains("raw-plan-bind-canary"));
    let cli = Command::new(BIN)
        .args([
            "query",
            "plan",
            "--profile",
            "demo",
            "--sql",
            "select ?",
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
        ])
        .env_clear()
        .env("FRANKEN_SNOWFLAKE_DATA_DIR", &data_dir)
        .env(
            "PLAN_BINDS",
            r#"{"1":{"type":"TEXT","value":"raw-plan-bind-canary"}}"#,
        )
        .output()
        .expect("cli raw plan");
    let via_cli: serde_json::Value =
        serde_json::from_slice(&cli.stdout).expect("cli raw plan JSON");
    assert!(cli.status.success(), "{via_cli}");
    assert_eq!(stable(via_mcp), stable(via_cli));

    // Snowflake's numeric domains exceed finite binary64. Both entry points
    // must accept exact decimal exponents and FLOAT specials, while keeping
    // unsupported DECFLOAT specials out of the execution path.
    for (id, sql, name, bindings, accepted) in [
        (
            39,
            "SELECT ?, ?, ?, ?, ?",
            "NUMERIC_BINDS",
            NUMERIC_BINDS,
            true,
        ),
        (
            40,
            "SELECT ?",
            "INVALID_DECFLOAT_BIND",
            INVALID_DECFLOAT_BIND,
            false,
        ),
    ] {
        let text = responses[&id]["result"]["content"][0]["text"]
            .as_str()
            .expect("numeric plan envelope");
        let via_mcp: serde_json::Value = serde_json::from_str(text).expect("numeric plan JSON");
        let cli = Command::new(BIN)
            .args([
                "query",
                "plan",
                "--profile",
                "demo",
                "--sql",
                sql,
                "--bindings-env",
                name,
                "--json",
            ])
            .env_clear()
            .env("FRANKEN_SNOWFLAKE_DATA_DIR", &data_dir)
            .env(name, bindings)
            .output()
            .expect("CLI numeric plan");
        let via_cli: serde_json::Value =
            serde_json::from_slice(&cli.stdout).expect("CLI numeric plan JSON");
        assert_eq!(cli.status.success(), accepted, "{via_cli}");
        assert_eq!(via_mcp["ok"], accepted, "{via_mcp}");
        assert!(!text.contains("e1000"));
        assert!(!text.contains("e-1000"));
        if accepted {
            assert_eq!(via_cli["data"]["bindings"]["1"]["type"], "DECFLOAT");
            assert_eq!(via_cli["data"]["bindings"]["3"]["type"], "REAL");
            assert_eq!(via_cli["data"]["bindings"]["1"]["value_redacted"], true);
        } else {
            assert_eq!(via_cli["error"]["code"], "FSNOW-1002");
        }
        assert_eq!(
            stable(via_mcp),
            stable(via_cli),
            "numeric plan request {id}"
        );
    }

    // A dataset plan must refuse raw binding controls instead of silently
    // ignoring them and continuing to a manifest lookup.
    assert!(
        responses[&9].to_string().contains("require raw --sql mode"),
        "{}",
        responses[&9]
    );

    // Batch planning uses the same shared handler, including its explicit
    // opt-in, lexer-based count, bounded settings and deterministic identity.
    let batch_text = responses[&10]["result"]["content"][0]["text"]
        .as_str()
        .expect("batch query plan envelope");
    let batch_mcp: serde_json::Value = serde_json::from_str(batch_text).expect("batch plan JSON");
    assert_eq!(batch_mcp["ok"], true, "{batch_mcp}");
    assert_eq!(batch_mcp["data"]["guardrails"]["multi_statement_count"], 2);
    let batch_cli = Command::new(BIN)
        .args([
            "query",
            "plan",
            "--profile",
            "demo",
            "--sql",
            "SELECT ';'; SELECT 2",
            "--allow-multiple-statements",
            "--limit",
            "7",
            "--json",
        ])
        .env_clear()
        .env("FRANKEN_SNOWFLAKE_DATA_DIR", &data_dir)
        .output()
        .expect("cli batch plan");
    assert!(batch_cli.status.success(), "{batch_cli:?}");
    let batch_cli: serde_json::Value =
        serde_json::from_slice(&batch_cli.stdout).expect("cli batch JSON");
    assert_eq!(stable(batch_mcp), stable(batch_cli));
    assert_eq!(
        responses[&11]["result"]["isError"], true,
        "{}",
        responses[&11]
    );
    assert!(responses[&11].to_string().contains("statement 2 of 2"));
    assert!(
        responses[&12]
            .to_string()
            .contains("require raw --sql mode")
    );
    for id in [15, 16] {
        let text = responses[&id]["result"]["content"][0]["text"]
            .as_str()
            .expect("dataset run refusal envelope");
        let value: serde_json::Value = serde_json::from_str(text).expect("refusal JSON");
        assert_eq!(value["error"]["code"], "FSNOW-1002", "{value}");
        assert!(
            value["error"]["message"].as_str().is_some_and(|message| {
                message.contains("require raw --sql mode")
                    && !message.contains("UNSET_DATASET_BINDINGS")
            }),
            "{value}"
        );
    }

    // The new submit tool reaches the same safety and no-credential gates as
    // the real CLI; it never quietly falls back to waited query execution.
    for (id, args) in [
        (
            13,
            vec![
                "query",
                "submit",
                "--profile",
                "demo",
                "--sql",
                "SELECT event_seq.NEXTVAL",
                "--bindings-env",
                "MISSING_ASYNC_BINDINGS",
                "--json",
            ],
        ),
        (
            14,
            vec![
                "query",
                "submit",
                "--profile",
                "demo",
                "--sql",
                "SELECT 1",
                "--statement-timeout",
                "120",
                "--json",
            ],
        ),
    ] {
        let text = responses[&id]["result"]["content"][0]["text"]
            .as_str()
            .expect("submit refusal envelope");
        let via_mcp: serde_json::Value = serde_json::from_str(text).expect("submit JSON");
        assert_eq!(via_mcp["command_id"], "query.submit");
        assert_eq!(via_mcp["output_contract_id"], "fsnow.query.submit.v1");
        assert_eq!(via_mcp["ok"], false);
        if id == 13 {
            assert_eq!(via_mcp["error"]["code"], "FSNOW-3001");
            assert!(!text.contains("MISSING_ASYNC_BINDINGS"));
        }
        let cli = Command::new(BIN)
            .args(args)
            .env_clear()
            .env("HOME", &data_dir)
            .env("FRANKEN_SNOWFLAKE_DATA_DIR", &data_dir)
            .output()
            .expect("CLI submit");
        let via_cli: serde_json::Value =
            serde_json::from_slice(&cli.stdout).expect("CLI submit JSON");
        assert_eq!(stable(via_mcp), stable(via_cli));
    }

    // Existing-handle exports use the same parser and credential gate via
    // MCP, with the server's sandbox boundary unconditionally installed.
    for (id, args) in [
        (
            17,
            vec![
                "export",
                "fetch",
                "../invalid",
                "--profile",
                "demo",
                "--out",
                "download.csv",
                "--sandbox-out",
                "--json",
            ],
        ),
        (
            18,
            vec![
                "export",
                "fetch",
                "accepted-handle",
                "--profile",
                "demo",
                "--format",
                "parquet",
                "--out",
                "download.parquet",
                "--wait-timeout",
                "120",
                "--sandbox-out",
                "--json",
            ],
        ),
    ] {
        let text = responses[&id]["result"]["content"][0]["text"]
            .as_str()
            .expect("export fetch refusal envelope");
        let via_mcp: serde_json::Value = serde_json::from_str(text).expect("export fetch JSON");
        assert_eq!(via_mcp["command_id"], "export.fetch");
        assert_eq!(via_mcp["output_contract_id"], "fsnow.export.fetch.v1");
        assert_eq!(via_mcp["ok"], false);
        let cli = Command::new(BIN)
            .args(args)
            .env_clear()
            .env("HOME", &data_dir)
            .env("FRANKEN_SNOWFLAKE_DATA_DIR", &data_dir)
            .output()
            .expect("CLI export fetch");
        let via_cli: serde_json::Value =
            serde_json::from_slice(&cli.stdout).expect("CLI export fetch JSON");
        assert_eq!(stable(via_mcp), stable(via_cli));
    }

    // Dataset submission reaches the same shared planner and typed admission
    // failures as the CLI, without resolving a binding handle or credential.
    for (id, extra, code, message) in [
        (
            21,
            vec![
                "--entity",
                "dataset-submit-bind-canary",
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
                "PLAN_WH",
                "--statement-timeout",
                "23",
                "--query-tag",
                "dataset-async-submit",
                "--require-live",
                "--progress",
            ],
            "FSNOW-7002",
            "never_scanned_b3_0000",
        ),
        (
            22,
            vec!["--bindings-env", "UNSET_DATASET_BINDINGS"],
            "FSNOW-1002",
            "require raw --sql mode",
        ),
        (
            29,
            vec!["--limit", "0"],
            "FSNOW-1002",
            "--limit must be a positive row count",
        ),
        (
            30,
            vec!["--filter", "{broken"],
            "FSNOW-1002",
            "--filter must be a predicate JSON object",
        ),
        (
            31,
            vec!["--select", ","],
            "FSNOW-1002",
            "--select must name at least one dataset column",
        ),
    ] {
        let text = responses[&id]["result"]["content"][0]["text"]
            .as_str()
            .expect("dataset submit refusal envelope");
        let via_mcp: serde_json::Value = serde_json::from_str(text).expect("dataset submit JSON");
        assert_eq!(via_mcp["command_id"], "query.submit");
        assert_eq!(via_mcp["output_contract_id"], "fsnow.query.submit.v1");
        assert_eq!(via_mcp["ok"], false);
        assert_eq!(via_mcp["error"]["code"], code, "{via_mcp}");
        assert!(
            via_mcp["error"]["message"]
                .as_str()
                .unwrap()
                .contains(message),
            "{via_mcp}"
        );
        assert!(!text.contains("UNSET_DATASET_BINDINGS"));
        assert!(!text.contains("dataset-submit-bind-canary"));
        assert!(via_mcp["statement_handle"].is_null());
        let mut args = vec![
            "query",
            "submit",
            "--dataset",
            "never_scanned_b3_0000",
            "--json",
        ];
        args.extend(extra);
        let cli = Command::new(BIN)
            .args(args)
            .env_clear()
            .env("HOME", &data_dir)
            .env("FRANKEN_SNOWFLAKE_DATA_DIR", &data_dir)
            .envs(STAGE_COPY_ENV)
            .output()
            .expect("CLI dataset submit");
        assert_eq!(cli.status.code(), Some(if id == 21 { 7 } else { 64 }));
        let via_cli: serde_json::Value =
            serde_json::from_slice(&cli.stdout).expect("CLI dataset submit JSON");
        assert_eq!(stable(via_mcp), stable(via_cli), "request {id}");
    }

    // Ambiguous/missing sources, raw-only axis misuse, and mismatched JSON
    // types fail at the MCP boundary before the CLI can open the catalog.
    for (id, field) in [
        (23, "dataset_id"),
        (24, "dataset_id"),
        (25, "entity"),
        (26, "limit"),
        (27, "statement_timeout"),
        (28, "limit"),
        (32, "statement_timeout"),
    ] {
        let response = &responses[&id];
        assert!(
            response["error"].is_object() || response["result"]["isError"] == true,
            "request {id} must be refused: {response}"
        );
        let rendered = response.to_string();
        assert!(rendered.contains(field), "request {id}: {response}");
        assert!(
            !rendered.contains("MISSING_ASYNC_BINDINGS"),
            "request {id}: {response}"
        );
        assert!(
            !rendered.contains("FSNOW-7002"),
            "request {id} reached the catalog: {response}"
        );
    }
    let _ = std::fs::remove_dir_all(&data_dir);
}
