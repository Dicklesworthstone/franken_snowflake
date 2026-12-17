//! `franken-snowflake` — the agent-ergonomic CLI (library body shared by the
//! `franken-snowflake` and `fsnow` binaries).
//!
//! This crate owns the public command contract described in
//! `docs/agent_cli_contract.md`. Read commands (`query run`, `catalog scan`,
//! `profile doctor --online`) drive the real Snowflake SQL API under the `live`
//! feature; mutations run through `query write`, which executes directly once a
//! profile sets `WRITE_ENABLED` (`--dry-run` stays available as an optional
//! preview, and the dry-run/confirm ceremony becomes mandatory only when a
//! profile opts in with `WRITE_REQUIRE_CONFIRM`). The
//! deterministic envelope, error-code registry, and `--json`/`--toon` output
//! switch give every surface one stable shape.

// The CLI returns its rich `Outcome`/`Envelope` (a full response body) by value
// as the command-dispatch currency rather than boxing it: `result_large_err`
// (handlers returning `Result<_, Outcome>`) and `large_enum_variant` (the `Body`
// enum, constructed/matched at 30+ sites) are size/shape style lints on that
// deliberate design, not correctness issues.
#![allow(clippy::result_large_err, clippy::large_enum_variant)]

use franken_snowflake_catalog::relations::{
    DEFAULT_VIEW_REFERENCE_LIMIT, MAX_VIEW_REFERENCE_LIMIT, RelationOptions,
};
use franken_snowflake_catalog::stage_formats::{
    DEFAULT_STAGE_FORMAT_LIMIT, MAX_STAGE_FORMAT_LIMIT,
};
use franken_snowflake_core::error::SnowflakeErrorCode;
use franken_snowflake_core::exit::ExitCode as CoreExitCode;
use franken_snowflake_core::ids::RequestId;
use franken_snowflake_core::redact::redact;
use franken_snowflake_core::sql_lexer::{self, SqlTokenKind};
use franken_snowflake_core::write_intent::{
    AppendOnlyAuditIntent, ConfirmationToken, StatementAllowlistEntry, WriteAuthorization,
    WriteIntentDecision, WriteIntentMode, WriteIntentPlan, WriteIntentPolicy, WriteIntentRefusal,
    WriteIntentRefusalCode, WriteIntentRequest, WriteSafetyClass, WriteStatementKind,
    classify_write_statement, evaluate_write_intent,
};

use std::collections::BTreeMap;
use std::env;
use std::io::{self, Write};
use std::process::ExitCode;

const ENVELOPE_SCHEMA_VERSION: &str = "fsnow.envelope.v1";
const CLI_CONTRACT_VERSION: &str = "fsnow.cli.contract.v1";
const DEFAULT_TIME: &str = "1970-01-01T00:00:00Z";
const CLI_REDACTION_MARKER: &str = "core.redact";

/// Run the CLI over the process arguments (everything after `argv[0]`) and
/// return the process exit code. Both binaries, `franken-snowflake` and the
/// `fsnow` alias, are thin wrappers over this one compiled body.
#[must_use]
pub fn run() -> ExitCode {
    let code = write_outcome(execute(env::args().skip(1).collect()));
    // A statement whose driver was dropped mid-flight is cancelled from a
    // detached thread, which would die with the process: give it its bound.
    #[cfg(feature = "live")]
    franken_snowflake_sqlapi::driver::wait_for_dropped_cancels(std::time::Duration::from_secs(10));
    code
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum OutputFormat {
    Json,
    Toon,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum GraphOutput {
    Json,
    Toon,
    Mermaid,
    Svg,
}

#[derive(Debug)]
enum ReceiptSelector {
    Hash(String),
    Trace(String),
}

#[derive(Debug)]
enum Command {
    Help,
    Onboard,
    Capabilities {
        /// Also report the SHA-256 of the running executable.
        with_exe_hash: bool,
    },
    RobotDocsGuide,
    AgentHandbook,
    Doctor,
    Selftest,
    ProfileValidate {
        profile: String,
    },
    ProfileDoctor {
        profile: String,
        online: bool,
    },
    CatalogDatabases {
        profile: String,
        limit: Option<String>,
        from: Option<String>,
    },
    CatalogSchemas {
        profile: String,
        database: String,
        limit: Option<String>,
        from: Option<String>,
    },
    CatalogScan {
        profile: String,
        database: Option<String>,
        schema: Option<String>,
        require_live: bool,
        relations: RelationOptions,
    },
    CatalogSearch {
        profile: String,
        query: String,
        limit: Option<String>,
        database: Option<String>,
        schema: Option<String>,
    },
    CatalogGraph {
        profile: String,
        database: Option<String>,
        schema: Option<String>,
        graph_output: GraphOutput,
        /// Force a live re-scan even when the local store has a snapshot.
        refresh: bool,
    },
    CatalogDiff {
        profile: String,
        database: Option<String>,
        schema: Option<String>,
        base_snapshot: Option<String>,
        target_snapshot: Option<String>,
    },
    DatasetInspect {
        dataset_id: String,
    },
    DatasetProfile {
        dataset_id: String,
        columns: Vec<String>,
        execute: bool,
    },
    DatasetValidateManifest,
    DatasetDescribeOperator {
        operator: String,
    },
    QueryPlan {
        profile: Option<String>,
        sql: Option<String>,
        options: QueryRunOptions,
        dataset: Option<dataset_mode::DatasetQuerySpec>,
    },
    QueryRun {
        profile: Option<String>,
        sql: Option<String>,
        options: QueryRunOptions,
        dataset: Option<dataset_mode::DatasetQuerySpec>,
    },
    QuerySubmit {
        profile: Option<String>,
        sql: Option<String>,
        options: QueryRunOptions,
        dataset: Option<dataset_mode::DatasetQuerySpec>,
    },
    QueryRecover {
        receipt_hash: String,
        profile: Option<String>,
        sql: Option<String>,
        options: QueryRunOptions,
    },
    QueryWrite {
        profile: Option<String>,
        sql: Option<String>,
        bindings_env: Option<String>,
        dry_run: bool,
        confirm: Option<String>,
    },
    QueryCancel {
        profile: Option<String>,
        statement_handle: String,
    },
    QueryHandle {
        profile: Option<String>,
        statement_handle: String,
        status_only: bool,
        options: QueryHandleOptions,
    },
    CatalogQuery {
        query: catalog_surface::GraphQuery,
        profile: String,
        database: Option<String>,
        schema: Option<String>,
    },
    ReceiptRefetch {
        receipt_hash: String,
        profile: Option<String>,
        limit: Option<String>,
        raw_cells: bool,
    },
    ReceiptList {
        profile: String,
        command_id: Option<String>,
        statement_handle: Option<String>,
        limit: u8,
    },
    ReceiptShow {
        selector: ReceiptSelector,
    },
    ExportVerify {
        export_id: String,
        file: String,
        sandbox_in: bool,
    },
    ExportPlan {
        spec: catalog_surface::ExportPlanSpec,
        options: QueryRunOptions,
    },
    ExportCopy {
        spec: catalog_surface::ExportPlanSpec,
        options: QueryRunOptions,
        dry_run: bool,
        confirm: Option<String>,
    },
    ExportRun {
        spec: catalog_surface::ExportPlanSpec,
        out: Option<String>,
        /// Confine `--out` under `<data_dir>/exports` (the MCP tool always sets it).
        sandbox_out: bool,
    },
    ExportFetch {
        spec: export_fetch::ExportFetchSpec,
    },
    Tui {
        profile: Option<String>,
    },
    McpServe {
        /// `None` = stdio; `Some` = the secured HTTP transport.
        http: Option<McpHttpArgs>,
    },
    TextIndex {
        spec: text_surface::TextIndexSpec,
    },
    TextSearch {
        name: String,
        query: String,
        limit: Option<String>,
    },
    TextFetch {
        spec: text_surface::TextFetchSpec,
    },
}

/// `mcp serve --http` options, parsed without the `mcp` feature so the default
/// build can still refuse them with a precise diagnostic.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct McpHttpArgs {
    pub addr: String,
    pub allowed_origins: Vec<String>,
    pub extra_tools: Vec<String>,
    pub allow_remote: bool,
}

#[derive(Debug)]
struct Invocation {
    request_id: String,
    command: Command,
    output: OutputFormat,
}

/// Per-run knobs for `query run` that previously were accepted and silently
/// ignored. Every field is honored by the live path or rejected up front.
#[derive(Debug, Default)]
struct QueryRunOptions {
    /// Source binding for embedded callers that planned against cached metadata.
    #[cfg_attr(not(feature = "live"), allow(dead_code))]
    catalog_profile_fingerprint: Option<String>,
    /// Byte allowance pinned by an embedded caller's accepted plan. It may
    /// narrow, but never raise, the profile's interactive query allowance.
    result_byte_cap: Option<u64>,
    bindings_env: Option<String>,
    query_tag: Option<String>,
    /// Row emit cap for the envelope (default [`live::ROW_EMIT_CAP`]).
    limit: Option<String>,
    /// Session role override (else the profile's `_ROLE` handle).
    role: Option<String>,
    /// Session warehouse override (else the profile's `_WAREHOUSE` handle).
    warehouse: Option<String>,
    /// SQL API statement timeout in seconds (else `_STATEMENT_TIMEOUT_SECONDS`, else 60).
    statement_timeout: Option<String>,
    /// Refuse with FSNOW-3003 unless the run is backed by the live transport
    /// (`--require-live`); success on the live paths always stamps
    /// `data_source = "live"`, so this only fires on non-live substitution.
    require_live: bool,
    /// Emit the SQL API jsonv2 wire strings instead of `typed.v1` cells
    /// (`--raw-cells`, reality-check bead C1). Read by the live transport only.
    #[cfg_attr(not(feature = "live"), allow(dead_code))]
    raw_cells: bool,
    /// Run a batch of read statements in one request
    /// (`--allow-multiple-statements`, reality-check bead L1).
    allow_multiple_statements: bool,
    /// NDJSON progress events on stderr (`--progress`, reality-check bead E5).
    #[cfg_attr(not(feature = "live"), allow(dead_code))]
    progress: bool,
    /// Inline typed bindings for embedded callers (the TUI executor): the
    /// same JSON shape `--bindings-env` carries, parsed with the same
    /// validation. `None` keeps the env-var path.
    #[allow(dead_code)]
    bindings_json: Option<String>,
}

/// Options for GET-only observation of an existing SQL API statement.
#[derive(Debug, Default)]
struct QueryHandleOptions {
    limit: Option<String>,
    offset: Option<String>,
    wait_timeout: Option<String>,
    source_receipt: Option<String>,
    raw_cells: bool,
    progress: bool,
    require_live: bool,
}

const fn handle_command_ids(status_only: bool) -> (&'static str, &'static str) {
    if status_only {
        ("query.status", "fsnow.query.status.v1")
    } else {
        ("query.fetch", "fsnow.query.fetch.v1")
    }
}

#[derive(Clone, Debug)]
enum Json {
    Null,
    Bool(bool),
    Number(i64),
    ExactNumber(serde_json::Number),
    String(String),
    Array(Vec<Json>),
    Object(Vec<(String, Json)>),
}

impl Json {
    /// Embed a serde value (library structs serialized verbatim) into the CLI's
    /// deterministic JSON model. Objects keep serde_json's sorted key order.
    fn from_serde(value: serde_json::Value) -> Self {
        match value {
            serde_json::Value::Null => Self::Null,
            serde_json::Value::Bool(value) => Self::Bool(value),
            serde_json::Value::Number(number) => match number.as_i64() {
                Some(value) => Self::Number(value),
                None => Self::ExactNumber(number),
            },
            serde_json::Value::String(value) => Self::String(value),
            serde_json::Value::Array(values) => {
                Self::Array(values.into_iter().map(Self::from_serde).collect())
            }
            serde_json::Value::Object(entries) => Self::Object(
                entries
                    .into_iter()
                    .map(|(key, value)| (key, Self::from_serde(value)))
                    .collect(),
            ),
        }
    }

    /// Serialize any library value straight into the envelope model.
    fn from_value<T: serde::Serialize>(value: &T) -> Self {
        match serde_json::to_value(value) {
            Ok(value) => Self::from_serde(value),
            Err(error) => Self::String(format!("<unserializable: {error}>")),
        }
    }
}

#[derive(Clone, Debug)]
struct ErrorInfo {
    code: SnowflakeErrorCode,
    message: String,
    retryable: bool,
    policy_boundary: bool,
    evidence: Vec<Json>,
}

#[derive(Clone, Debug)]
struct Envelope {
    ok: bool,
    outcome_kind: &'static str,
    command_id: &'static str,
    output_contract_id: &'static str,
    data_source: &'static str,
    profile_id: Option<String>,
    request_id: String,
    query_id: Option<String>,
    statement_handle: Option<String>,
    receipt_hash: Option<String>,
    warnings: Vec<Json>,
    safe_next_commands: Vec<String>,
    repair_commands: Vec<String>,
    did_you_mean: Vec<String>,
    budget_consumed: Json,
    redactions_applied: Vec<String>,
    data: Json,
    error: Option<ErrorInfo>,
    /// RFC 3339 UTC wall-clock start of the invocation; stamped by `execute`.
    started_at: String,
    /// RFC 3339 UTC wall-clock end of the invocation; stamped by `execute`.
    finished_at: String,
    /// Monotonic elapsed milliseconds for the invocation; stamped by `execute`.
    duration_ms: i64,
}

#[derive(Debug)]
struct Outcome {
    status: CoreExitCode,
    body: Body,
}

#[derive(Debug)]
enum Body {
    Envelope {
        envelope: Envelope,
        format: OutputFormat,
    },
    // Raw (non-envelope) stdout: `catalog graph --mermaid|--svg` text.
    Raw {
        data: String,
    },
}

#[derive(Clone, Copy)]
struct CommandSpec {
    id: &'static str,
    invocation: &'static str,
    output_contract_id: &'static str,
    description: &'static str,
    read_only: bool,
    provider_network: bool,
    mutates_local_state: bool,
    sensitive_output: bool,
}

const COMMAND_SPECS: &[CommandSpec] = &[
    CommandSpec {
        id: "onboard",
        invocation: "franken-snowflake onboard --json",
        output_contract_id: "fsnow.onboard.v1",
        description: "Mega-command: capabilities + exit codes + first commands + health in one call.",
        read_only: true,
        provider_network: false,
        mutates_local_state: false,
        sensitive_output: false,
    },
    CommandSpec {
        id: "capabilities",
        invocation: "franken-snowflake capabilities --json",
        output_contract_id: "fsnow.capabilities.v1",
        description: "Return the complete machine-readable command registry.",
        read_only: true,
        provider_network: false,
        mutates_local_state: false,
        sensitive_output: false,
    },
    CommandSpec {
        id: "robot-docs.guide",
        invocation: "franken-snowflake robot-docs guide",
        output_contract_id: "fsnow.robot_docs.guide.v1",
        description: "Return an embedded agent guide for first-contact usage.",
        read_only: true,
        provider_network: false,
        mutates_local_state: false,
        sensitive_output: false,
    },
    CommandSpec {
        id: "agent-handbook",
        invocation: "franken-snowflake agent-handbook --json",
        output_contract_id: "fsnow.agent_handbook.v1",
        description: "Return envelope keys, exit codes, recovery commands, and non-goals.",
        read_only: true,
        provider_network: false,
        mutates_local_state: false,
        sensitive_output: false,
    },
    CommandSpec {
        id: "doctor",
        invocation: "franken-snowflake doctor --json",
        output_contract_id: "fsnow.doctor.v1",
        description: "Run local, non-live readiness checks.",
        read_only: true,
        provider_network: false,
        mutates_local_state: false,
        sensitive_output: false,
    },
    CommandSpec {
        id: "selftest",
        invocation: "franken-snowflake selftest --json",
        output_contract_id: "fsnow.selftest.v1",
        description: "Run executed offline contract fixtures: envelope round trip, secret redaction canaries, read-only guard, write ladder, operator schemas, local store round trip, export plan hardening.",
        read_only: true,
        provider_network: false,
        mutates_local_state: false,
        sensitive_output: false,
    },
    CommandSpec {
        id: "profile.validate",
        invocation: "franken-snowflake profile validate <profile> --json",
        output_contract_id: "fsnow.profile.validate.v1",
        description: "Validate profile shape and referenced environment variables without live I/O.",
        read_only: true,
        provider_network: false,
        mutates_local_state: false,
        sensitive_output: false,
    },
    CommandSpec {
        id: "profile.doctor",
        invocation: "franken-snowflake profile doctor <profile> --json",
        output_contract_id: "fsnow.profile.doctor.v1",
        description: "Inspect profile readiness offline (env handle presence by name); --online runs a minimal live probe (live feature).",
        read_only: true,
        provider_network: true,
        mutates_local_state: false,
        sensitive_output: false,
    },
    CommandSpec {
        id: "catalog.databases",
        invocation: "franken-snowflake catalog databases <profile> [--limit <n>] [--from <name>] --json",
        output_contract_id: "fsnow.catalog.databases.v1",
        description: "List accessible databases with bounded cursor pagination and exact schema-discovery commands. No warehouse is required.",
        read_only: true,
        provider_network: true,
        mutates_local_state: true,
        sensitive_output: false,
    },
    CommandSpec {
        id: "catalog.schemas",
        invocation: "franken-snowflake catalog schemas <profile> --database <db> [--limit <n>] [--from <name>] --json",
        output_contract_id: "fsnow.catalog.schemas.v1",
        description: "List accessible schemas in one exact database with bounded pagination and runnable catalog-scan commands. No warehouse is required.",
        read_only: true,
        provider_network: true,
        mutates_local_state: true,
        sensitive_output: false,
    },
    CommandSpec {
        id: "catalog.scan",
        invocation: "franken-snowflake catalog scan <profile> --database <db> --schema <schema> --json",
        output_contract_id: "fsnow.catalog.scan.v1",
        description: "Discover catalog metadata through Information Schema.",
        read_only: true,
        provider_network: true,
        mutates_local_state: false,
        sensitive_output: false,
    },
    CommandSpec {
        id: "catalog.graph",
        invocation: "franken-snowflake catalog graph <profile> --database <db> [--schema <schema>] [--refresh] [--json|--toon|--mermaid|--svg]",
        output_contract_id: "fsnow.catalog.graph.v1",
        description: "Render catalog lineage (profile > database > schema > object > column, dataset/field edges) from the local snapshot, or from a live scan with --refresh / when nothing is cached.",
        read_only: true,
        provider_network: false,
        mutates_local_state: false,
        sensitive_output: false,
    },
    CommandSpec {
        id: "catalog.diff",
        invocation: "franken-snowflake catalog diff <profile> [--database <db>] [--schema <schema>] [--base <snapshot-id>] [--target <snapshot-id>] --json",
        output_contract_id: "fsnow.catalog.diff.v1",
        description: "Compare two catalog snapshots or audit schema drift across historical scans from the local store.",
        read_only: true,
        provider_network: false,
        mutates_local_state: false,
        sensitive_output: false,
    },
    CommandSpec {
        id: "dataset.inspect",
        invocation: "franken-snowflake dataset inspect <dataset-id> --json",
        output_contract_id: "fsnow.dataset.inspect.v1",
        description: "Return a dataset manifest, its column catalog, and the operator catalog from the local store (populated by catalog scan).",
        read_only: true,
        provider_network: false,
        mutates_local_state: false,
        sensitive_output: false,
    },
    CommandSpec {
        id: "dataset.profile",
        invocation: "franken-snowflake dataset profile <dataset-id> [--columns <json>] [--execute] --json",
        output_contract_id: "fsnow.dataset.profile.v1",
        description: "Plan pushed-down APPROX_COUNT_DISTINCT / null-count / min-max profiling for a dataset from the local store; --execute runs it live.",
        read_only: true,
        provider_network: true,
        mutates_local_state: false,
        sensitive_output: false,
    },
    CommandSpec {
        id: "dataset.validate_manifest",
        invocation: "franken-snowflake dataset validate-manifest --json",
        output_contract_id: "fsnow.dataset.validate_manifest.v1",
        description: "Parse the non-secret dataset manifest overlay (FRANKEN_SNOWFLAKE_MANIFEST or <data dir>/datasets.toml) and check each entry's fields against the datasets in the local store.",
        read_only: true,
        provider_network: false,
        mutates_local_state: false,
        sensitive_output: false,
    },
    CommandSpec {
        id: "dataset.describe_operator",
        invocation: "franken-snowflake dataset describe-operator <operator> --jsonschema",
        output_contract_id: "fsnow.dataset.operator_schema.v1",
        description: "Return JSON Schema 2020-12 for a supported filter operator.",
        read_only: true,
        provider_network: false,
        mutates_local_state: false,
        sensitive_output: false,
    },
    CommandSpec {
        id: "query.plan",
        invocation: "franken-snowflake query plan --profile <profile> (--sql <sql> [--allow-multiple-statements] [--bindings-env <env-var>] | --dataset <id> [--entity <v>] [--from <t>] [--to <t>] [--as-of <t>] [--select a,b | --summarize <json>] [--order-by <json>] [--filter <json>]) [--limit <n>] [--role <role>] [--warehouse <wh>] [--statement-timeout <secs>] [--query-tag <tag>] --json",
        output_contract_id: "fsnow.query.plan.v1",
        description: "Validate and explain a read-only SQL plan or explicitly allowed batch without submitting it.",
        read_only: true,
        provider_network: false,
        mutates_local_state: false,
        sensitive_output: true,
    },
    CommandSpec {
        id: "query.run",
        invocation: "franken-snowflake query [run] --profile <profile> (--sql <sql> | --dataset <id> [--entity <v>] [--from <t>] [--to <t>] [--as-of <t>] [--select a,b | --summarize <json>] [--order-by <json>] [--filter <json>]) [--limit <rows>] [--role <role>] [--warehouse <wh>] [--statement-timeout <secs>] [--bindings-env <env-var>] [--query-tag <tag>] [--raw-cells] [--allow-multiple-statements] --json",
        output_contract_id: "fsnow.query.run.v2",
        description: "Submit a SQL API statement; `query --sql` shorthand maps to this surface.",
        read_only: true,
        provider_network: true,
        mutates_local_state: false,
        sensitive_output: true,
    },
    CommandSpec {
        id: "query.submit",
        invocation: "franken-snowflake query submit [--profile <profile>] (--sql <sql> [--allow-multiple-statements] | --dataset <id>) [--entity <key>] [--from <date>] [--to <date>] [--as-of <instant>] [--select <columns> | --summarize <json>] [--order-by <json>] [--filter <json>] [--limit <rows>] [--role <role>] [--warehouse <wh>] [--statement-timeout <secs>] [--bindings-env <env-var>] [--query-tag <tag>] [--progress] --json",
        output_contract_id: "fsnow.query.submit.v1",
        description: "Submit raw reads or a catalog dataset asynchronously and return its handle without polling or fetching results. Dataset mode preserves typed bindings, catalog provenance, server LIMIT and timeout. Success means accepted handoff; use query status/fetch/cancel or export fetch afterward. Requires a finite server timeout and refuses client credit caps that cannot be monitored after handoff.",
        read_only: true,
        provider_network: true,
        mutates_local_state: true,
        sensitive_output: true,
    },
    CommandSpec {
        id: "query.recover",
        invocation: "franken-snowflake query recover <receipt-hash> --profile <profile> --sql <original-sql> [--bindings-env <env-var>] [--role <role>] [--warehouse <wh>] [--statement-timeout <secs>] [--allow-multiple-statements] [--progress] --json",
        output_contract_id: "fsnow.query.recover.v1",
        description: "Recover an uncertain raw read or read batch using its verified receipt and original SQL API request ID. Resupply the exact original SQL and bindings under the same authority/session/timeout; the original query tag is restored. Reuses requestId with retry=true and returns an accepted handle without polling. This can execute a read not previously executed; it is not a passive status lookup. Dataset, write, completed, and known-handle receipts are refused.",
        read_only: true,
        provider_network: true,
        mutates_local_state: true,
        sensitive_output: true,
    },
    CommandSpec {
        id: "query.write",
        invocation: "franken-snowflake query write --profile <profile> --sql <sql> [--bindings-env <env-var>] [--dry-run | --confirm <token>] --json",
        output_contract_id: "fsnow.query.write.v1",
        description: "Execute a mutation with optional typed parameters from --bindings-env. Once the profile sets WRITE_ENABLED, a bare `query write` runs DML/COPY INTO directly and returns the live receipt; --dry-run previews and emits a token bound to exact SQL, parameter values and target settings; --confirm <token> executes that previewed write. Set WRITE_REQUIRE_CONFIRM=true to require dry-run/confirm; DDL needs WRITE_ALLOW_DDL.",
        read_only: false,
        provider_network: true,
        mutates_local_state: false,
        sensitive_output: true,
    },
    CommandSpec {
        id: "query.fetch",
        invocation: "franken-snowflake query fetch <statement-handle> --profile <profile> [--source-receipt <hash>] [--wait-timeout <secs>] [--limit <rows>] [--offset <rows>] [--raw-cells] [--progress] --json",
        output_contract_id: "fsnow.query.fetch.v1",
        description: "Retrieve an existing SQL API statement's results, including ordered batch children. An explicit --offset fetches one bounded page. GET-only; ending the local wait leaves the remote statement untouched. An optional verified --source-receipt preserves source dataset provenance and enables typed temporal/binary cells only when it proves the original output formats; otherwise those cells remain wire strings.",
        read_only: true,
        provider_network: true,
        mutates_local_state: true,
        sensitive_output: true,
    },
    CommandSpec {
        id: "query.status",
        invocation: "franken-snowflake query status <statement-handle> --profile <profile> [--source-receipt <hash>] [--wait-timeout <secs>] --json",
        output_contract_id: "fsnow.query.status.v1",
        description: "Inspect an existing SQL API statement once without fetching further partitions. A running statement is a successful observation with exit 6.",
        read_only: true,
        provider_network: true,
        mutates_local_state: true,
        sensitive_output: false,
    },
    CommandSpec {
        id: "query.cancel",
        invocation: "franken-snowflake query cancel <statement-handle> --profile <profile> --json",
        output_contract_id: "fsnow.query.cancel.v1",
        description: "Cancel a remote SQL API statement handle.",
        read_only: false,
        provider_network: true,
        mutates_local_state: false,
        sensitive_output: false,
    },
    CommandSpec {
        id: "catalog.relates",
        invocation: "franken-snowflake catalog relates <profile> <object> [--depth <n>] [--database <db>] [--schema <schema>] --json",
        output_contract_id: "fsnow.catalog.relates.v1",
        description: "What relates to a catalog object (node key, dataset id, or DB.SCHEMA.OBJECT[.COLUMN]) within --depth hops, offline from the local snapshot.",
        read_only: true,
        provider_network: false,
        mutates_local_state: false,
        sensitive_output: false,
    },
    CommandSpec {
        id: "catalog.lineage",
        invocation: "franken-snowflake catalog lineage <profile> <object> (--up | --down) [--database <db>] [--schema <schema>] --json",
        output_contract_id: "fsnow.catalog.lineage.v1",
        description: "Everything above (--up) or below (--down) a catalog object in the catalog graph, offline from the local snapshot.",
        read_only: true,
        provider_network: false,
        mutates_local_state: false,
        sensitive_output: false,
    },
    CommandSpec {
        id: "catalog.search",
        invocation: "franken-snowflake catalog search <profile> <query> [--limit <n>] [--database <db>] [--schema <schema>] --json",
        output_contract_id: "fsnow.catalog.search.v1",
        description: "Rank the datasets of the newest local snapshot by the query's words in their names, columns, comments, and tags, offline.",
        read_only: true,
        provider_network: false,
        mutates_local_state: false,
        sensitive_output: false,
    },
    CommandSpec {
        id: "catalog.cycles",
        invocation: "franken-snowflake catalog cycles <profile> [--database <db>] [--schema <schema>] --json",
        output_contract_id: "fsnow.catalog.cycles.v1",
        description: "Dependency cycles in the catalog graph, offline from the local snapshot.",
        read_only: true,
        provider_network: false,
        mutates_local_state: false,
        sensitive_output: false,
    },
    CommandSpec {
        id: "receipt.list",
        invocation: "franken-snowflake receipt list --profile <profile> [--command-id <id>] [--statement-handle <handle>] [--limit <n>] --json",
        output_contract_id: "fsnow.receipt.list.v1",
        description: "Recover recent receipt hashes and statement handles from one profile's local history, newest first.",
        read_only: true,
        provider_network: false,
        mutates_local_state: false,
        sensitive_output: false,
    },
    CommandSpec {
        id: "receipt.show",
        invocation: "franken-snowflake receipt show (<receipt-hash> | --trace-id <trace-id>) --json",
        output_contract_id: "fsnow.receipt.show.v1",
        description: "Recover a query receipt and its evidence by content hash or crashpack trace id.",
        read_only: true,
        provider_network: false,
        mutates_local_state: false,
        sensitive_output: false,
    },
    CommandSpec {
        id: "receipt.refetch",
        invocation: "franken-snowflake receipt refetch <receipt-hash> [--profile <profile>] [--limit <rows>] [--raw-cells] --json",
        output_contract_id: "fsnow.receipt.refetch.v1",
        description: "Re-read a completed statement's rows from Snowflake's result cache (RESULT_SCAN on the receipt's query id, kept about 24 h) without running it again.",
        read_only: true,
        provider_network: true,
        mutates_local_state: false,
        sensitive_output: true,
    },
    CommandSpec {
        id: "export.verify",
        invocation: "franken-snowflake export verify <export-id> --file <path> [--sandbox-in] --json",
        output_contract_id: "fsnow.export.verify.v1",
        description: "Verify a local export file against the byte length and BLAKE3 digest in the export ledger. Reads encoded bytes offline.",
        read_only: true,
        provider_network: false,
        mutates_local_state: false,
        sensitive_output: false,
    },
    CommandSpec {
        id: "export.plan",
        invocation: "franken-snowflake export plan [--profile <profile>] --dataset <id>|--sql <select>|--query-id <id> --location @stage/path [--format csv|jsonl|parquet] [--compression none|gzip|snappy] [--limit <rows>] --json",
        output_contract_id: "fsnow.export.plan.v1",
        description: "Build a content-addressed server COPY plan from a semantic dataset, raw SELECT or RESULT_SCAN. Dataset selections preserve typed bindings and source authority; no interactive default LIMIT is added. Execute through the returned write-authorized command.",
        read_only: true,
        provider_network: false,
        mutates_local_state: false,
        sensitive_output: true,
    },
    CommandSpec {
        id: "export.copy",
        invocation: "franken-snowflake export copy [--profile <profile>] --dataset <id>|--sql <select>|--query-id <id> --location @stage/path [--format csv|jsonl|parquet] [--dry-run | --confirm <token>] [--statement-timeout <secs>] --json",
        output_contract_id: "fsnow.export.copy.v1",
        description: "Unload a semantic dataset selection or raw source to a Snowflake stage through the existing write-intent authorization, exact confirmation and append-only audit path. Filters stay bound; dataset --limit is the only implicit-source SQL limit. Response caps cover COPY metadata, not staged rows. Requires a write-enabled profile; dry-run performs no provider I/O.",
        read_only: false,
        provider_network: true,
        mutates_local_state: true,
        sensitive_output: true,
    },
    CommandSpec {
        id: "export.run",
        invocation: "franken-snowflake export run [--profile <profile>] --dataset <id>|--sql <select>|--query-id <id> --format csv|jsonl|parquet|frame [--compression none|snappy|gzip] --out <path> [--max-rows <n>] --json",
        output_contract_id: "fsnow.export.run.v1",
        description: "Export a semantic dataset selection or raw read into a content-addressed local CSV/JSONL/Parquet/frame artifact. Dataset filters retain typed bindings; --max-rows refuses oversized selections, while dataset --limit intentionally selects fewer rows (live feature).",
        read_only: true,
        provider_network: true,
        mutates_local_state: true,
        sensitive_output: true,
    },
    CommandSpec {
        id: "export.fetch",
        invocation: "franken-snowflake export fetch <statement-handle> [--profile <profile>] [--source-receipt <hash>] --out <path> [--format csv|jsonl|parquet] [--compression none|snappy|gzip] [--max-rows <n>] [--wait-timeout <secs>] [--overwrite] [--sandbox-out] [--require-live] [--progress] --json",
        output_contract_id: "fsnow.export.fetch.v1",
        description: "Stream an existing statement's complete result into an atomic, content-addressed local CSV/JSONL/Parquet artifact using GETs only. No SQL is submitted; ending the local wait leaves the remote statement untouched. Batch parents require an individual child handle.",
        read_only: false,
        provider_network: true,
        mutates_local_state: true,
        sensitive_output: true,
    },
    CommandSpec {
        id: "tui",
        invocation: "franken-snowflake tui --profile <profile>",
        output_contract_id: "fsnow.tui.launch.v1",
        description: "Interactive catalog browser and query planner TUI (feature-gated behind --features tui).",
        read_only: true,
        provider_network: false,
        mutates_local_state: false,
        sensitive_output: false,
    },
    CommandSpec {
        id: "mcp.serve",
        invocation: "franken-snowflake mcp serve [--stdio | --http <addr> [--allow-origin <origin>]... [--allow-tool <name>]... [--allow-remote]]",
        output_contract_id: "fsnow.mcp.serve.v1",
        description: "Feature-gated MCP server using the same handlers and envelope contract. --http requires a bearer token (FRANKEN_SNOWFLAKE_MCP_TOKEN), refuses foreign Origin/Host headers, binds loopback unless --allow-remote, and exposes only read-only tools unless --allow-tool names a side-effecting one.",
        read_only: true,
        provider_network: false,
        mutates_local_state: false,
        sensitive_output: false,
    },
    CommandSpec {
        id: "text.index",
        invocation: "franken-snowflake text index --profile <profile> --sql <select> --column <COL> [--column <COL>]... [--id-column <COL>] --name <index> [--max-rows <n>] --json",
        output_contract_id: "fsnow.text.index.v1",
        description: "Run a read statement live and index the text of the named columns with Frankensearch (hash + lexical, local, no model), every document tied to the statement's receipt and its row (features frankensearch + live). A rebuild of the same name replaces what `text search` reads.",
        read_only: true,
        provider_network: true,
        mutates_local_state: true,
        sensitive_output: true,
    },
    CommandSpec {
        id: "text.search",
        invocation: "franken-snowflake text search <index> <query> [--limit <n>] --json",
        output_contract_id: "fsnow.text.search.v1",
        description: "Rank the documents of a local text index by the query, offline: each hit names its row, column, id-column value, a snippet, and the index's receipt (feature frankensearch).",
        read_only: true,
        provider_network: false,
        mutates_local_state: false,
        sensitive_output: true,
    },
    CommandSpec {
        id: "text.fetch",
        invocation: "franken-snowflake text fetch <index> <handle> [--version <version>] [--max-chars <n>] --json",
        output_contract_id: "fsnow.text.fetch.v1",
        description: "Retrieve an indexed document and its exact source provenance offline by a text search handle. Defaults to the current index version; an explicit version retrieves a retained immutable version. Text is bounded with truthful character counts and truncation (feature frankensearch).",
        read_only: true,
        provider_network: false,
        mutates_local_state: false,
        sensitive_output: true,
    },
];

fn execute(raw_args: Vec<String>) -> Outcome {
    let started_wall = local_store::now_unix_seconds();
    let started = std::time::Instant::now();
    let outcome = match parse_invocation(raw_args) {
        Ok(invocation) => dispatch(invocation),
        Err(outcome) => outcome,
    };
    let mut outcome = sanitize_outcome(outcome);
    if let Body::Envelope { envelope, .. } = &mut outcome.body {
        envelope.started_at = local_store::rfc3339_utc(started_wall);
        envelope.finished_at = local_store::rfc3339_utc(local_store::now_unix_seconds());
        envelope.duration_ms = i64::try_from(started.elapsed().as_millis()).unwrap_or(i64::MAX);
    }
    outcome
}

fn parse_invocation(raw_args: Vec<String>) -> Result<Invocation, Outcome> {
    let request_id = local_store::invocation_id(&raw_args.join("\u{1f}"));
    let (output, explicit_json, args) = extract_output_format(raw_args);

    if output == OutputFormat::Toon && !toon_output_available() {
        return Err(toon_feature_disabled(request_id));
    }

    validate_known_flags(output, &args)?;

    if args.is_empty() {
        return Ok(Invocation {
            request_id,
            command: Command::Help,
            output,
        });
    }

    if has_any(&args, &["--help", "-h"]) || args.first().is_some_and(|arg| arg == "help") {
        return Ok(Invocation {
            request_id,
            command: Command::Help,
            output,
        });
    }

    let command = match args[0].as_str() {
        "onboard" => Command::Onboard,
        "capabilities" => Command::Capabilities {
            with_exe_hash: has_flag(&args, "--with-exe-hash"),
        },
        "robot-docs" => parse_robot_docs(&args, output)?,
        "agent-handbook" => Command::AgentHandbook,
        "doctor" => Command::Doctor,
        "selftest" => Command::Selftest,
        "profile" => parse_profile(&args, output)?,
        "catalog" => parse_catalog(&args, output, explicit_json)?,
        "dataset" => parse_dataset(&args, output)?,
        "query" => parse_query(&args, output)?,
        // Top-level `write` alias for `query write` — same dispatch style as the
        // `query --sql` shorthand maps to `query run`.
        "write" => Command::QueryWrite {
            profile: resolve_profile(value_after(&args, "--profile")),
            sql: raw_value_after(&args, "--sql"),
            bindings_env: value_after(&args, "--bindings-env"),
            dry_run: has_flag(&args, "--dry-run"),
            confirm: value_after(&args, "--confirm"),
        },
        "receipt" => parse_receipt(&args, output)?,
        "export" => parse_export(&args, output)?,
        "tui" => Command::Tui {
            profile: value_after(&args, "--profile"),
        },
        "mcp" => parse_mcp(&args, output)?,
        "text" => parse_text(&args, output)?,
        other => {
            let suggestions = did_you_mean(other, &top_level_commands());
            return Err(error_outcome(
                output,
                "help",
                "fsnow.help.v1",
                CoreExitCode::Usage,
                "error",
                error_info(
                    SnowflakeErrorCode::UnknownCommand,
                    format!("Unknown command `{other}`."),
                    vec![json_string(format!("command={other}"))],
                ),
                vec!["franken-snowflake capabilities --json".to_string()],
                vec!["franken-snowflake --help".to_string()],
                suggestions,
            ));
        }
    };
    validate_command_flags(output, &command, &args)?;

    Ok(Invocation {
        request_id,
        command,
        output,
    })
}

fn parse_robot_docs(args: &[String], output: OutputFormat) -> Result<Command, Outcome> {
    if args.get(1).map(String::as_str) == Some("guide") {
        Ok(Command::RobotDocsGuide)
    } else {
        Err(usage_error(
            output,
            "robot-docs.guide",
            "fsnow.robot_docs.guide.v1",
            "Expected `franken-snowflake robot-docs guide`.",
            vec!["franken-snowflake robot-docs guide".to_string()],
            vec![],
        ))
    }
}

fn parse_profile(args: &[String], output: OutputFormat) -> Result<Command, Outcome> {
    match args.get(1).map(String::as_str) {
        Some("validate") => match resolve_profile(positional_profile(args)) {
            Some(profile) => Ok(Command::ProfileValidate { profile }),
            None => Err(usage_error(
                output,
                "profile.validate",
                "fsnow.profile.validate.v1",
                "Missing profile for `profile validate`. Pass <profile> or set FRANKEN_SNOWFLAKE_DEFAULT_PROFILE.",
                vec!["franken-snowflake profile validate <profile> --json".to_string()],
                vec![],
            )),
        },
        Some("doctor") => match resolve_profile(positional_profile(args)) {
            Some(profile) => Ok(Command::ProfileDoctor {
                profile,
                online: has_flag(args, "--online"),
            }),
            None => Err(usage_error(
                output,
                "profile.doctor",
                "fsnow.profile.doctor.v1",
                "Missing profile for `profile doctor`. Pass <profile> or set FRANKEN_SNOWFLAKE_DEFAULT_PROFILE.",
                vec!["franken-snowflake profile doctor <profile> --json".to_string()],
                vec![],
            )),
        },
        Some(other) => Err(usage_error(
            output,
            "profile",
            "fsnow.profile.v1",
            &format!("Unknown profile subcommand `{other}`."),
            vec![
                "franken-snowflake profile validate <profile> --json".to_string(),
                "franken-snowflake profile doctor <profile> --json".to_string(),
            ],
            did_you_mean(other, &["validate", "doctor"]),
        )),
        None => Err(usage_error(
            output,
            "profile",
            "fsnow.profile.v1",
            "Missing profile subcommand.",
            vec![
                "franken-snowflake profile validate <profile> --json".to_string(),
                "franken-snowflake profile doctor <profile> --json".to_string(),
            ],
            vec![],
        )),
    }
}

fn parse_catalog(
    args: &[String],
    output: OutputFormat,
    explicit_json: bool,
) -> Result<Command, Outcome> {
    match args.get(1).map(String::as_str) {
        Some(verb @ ("databases" | "schemas")) => {
            let (command_id, contract_id, example) = if verb == "databases" {
                (
                    "catalog.databases",
                    "fsnow.catalog.databases.v1",
                    "franken-snowflake catalog databases <profile> --json",
                )
            } else {
                (
                    "catalog.schemas",
                    "fsnow.catalog.schemas.v1",
                    "franken-snowflake catalog schemas <profile> --database <db> --json",
                )
            };
            let usage = |message: String| {
                usage_error(
                    output,
                    command_id,
                    contract_id,
                    &message,
                    vec![example.to_owned()],
                    vec![],
                )
            };
            let profile = resolve_profile(positional_profile(args)).ok_or_else(|| {
                usage(format!(
                    "Missing profile for catalog {verb}. Pass <profile> or set FRANKEN_SNOWFLAKE_DEFAULT_PROFILE."
                ))
            })?;
            let limit = value_after(args, "--limit");
            let from = value_after(args, "--from");
            if verb == "databases" {
                Ok(Command::CatalogDatabases { profile, limit, from })
            } else {
                let database = value_after(args, "--database")
                    .ok_or_else(|| usage("Missing --database for catalog schemas.".to_owned()))?;
                Ok(Command::CatalogSchemas { profile, database, limit, from })
            }
        }
        Some("scan") => match resolve_profile(positional_profile(args)) {
            Some(profile) => {
                let database = value_after(args, "--database");
                let schema = value_after(args, "--schema");
                if database.is_none() {
                    return Err(usage_error(
                        output,
                        "catalog.scan",
                        "fsnow.catalog.scan.v1",
                        "Missing --database for `catalog scan`.",
                        vec![
                            "franken-snowflake catalog scan <profile> --database <db> --schema <schema> --json"
                                .to_string(),
                        ],
                        vec![],
                    ));
                }
                if schema.is_none() {
                    return Err(usage_error(
                        output,
                        "catalog.scan",
                        "fsnow.catalog.scan.v1",
                        "Missing --schema for `catalog scan`.",
                        vec![
                            "franken-snowflake catalog scan <profile> --database <db> --schema <schema> --json"
                                .to_string(),
                        ],
                        vec![],
                    ));
                }
                let require_live = has_flag(args, "--require-live");
                let view_reference_limit = match value_after(args, "--max-view-refs") {
                    None => DEFAULT_VIEW_REFERENCE_LIMIT,
                    Some(raw) => match raw.parse::<usize>() {
                        Ok(limit) if limit <= MAX_VIEW_REFERENCE_LIMIT => limit,
                        _ => {
                            return Err(usage_error(
                                output,
                                "catalog.scan",
                                "fsnow.catalog.scan.v1",
                                &format!(
                                    "--max-view-refs must be 0..={MAX_VIEW_REFERENCE_LIMIT} (views whose dependencies are read, one statement each)"
                                ),
                                vec![
                                    "franken-snowflake catalog scan <profile> --database <db> --schema <schema> --max-view-refs 25 --json"
                                        .to_string(),
                                ],
                                vec![],
                            ));
                        }
                    },
                };
                let stage_format_limit = match value_after(args, "--max-stage-refs") {
                    None
                        if args.iter().any(|arg| {
                            arg == "--max-stage-refs" || arg.starts_with("--max-stage-refs=")
                        }) =>
                    {
                        return Err(missing_flag_value_outcome(output, "--max-stage-refs"));
                    }
                    None => DEFAULT_STAGE_FORMAT_LIMIT,
                    Some(raw) => match raw.parse::<usize>() {
                        Ok(limit) if limit <= MAX_STAGE_FORMAT_LIMIT => limit,
                        _ => {
                            return Err(usage_error(
                                output,
                                "catalog.scan",
                                "fsnow.catalog.scan.v1",
                                &format!(
                                    "--max-stage-refs must be 0..={MAX_STAGE_FORMAT_LIMIT} (stages whose file formats are read, one statement each)"
                                ),
                                vec![
                                    "franken-snowflake catalog scan <profile> --database <db> --schema <schema> --max-stage-refs 25 --json"
                                        .to_string(),
                                ],
                                vec![],
                            ));
                        }
                    },
                };
                Ok(Command::CatalogScan {
                    profile,
                    database,
                    schema,
                    require_live,
                    relations: RelationOptions {
                        view_reference_limit,
                        stage_format_limit,
                        tags: has_flag(args, "--tags"),
                    },
                })
            }
            None => Err(usage_error(
                output,
                "catalog.scan",
                "fsnow.catalog.scan.v1",
                "Missing profile for `catalog scan`. Pass <profile> or set FRANKEN_SNOWFLAKE_DEFAULT_PROFILE.",
                vec![
                    "franken-snowflake catalog scan <profile> --database <db> --schema <schema> --json"
                        .to_string(),
                ],
                vec![],
            )),
        },
        Some("graph") => match resolve_profile(positional_profile(args)) {
            Some(profile) => {
                let wants_mermaid = has_flag(args, "--mermaid");
                let wants_svg = has_flag(args, "--svg");
                let raw_output_count =
                    (if wants_mermaid { 1 } else { 0 }) + (if wants_svg { 1 } else { 0 });
                if raw_output_count > 1
                    || (explicit_json && raw_output_count > 0)
                    || (output == OutputFormat::Toon && raw_output_count > 0)
                {
                    return Err(usage_error(
                        output,
                        "catalog.graph",
                        "fsnow.catalog.graph.v1",
                        "Conflicting catalog graph output formats; choose exactly one of --json, --toon, --mermaid, or --svg.",
                        vec![
                            "franken-snowflake catalog graph <profile> --json".to_string(),
                            "franken-snowflake catalog graph <profile> --toon".to_string(),
                            "franken-snowflake catalog graph <profile> --mermaid".to_string(),
                            "franken-snowflake catalog graph <profile> --svg".to_string(),
                        ],
                        vec![],
                    ));
                }
                let graph_output = if wants_mermaid {
                    GraphOutput::Mermaid
                } else if wants_svg {
                    GraphOutput::Svg
                } else if output == OutputFormat::Toon {
                    GraphOutput::Toon
                } else {
                    GraphOutput::Json
                };
                Ok(Command::CatalogGraph {
                    profile,
                    database: value_after(args, "--database"),
                    schema: value_after(args, "--schema"),
                    graph_output,
                    refresh: has_flag(args, "--refresh"),
                })
            }
            None => Err(usage_error(
                output,
                "catalog.graph",
                "fsnow.catalog.graph.v1",
                "Missing profile for `catalog graph`. Pass <profile> or set FRANKEN_SNOWFLAKE_DEFAULT_PROFILE.",
                vec!["franken-snowflake catalog graph <profile> --mermaid".to_string()],
                vec![],
            )),
        },
        Some("diff") => match resolve_profile(positional_profile(args)) {
            Some(profile) => {
                let database = value_after(args, "--database");
                let schema = value_after(args, "--schema");
                let base_snapshot = value_after(args, "--base")
                    .or_else(|| value_after(args, "--base-snapshot"));
                let target_snapshot = value_after(args, "--target")
                    .or_else(|| value_after(args, "--target-snapshot"));
                Ok(Command::CatalogDiff {
                    profile,
                    database,
                    schema,
                    base_snapshot,
                    target_snapshot,
                })
            }
            None => Err(usage_error(
                output,
                "catalog.diff",
                "fsnow.catalog.diff.v1",
                "Missing profile for `catalog diff`. Pass <profile> or set FRANKEN_SNOWFLAKE_DEFAULT_PROFILE.",
                vec![
                    "franken-snowflake catalog diff <profile> [--database <db>] [--schema <schema>] --json"
                        .to_string(),
                ],
                vec![],
            )),
        },
        Some(verb @ ("relates" | "lineage" | "cycles")) => parse_catalog_query(verb, args, output),
        Some("search") => {
            let usage = |message: &str| {
                usage_error(
                    output,
                    "catalog.search",
                    "fsnow.catalog.search.v1",
                    message,
                    vec![
                        "franken-snowflake catalog search <profile> \"customer email\" --json"
                            .to_string(),
                    ],
                    vec![],
                )
            };
            let Some(profile) = resolve_profile(positional_profile(args)) else {
                return Err(usage(
                    "Missing profile for `catalog search`. Pass <profile> or set FRANKEN_SNOWFLAKE_DEFAULT_PROFILE.",
                ));
            };
            let Some(query) = args.get(3).filter(|value| !value.starts_with('-')).cloned() else {
                return Err(usage(
                    "Missing <query> for `catalog search` (quote several words as one argument).",
                ));
            };
            Ok(Command::CatalogSearch {
                profile,
                query,
                limit: value_after(args, "--limit"),
                database: value_after(args, "--database"),
                schema: value_after(args, "--schema"),
            })
        }
        Some(other) => Err(usage_error(
            output,
            "catalog",
            "fsnow.catalog.v1",
            &format!("Unknown catalog subcommand `{other}`."),
            vec![
                "franken-snowflake catalog databases <profile> --json".to_owned(),
                "franken-snowflake catalog schemas <profile> --database <db> --json".to_owned(),
                "franken-snowflake catalog scan <profile> --database <db> --schema <schema> --json"
                    .to_string(),
                "franken-snowflake catalog graph <profile> --mermaid".to_string(),
                "franken-snowflake catalog diff <profile> [--database <db>] [--schema <schema>] --json"
                    .to_string(),
            ],
            did_you_mean(
                other,
                &[
                    "databases", "schemas", "scan", "graph", "diff", "search", "relates", "lineage", "cycles",
                ],
            ),
        )),
        None => Err(usage_error(
            output,
            "catalog",
            "fsnow.catalog.v1",
            "Missing catalog subcommand.",
            vec![
                "franken-snowflake catalog databases <profile> --json".to_owned(),
                "franken-snowflake catalog schemas <profile> --database <db> --json".to_owned(),
                "franken-snowflake catalog scan <profile> --database <db> --schema <schema> --json"
                    .to_string(),
                "franken-snowflake catalog graph <profile> --mermaid".to_string(),
                "franken-snowflake catalog diff <profile> [--database <db>] [--schema <schema>] --json"
                    .to_string(),
            ],
            vec![],
        )),
    }
}

/// `catalog relates|lineage|cycles` (reality-check bead oj0.34).
fn parse_catalog_query(
    verb: &str,
    args: &[String],
    output: OutputFormat,
) -> Result<Command, Outcome> {
    let (command_id, contract_id, example) = match verb {
        "relates" => (
            "catalog.relates",
            "fsnow.catalog.relates.v1",
            "franken-snowflake catalog relates <profile> <object> [--depth <n>] --json",
        ),
        "lineage" => (
            "catalog.lineage",
            "fsnow.catalog.lineage.v1",
            "franken-snowflake catalog lineage <profile> <object> --up|--down --json",
        ),
        _ => (
            "catalog.cycles",
            "fsnow.catalog.cycles.v1",
            "franken-snowflake catalog cycles <profile> --json",
        ),
    };
    let usage = |message: String| {
        usage_error(
            output,
            command_id,
            contract_id,
            &message,
            vec![example.to_string()],
            vec![],
        )
    };
    let Some(profile) = resolve_profile(positional_profile(args)) else {
        return Err(usage(format!(
            "Missing profile for `catalog {verb}`. Pass <profile> or set FRANKEN_SNOWFLAKE_DEFAULT_PROFILE."
        )));
    };
    let object = args.get(3).filter(|value| !value.starts_with('-')).cloned();
    let query = match verb {
        "relates" => catalog_surface::GraphQuery::Relates {
            object: object
                .ok_or_else(|| usage(format!("Missing <object> for `catalog {verb}`.")))?,
            depth: value_after(args, "--depth"),
        },
        "lineage" => {
            let up = has_flag(args, "--up");
            if up == has_flag(args, "--down") {
                return Err(usage("Choose exactly one of --up or --down.".to_string()));
            }
            catalog_surface::GraphQuery::Lineage {
                object: object
                    .ok_or_else(|| usage(format!("Missing <object> for `catalog {verb}`.")))?,
                up,
            }
        }
        _ => catalog_surface::GraphQuery::Cycles,
    };
    Ok(Command::CatalogQuery {
        query,
        profile,
        database: value_after(args, "--database"),
        schema: value_after(args, "--schema"),
    })
}

fn parse_dataset(args: &[String], output: OutputFormat) -> Result<Command, Outcome> {
    match args.get(1).map(String::as_str) {
        Some("inspect") => match args.get(2) {
            Some(dataset_id) => Ok(Command::DatasetInspect {
                dataset_id: dataset_id.clone(),
            }),
            None => Err(usage_error(
                output,
                "dataset.inspect",
                "fsnow.dataset.inspect.v1",
                "Missing dataset id for `dataset inspect`.",
                vec!["franken-snowflake dataset inspect <dataset-id> --json".to_string()],
                vec![],
            )),
        },
        Some("profile") => match args.get(2) {
            Some(dataset_id) => Ok(Command::DatasetProfile {
                dataset_id: dataset_id.clone(),
                columns: catalog_surface::parse_profile_columns(
                    value_after(args, "--columns").as_deref(),
                )
                .map_err(|message| {
                    usage_error(
                        output,
                        "dataset.profile",
                        "fsnow.dataset.profile.v1",
                        &message,
                        vec![],
                        vec![],
                    )
                })?,
                execute: has_flag(args, "--execute"),
            }),
            None => Err(usage_error(
                output,
                "dataset.profile",
                "fsnow.dataset.profile.v1",
                "Missing dataset id for `dataset profile`.",
                vec!["franken-snowflake dataset profile <dataset-id> --json".to_string()],
                vec![],
            )),
        },
        Some("validate-manifest") => Ok(Command::DatasetValidateManifest),
        Some("describe-operator") => match args.get(2) {
            Some(operator) => Ok(Command::DatasetDescribeOperator {
                operator: operator.clone(),
            }),
            None => Err(usage_error(
                output,
                "dataset.describe_operator",
                "fsnow.dataset.operator_schema.v1",
                "Missing operator for `dataset describe-operator`.",
                vec![
                    "franken-snowflake dataset describe-operator between --jsonschema".to_string(),
                ],
                vec![],
            )),
        },
        Some(other) => Err(usage_error(
            output,
            "dataset",
            "fsnow.dataset.v1",
            &format!("Unknown dataset subcommand `{other}`."),
            vec![
                "franken-snowflake dataset inspect <dataset-id> --json".to_string(),
                "franken-snowflake dataset profile <dataset-id> --json".to_string(),
                "franken-snowflake dataset describe-operator between --jsonschema".to_string(),
            ],
            did_you_mean(
                other,
                &[
                    "inspect",
                    "profile",
                    "validate-manifest",
                    "describe-operator",
                ],
            ),
        )),
        None => Err(usage_error(
            output,
            "dataset",
            "fsnow.dataset.v1",
            "Missing dataset subcommand.",
            vec![
                "franken-snowflake dataset inspect <dataset-id> --json".to_string(),
                "franken-snowflake dataset profile <dataset-id> --json".to_string(),
                "franken-snowflake dataset describe-operator between --jsonschema".to_string(),
            ],
            vec![],
        )),
    }
}

fn parse_query(args: &[String], output: OutputFormat) -> Result<Command, Outcome> {
    match args.get(1).map(String::as_str) {
        // Guard with `raw_value_after` to match the `raw_value_after` extraction
        // below: a `--sql` whose value legitimately starts with `-` (e.g. SQL
        // opening with a `--` line comment) must still route through the shorthand,
        // exactly as `query run --sql ...` / `query plan --sql ...` already do.
        // Using `value_after` (which rejects flag-like values) here made such SQL
        // fall through to the "unknown query subcommand `--sql`" error.
        Some(value)
            if value.starts_with("--")
                && (raw_value_after(args, "--sql").is_some()
                    || value_after(args, "--dataset").is_some()) =>
        {
            let dataset = dataset_spec(args, output, "query.run", "fsnow.query.run.v2")?;
            Ok(Command::QueryRun {
                profile: resolve_profile(value_after(args, "--profile")),
                sql: raw_value_after(args, "--sql"),
                options: query_run_options(args),
                dataset,
            })
        }
        Some("plan") => {
            let dataset = dataset_spec(args, output, "query.plan", "fsnow.query.plan.v1")?;
            Ok(Command::QueryPlan {
                profile: resolve_profile(value_after(args, "--profile")),
                sql: raw_value_after(args, "--sql"),
                options: query_run_options(args),
                dataset,
            })
        }
        Some("run") => {
            let dataset = dataset_spec(args, output, "query.run", "fsnow.query.run.v2")?;
            Ok(Command::QueryRun {
                profile: resolve_profile(value_after(args, "--profile")),
                sql: raw_value_after(args, "--sql"),
                options: query_run_options(args),
                dataset,
            })
        }
        Some("submit") => {
            let dataset = dataset_spec(args, output, "query.submit", "fsnow.query.submit.v1")?;
            Ok(Command::QuerySubmit {
                profile: resolve_profile(value_after(args, "--profile")),
                sql: raw_value_after(args, "--sql"),
                options: query_run_options(args),
                dataset,
            })
        }
        Some("recover") => {
            let Some(receipt_hash) = args.get(2).filter(|value| !value.starts_with('-')) else {
                return Err(usage_error(
                    output,
                    "query.recover",
                    "fsnow.query.recover.v1",
                    "Missing source receipt hash for query recover.",
                    vec!["franken-snowflake query recover <receipt-hash> --profile <profile> --sql <original-sql> --json".to_owned()],
                    vec![],
                ));
            };
            Ok(Command::QueryRecover {
                receipt_hash: receipt_hash.clone(),
                profile: resolve_profile(value_after(args, "--profile")),
                sql: raw_value_after(args, "--sql"),
                options: query_run_options(args),
            })
        }
        Some("write") => Ok(Command::QueryWrite {
            profile: resolve_profile(value_after(args, "--profile")),
            sql: raw_value_after(args, "--sql"),
            bindings_env: value_after(args, "--bindings-env"),
            dry_run: has_flag(args, "--dry-run"),
            confirm: value_after(args, "--confirm"),
        }),
        Some(subcommand @ ("fetch" | "status")) => {
            let status_only = subcommand == "status";
            let (command_id, contract_id) = handle_command_ids(status_only);
            let Some(handle) = args.get(2).filter(|value| !value.starts_with('-')) else {
                return Err(usage_error(
                    output,
                    command_id,
                    contract_id,
                    "Missing statement handle for existing-statement retrieval.",
                    vec![format!(
                        "franken-snowflake query {subcommand} <statement-handle> --profile <profile> --json"
                    )],
                    vec![],
                ));
            };
            Ok(Command::QueryHandle {
                profile: resolve_profile(value_after(args, "--profile")),
                statement_handle: handle.clone(),
                status_only,
                options: QueryHandleOptions {
                    limit: value_after(args, "--limit"),
                    offset: value_after(args, "--offset"),
                    wait_timeout: value_after(args, "--wait-timeout"),
                    source_receipt: value_after(args, "--source-receipt"),
                    raw_cells: has_flag(args, "--raw-cells"),
                    progress: has_flag(args, "--progress"),
                    require_live: has_flag(args, "--require-live"),
                },
            })
        }
        Some("cancel") => match args.get(2).filter(|value| !value.starts_with('-')) {
            Some(statement_handle) => Ok(Command::QueryCancel {
                profile: resolve_profile(value_after(args, "--profile")),
                statement_handle: statement_handle.clone(),
            }),
            None => Err(usage_error(
                output,
                "query.cancel",
                "fsnow.query.cancel.v1",
                "Missing statement handle for `query cancel`.",
                vec!["franken-snowflake query cancel <statement-handle> --json".to_string()],
                vec![],
            )),
        },
        Some(other) => Err(usage_error(
            output,
            "query",
            "fsnow.query.v1",
            &format!("Unknown query subcommand `{other}`."),
            vec![
                "franken-snowflake query plan --profile <profile> --sql <sql> --json".to_string(),
                "franken-snowflake query run --profile <profile> --sql <sql> --json".to_string(),
                "franken-snowflake query write --profile <profile> --sql <sql> --json".to_string(),
                "franken-snowflake query cancel <statement-handle> --json".to_string(),
            ],
            did_you_mean(
                other,
                &[
                    "plan", "run", "submit", "recover", "write", "fetch", "status", "cancel",
                ],
            ),
        )),
        None => Err(usage_error(
            output,
            "query",
            "fsnow.query.v1",
            "Missing query subcommand.",
            vec![
                "franken-snowflake query plan --profile <profile> --sql <sql> --json".to_string(),
                "franken-snowflake query run --profile <profile> --sql <sql> --json".to_string(),
                "franken-snowflake query write --profile <profile> --sql <sql> --json".to_string(),
                "franken-snowflake query cancel <statement-handle> --json".to_string(),
            ],
            vec![],
        )),
    }
}

fn parse_receipt(args: &[String], output: OutputFormat) -> Result<Command, Outcome> {
    if args.get(1).map(String::as_str) == Some("list") {
        let invalid = |message| {
            usage_error(
                output,
                "receipt.list",
                "fsnow.receipt.list.v1",
                message,
                vec!["franken-snowflake receipt list --profile <profile> --json".to_owned()],
                vec![],
            )
        };
        let profile = resolve_profile(value_after(args, "--profile"))
            .filter(|profile| is_valid_profile_id(profile))
            .ok_or_else(|| invalid("Receipt listing requires a valid --profile or FRANKEN_SNOWFLAKE_DEFAULT_PROFILE."))?;
        let limit = value_after(args, "--limit")
            .as_deref()
            .unwrap_or("20")
            .parse::<u8>()
            .ok()
            .filter(|limit| (1..=100).contains(limit))
            .ok_or_else(|| {
                invalid("Receipt list --limit must be an integer from 1 through 100.")
            })?;
        let statement_handle = value_after(args, "--statement-handle");
        if let Some(handle) = &statement_handle {
            query_options::validate_statement_handle(handle)
                .map_err(|_| invalid("Invalid statement handle for receipt history."))?;
        }
        return Ok(Command::ReceiptList {
            statement_handle,
            profile,
            command_id: value_after(args, "--command-id"),
            limit,
        });
    }
    if args.get(1).map(String::as_str) == Some("refetch") {
        return match args.get(2).filter(|value| !value.starts_with('-')) {
            Some(receipt_hash) => Ok(Command::ReceiptRefetch {
                receipt_hash: receipt_hash.clone(),
                profile: value_after(args, "--profile"),
                limit: value_after(args, "--limit"),
                raw_cells: has_flag(args, "--raw-cells"),
            }),
            None => Err(usage_error(
                output,
                "receipt.refetch",
                "fsnow.receipt.refetch.v1",
                "Missing receipt hash for `receipt refetch`.",
                vec!["franken-snowflake receipt refetch <receipt-hash> --json".to_string()],
                vec![],
            )),
        };
    }
    if args.get(1).map(String::as_str) != Some("show") {
        return Err(usage_error(
            output,
            "receipt.show",
            "fsnow.receipt.show.v1",
            "Expected `franken-snowflake receipt show <receipt-hash> --json`.",
            vec!["franken-snowflake receipt show <receipt-hash> --json".to_string()],
            match args.get(1) {
                Some(value) => did_you_mean(value, &["list", "show", "refetch"]),
                None => vec![],
            },
        ));
    }

    let selector = match &args[2..] {
        [hash] if !hash.starts_with('-') && !hash.is_empty() => ReceiptSelector::Hash(hash.clone()),
        [arg] => arg
            .strip_prefix("--trace-id=")
            .filter(|id| !id.trim().is_empty())
            .map(|id| ReceiptSelector::Trace(id.to_owned()))
            .ok_or_else(|| receipt_selector_error(output))?,
        [flag, id] if flag == "--trace-id" && !id.trim().is_empty() => {
            ReceiptSelector::Trace(id.clone())
        }
        _ => return Err(receipt_selector_error(output)),
    };
    Ok(Command::ReceiptShow { selector })
}

fn receipt_selector_error(output: OutputFormat) -> Outcome {
    usage_error(
        output,
        "receipt.show",
        "fsnow.receipt.show.v1",
        "Specify exactly one receipt hash or --trace-id <id>.",
        vec!["franken-snowflake receipt show --trace-id <trace-id> --json".to_owned()],
        vec![],
    )
}

/// Dataset mode is selected by `--dataset <id>`; the axis flags (`--entity`,
/// `--from`, `--to`, `--as-of`, `--select`, `--filter`) only make sense with
/// it, and `--sql` is the raw-SQL expert path, so mixing the two is refused
/// loudly rather than one side being silently ignored.
fn dataset_spec(
    args: &[String],
    output: OutputFormat,
    command_id: &'static str,
    output_contract_id: &'static str,
) -> Result<Option<dataset_mode::DatasetQuerySpec>, Outcome> {
    const AXIS_FLAGS: [&str; 8] = [
        "--entity",
        "--from",
        "--to",
        "--as-of",
        "--select",
        "--order-by",
        "--summarize",
        "--filter",
    ];
    let dataset_id = value_after(args, "--dataset");
    let axis_present: Vec<&str> = AXIS_FLAGS
        .iter()
        .copied()
        .filter(|flag| flag_present(args, flag))
        .collect();
    let Some(dataset_id) = dataset_id else {
        if axis_present.is_empty() {
            return Ok(None);
        }
        return Err(usage_error(
            output,
            command_id,
            output_contract_id,
            &format!(
                "Dataset-mode flags ({}) require --dataset <dataset-id> (from `catalog scan` / `dataset inspect`).",
                axis_present.join(", ")
            ),
            vec![
                "franken-snowflake dataset inspect <dataset-id> --json".to_string(),
                "franken-snowflake query run --profile <profile> --dataset <dataset-id> --from <date> --to <date> --json"
                    .to_string(),
            ],
            vec![],
        ));
    };
    if raw_value_after(args, "--sql").is_some() {
        return Err(usage_error(
            output,
            command_id,
            output_contract_id,
            "Choose either --dataset (planned, typed bindings) or --sql (raw expert path), not both.",
            vec![
                "franken-snowflake query run --profile <profile> --dataset <dataset-id> --json"
                    .to_string(),
                "franken-snowflake query run --profile <profile> --sql <sql> --json".to_string(),
            ],
            vec![],
        ));
    }
    if let Err(error) = query_options::validate_dataset_options(&query_run_options(args)) {
        return Err(usage_error(
            output,
            command_id,
            output_contract_id,
            &error.message,
            vec!["franken-snowflake query plan --dataset <dataset-id> --json".to_owned()],
            vec![],
        ));
    }
    let select = dataset_mode::parse_select(value_after(args, "--select").as_deref());
    if flag_present(args, "--select") && select.is_empty() {
        return Err(usage_error(
            output,
            command_id,
            output_contract_id,
            "--select must name at least one dataset column.",
            vec![],
            vec![],
        ));
    }
    if flag_present(args, "--select") && flag_present(args, "--summarize") {
        return Err(usage_error(
            output,
            command_id,
            output_contract_id,
            "--select and --summarize both define the output columns; choose one.",
            vec![],
            vec![],
        ));
    }
    Ok(Some(dataset_mode::DatasetQuerySpec {
        dataset_id,
        // A dataset already names its source. A global default profile must
        // not replace the profile recorded by its catalog scan.
        profile: value_after(args, "--profile"),
        entity: value_after(args, "--entity"),
        from: value_after(args, "--from"),
        to: value_after(args, "--to"),
        as_of: value_after(args, "--as-of"),
        select,
        order_by: raw_value_after(args, "--order-by"),
        summarize: raw_value_after(args, "--summarize"),
        filter: raw_value_after(args, "--filter"),
        limit: value_after(args, "--limit"),
    }))
}

fn query_run_options(args: &[String]) -> QueryRunOptions {
    QueryRunOptions {
        catalog_profile_fingerprint: None,
        result_byte_cap: None,
        bindings_env: value_after(args, "--bindings-env"),
        query_tag: value_after(args, "--query-tag"),
        limit: value_after(args, "--limit"),
        role: value_after(args, "--role"),
        warehouse: value_after(args, "--warehouse"),
        statement_timeout: value_after(args, "--statement-timeout"),
        require_live: has_flag(args, "--require-live"),
        raw_cells: has_flag(args, "--raw-cells"),
        allow_multiple_statements: has_flag(args, "--allow-multiple-statements"),
        progress: has_flag(args, "--progress"),
        bindings_json: None,
    }
}

fn export_plan_spec(args: &[String]) -> catalog_surface::ExportPlanSpec {
    catalog_surface::ExportPlanSpec {
        profile: resolve_profile(value_after(args, "--profile")),
        sql: raw_value_after(args, "--sql"),
        query_id: value_after(args, "--query-id"),
        dataset: None,
        location: value_after(args, "--location"),
        format: value_after(args, "--format"),
        compression: value_after(args, "--compression"),
        header: value_after(args, "--header"),
        overwrite: has_flag(args, "--overwrite"),
        single: has_flag(args, "--single"),
        max_file_size: value_after(args, "--max-file-size"),
        max_rows: value_after(args, "--max-rows"),
        progress: has_flag(args, "--progress"),
    }
}

fn parse_export(args: &[String], output: OutputFormat) -> Result<Command, Outcome> {
    match args.get(1).map(String::as_str) {
        Some("verify") => export_verify::parse(args, output),
        Some("fetch") => Ok(Command::ExportFetch {
            spec: export_fetch::parse(args, output)?,
        }),
        Some(action @ ("plan" | "copy")) => {
            let (command_id, contract_id) = if action == "copy" {
                ("export.copy", "fsnow.export.copy.v1")
            } else {
                ("export.plan", "fsnow.export.plan.v1")
            };
            let mut spec = export_plan_spec(args);
            spec.dataset = dataset_spec(args, output, command_id, contract_id)?;
            if spec.dataset.is_some() && spec.query_id.is_some() {
                return Err(usage_error(output, command_id, contract_id,
                    "Choose exactly one source: --dataset, --sql, or --query-id.", vec![], vec![]));
            }
            if spec.dataset.is_none() && flag_present(args, "--limit") {
                return Err(usage_error(output, command_id, contract_id,
                    "Server COPY --limit requires --dataset; use LIMIT in raw source SQL.", vec![], vec![]));
            }
            if spec.query_id.is_some() && flag_present(args, "--bindings-env") {
                return Err(usage_error(output, command_id, contract_id,
                    "--bindings-env requires a raw --sql source; RESULT_SCAN has no bind values.", vec![], vec![]));
            }
            if let Some(dataset) = &spec.dataset { spec.profile = dataset.profile.clone(); }
            let options = query_run_options(args);
            if action == "copy" {
                Ok(Command::ExportCopy { spec, options, dry_run: has_flag(args, "--dry-run"), confirm: value_after(args, "--confirm") })
            } else {
                Ok(Command::ExportPlan { spec, options })
            }
        },
        Some("run") => {
            let mut spec = export_plan_spec(args);
            spec.dataset = dataset_spec(args, output, "export.run", "fsnow.export.run.v1")?;
            if spec.dataset.is_some() && spec.query_id.is_some() {
                return Err(usage_error(
                    output,
                    "export.run",
                    "fsnow.export.run.v1",
                    "Choose exactly one source: --dataset, --sql, or --query-id.",
                    vec![],
                    vec![],
                ));
            }
            if spec.dataset.is_none() && flag_present(args, "--limit") {
                return Err(usage_error(
                    output,
                    "export.run",
                    "fsnow.export.run.v1",
                    "export run --limit requires --dataset; use SQL LIMIT for raw SQL or --max-rows for the export refusal boundary.",
                    vec![],
                    vec![],
                ));
            }
            if let Some(dataset) = &spec.dataset {
                // The catalog's profile is authoritative when --profile is absent.
                spec.profile = dataset.profile.clone();
            }
            Ok(Command::ExportRun {
                spec,
                out: value_after(args, "--out"),
                sandbox_out: has_flag(args, "--sandbox-out"),
            })
        }
        Some(other) => Err(usage_error(
            output,
            "export.plan",
            "fsnow.export.plan.v1",
            &format!("Unknown export subcommand `{other}`."),
            vec![
                "franken-snowflake export plan --profile <profile> --sql <select> --location @stage/path --json"
                    .to_string(),
                "franken-snowflake export run --profile <profile> --sql <select> --format csv --out <path> --json"
                    .to_string(),
            ],
            did_you_mean(other, &["plan", "copy", "run", "fetch", "verify"]),
        )),
        None => Err(usage_error(
            output,
            "export.plan",
            "fsnow.export.plan.v1",
            "Missing export subcommand.",
            vec![
                "franken-snowflake export plan --profile <profile> --sql <select> --location @stage/path --json"
                    .to_string(),
            ],
            vec![],
        )),
    }
}

fn parse_mcp(args: &[String], output: OutputFormat) -> Result<Command, Outcome> {
    if args.get(1).map(String::as_str) != Some("serve") {
        return Err(usage_error(
            output,
            "mcp.serve",
            "fsnow.mcp.serve.v1",
            "Expected `franken-snowflake mcp serve [--stdio | --http <addr>]`.",
            vec!["franken-snowflake mcp serve --stdio".to_string()],
            match args.get(1) {
                Some(value) => did_you_mean(value, &["serve"]),
                None => vec![],
            },
        ));
    }

    let wants_stdio = has_flag(args, "--stdio");
    let http_present = flag_present(args, "--http");
    let http_addr = value_after(args, "--http");

    if wants_stdio && http_present {
        return Err(usage_error(
            output,
            "mcp.serve",
            "fsnow.mcp.serve.v1",
            "Conflicting MCP serve modes; choose exactly one of --stdio or --http <addr>.",
            vec![
                "franken-snowflake mcp serve --stdio".to_string(),
                "franken-snowflake mcp serve --http 127.0.0.1:3000".to_string(),
            ],
            vec![],
        ));
    }

    if http_present && http_addr.is_none() {
        return Err(usage_error(
            output,
            "mcp.serve",
            "fsnow.mcp.serve.v1",
            "Missing address for `mcp serve --http`.",
            vec!["franken-snowflake mcp serve --http 127.0.0.1:3000".to_string()],
            vec![],
        ));
    }

    let allowed_origins = values_after(args, "--allow-origin");
    let extra_tools = values_after(args, "--allow-tool");
    let allow_remote = has_flag(args, "--allow-remote");
    if http_addr.is_none()
        && (!allowed_origins.is_empty() || !extra_tools.is_empty() || allow_remote)
    {
        return Err(usage_error(
            output,
            "mcp.serve",
            "fsnow.mcp.serve.v1",
            "--allow-origin, --allow-tool and --allow-remote apply only to `mcp serve --http <addr>`.",
            vec!["franken-snowflake mcp serve --http 127.0.0.1:3000".to_string()],
            vec![],
        ));
    }
    let http = if wants_stdio {
        None
    } else {
        http_addr.map(|addr| McpHttpArgs {
            addr,
            allowed_origins,
            extra_tools,
            allow_remote,
        })
    };
    Ok(Command::McpServe { http })
}

fn parse_text(args: &[String], output: OutputFormat) -> Result<Command, Outcome> {
    match args.get(1).map(String::as_str) {
        Some("fetch") => {
            let positional = |index: usize| {
                args.get(index).filter(|value| !value.starts_with('-')).cloned()
            };
            let (Some(name), Some(handle)) = (positional(2), positional(3)) else {
                return Err(usage_error(
                    output, "text.fetch", "fsnow.text.fetch.v1",
                    "Missing <index> or <handle> for text fetch; use a document handle returned by text search.",
                    vec!["franken-snowflake text fetch <index> <handle> --json".to_owned()],
                    vec![],
                ));
            };
            Ok(Command::TextFetch {
                spec: text_surface::TextFetchSpec {
                    name, handle,
                    version: value_after(args, "--version"),
                    max_chars: value_after(args, "--max-chars"),
                },
            })
        }
        Some("index") => Ok(Command::TextIndex {
            spec: text_surface::TextIndexSpec {
                profile: resolve_profile(value_after(args, "--profile")),
                sql: raw_value_after(args, "--sql"),
                columns: values_after(args, "--column"),
                id_column: value_after(args, "--id-column"),
                name: value_after(args, "--name"),
                max_rows: value_after(args, "--max-rows"),
            },
        }),
        Some("search") => {
            let usage = |message: &str| {
                usage_error(
                    output,
                    "text.search",
                    "fsnow.text.search.v1",
                    message,
                    vec!["franken-snowflake text search <index> \"refund policy\" --json".to_string()],
                    vec![],
                )
            };
            let positional = |index: usize| {
                args.get(index)
                    .filter(|value| !value.starts_with('-'))
                    .cloned()
            };
            let Some(name) = positional(2) else {
                return Err(usage("Missing <index> for `text search`."));
            };
            let Some(query) = positional(3) else {
                return Err(usage(
                    "Missing <query> for `text search` (quote several words as one argument).",
                ));
            };
            Ok(Command::TextSearch {
                name,
                query,
                limit: value_after(args, "--limit"),
            })
        }
        other => Err(usage_error(
            output,
            "help",
            "fsnow.help.v1",
            &format!(
                "Unknown `text` subcommand `{}`; use `text index`, `text search`, or `text fetch`.",
                other.unwrap_or("")
            ),
            vec![
                "franken-snowflake text index --profile <profile> --sql <select> --column <COL> --name <index> --json".to_string(),
                "franken-snowflake text search <index> <query> --json".to_string(),
                "franken-snowflake text fetch <index> <handle> --json".to_string(),
            ],
            did_you_mean(other.unwrap_or(""), &["index", "search", "fetch"]),
        )),
    }
}

/// Every value following a repeatable flag (`--allow-tool a --allow-tool b`).
fn values_after(args: &[String], flag: &str) -> Vec<String> {
    args.windows(2)
        .filter(|pair| pair[0] == flag)
        .map(|pair| pair[1].clone())
        .collect()
}

fn dispatch(invocation: Invocation) -> Outcome {
    let request_id = invocation.request_id.clone();

    match invocation.command {
        Command::Help => success(
            invocation.output,
            "help",
            "fsnow.help.v1",
            request_id,
            help_data(),
            vec![],
            vec!["franken-snowflake capabilities --json".to_string()],
        ),
        Command::Onboard => success(
            invocation.output,
            "onboard",
            "fsnow.onboard.v1",
            request_id,
            onboard_data(),
            vec![],
            vec![
                "franken-snowflake capabilities --json".to_string(),
                "franken-snowflake profile validate <profile> --json".to_string(),
            ],
        ),
        Command::Capabilities { with_exe_hash } => success(
            invocation.output,
            "capabilities",
            "fsnow.capabilities.v1",
            request_id,
            capabilities_data(with_exe_hash),
            vec![],
            vec!["franken-snowflake agent-handbook --json".to_string()],
        ),
        Command::RobotDocsGuide => success(
            invocation.output,
            "robot-docs.guide",
            "fsnow.robot_docs.guide.v1",
            request_id,
            robot_docs_data(),
            vec![],
            vec!["franken-snowflake capabilities --json".to_string()],
        ),
        Command::AgentHandbook => success(
            invocation.output,
            "agent-handbook",
            "fsnow.agent_handbook.v1",
            request_id,
            agent_handbook_data(),
            vec![],
            vec!["franken-snowflake doctor --json".to_string()],
        ),
        Command::Doctor => readiness_outcome(
            invocation.output,
            "doctor",
            "fsnow.doctor.v1",
            request_id,
            doctor_data(),
            vec!["franken-snowflake selftest --json".to_string()],
        ),
        Command::Selftest => readiness_outcome(
            invocation.output,
            "selftest",
            "fsnow.selftest.v1",
            request_id,
            selftest_data(),
            vec!["franken-snowflake doctor --json".to_string()],
        ),
        Command::ProfileValidate { profile } => {
            profile_validate_outcome(invocation.output, request_id, profile)
        }
        Command::ProfileDoctor { profile, online } => {
            profile_doctor_outcome(invocation.output, request_id, profile, online)
        }
        Command::CatalogDatabases {
            profile,
            limit,
            from,
        } => catalog_navigation::databases_outcome(
            invocation.output,
            request_id,
            profile,
            limit,
            from,
        ),
        Command::CatalogSchemas {
            profile,
            database,
            limit,
            from,
        } => catalog_navigation::schemas_outcome(
            invocation.output,
            request_id,
            profile,
            database,
            limit,
            from,
        ),
        Command::CatalogScan {
            profile,
            database,
            schema,
            require_live,
            relations,
        } => catalog_scan_dispatch(
            invocation.output,
            request_id,
            profile,
            database,
            schema,
            require_live,
            relations,
        ),
        Command::CatalogGraph {
            profile,
            database,
            schema,
            graph_output,
            refresh,
        } => catalog_graph_outcome(
            invocation.output,
            request_id,
            profile,
            database,
            schema,
            graph_output,
            refresh,
        ),
        Command::CatalogDiff {
            profile,
            database,
            schema,
            base_snapshot,
            target_snapshot,
        } => catalog_surface::catalog_diff_outcome(
            invocation.output,
            request_id,
            profile,
            database,
            schema,
            base_snapshot,
            target_snapshot,
        ),
        Command::DatasetInspect { dataset_id } => {
            catalog_surface::dataset_inspect_outcome(invocation.output, request_id, dataset_id)
        }
        Command::DatasetProfile {
            dataset_id,
            columns,
            execute,
        } => dataset_profile_dispatch(invocation.output, request_id, dataset_id, &columns, execute),
        Command::DatasetValidateManifest => {
            catalog_surface::validate_manifest_outcome(invocation.output, request_id)
        }
        Command::DatasetDescribeOperator { operator } => {
            catalog_surface::describe_operator_outcome(invocation.output, request_id, operator)
        }
        Command::QueryPlan {
            profile,
            sql,
            options,
            dataset,
        } => match dataset {
            Some(spec) => {
                dataset_mode::dataset_plan_outcome(invocation.output, request_id, spec, &options)
            }
            None => query_plan_outcome(invocation.output, request_id, profile, sql, &options),
        },
        Command::QueryRun {
            profile,
            sql,
            options,
            dataset,
        } => match dataset {
            Some(spec) => dataset_run_dispatch(invocation.output, request_id, spec, options),
            None => query_run_outcome(invocation.output, request_id, profile, sql, options),
        },
        Command::QuerySubmit {
            profile,
            sql,
            options,
            dataset,
        } => query_submit::outcome(
            invocation.output,
            request_id,
            profile,
            sql,
            options,
            dataset,
        ),
        Command::QueryRecover {
            receipt_hash,
            profile,
            sql,
            options,
        } => query_recover::outcome(
            invocation.output,
            request_id,
            receipt_hash,
            profile,
            sql,
            options,
        ),
        Command::QueryWrite {
            profile,
            sql,
            bindings_env,
            dry_run,
            confirm,
        } => query_write_outcome(
            invocation.output,
            request_id,
            profile,
            sql,
            bindings_env,
            dry_run,
            confirm,
        ),
        Command::QueryCancel {
            profile,
            statement_handle,
        } => query_cancel_dispatch(invocation.output, request_id, profile, statement_handle),
        Command::QueryHandle {
            profile,
            statement_handle,
            status_only,
            options,
        } => query_handle_dispatch(
            invocation.output,
            request_id,
            profile,
            statement_handle,
            status_only,
            options,
        ),
        Command::ReceiptList {
            profile,
            command_id,
            statement_handle,
            limit,
        } => catalog_surface::receipt_list_outcome(
            invocation.output,
            request_id,
            profile,
            command_id,
            statement_handle,
            limit,
        ),
        Command::ReceiptShow { selector } => {
            catalog_surface::receipt_show_outcome(invocation.output, request_id, selector)
        }
        Command::CatalogSearch {
            profile,
            query,
            limit,
            database,
            schema,
        } => catalog_surface::catalog_search_outcome(
            invocation.output,
            request_id,
            profile,
            query,
            limit,
            database,
            schema,
        ),
        Command::CatalogQuery {
            query,
            profile,
            database,
            schema,
        } => catalog_surface::catalog_graph_query_outcome(
            invocation.output,
            request_id,
            query,
            profile,
            database,
            schema,
        ),
        Command::ReceiptRefetch {
            receipt_hash,
            profile,
            limit,
            raw_cells,
        } => receipt_refetch_dispatch(
            invocation.output,
            request_id,
            receipt_hash,
            profile,
            limit,
            raw_cells,
        ),
        Command::ExportVerify {
            export_id,
            file,
            sandbox_in,
        } => export_verify::outcome(invocation.output, request_id, &export_id, &file, sandbox_in),
        Command::ExportPlan { spec, options } => {
            server_copy::plan_outcome(invocation.output, request_id, spec, &options)
        }
        Command::ExportCopy {
            spec,
            options,
            dry_run,
            confirm,
        } => server_copy::copy_outcome(
            invocation.output,
            request_id,
            spec,
            &options,
            dry_run,
            confirm,
        ),
        Command::ExportRun {
            spec,
            out,
            sandbox_out,
        } => export_run_dispatch(invocation.output, request_id, spec, out, sandbox_out),
        Command::ExportFetch { spec } => export_fetch::outcome(invocation.output, request_id, spec),
        Command::Tui { profile } => tui_dispatch(invocation.output, request_id, profile),
        Command::TextIndex { spec } => text_index_dispatch(invocation.output, request_id, spec),
        Command::TextSearch { name, query, limit } => {
            text_search_dispatch(invocation.output, request_id, name, query, limit)
        }
        Command::TextFetch { spec } => {
            text_surface::text_fetch_outcome(invocation.output, request_id, spec)
        }
        Command::McpServe { http } => {
            #[cfg(feature = "mcp")]
            {
                run_mcp_serve_process(http)
            }
            #[cfg(not(feature = "mcp"))]
            {
                feature_disabled(
                    invocation.output,
                    "mcp.serve",
                    "fsnow.mcp.serve.v1",
                    request_id,
                    Some(match http {
                        Some(args) => format!("http:{}", args.addr),
                        None => "stdio".to_owned(),
                    }),
                    SnowflakeErrorCode::UsageError,
                    "The MCP server is feature-gated and not linked in this CLI slice.",
                    vec!["franken-snowflake capabilities --json".to_string()],
                )
            }
        }
    }
}

fn success(
    format: OutputFormat,
    command_id: &'static str,
    output_contract_id: &'static str,
    request_id: String,
    data: Json,
    warnings: Vec<Json>,
    safe_next_commands: Vec<String>,
) -> Outcome {
    let envelope = base_envelope(
        true,
        "success",
        command_id,
        output_contract_id,
        request_id,
        data,
    )
    .with_warnings(warnings)
    .with_safe_next_commands(safe_next_commands);
    Outcome {
        status: CoreExitCode::Success,
        body: Body::Envelope { envelope, format },
    }
}

/// A successful envelope that also carries the top-level `profile_id`.
///
/// The envelope contract (`docs/agent_cli_contract.md`) defines `profile_id` as
/// "Profile used", so any command that ran against a profile must populate it —
/// not only the refusal/error paths. Commands like `query plan` and `catalog
/// graph` previously surfaced the profile only inside `data` on success, leaving
/// the top-level field `null` exactly when the command succeeded (while their
/// refusal paths set it), so an agent keyed on `profile_id` lost it on success.
#[allow(clippy::too_many_arguments)]
fn success_with_profile(
    format: OutputFormat,
    command_id: &'static str,
    output_contract_id: &'static str,
    request_id: String,
    profile_id: Option<String>,
    data: Json,
    warnings: Vec<Json>,
    safe_next_commands: Vec<String>,
) -> Outcome {
    let mut outcome = success(
        format,
        command_id,
        output_contract_id,
        request_id,
        data,
        warnings,
        safe_next_commands,
    );
    if let Body::Envelope { envelope, .. } = &mut outcome.body {
        envelope.profile_id = profile_id;
    }
    outcome
}

// True when any check object in `items` reports an actual problem (`fail`/`warn`).
// A `pass` or `not_checked` status (a feature pending lower-level beads) is not a
// failure — so a health gate doesn't trip on it.
fn checks_have_failure(items: &[Json]) -> bool {
    items.iter().any(|item| {
        let Json::Object(fields) = item else {
            return false;
        };
        fields.iter().any(|(field_key, field_value)| {
            field_key == "status"
                && matches!(field_value, Json::String(status) if status == "fail" || status == "warn")
        })
    })
}

// True when a readiness payload reports any failing check. Doctor lists checks
// under `checks`; selftest lists them under `fixtures` — both are inspected so a
// failure in either is detected (an earlier version only looked at `checks`,
// silently ignoring selftest fixture failures).
fn data_has_failed_check(data: &Json) -> bool {
    let Json::Object(entries) = data else {
        return false;
    };
    entries.iter().any(|(key, value)| {
        (key == "checks" || key == "fixtures")
            && matches!(value, Json::Array(items) if checks_have_failure(items))
    })
}

// A data-level `status` consistent with the readiness exit: `ok` when every check
// passed (or is pending), `findings` when one failed.
fn readiness_status(items: &[Json]) -> &'static str {
    if checks_have_failure(items) {
        "findings"
    } else {
        "ok"
    }
}

// `doctor`/`selftest` exit 0 when every local readiness check passed, so an agent
// can use them as a clean health gate (`fsnow doctor --json && proceed`). Only an
// actual fail/warn check yields exit 1; `not_checked` (pending features) stays
// informational in `data.checks`, never an exit-affecting warning.
fn readiness_outcome(
    format: OutputFormat,
    command_id: &'static str,
    output_contract_id: &'static str,
    request_id: String,
    data: Json,
    safe_next_commands: Vec<String>,
) -> Outcome {
    if data_has_failed_check(&data) {
        findings(
            format,
            command_id,
            output_contract_id,
            request_id,
            data,
            vec![json_string(
                "one or more local readiness checks reported a problem",
            )],
            safe_next_commands,
        )
    } else {
        success(
            format,
            command_id,
            output_contract_id,
            request_id,
            data,
            vec![],
            safe_next_commands,
        )
    }
}

fn findings(
    format: OutputFormat,
    command_id: &'static str,
    output_contract_id: &'static str,
    request_id: String,
    data: Json,
    warnings: Vec<Json>,
    safe_next_commands: Vec<String>,
) -> Outcome {
    let envelope = base_envelope(
        true,
        "partial_success",
        command_id,
        output_contract_id,
        request_id,
        data,
    )
    .with_warnings(warnings)
    .with_safe_next_commands(safe_next_commands);
    Outcome {
        status: CoreExitCode::Findings,
        body: Body::Envelope { envelope, format },
    }
}

#[cfg(not(feature = "live"))]
fn live_transport_required_with_data(
    format: OutputFormat,
    command_id: &'static str,
    output_contract_id: &'static str,
    request_id: String,
    profile_id: Option<String>,
    data: Json,
    safe_next_commands: Vec<String>,
) -> Outcome {
    let mut envelope = base_envelope(
        false,
        "refusal",
        command_id,
        output_contract_id,
        request_id,
        data,
    );
    envelope.profile_id = profile_id;
    envelope.error = Some(error_info(
        SnowflakeErrorCode::RequireLiveRefused,
        "This command requires live SQL API transport and profile credential handles; the CLI did not substitute fixture or empty data.",
        vec![json_string("live transport boundary")],
    ));
    envelope.safe_next_commands = safe_next_commands;
    envelope.repair_commands = vec![
        "franken-snowflake profile validate <profile> --json".to_string(),
        "franken-snowflake profile doctor <profile> --json".to_string(),
    ];
    Outcome {
        status: SnowflakeErrorCode::RequireLiveRefused.exit_code(),
        body: Body::Envelope { envelope, format },
    }
}

#[cfg(all(feature = "frankensearch", feature = "live"))]
fn text_index_dispatch(
    format: OutputFormat,
    request_id: String,
    spec: text_surface::TextIndexSpec,
) -> Outcome {
    live::text_index_outcome(format, request_id, spec)
}

#[cfg(all(feature = "frankensearch", not(feature = "live")))]
fn text_index_dispatch(
    format: OutputFormat,
    request_id: String,
    spec: text_surface::TextIndexSpec,
) -> Outcome {
    live_transport_required_with_data(
        format,
        "text.index",
        "fsnow.text.index.v1",
        request_id,
        spec.profile,
        json_object(vec![
            ("index", option_json(spec.name)),
            (
                "requires",
                json_array(vec![
                    json_string("live SQL API transport (build with --features live)"),
                    json_string("profile credential handles"),
                ]),
            ),
        ]),
        vec!["franken-snowflake text search <index> <query> --json".to_string()],
    )
}

#[cfg(not(feature = "frankensearch"))]
fn text_index_dispatch(
    format: OutputFormat,
    request_id: String,
    spec: text_surface::TextIndexSpec,
) -> Outcome {
    text_surface::feature_off_outcome(
        format,
        request_id,
        "text.index",
        "fsnow.text.index.v1",
        spec.name,
    )
}

#[cfg(feature = "frankensearch")]
fn text_search_dispatch(
    format: OutputFormat,
    request_id: String,
    name: String,
    query: String,
    limit: Option<String>,
) -> Outcome {
    text_surface::text_search_outcome(format, request_id, name, query, limit)
}

#[cfg(not(feature = "frankensearch"))]
fn text_search_dispatch(
    format: OutputFormat,
    request_id: String,
    name: String,
    _query: String,
    _limit: Option<String>,
) -> Outcome {
    text_surface::feature_off_outcome(
        format,
        request_id,
        "text.search",
        "fsnow.text.search.v1",
        Some(name),
    )
}

#[cfg(feature = "tui")]
fn tui_dispatch(format: OutputFormat, request_id: String, profile: Option<String>) -> Outcome {
    tui_surface::launch_outcome(format, request_id, profile)
}

#[cfg(not(feature = "tui"))]
fn tui_dispatch(format: OutputFormat, request_id: String, profile: Option<String>) -> Outcome {
    feature_disabled(
        format,
        "tui",
        "fsnow.tui.launch.v1",
        request_id,
        profile,
        SnowflakeErrorCode::UsageError,
        "This binary was built without the `tui` feature; rebuild with `--features tui` to launch the interactive catalog browser.",
        vec!["franken-snowflake capabilities --json".to_string()],
    )
}

#[allow(clippy::too_many_arguments)]
fn feature_disabled(
    format: OutputFormat,
    command_id: &'static str,
    output_contract_id: &'static str,
    request_id: String,
    context: Option<String>,
    code: SnowflakeErrorCode,
    message: &'static str,
    safe_next_commands: Vec<String>,
) -> Outcome {
    let mut envelope = base_envelope(
        false,
        "refusal",
        command_id,
        output_contract_id,
        request_id,
        json_object(vec![
            ("feature_enabled", Json::Bool(false)),
            ("context", option_json(context)),
        ]),
    );
    envelope.error = Some(error_info(
        code,
        message,
        vec![json_string("this build omits this feature")],
    ));
    envelope.safe_next_commands = safe_next_commands;
    envelope.repair_commands = vec!["franken-snowflake capabilities --json".to_string()];
    Outcome {
        status: code.exit_code(),
        body: Body::Envelope { envelope, format },
    }
}

fn toon_feature_disabled(request_id: String) -> Outcome {
    feature_disabled(
        OutputFormat::Json,
        "help",
        "fsnow.help.v1",
        request_id,
        Some("toon".to_string()),
        SnowflakeErrorCode::UsageError,
        "TOON output is feature-gated and not linked in this CLI build; retry with --json or rebuild with the `toon` feature.",
        vec!["franken-snowflake capabilities --json".to_string()],
    )
}

#[allow(clippy::too_many_arguments)]
fn error_outcome(
    format: OutputFormat,
    command_id: &'static str,
    output_contract_id: &'static str,
    status: CoreExitCode,
    outcome_kind: &'static str,
    error: ErrorInfo,
    safe_next_commands: Vec<String>,
    repair_commands: Vec<String>,
    did_you_mean_values: Vec<String>,
) -> Outcome {
    let safe_next_commands = if safe_next_commands.is_empty() {
        default_safe_next_commands(error.code)
    } else {
        safe_next_commands
    };
    let repair_commands = if repair_commands.is_empty() {
        default_repair_commands(error.code)
    } else {
        repair_commands
    };
    let mut envelope = base_envelope(
        false,
        outcome_kind,
        command_id,
        output_contract_id,
        local_store::invocation_id(command_id),
        json_object(vec![]),
    );
    envelope.error = Some(error);
    envelope.safe_next_commands = safe_next_commands;
    envelope.repair_commands = repair_commands;
    envelope.did_you_mean = did_you_mean_values;
    Outcome {
        status,
        body: Body::Envelope { envelope, format },
    }
}

fn usage_error(
    format: OutputFormat,
    command_id: &'static str,
    output_contract_id: &'static str,
    message: &str,
    repair_commands: Vec<String>,
    did_you_mean_values: Vec<String>,
) -> Outcome {
    error_outcome(
        format,
        command_id,
        output_contract_id,
        CoreExitCode::Usage,
        "error",
        error_info(SnowflakeErrorCode::UsageError, message, vec![]),
        vec!["franken-snowflake capabilities --json".to_string()],
        repair_commands,
        did_you_mean_values,
    )
}

fn error_info(
    code: SnowflakeErrorCode,
    message: impl Into<String>,
    evidence: Vec<Json>,
) -> ErrorInfo {
    ErrorInfo {
        code,
        message: message.into(),
        retryable: code.retryable(),
        policy_boundary: code.policy_boundary(),
        evidence,
    }
}

fn default_safe_next_commands(code: SnowflakeErrorCode) -> Vec<String> {
    code.entry()
        .safe_next_commands
        .iter()
        .map(|cmd| (*cmd).to_string())
        .collect()
}

fn default_repair_commands(code: SnowflakeErrorCode) -> Vec<String> {
    code.entry()
        .repair_commands
        .iter()
        .map(|cmd| (*cmd).to_string())
        .collect()
}

impl Envelope {
    fn with_warnings(mut self, warnings: Vec<Json>) -> Self {
        self.warnings = warnings;
        self
    }

    fn with_safe_next_commands(mut self, commands: Vec<String>) -> Self {
        self.safe_next_commands = commands;
        self
    }
}

fn base_envelope(
    ok: bool,
    outcome_kind: &'static str,
    command_id: &'static str,
    output_contract_id: &'static str,
    request_id: String,
    data: Json,
) -> Envelope {
    Envelope {
        ok,
        outcome_kind,
        command_id,
        output_contract_id,
        data_source: "empty",
        profile_id: None,
        request_id,
        query_id: None,
        statement_handle: None,
        receipt_hash: None,
        warnings: vec![],
        safe_next_commands: vec![],
        repair_commands: vec![],
        did_you_mean: vec![],
        budget_consumed: json_object(vec![("polls", Json::Number(0)), ("rows", Json::Number(0))]),
        redactions_applied: vec![],
        data,
        error: None,
        started_at: DEFAULT_TIME.to_string(),
        finished_at: DEFAULT_TIME.to_string(),
        duration_ms: 0,
    }
}

fn sanitize_outcome(mut outcome: Outcome) -> Outcome {
    match &mut outcome.body {
        Body::Envelope { envelope, .. } => sanitize_envelope(envelope),
        Body::Raw { data } => {
            let redacted = redact(data).into_owned();
            if redacted != *data {
                *data = redacted;
            }
        }
    }
    outcome
}

fn sanitize_envelope(envelope: &mut Envelope) {
    let mut changed = false;
    changed |= redact_option_string(&mut envelope.profile_id);
    changed |= redact_option_string(&mut envelope.query_id);
    changed |= redact_option_string(&mut envelope.statement_handle);
    changed |= redact_option_string(&mut envelope.receipt_hash);
    changed |= redact_string(&mut envelope.request_id);
    changed |= redact_string_vec(&mut envelope.safe_next_commands);
    changed |= redact_string_vec(&mut envelope.repair_commands);
    changed |= redact_string_vec(&mut envelope.did_you_mean);
    changed |= redact_json_values(&mut envelope.warnings);
    changed |= redact_json_value(&mut envelope.budget_consumed);
    changed |= redact_json_value(&mut envelope.data);
    if let Some(error) = &mut envelope.error {
        changed |= redact_string(&mut error.message);
        changed |= redact_json_values(&mut error.evidence);
    }

    if changed
        && !envelope
            .redactions_applied
            .iter()
            .any(|marker| marker == CLI_REDACTION_MARKER)
    {
        envelope
            .redactions_applied
            .push(CLI_REDACTION_MARKER.to_string());
    }
}

fn redact_option_string(value: &mut Option<String>) -> bool {
    match value {
        Some(value) => redact_string(value),
        None => false,
    }
}

fn redact_string_vec(values: &mut [String]) -> bool {
    let mut changed = false;
    for value in values {
        changed |= redact_string(value);
    }
    changed
}

fn redact_json_values(values: &mut [Json]) -> bool {
    let mut changed = false;
    for value in values {
        changed |= redact_json_value(value);
    }
    changed
}

fn redact_json_value(value: &mut Json) -> bool {
    match value {
        Json::Null | Json::Bool(_) | Json::Number(_) | Json::ExactNumber(_) => false,
        Json::String(value) => redact_string(value),
        Json::Array(values) => {
            let mut changed = false;
            for value in values {
                changed |= redact_json_value(value);
            }
            changed
        }
        Json::Object(entries) => {
            let mut changed = false;
            for (_key, value) in entries {
                changed |= redact_json_value(value);
            }
            changed
        }
    }
}

fn redact_string(value: &mut String) -> bool {
    let redacted = redact(value).into_owned();
    if redacted == *value {
        false
    } else {
        *value = redacted;
        true
    }
}

fn envelope_json(envelope: &Envelope) -> Json {
    json_object(vec![
        ("ok", Json::Bool(envelope.ok)),
        ("outcome_kind", json_string(envelope.outcome_kind)),
        ("command_id", json_string(envelope.command_id)),
        (
            "output_contract_id",
            json_string(envelope.output_contract_id),
        ),
        ("schema_version", json_string(ENVELOPE_SCHEMA_VERSION)),
        ("data_source", json_string(envelope.data_source)),
        ("profile_id", option_json(envelope.profile_id.clone())),
        ("request_id", json_string(envelope.request_id.clone())),
        ("query_id", option_json(envelope.query_id.clone())),
        (
            "statement_handle",
            option_json(envelope.statement_handle.clone()),
        ),
        ("receipt_hash", option_json(envelope.receipt_hash.clone())),
        ("started_at", json_string(envelope.started_at.clone())),
        ("finished_at", json_string(envelope.finished_at.clone())),
        ("duration_ms", Json::Number(envelope.duration_ms)),
        ("warnings", Json::Array(envelope.warnings.clone())),
        (
            "safe_next_commands",
            string_array(envelope.safe_next_commands.clone()),
        ),
        (
            "repair_commands",
            string_array(envelope.repair_commands.clone()),
        ),
        ("did_you_mean", string_array(envelope.did_you_mean.clone())),
        ("budget_consumed", envelope.budget_consumed.clone()),
        (
            "redactions_applied",
            string_array(envelope.redactions_applied.clone()),
        ),
        ("data", envelope.data.clone()),
        ("error", error_json(envelope.error.clone())),
    ])
}

fn error_json(error: Option<ErrorInfo>) -> Json {
    match error {
        Some(info) => json_object(vec![
            ("code", json_string(info.code.stable_code())),
            ("message", json_string(info.message)),
            ("retryable", Json::Bool(info.retryable)),
            ("policy_boundary", Json::Bool(info.policy_boundary)),
            ("evidence", Json::Array(info.evidence)),
        ]),
        None => Json::Null,
    }
}

/// A cancelled run that a signal caused exits 130 (SIGINT) / 143 (SIGTERM)
/// instead of the cancel policy's code (reality-check bead E1).
#[cfg(feature = "live")]
fn signal_exit_status() -> Option<u8> {
    live::signal_exit_status()
}

#[cfg(not(feature = "live"))]
fn signal_exit_status() -> Option<u8> {
    None
}

/// Run `work` with `cancel` watched: a live statement it starts is cancelled
/// (with the SQL API remote cancel) once `cancel` turns true (reality-check
/// bead E2: an MCP request cancelled or a client gone).
#[cfg(all(feature = "mcp", feature = "live"))]
pub(crate) fn with_external_cancel<T>(
    cancel: franken_snowflake_mcp::CancelProbe,
    work: impl FnOnce() -> T,
) -> T {
    live::with_external_cancel(cancel, work)
}

#[cfg(all(feature = "mcp", not(feature = "live")))]
pub(crate) fn with_external_cancel<T>(
    _cancel: franken_snowflake_mcp::CancelProbe,
    work: impl FnOnce() -> T,
) -> T {
    work()
}

fn write_outcome(outcome: Outcome) -> ExitCode {
    let status = outcome.status;
    match outcome.body {
        Body::Envelope { envelope, format } => {
            let signalled = if !envelope.ok && envelope.outcome_kind == "cancelled" {
                signal_exit_status()
            } else {
                None
            };
            if !envelope.ok {
                let diagnostic = match &envelope.error {
                    Some(error) => format!("{}: {}\n", error.code.stable_code(), error.message),
                    None => format!(
                        "{}: command failed\n",
                        SnowflakeErrorCode::Internal.stable_code()
                    ),
                };
                let _ignored = write_stderr(&diagnostic);
            }
            let rendered = render_envelope(&envelope, format);
            match write_stdout(&rendered) {
                Ok(()) => signalled.map_or_else(|| process_exit_code(status), ExitCode::from),
                Err(()) => process_exit_code(CoreExitCode::Io),
            }
        }
        Body::Raw { data } => match write_stdout(&data) {
            Ok(()) => process_exit_code(status),
            Err(()) => process_exit_code(CoreExitCode::Io),
        },
    }
}

fn process_exit_code(status: CoreExitCode) -> ExitCode {
    ExitCode::from(status.code() as u8)
}

fn write_stdout(data: &str) -> Result<(), ()> {
    let mut stdout = io::stdout().lock();
    stdout
        .write_all(data.as_bytes())
        .and_then(|()| stdout.write_all(b"\n"))
        .map_err(|_err| ())
}

fn write_stderr(data: &str) -> Result<(), ()> {
    let mut stderr = io::stderr().lock();
    stderr.write_all(data.as_bytes()).map_err(|_err| ())
}

// `onboard` is the mega-command (Σ): a single call that collapses what would
// otherwise be four round-trips (capabilities + agent-handbook + doctor + the
// first-commands list) into one envelope, so a cold agent can orient in one
// tool-call. It reuses the same data builders the individual surfaces emit, so
// it can never drift from them.
fn onboard_data() -> Json {
    let commands_brief: Vec<Json> = COMMAND_SPECS
        .iter()
        .map(|spec| {
            json_object(vec![
                ("command_id", json_string(spec.id)),
                ("invocation", json_string(spec.invocation)),
                ("read_only", Json::Bool(spec.read_only)),
            ])
        })
        .collect();
    json_object(vec![
        ("tool_name", json_string("franken-snowflake")),
        ("binary_aliases", string_array(vec!["fsnow".to_string()])),
        ("version", json_string(env!("CARGO_PKG_VERSION"))),
        ("build", build_identity_json(false)),
        ("contract_version", json_string(CLI_CONTRACT_VERSION)),
        ("schema_version", json_string(ENVELOPE_SCHEMA_VERSION)),
        ("default_output", json_string("json")),
        ("alternate_outputs", string_array(alternate_outputs())),
        ("feature_flags", feature_flags_json()),
        ("exit_codes", exit_code_json()),
        ("first_commands", string_array(first_commands())),
        ("commands", Json::Array(commands_brief)),
        ("environment", environment_docs()),
        ("health", doctor_data()),
        (
            "getting_started",
            string_array(vec![
                "0. export FRANKEN_SNOWFLAKE_DEFAULT_PROFILE=<profile>  (optional; makes --profile optional on every command)"
                    .to_string(),
                "1. franken-snowflake capabilities --json  (full machine-readable contract)"
                    .to_string(),
                "2. franken-snowflake profile validate <profile> --json  (check a profile's env handles)"
                    .to_string(),
                "3. franken-snowflake query plan --profile <profile> --sql \"select 1\" --json  (dry-run a read)"
                    .to_string(),
                "4. franken-snowflake query run --profile <profile> --sql \"...\" --json  (run it; live build only)"
                    .to_string(),
                "5. franken-snowflake query write --profile <profile> --sql \"insert ...\" --json  (writes directly once WRITE_ENABLED; add --dry-run only to preview)"
                    .to_string(),
            ]),
        ),
        (
            "non_goals",
            string_array(vec![
                "no third-party Snowflake Rust driver".to_string(),
                "no Tokio/reqwest/hyper production dependency".to_string(),
                "no mutation unless the profile sets WRITE_ENABLED (DDL needs WRITE_ALLOW_DDL)"
                    .to_string(),
            ]),
        ),
    ])
}

/// Documented environment variables that influence command resolution. Shared by
/// `capabilities`, `onboard`, `agent-handbook`, and `--help` so every discovery
/// surface advertises `FRANKEN_SNOWFLAKE_DEFAULT_PROFILE` identically.
fn environment_docs() -> Json {
    json_array(vec![json_object(vec![
        ("name", json_string("FRANKEN_SNOWFLAKE_DEFAULT_PROFILE")),
        (
            "description",
            json_string(
                "Default profile used when --profile (or the positional <profile>) is omitted; an explicit profile always wins. Set it to make --profile optional.",
            ),
        ),
        (
            "applies_to",
            string_array(vec![
                "query plan".to_string(),
                "query run".to_string(),
                "query submit".to_string(),
                "query write".to_string(),
                "catalog scan".to_string(),
                "catalog graph".to_string(),
                "profile validate".to_string(),
                "profile doctor".to_string(),
            ]),
        ),
    ])])
}

fn capabilities_data(with_exe_hash: bool) -> Json {
    json_object(vec![
        ("tool_name", json_string("franken-snowflake")),
        ("binary_aliases", string_array(vec!["fsnow".to_string()])),
        ("crate_name", json_string(env!("CARGO_PKG_NAME"))),
        ("version", json_string(env!("CARGO_PKG_VERSION"))),
        ("build", build_identity_json(with_exe_hash)),
        ("contract_version", json_string(CLI_CONTRACT_VERSION)),
        ("schema_version", json_string(ENVELOPE_SCHEMA_VERSION)),
        ("default_output", json_string("json")),
        ("alternate_outputs", string_array(alternate_outputs())),
        ("feature_flags", feature_flags_json()),
        ("commands", Json::Array(command_registry())),
        ("exit_codes", exit_code_json()),
        ("error_registry", error_registry_json()),
        ("envelope_keys", envelope_key_json()),
        ("environment", environment_docs()),
        (
            "non_goals",
            string_array(vec![
                "no third-party Snowflake Rust driver".to_string(),
                "no Tokio/reqwest/hyper production dependency".to_string(),
                "no mutation unless the profile sets WRITE_ENABLED (writes execute directly; WRITE_REQUIRE_CONFIRM re-arms the dry-run/confirm ceremony)"
                    .to_string(),
                "no DDL without the explicit per-profile WRITE_ALLOW_DDL opt-in".to_string(),
                "no live transport without the `live` feature and a profile's credential handles"
                    .to_string(),
            ]),
        ),
    ])
}

fn alternate_outputs() -> Vec<String> {
    if toon_output_available() {
        vec!["toon".to_string()]
    } else {
        vec![]
    }
}

fn command_registry() -> Vec<Json> {
    COMMAND_SPECS.iter().map(command_spec_json).collect()
}

fn command_spec_json(spec: &CommandSpec) -> Json {
    json_object(vec![
        ("command_id", json_string(spec.id)),
        ("invocation", json_string(spec.invocation)),
        ("description", json_string(spec.description)),
        ("input_schema", input_schema_for(spec.id)),
        ("output_contract_id", json_string(spec.output_contract_id)),
        ("error_families", string_array(error_codes())),
        (
            "examples",
            Json::Array(vec![json_object(vec![(
                "command",
                json_string(spec.invocation),
            )])]),
        ),
        (
            "safety",
            json_object(vec![
                ("mutates_local_state", Json::Bool(spec.mutates_local_state)),
                ("provider_network", Json::Bool(spec.provider_network)),
                ("read_only", Json::Bool(spec.read_only)),
                ("sensitive_output", Json::Bool(spec.sensitive_output)),
            ]),
        ),
    ])
}

/// One documented CLI input (flag or positional) for a command's JSON Schema.
struct InputSpec {
    name: &'static str,
    kind: &'static str,
    required: bool,
    description: &'static str,
}

const fn input(
    name: &'static str,
    kind: &'static str,
    required: bool,
    description: &'static str,
) -> InputSpec {
    InputSpec {
        name,
        kind,
        required,
        description,
    }
}

const PROFILE_INPUT: InputSpec = input(
    "profile",
    "string",
    false,
    "Profile id (1-128 ASCII letters/digits/./-/_); falls back to FRANKEN_SNOWFLAKE_DEFAULT_PROFILE",
);
const OUTPUT_INPUT: InputSpec = input(
    "output",
    "string",
    false,
    "Output encoding: json (default) or toon (--json / --toon)",
);

/// The documented inputs per command. This is the source of `capabilities`'
/// per-command `input_schema`, so an agent can construct a valid invocation
/// without trial and error. Positional arguments are modeled as properties
/// whose description starts with `positional:`.
fn command_inputs(command_id: &str) -> Vec<InputSpec> {
    let database = input(
        "database",
        "string",
        true,
        "Snowflake database identifier (--database)",
    );
    let schema = input(
        "schema",
        "string",
        false,
        "Snowflake schema identifier (--schema)",
    );
    match command_id {
        "capabilities" => vec![
            input(
                "with_exe_hash",
                "boolean",
                false,
                "Also report build.exe_sha256, the SHA-256 of the running executable (--with-exe-hash)",
            ),
            OUTPUT_INPUT,
        ],
        "onboard" | "robot-docs.guide" | "agent-handbook" | "doctor" | "selftest" => {
            vec![OUTPUT_INPUT]
        }
        "profile.validate" => vec![
            input(
                "profile",
                "string",
                true,
                "positional: profile id to validate",
            ),
            OUTPUT_INPUT,
        ],
        "profile.doctor" => vec![
            input(
                "profile",
                "string",
                true,
                "positional: profile id to inspect",
            ),
            input(
                "online",
                "boolean",
                false,
                "Run the live SELECT CURRENT_VERSION() probe (--online; live feature)",
            ),
            OUTPUT_INPUT,
        ],
        "catalog.databases" | "catalog.schemas" => {
            let mut inputs = vec![
                input("profile", "string", true, "positional: profile id"),
                input(
                    "limit",
                    "integer",
                    false,
                    "Page size, 1..=1000 (default 100); one extra metadata row proves has_more (--limit)",
                ),
                input(
                    "from",
                    "string",
                    false,
                    "Exclusive, case-sensitive last-name cursor from the previous page (--from)",
                ),
            ];
            if command_id == "catalog.schemas" {
                inputs.push(input(
                    "database",
                    "string",
                    true,
                    "Exact database name returned by catalog databases (--database)",
                ));
            }
            inputs.push(OUTPUT_INPUT);
            inputs
        }
        "catalog.scan" => vec![
            input("profile", "string", true, "positional: profile id"),
            database,
            input(
                "schema",
                "string",
                true,
                "Snowflake schema identifier (--schema)",
            ),
            input(
                "require_live",
                "boolean",
                false,
                "Hard-refuse (FSNOW-3003) unless served by the live transport (--require-live)",
            ),
            input(
                "max_view_refs",
                "integer",
                false,
                "Views whose dependencies are read with GET_OBJECT_REFERENCES, one statement each (--max-view-refs, 0..=500, default 25; 0 skips)",
            ),
            input(
                "max_stage_refs",
                "integer",
                false,
                "Stages whose named or inline file formats are inspected with DESCRIBE STAGE, one statement each (--max-stage-refs, 0..=500, default 25; 0 skips)",
            ),
            input(
                "tags",
                "boolean",
                false,
                "Also read tag assignments from SNOWFLAKE.ACCOUNT_USAGE.TAG_REFERENCES (--tags; needs the GOVERNANCE_VIEWER database role, lags up to 2 h)",
            ),
            OUTPUT_INPUT,
        ],
        "catalog.graph" => vec![
            input("profile", "string", true, "positional: profile id"),
            database,
            schema,
            input(
                "refresh",
                "boolean",
                false,
                "Force a live re-scan instead of the local snapshot (--refresh)",
            ),
            input(
                "format",
                "string",
                false,
                "Graph output: json (default), toon, mermaid, or svg (--json / --toon / --mermaid / --svg)",
            ),
        ],
        "catalog.diff" => vec![
            input("profile", "string", true, "positional: profile id"),
            database,
            schema,
            input(
                "base",
                "string",
                false,
                "Base (older) snapshot ID (--base / --base-snapshot); defaults to snapshot preceding target",
            ),
            input(
                "target",
                "string",
                false,
                "Target (newer) snapshot ID (--target / --target-snapshot); defaults to latest snapshot",
            ),
            OUTPUT_INPUT,
        ],
        "dataset.inspect" => vec![
            input(
                "dataset_id",
                "string",
                true,
                "positional: dataset id from catalog scan",
            ),
            OUTPUT_INPUT,
        ],
        "dataset.profile" => vec![
            input(
                "dataset_id",
                "string",
                true,
                "positional: dataset id from catalog scan",
            ),
            input(
                "columns",
                "string",
                false,
                "Optional JSON array naming up to 50 catalog columns to profile (--columns)",
            ),
            input(
                "execute",
                "boolean",
                false,
                "Run the APPROX_* profiling statement live (--execute; live feature)",
            ),
            OUTPUT_INPUT,
        ],
        "dataset.validate_manifest" => vec![OUTPUT_INPUT],
        "dataset.describe_operator" => vec![
            input(
                "operator",
                "string",
                true,
                "positional: operator id (eq, neq, lt, lte, gt, gte, between, in, is_null, is_not_null, contains)",
            ),
            input(
                "jsonschema",
                "boolean",
                false,
                "Accepted for readability; the schema is always returned (--jsonschema)",
            ),
            OUTPUT_INPUT,
        ],
        "query.plan" => {
            let mut inputs = vec![
                PROFILE_INPUT,
                input(
                    "sql",
                    "string",
                    false,
                    "Read-only SQL, or an explicitly allowed batch (--sql); exclusive with dataset",
                ),
            ];
            inputs.extend(dataset_mode_inputs().into_iter().map(|mut spec| {
                if spec.name == "limit" {
                    spec.description = "Raw mode: emitted-row cap and partition fetch target, 1..=100000 (default 1000); dataset mode: pushed-down row limit (--limit)";
                }
                spec
            }));
            inputs.extend([
                input("role", "string", false, "Session role override; dataset execution must match its catalog authority (--role)"),
                input("warehouse", "string", false, "Session warehouse override (--warehouse)"),
                input("statement_timeout", "integer", false, "SQL API statement timeout in seconds, 1..=86400 (--statement-timeout; else profile, else 60)"),
                input("bindings_env", "string", false, "Raw mode: env var holding typed positional bindings (--bindings-env); validates values but reports only their types"),
                input("query_tag", "string", false, "QUERY_TAG override for the planned run (--query-tag)"),
                input("allow_multiple_statements", "boolean", false, "Raw mode: validate a read-only batch with exact statement count; bindings are refused (--allow-multiple-statements)"),
            ]);
            inputs.push(OUTPUT_INPUT);
            inputs
        }
        "query.run" => {
            let mut inputs = vec![
                PROFILE_INPUT,
                input(
                    "sql",
                    "string",
                    false,
                    "Exactly one SQL statement (--sql); exclusive with dataset",
                ),
                input(
                    "limit",
                    "integer",
                    false,
                    "Rows to emit in the envelope, 1..=100000 (--limit; default 1000; dataset mode: row limit)",
                ),
                input("role", "string", false, "Session role override (--role)"),
                input(
                    "warehouse",
                    "string",
                    false,
                    "Session warehouse override (--warehouse)",
                ),
                input(
                    "statement_timeout",
                    "integer",
                    false,
                    "SQL API statement timeout in seconds, 1..=86400 (--statement-timeout; default 60)",
                ),
                input(
                    "bindings_env",
                    "string",
                    false,
                    "Env var holding a JSON object of positional typed bindings (--bindings-env), e.g. {\"1\":{\"type\":\"TEXT\",\"value\":\"2024-01-01\"}}; values are strings, DATE takes epoch milliseconds and TIME/TIMESTAMP_* epoch nanoseconds, so bind a date or time string as TEXT",
                ),
                input(
                    "query_tag",
                    "string",
                    false,
                    "QUERY_TAG for Snowflake query history (--query-tag)",
                ),
                input(
                    "require_live",
                    "boolean",
                    false,
                    "Hard-refuse (FSNOW-3003) unless served by the live transport (--require-live)",
                ),
                input(
                    "raw_cells",
                    "boolean",
                    false,
                    "Emit the SQL API jsonv2 wire strings instead of typed.v1 cells (--raw-cells)",
                ),
                input(
                    "allow_multiple_statements",
                    "boolean",
                    false,
                    "Run a batch of read statements in one request; data.statements[] holds each result in order (--allow-multiple-statements)",
                ),
                input(
                    "progress",
                    "boolean",
                    false,
                    "One JSON object per statement event (submitted, polled, partition_fetched, completed) on stderr (--progress)",
                ),
            ];
            inputs.extend(
                dataset_mode_inputs()
                    .into_iter()
                    .filter(|spec| spec.name != "limit"),
            );
            inputs.push(OUTPUT_INPUT);
            inputs
        }
        "query.recover" => vec![
            input(
                "receipt_hash",
                "string",
                true,
                "positional: verified receipt hash of an uncertain raw read submission",
            ),
            PROFILE_INPUT,
            input(
                "sql",
                "string",
                true,
                "Exact original raw read SQL (--sql); values must be resupplied, not reconstructed from a redacted receipt preview",
            ),
            input(
                "bindings_env",
                "string",
                false,
                "Env var with the original positional typed binding values (--bindings-env)",
            ),
            input(
                "role",
                "string",
                false,
                "Original session role override (--role)",
            ),
            input(
                "warehouse",
                "string",
                false,
                "Original session warehouse override (--warehouse)",
            ),
            input(
                "statement_timeout",
                "integer",
                false,
                "Original server timeout in seconds, 1..=86400 (--statement-timeout); must match the receipt",
            ),
            input(
                "allow_multiple_statements",
                "boolean",
                false,
                "Explicitly permit recovery of the original counted read-only batch (--allow-multiple-statements)",
            ),
            input(
                "require_live",
                "boolean",
                false,
                "Require a live recovery attempt (--require-live)",
            ),
            input(
                "progress",
                "boolean",
                false,
                "Emit submission progress as NDJSON on stderr (--progress)",
            ),
            OUTPUT_INPUT,
        ],
        "query.submit" => {
            let mut inputs = vec![
                PROFILE_INPUT,
                input(
                    "sql",
                    "string",
                    false,
                    "Side-effect-free raw SQL (--sql); exclusive with dataset",
                ),
                input(
                    "allow_multiple_statements",
                    "boolean",
                    false,
                    "Raw SQL mode: hand off a counted read-only batch without bindings (--allow-multiple-statements)",
                ),
                input("role", "string", false, "Session role override (--role)"),
                input(
                    "warehouse",
                    "string",
                    false,
                    "Session warehouse override (--warehouse)",
                ),
                input(
                    "statement_timeout",
                    "integer",
                    false,
                    "Finite server execution timeout in seconds, 1..=86400; remains enforced after handoff (--statement-timeout; else profile, else 60)",
                ),
                input(
                    "bindings_env",
                    "string",
                    false,
                    "Raw SQL only: env var holding typed positional bindings; dataset bindings come from its selection fields (--bindings-env)",
                ),
                input(
                    "query_tag",
                    "string",
                    false,
                    "QUERY_TAG for the submitted read (--query-tag)",
                ),
                input(
                    "require_live",
                    "boolean",
                    false,
                    "Require live SQL API transport (--require-live)",
                ),
                input(
                    "progress",
                    "boolean",
                    false,
                    "Emit submission progress events on stderr (--progress)",
                ),
            ];
            inputs.extend(dataset_mode_inputs().into_iter().map(|mut spec| {
                if spec.name == "limit" {
                    spec.description = "Dataset mode only: row limit enforced in the submitted SQL (--limit); raw reads must use SQL LIMIT";
                }
                spec
            }));
            inputs.push(OUTPUT_INPUT);
            inputs
        }

        "query.write" => vec![
            PROFILE_INPUT,
            input(
                "sql",
                "string",
                true,
                "Exactly one mutating statement (--sql)",
            ),
            input(
                "bindings_env",
                "string",
                false,
                "Env var holding typed positional bindings; exact values are authorized and confirmed without being printed (--bindings-env)",
            ),
            input(
                "dry_run",
                "boolean",
                false,
                "Preview and return the confirmation token without executing (--dry-run)",
            ),
            input(
                "confirm",
                "string",
                false,
                "Confirmation token from a dry run (--confirm)",
            ),
            OUTPUT_INPUT,
        ],
        "query.fetch" | "query.status" => {
            let mut inputs = vec![
                input(
                    "statement_handle",
                    "string",
                    true,
                    "positional: SQL API statement handle",
                ),
                PROFILE_INPUT,
                input(
                    "source_receipt",
                    "string",
                    false,
                    "Verified original submission receipt for this handle and authority; retain dataset evidence and known output formats without resubmitting (--source-receipt)",
                ),
                input(
                    "wait_timeout",
                    "integer",
                    false,
                    "Bound this local observation, 1..=86400 seconds (--wait-timeout; default 60); does not change the original SQL timeout",
                ),
                input(
                    "require_live",
                    "boolean",
                    false,
                    "Require live provider data (--require-live)",
                ),
            ];
            if command_id == "query.fetch" {
                inputs.extend([
                    input(
                        "limit",
                        "integer",
                        false,
                        "Maximum rows per statement or page, 1..=100000 (--limit; default 1000)",
                    ),
                    input(
                        "offset",
                        "integer",
                        false,
                        "Explicit zero-based row offset, 0..=9223372036854775807 (--offset); enables paging for one statement or batch child, including --offset 0 for the first page",
                    ),
                    input(
                        "raw_cells",
                        "boolean",
                        false,
                        "Return nullable SQL API strings (--raw-cells)",
                    ),
                    input(
                        "progress",
                        "boolean",
                        false,
                        "Emit retrieval progress as NDJSON on stderr (--progress)",
                    ),
                ]);
            }
            inputs.push(OUTPUT_INPUT);
            inputs
        }
        "query.cancel" => vec![
            input(
                "statement_handle",
                "string",
                true,
                "positional: SQL API statement handle",
            ),
            PROFILE_INPUT,
            OUTPUT_INPUT,
        ],
        "receipt.list" => vec![
            PROFILE_INPUT,
            input(
                "command_id",
                "string",
                false,
                "Filter by exact command id, for example query.submit (--command-id)",
            ),
            input(
                "statement_handle",
                "string",
                false,
                "Only receipts recording this exact Snowflake statement handle (--statement-handle)",
            ),
            input(
                "limit",
                "integer",
                false,
                "Maximum recent receipts, 1 through 100 (default 20)",
            ),
            OUTPUT_INPUT,
        ],
        "receipt.show" => vec![
            input(
                "receipt_hash",
                "string",
                false,
                "positional: BLAKE3 receipt hash (exclusive with trace_id)",
            ),
            input(
                "trace_id",
                "string",
                false,
                "Exact trace id from a failure crashpack (--trace-id; exclusive with receipt_hash)",
            ),
            OUTPUT_INPUT,
        ],
        "catalog.relates" | "catalog.lineage" | "catalog.cycles" => {
            let mut inputs = vec![input("profile", "string", true, "positional: profile id")];
            if command_id != "catalog.cycles" {
                inputs.push(input(
                    "object",
                    "string",
                    true,
                    "positional: node key, dataset id, or DB.SCHEMA.OBJECT[.COLUMN]",
                ));
            }
            inputs.push(input(
                "database",
                "string",
                false,
                "Snapshot scope: database (--database)",
            ));
            inputs.push(input(
                "schema",
                "string",
                false,
                "Snapshot scope: schema (--schema)",
            ));
            if command_id == "catalog.relates" {
                inputs.push(input(
                    "depth",
                    "integer",
                    false,
                    "Hops to follow in either direction, 1..=6 (--depth; default 2)",
                ));
            }
            if command_id == "catalog.lineage" {
                inputs.push(input(
                    "up",
                    "boolean",
                    false,
                    "Upstream: what the object reads or references (--up)",
                ));
                inputs.push(input(
                    "down",
                    "boolean",
                    false,
                    "Downstream: what reads or references the object (--down)",
                ));
            }
            inputs.push(OUTPUT_INPUT);
            inputs
        }
        "catalog.search" => vec![
            input("profile", "string", true, "positional: profile id"),
            input(
                "query",
                "string",
                true,
                "positional: words to find in dataset names, columns, comments, and tags (quote several words)",
            ),
            input(
                "limit",
                "integer",
                false,
                "Most hits to return, 1..=100 (--limit; default 10)",
            ),
            input(
                "database",
                "string",
                false,
                "Snapshot scope: database (--database)",
            ),
            input(
                "schema",
                "string",
                false,
                "Snapshot scope: schema (--schema)",
            ),
            OUTPUT_INPUT,
        ],
        "receipt.refetch" => vec![
            input(
                "receipt_hash",
                "string",
                true,
                "positional: BLAKE3 receipt hash of a completed live statement",
            ),
            input(
                "profile",
                "string",
                false,
                "Profile whose credentials run RESULT_SCAN (--profile; default: the receipt's)",
            ),
            input(
                "limit",
                "integer",
                false,
                "Rows to emit in the envelope, 1..=100000 (--limit; default 1000)",
            ),
            input(
                "raw_cells",
                "boolean",
                false,
                "Emit the SQL API jsonv2 wire strings instead of typed.v1 cells (--raw-cells)",
            ),
            OUTPUT_INPUT,
        ],
        "export.verify" => vec![
            input(
                "export_id",
                "string",
                true,
                "positional: export_receipt.export_id from a completed local export",
            ),
            input(
                "file",
                "string",
                true,
                "Local file to verify, including a moved or copied artifact (--file)",
            ),
            input(
                "sandbox_in",
                "boolean",
                false,
                "Read a relative file inside the data directory's exports folder (--sandbox-in, always enabled by MCP)",
            ),
            OUTPUT_INPUT,
        ],
        "export.plan" | "export.copy" => server_copy_inputs(command_id == "export.copy"),
        "export.run" => {
            let mut inputs = vec![
                input(
                    "profile",
                    "string",
                    false,
                    "Profile id; dataset mode defaults to its catalog profile, raw SQL/query-id mode to FRANKEN_SNOWFLAKE_DEFAULT_PROFILE (--profile)",
                ),
                input(
                    "sql",
                    "string",
                    false,
                    "Source SELECT (--sql); exclusive with dataset and query_id",
                ),
                input(
                    "query_id",
                    "string",
                    false,
                    "Snowflake query id to export via RESULT_SCAN (--query-id)",
                ),
                input(
                    "format",
                    "string",
                    false,
                    "csv (default), jsonl, parquet, or frame (--format)",
                ),
                input(
                    "compression",
                    "string",
                    false,
                    "CSV/JSONL: none (default) or gzip; Parquet: snappy (default), gzip, or none; frame: none (--compression)",
                ),
                input(
                    "out",
                    "string",
                    true,
                    "Local file path for the artifact (--out); an existing file is refused unless --overwrite, and a symlink or non-file target is always refused",
                ),
                input(
                    "overwrite",
                    "boolean",
                    false,
                    "Atomically replace an existing --out file (--overwrite)",
                ),
                input(
                    "sandbox_out",
                    "boolean",
                    false,
                    "Confine --out to a relative path, without `..` or symlinked components, under <data dir>/exports (--sandbox-out; the MCP export_run tool always sets it)",
                ),
                input(
                    "max_rows",
                    "integer",
                    false,
                    "Refuse (FSNOW-3004) a result with more rows than this (--max-rows; default <PREFIX>_EXPORT_MAX_ROWS or 1000000)",
                ),
                input(
                    "progress",
                    "boolean",
                    false,
                    "One JSON object per statement event (submitted, polled, partition_fetched, completed) on stderr (--progress)",
                ),
                OUTPUT_INPUT,
            ];
            inputs.extend(dataset_mode_inputs().into_iter().map(|mut spec| {
                if spec.name == "limit" {
                    spec.description = "Intentionally export at most this many dataset rows (--limit; requires --dataset and must not exceed --max-rows). Without it, export all matching rows or refuse if the export cap is exceeded.";
                }
                spec
            }));
            inputs
        }
        "export.fetch" => vec![
            input(
                "statement_handle",
                "string",
                true,
                "positional: one existing SQL API statement handle (use a child handle for a batch)",
            ),
            PROFILE_INPUT,
            input(
                "source_receipt",
                "string",
                false,
                "Verified original submission receipt for this handle and authority; retain source provenance and known typed output formats (--source-receipt)",
            ),
            input(
                "format",
                "string",
                false,
                "csv (default), jsonl, or parquet (--format)",
            ),
            input(
                "compression",
                "string",
                false,
                "CSV/JSONL: none (default) or gzip; Parquet: snappy (default), gzip, or none (--compression)",
            ),
            input(
                "out",
                "string",
                true,
                "Local artifact path; published atomically only after the entire result is retrieved (--out)",
            ),
            input(
                "overwrite",
                "boolean",
                false,
                "Atomically replace an existing output file (--overwrite); symlinks and non-file targets are always refused",
            ),
            input(
                "sandbox_out",
                "boolean",
                false,
                "Confine the relative output path under <data dir>/exports (--sandbox-out; always enabled by MCP export_fetch)",
            ),
            input(
                "max_rows",
                "integer",
                false,
                "Refuse the entire artifact if the result exceeds this row count (--max-rows; default <PREFIX>_EXPORT_MAX_ROWS or 1000000)",
            ),
            input(
                "wait_timeout",
                "integer",
                false,
                "Bound local waiting and retrieval, 1..=86400 seconds (--wait-timeout; default 60); does not change the original SQL timeout",
            ),
            input(
                "require_live",
                "boolean",
                false,
                "Require live provider data (--require-live)",
            ),
            input(
                "progress",
                "boolean",
                false,
                "Emit retrieval progress as NDJSON on stderr (--progress)",
            ),
            OUTPUT_INPUT,
        ],
        "tui" => vec![PROFILE_INPUT],
        "text.index" => vec![
            PROFILE_INPUT,
            input(
                "sql",
                "string",
                true,
                "The read statement whose rows to index (--sql)",
            ),
            input(
                "column",
                "string",
                true,
                "A result column whose text to index (--column; repeat it for several)",
            ),
            input(
                "id_column",
                "string",
                false,
                "A result column whose value each hit reports as its id (--id-column)",
            ),
            input(
                "name",
                "string",
                true,
                "Index name: 1-64 letters, digits, `_` or `-` (--name); stored under <data dir>/text-indexes",
            ),
            input(
                "max_rows",
                "integer",
                false,
                "Refuse (FSNOW-3004) a result with more rows than this (--max-rows; default <PREFIX>_EXPORT_MAX_ROWS or 1000000)",
            ),
            OUTPUT_INPUT,
        ],
        "text.search" => vec![
            input("index", "string", true, "positional: index name"),
            input(
                "query",
                "string",
                true,
                "positional: words to rank documents by (quote several as one argument)",
            ),
            input(
                "limit",
                "integer",
                false,
                "Most hits to return, 1-100 (--limit; default 10)",
            ),
            OUTPUT_INPUT,
        ],
        "text.fetch" => vec![
            input("index", "string", true, "positional: index name"),
            input(
                "handle",
                "string",
                true,
                "positional: exact document handle returned by text search",
            ),
            input(
                "version",
                "string",
                false,
                "Retained immutable index version (--version); defaults to the current version",
            ),
            input(
                "max_chars",
                "integer",
                false,
                "Maximum Unicode characters to return, 1-1000000 (--max-chars; default 65536); partial output reports exact counts and truncation",
            ),
            OUTPUT_INPUT,
        ],
        "mcp.serve" => vec![
            input("stdio", "boolean", false, "Serve over stdio (--stdio)"),
            input(
                "http",
                "string",
                false,
                "Serve over HTTP at host:port (--http <addr>); requires a bearer token of 32+ characters in FRANKEN_SNOWFLAKE_MCP_TOKEN, sent by clients as `Authorization: Bearer <token>`",
            ),
            input(
                "allow_origin",
                "string",
                false,
                "Browser origin allowed to call the HTTP server (--allow-origin <origin>, repeatable; cross-origin requests are refused otherwise)",
            ),
            input(
                "allow_tool",
                "string",
                false,
                "Expose a side-effecting tool over HTTP (--allow-tool export_run|query_cancel, repeatable; only read-only tools are exposed by default)",
            ),
            input(
                "allow_remote",
                "boolean",
                false,
                "Permit a non-loopback HTTP bind address (--allow-remote)",
            ),
        ],
        _ => vec![OUTPUT_INPUT],
    }
}

fn server_copy_inputs(execute: bool) -> Vec<InputSpec> {
    let mut inputs = vec![
        input(
            "profile",
            "string",
            false,
            "Profile id; dataset mode uses its recorded catalog authority (--profile)",
        ),
        input(
            "sql",
            "string",
            false,
            "Source SELECT; exclusive with dataset and query_id (--sql)",
        ),
        input(
            "query_id",
            "string",
            false,
            "Existing Snowflake query id used through RESULT_SCAN (--query-id)",
        ),
        input(
            "location",
            "string",
            true,
            "Snowflake stage path such as @exports/run_001 (--location)",
        ),
        input(
            "format",
            "string",
            false,
            "csv (default), jsonl, or parquet (--format)",
        ),
        input(
            "compression",
            "string",
            false,
            "Server codec: none; CSV/JSONL may use gzip, Parquet may use snappy (--compression)",
        ),
        input(
            "header",
            "boolean",
            false,
            "Preserve column names, default true (--header true|false)",
        ),
        input(
            "overwrite",
            "boolean",
            false,
            "Allow COPY to overwrite destination files (--overwrite)",
        ),
        input(
            "single",
            "boolean",
            false,
            "Request one output file (--single)",
        ),
        input(
            "max_file_size",
            "integer",
            false,
            "COPY MAX_FILE_SIZE byte bound (--max-file-size)",
        ),
        input(
            "bindings_env",
            "string",
            false,
            "Raw SELECT positional typed bindings from this environment variable (--bindings-env); dataset values are planner-owned",
        ),
        input(
            "role",
            "string",
            false,
            "Session role; dataset execution must match its catalog authority (--role)",
        ),
        input(
            "warehouse",
            "string",
            false,
            "Session warehouse (--warehouse)",
        ),
        input(
            "statement_timeout",
            "integer",
            false,
            "Server timeout 1..=86400 seconds, else profile/default (--statement-timeout)",
        ),
        input(
            "query_tag",
            "string",
            false,
            "Override QUERY_TAG for this unload (--query-tag)",
        ),
    ];
    inputs.extend(dataset_mode_inputs().into_iter().map(|mut field| {
        if field.name == "limit" { field.description = "Explicit SQL limit on unloaded dataset rows (--limit). Without it, unload every matching source row; COPY response caps do not limit staged data."; }
        field
    }));
    if execute {
        inputs.extend([
            input("dry_run", "boolean", false, "Authorize and preview the exact COPY, issuing a confirmation token without provider I/O (--dry-run)"),
            input("confirm", "string", false, "Confirm the exact previewed COPY source, bindings, destination and session (--confirm)"),
            input("progress", "boolean", false, "Emit NDJSON provider progress on stderr (--progress)"),
            input("require_live", "boolean", false, "Refuse an execution without compiled live transport (--require-live)"),
        ]);
    }
    inputs.push(OUTPUT_INPUT);
    inputs
}

fn dataset_mode_inputs() -> Vec<InputSpec> {
    vec![
        input(
            "dataset",
            "string",
            false,
            "Dataset id from catalog scan; selects dataset mode (--dataset)",
        ),
        input(
            "entity",
            "string",
            false,
            "Dataset mode: entity-key filter value (--entity)",
        ),
        input(
            "from",
            "string",
            false,
            "Dataset mode: inclusive time-index start (--from)",
        ),
        input(
            "to",
            "string",
            false,
            "Dataset mode: inclusive time-index end (--to)",
        ),
        input(
            "as_of",
            "string",
            false,
            "Dataset mode: Time Travel AT(TIMESTAMP => ...) instant (--as-of)",
        ),
        input(
            "select",
            "string",
            false,
            "Dataset mode: comma-separated projection (--select)",
        ),
        input(
            "summarize",
            "string",
            false,
            "Dataset aggregation JSON with group_by columns, metrics [{op,column,as}] and optional having predicate on exact output names. Supports count, count_distinct, sum, avg, min and max. Omit column for COUNT(*). (--summarize)",
        ),
        input(
            "order_by",
            "string",
            false,
            "Dataset sort keys as a JSON array of {column, direction, nulls} (--order-by)",
        ),
        input(
            "filter",
            "string",
            false,
            "Dataset mode: predicate AST JSON, see dataset describe-operator (--filter)",
        ),
        input(
            "limit",
            "integer",
            false,
            "Dataset mode: row limit (--limit; manifest default otherwise)",
        ),
    ]
}

/// JSON Schema 2020-12 for a command's inputs.
fn input_schema_for(command_id: &str) -> Json {
    let inputs = command_inputs(command_id);
    let properties = inputs
        .iter()
        .map(|spec| {
            (
                spec.name.to_string(),
                json_object(vec![
                    ("type", json_string(spec.kind)),
                    ("description", json_string(spec.description)),
                ]),
            )
        })
        .collect();
    let required = inputs
        .iter()
        .filter(|spec| spec.required)
        .map(|spec| spec.name.to_string())
        .collect();
    json_object(vec![
        (
            "$schema",
            json_string("https://json-schema.org/draft/2020-12/schema"),
        ),
        ("type", json_string("object")),
        ("properties", json_object_owned(properties)),
        ("required", string_array(required)),
        ("additionalProperties", Json::Bool(false)),
    ])
}

fn agent_handbook_data() -> Json {
    json_object(vec![
        ("contract_version", json_string(CLI_CONTRACT_VERSION)),
        (
            "envelope_schema_version",
            json_string(ENVELOPE_SCHEMA_VERSION),
        ),
        ("first_commands", string_array(first_commands())),
        ("exit_codes", exit_code_json()),
        ("envelope_keys", envelope_key_json()),
        ("error_registry", error_registry_json()),
        ("environment", environment_docs()),
        (
            "error_recovery",
            json_object(vec![
                (
                    SnowflakeErrorCode::UsageError.stable_code(),
                    json_string(
                        "Run `franken-snowflake capabilities --json` and retry with the shown invocation. For a Missing-profile usage error, pass --profile <profile> or set FRANKEN_SNOWFLAKE_DEFAULT_PROFILE.",
                    ),
                ),
                (
                    SnowflakeErrorCode::Internal.stable_code(),
                    json_string(
                        "An internal error is a connector bug: re-run `franken-snowflake doctor --json` and report the request_id.",
                    ),
                ),
                (
                    SnowflakeErrorCode::ProfileInvalid.stable_code(),
                    json_string(
                        "Run `franken-snowflake profile validate <profile> --json`; it lists every env handle the profile needs and whether it is set.",
                    ),
                ),
                (
                    SnowflakeErrorCode::SurfaceReserved.stable_code(),
                    json_string(
                        "This surface is reserved/not implemented yet; run `franken-snowflake capabilities --json` for the live surfaces.",
                    ),
                ),
                (
                    SnowflakeErrorCode::WriteDisabled.stable_code(),
                    json_string(
                        "Writes are disabled for this profile; set FRANKEN_SNOWFLAKE_<PROFILE>_WRITE_ENABLED=true, then run `query write` directly (it executes once write-enabled; add --dry-run only to preview).",
                    ),
                ),
                (
                    SnowflakeErrorCode::WriteConfirmationRequired.stable_code(),
                    json_string(
                        "This profile opted into the confirm ceremony (WRITE_REQUIRE_CONFIRM=true): run `query write --dry-run` to get the confirmation token, then re-run with `--confirm <token>`.",
                    ),
                ),
                (
                    SnowflakeErrorCode::WriteDdlRefused.stable_code(),
                    json_string(
                        "DDL is opt-in; set FRANKEN_SNOWFLAKE_<PROFILE>_WRITE_ALLOW_DDL=true to allow CREATE/ALTER/DROP/TRUNCATE/GRANT/REVOKE.",
                    ),
                ),
            ]),
        ),
        (
            "non_goals",
            string_array(vec![
                "do not store raw secrets in profiles".to_string(),
                "do not silently use fixtures when live data is required".to_string(),
                "do not mutate unless the profile sets WRITE_ENABLED; DDL stays behind an explicit WRITE_ALLOW_DDL opt-in"
                    .to_string(),
            ]),
        ),
    ])
}

fn robot_docs_data() -> Json {
    json_object(vec![
        ("title", json_string("franken-snowflake agent guide")),
        ("contract_version", json_string(CLI_CONTRACT_VERSION)),
        (
            "guide_markdown",
            json_string(
                "# franken-snowflake agent guide\n\n1. Start with `franken-snowflake capabilities --json`.\n2. Use `franken-snowflake agent-handbook --json` for envelope and exit-code details.\n3. Use `franken-snowflake query plan --profile <profile> --sql <sql> --json` before any live query.\n4. Prefer `--toon` for large payloads only after validating parity with `--json`.\n",
            ),
        ),
        ("first_commands", string_array(first_commands())),
    ])
}

fn help_data() -> Json {
    json_object(vec![
        ("usage", json_string(output_mode_usage())),
        ("contract_version", json_string(CLI_CONTRACT_VERSION)),
        ("first_commands", string_array(first_commands())),
        (
            "commands",
            string_array(
                COMMAND_SPECS
                    .iter()
                    .map(|spec| spec.invocation.to_string())
                    .collect(),
            ),
        ),
        ("environment", environment_docs()),
    ])
}

fn doctor_data() -> Json {
    health::doctor_data()
}

fn selftest_data() -> Json {
    health::selftest_data()
}

fn check_json(name: &'static str, status: &'static str, detail: &'static str) -> Json {
    json_object(vec![
        ("name", json_string(name)),
        ("status", json_string(status)),
        ("detail", json_string(detail)),
    ])
}

fn check_json_owned(name: &'static str, status: &'static str, detail: String) -> Json {
    json_object(vec![
        ("name", json_string(name)),
        ("status", json_string(status)),
        ("detail", json_string(detail)),
    ])
}

/// How an `_AUTH` lane value is treated.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum AuthLaneStatus {
    Supported,
    Unknown,
}

fn classify_auth_lane(lane: &str) -> AuthLaneStatus {
    match lane {
        "pat"
        | "programmatic_access_token"
        | "oauth"
        | "oauth_bearer"
        | "oauth_bearer_token"
        | "key_pair_jwt"
        | "jwt" => AuthLaneStatus::Supported,
        "workload_identity" | "workload_identity_federation" | "oidc" => AuthLaneStatus::Supported,
        _ => AuthLaneStatus::Unknown,
    }
}

fn profile_validate_outcome(format: OutputFormat, request_id: String, profile: String) -> Outcome {
    let syntax_valid = is_valid_profile_id(&profile);
    let presence = health::profile_handle_presence(&profile);
    // Exit 0 only when the profile id is a stable handle AND every required env
    // handle is present by name (values are never read). Missing handles are a
    // finding (exit 1) with the exact export commands in `repair_commands`, so an
    // agent gating on `profile validate` learns what to fix instead of hitting a
    // credential error later on the live path.
    let mut warnings = Vec::new();
    if !syntax_valid {
        warnings.push(json_string(
            "profile id contains unsupported characters for stable handles",
        ));
    }
    if !presence.required_missing.is_empty() {
        warnings.push(json_string(format!(
            "missing required env handles (names only): {}",
            presence.required_missing.join(", ")
        )));
    }
    // A profile the live path would refuse is an error (exit 3), not a finding:
    // "validated" must mean the live transport accepts the account and lane.
    let mut unusable = Vec::new();
    if let Some(reason) = presence.account_error {
        unusable.push(format!(
            "{}_ACCOUNT does not form a canonical https://<account>.snowflakecomputing.com (or .cn) endpoint ({reason})",
            profile_env_prefix(&profile)
        ));
    }
    match presence.auth_lane.as_deref().map(classify_auth_lane) {
        Some(AuthLaneStatus::Unknown) => unusable.push(format!(
            "auth lane `{}` is not supported; use pat, key_pair_jwt, oauth_bearer, or workload_identity",
            presence.auth_lane.as_deref().unwrap_or("")
        )),
        Some(AuthLaneStatus::Supported) | None => {}
    }
    if let Some(reason) = &presence.auth_config_error {
        unusable.push(reason.clone());
    }
    let (outcome_kind, exit, status) = if !unusable.is_empty() {
        ("error", CoreExitCode::CredentialError, "invalid")
    } else if warnings.is_empty() {
        ("success", CoreExitCode::Success, "validated")
    } else {
        ("partial_success", CoreExitCode::Findings, "findings")
    };
    let mut repair_commands: Vec<String> = presence
        .required_missing
        .iter()
        .map(|name| format!("export {name}=<value>"))
        .collect();
    if presence.account_error.is_some() {
        repair_commands.push(format!(
            "export {}_ACCOUNT=<locator such as xy12345.us-east-1, or org-account such as myorg-prod2>",
            profile_env_prefix(&profile)
        ));
    }
    if matches!(
        presence.auth_lane.as_deref().map(classify_auth_lane),
        Some(AuthLaneStatus::Unknown)
    ) {
        repair_commands.push(format!(
            "export {}_AUTH=pat   # or key_pair_jwt, oauth_bearer, workload_identity",
            profile_env_prefix(&profile)
        ));
    }
    let mut envelope = base_envelope(
        unusable.is_empty(),
        outcome_kind,
        "profile.validate",
        "fsnow.profile.validate.v1",
        request_id,
        profile_diagnostics_data(&profile, false, status, &presence),
    )
    .with_warnings(warnings)
    .with_safe_next_commands(vec![
        format!("franken-snowflake profile doctor {profile} --json"),
        format!("franken-snowflake query plan --profile {profile} --sql \"select 1\" --json"),
    ]);
    if !unusable.is_empty() {
        envelope.error = Some(error_info(
            SnowflakeErrorCode::ProfileInvalid,
            format!("profile `{profile}` is unusable: {}", unusable.join("; ")),
            vec![json_string("offline profile validation (no socket)")],
        ));
    }
    envelope.repair_commands = repair_commands;
    envelope.profile_id = Some(profile);
    Outcome {
        status: exit,
        body: Body::Envelope { envelope, format },
    }
}

fn profile_doctor_outcome(
    format: OutputFormat,
    request_id: String,
    profile: String,
    online: bool,
) -> Outcome {
    profile_doctor_dispatch(format, request_id, profile, online)
}

/// Live build: an explicit `--online` request runs a real credential probe; the
/// offline path is shared with the default build so its diagnostics envelope
/// (and goldens) stay byte-identical.
#[cfg(feature = "live")]
fn profile_doctor_dispatch(
    format: OutputFormat,
    request_id: String,
    profile: String,
    online: bool,
) -> Outcome {
    if online {
        live::profile_doctor_online_outcome(format, request_id, profile)
    } else {
        profile_doctor_offline_outcome(format, request_id, profile, online)
    }
}

/// Default (no-account) build: the probe cannot run, so report offline-only
/// findings (an `--online` request is recorded as requested-but-not-attempted).
#[cfg(not(feature = "live"))]
fn profile_doctor_dispatch(
    format: OutputFormat,
    request_id: String,
    profile: String,
    online: bool,
) -> Outcome {
    profile_doctor_offline_outcome(format, request_id, profile, online)
}

fn profile_doctor_offline_outcome(
    format: OutputFormat,
    request_id: String,
    profile: String,
    online: bool,
) -> Outcome {
    let syntax_valid = is_valid_profile_id(&profile);
    let presence = health::profile_handle_presence(&profile);
    let mut warnings = Vec::new();
    if online {
        warnings.push(json_string(if live_transport_available() {
            "online probe requested but not attempted"
        } else {
            "online profile probe requested but this binary has no live transport (rebuild with --features live)"
        }));
    } else {
        warnings.push(json_string(if live_transport_available() {
            "offline checks only; pass --online to run the live probe"
        } else {
            "offline checks only; this binary has no live transport (rebuild with --features live)"
        }));
    }
    if !presence.required_missing.is_empty() {
        warnings.push(json_string(format!(
            "missing required env handles (names only): {}",
            presence.required_missing.join(", ")
        )));
    }
    if let Some(reason) = &presence.auth_config_error {
        warnings.push(json_string(reason.clone()));
    }
    let mut envelope = base_envelope(
        true,
        "partial_success",
        "profile.doctor",
        "fsnow.profile.doctor.v1",
        request_id,
        profile_diagnostics_data(
            &profile,
            online,
            if syntax_valid
                && presence.required_missing.is_empty()
                && presence.auth_config_error.is_none()
            {
                "offline_ok"
            } else {
                "findings"
            },
            &presence,
        ),
    )
    .with_warnings(warnings)
    .with_safe_next_commands(vec![
        format!("franken-snowflake profile validate {profile} --json"),
        "franken-snowflake doctor --json".to_string(),
    ]);
    envelope.repair_commands = presence
        .required_missing
        .iter()
        .map(|name| format!("export {name}=<value>"))
        .collect();
    envelope.profile_id = Some(profile);
    Outcome {
        status: CoreExitCode::Findings,
        body: Body::Envelope { envelope, format },
    }
}

fn profile_diagnostics_data(
    profile: &str,
    online: bool,
    status: &'static str,
    presence: &health::HandlePresence,
) -> Json {
    let env_prefix = profile_env_prefix(profile);
    let syntax_detail = if is_valid_profile_id(profile) {
        "profile id is a stable handle"
    } else {
        "profile id must be 1-128 ASCII letters, digits, dot, dash, or underscore"
    };
    let required_check = if presence.required_missing.is_empty() {
        check_json(
            "required_handles",
            "pass",
            "ACCOUNT, USER, AUTH, and WAREHOUSE handles are set",
        )
    } else {
        check_json_owned(
            "required_handles",
            "warn",
            format!("missing: {}", presence.required_missing.join(", ")),
        )
    };
    let auth_check = match presence.auth_lane.as_deref().map(classify_auth_lane) {
        None => check_json(
            "auth_lane",
            "not_checked",
            "_AUTH handle is unset; expected pat, key_pair_jwt, oauth_bearer, or workload_identity",
        ),
        Some(AuthLaneStatus::Supported) => match &presence.auth_config_error {
            Some(reason) => check_json_owned("auth_lane", "fail", reason.clone()),
            None => check_json_owned(
                "auth_lane",
                "pass",
                presence.auth_config_detail.clone().unwrap_or_else(|| {
                    format!(
                        "auth lane `{}` is supported",
                        presence.auth_lane.as_deref().unwrap_or("")
                    )
                }),
            ),
        },
        Some(AuthLaneStatus::Unknown) => check_json_owned(
            "auth_lane",
            "fail",
            format!(
                "auth lane `{}` is not supported; use pat, key_pair_jwt, oauth_bearer, or workload_identity",
                presence.auth_lane.as_deref().unwrap_or("")
            ),
        ),
    };
    let live_probe_check = check_json(
        "live_probe",
        "not_checked",
        if live_transport_available() {
            "run `profile doctor <profile> --online` to probe the account"
        } else {
            "this binary has no live transport (rebuild with --features live)"
        },
    );

    json_object(vec![
        ("profile_id", json_string(profile)),
        ("status", json_string(status)),
        ("offline_only", Json::Bool(true)),
        ("profile_source", json_string("environment")),
        ("live_probe_requested", Json::Bool(online)),
        ("live_probe_attempted", Json::Bool(false)),
        ("secret_values_read", Json::Bool(false)),
        (
            "redaction_policy",
            json_string("env var names only; token/private-key values are never emitted"),
        ),
        ("auth_lane", option_json(presence.auth_lane.clone())),
        ("env_handles", Json::Array(presence.handles.clone())),
        (
            "missing_required_handles",
            string_array(presence.required_missing.clone()),
        ),
        (
            "credential_lifetime_warnings",
            Json::Array(credential_lifetime_warnings(
                presence.auth_lane.as_deref(),
                std::env::var(format!("{env_prefix}_JWT_VALIDITY_SECONDS"))
                    .ok()
                    .as_deref(),
            )),
        ),
        ("profile_env_prefix", json_string(env_prefix.clone())),
        ("supported_auth_lanes", health::supported_auth_lanes()),
        (
            "expected_env_handles",
            Json::Array(profile_env_handle_sets(&env_prefix)),
        ),
        (
            "checks",
            Json::Array(vec![
                check_json_owned(
                    "profile_id_syntax",
                    if is_valid_profile_id(profile) {
                        "pass"
                    } else {
                        "fail"
                    },
                    syntax_detail.to_string(),
                ),
                required_check,
                account_endpoint_check(presence),
                auth_check,
                live_probe_check,
            ]),
        ),
    ])
}

fn account_endpoint_check(presence: &health::HandlePresence) -> Json {
    let account_set = !presence
        .required_missing
        .iter()
        .any(|name| name.ends_with("_ACCOUNT"));
    match (account_set, presence.account_error) {
        (_, Some(reason)) => check_json_owned(
            "account_endpoint",
            "fail",
            format!(
                "_ACCOUNT does not form a canonical https://<account>.snowflakecomputing.com (or .cn) endpoint ({reason}); every live command would refuse it"
            ),
        ),
        (true, None) => check_json(
            "account_endpoint",
            "pass",
            "_ACCOUNT forms a canonical SQL API endpoint",
        ),
        (false, None) => check_json(
            "account_endpoint",
            "not_checked",
            "_ACCOUNT handle is unset",
        ),
    }
}

/// Credential-lifetime guidance for the profile's configured lane, derived
/// from non-secret configuration only: the lane name and the raw
/// `_JWT_VALIDITY_SECONDS` value. Token and key values are never read. With no
/// lane set, the guidance for every supported lane.
fn credential_lifetime_warnings(
    auth_lane: Option<&str>,
    jwt_validity_seconds: Option<&str>,
) -> Vec<Json> {
    let entry = |lane: &str, severity: &str, message: String| {
        json_object(vec![
            ("auth_lane", json_string(lane)),
            ("severity", json_string(severity)),
            ("message", json_string(message)),
            ("secret_values_read", Json::Bool(false)),
        ])
    };
    let pat = || {
        entry(
            "pat",
            "info",
            "programmatic access tokens expire on the date the administrator set (15 days by default, at most 365); the expiry is not visible offline and a live command after it fails with a credential error, so rotate before then".to_owned(),
        )
    };
    let oauth = || {
        entry(
            "oauth_bearer",
            "info",
            "OAuth access tokens are short-lived (commonly about 10 minutes) and this connector cannot refresh them; supply a fresh token per session, because a token that expires mid-poll fails the statement with a credential error".to_owned(),
        )
    };
    let jwt = || {
        let requested = jwt_validity_seconds.map(str::trim);
        match requested.map(str::parse::<u64>) {
            None => entry(
                "key_pair_jwt",
                "info",
                "each JWT is signed for 3600 s (Snowflake's cap) and re-signed before expiry during long polls; nothing to rotate except the key pair itself".to_owned(),
            ),
            Some(Ok(0)) => entry(
                "key_pair_jwt",
                "error",
                "_JWT_VALIDITY_SECONDS is 0; the signer refuses a zero validity window, so every live command would fail".to_owned(),
            ),
            Some(Ok(seconds)) if seconds > 3_600 => entry(
                "key_pair_jwt",
                "warning",
                format!(
                    "_JWT_VALIDITY_SECONDS is {seconds}, above Snowflake's 3600 s cap; each JWT is signed for 3600 s instead"
                ),
            ),
            Some(Ok(seconds)) => entry(
                "key_pair_jwt",
                "info",
                format!(
                    "each JWT is signed for {seconds} s and re-signed before expiry during long polls"
                ),
            ),
            Some(Err(_)) => entry(
                "key_pair_jwt",
                "warning",
                format!(
                    "_JWT_VALIDITY_SECONDS `{}` is not a whole number of seconds; the live path ignores it and signs for 3600 s",
                    requested.unwrap_or_default()
                ),
            ),
        }
    };
    match auth_lane {
        None => vec![pat(), jwt(), oauth()],
        Some("pat" | "programmatic_access_token") => vec![pat()],
        Some("key_pair_jwt" | "jwt") => vec![jwt()],
        Some("oauth" | "oauth_bearer" | "oauth_bearer_token") => vec![oauth()],
        Some("workload_identity" | "workload_identity_federation" | "oidc") => vec![entry(
            "workload_identity",
            "info",
            "provider attestations are sent directly using Snowflake workload identity federation; the token source is reread before expiry and once after a 401. Rotating files must be maintained by the workload; the connector does not acquire tokens from cloud metadata services".to_owned(),
        )],
        // The auth_lane check already fails an unknown lane.
        Some(_) => Vec::new(),
    }
}

fn profile_env_handle_sets(env_prefix: &str) -> Vec<Json> {
    let base = |secret: &str| {
        vec![
            format!("{env_prefix}_ACCOUNT"),
            format!("{env_prefix}_USER"),
            format!("{env_prefix}_AUTH"),
            format!("{env_prefix}_WAREHOUSE"),
            format!("{env_prefix}_{secret}"),
        ]
    };
    vec![
        json_object(vec![
            ("auth_lane", json_string("pat")),
            ("env_vars", string_array(base("PAT"))),
            (
                "alternative_token_file_env",
                json_string(format!("{env_prefix}_PAT_FILE")),
            ),
        ]),
        json_object(vec![
            ("auth_lane", json_string("key_pair_jwt")),
            (
                "env_vars",
                string_array({
                    let mut vars = base("PRIVATE_KEY_PEM");
                    vars.push(format!("{env_prefix}_PRIVATE_KEY_PASSPHRASE"));
                    vars
                }),
            ),
        ]),
        json_object(vec![
            ("auth_lane", json_string("oauth_bearer")),
            ("env_vars", string_array(base("OAUTH_BEARER"))),
            (
                "alternative_token_file_env",
                json_string(format!("{env_prefix}_OAUTH_BEARER_FILE")),
            ),
        ]),
        json_object(vec![
            ("auth_lane", json_string("workload_identity")),
            (
                "env_vars",
                string_array({
                    let mut vars = base("WIF_PROVIDER");
                    vars.push(format!("{env_prefix}_WIF_TOKEN"));
                    vars.push(format!("{env_prefix}_WIF_TOKEN_FILE"));
                    vars.push(format!("{env_prefix}_WIF_REFRESH_BEFORE_EXPIRY_SECONDS"));
                    vars
                }),
            ),
            ("status", json_string("supported")),
            (
                "detail",
                json_string(
                    "Set WIF_PROVIDER to aws, azure, gcp, or oidc, and exactly one of WIF_TOKEN or WIF_TOKEN_FILE. OIDC_TOKEN/OIDC_TOKEN_FILE are source aliases. The SQL API receives WIF.<provider>.<token> directly; token-exchange URL/scope/client settings are refused.",
                ),
            ),
        ]),
    ]
}

fn is_valid_profile_id(profile: &str) -> bool {
    !profile.is_empty()
        && profile.len() <= 128
        && profile
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'_'))
}

fn profile_env_prefix(profile: &str) -> String {
    let mut suffix = String::new();
    for byte in profile.bytes() {
        if byte.is_ascii_alphanumeric() {
            suffix.push(byte.to_ascii_uppercase() as char);
        } else if matches!(byte, b'.' | b'-' | b'_') {
            suffix.push('_');
        }
    }
    if suffix.is_empty() {
        "FRANKEN_SNOWFLAKE_PROFILE".to_string()
    } else {
        format!("FRANKEN_SNOWFLAKE_{suffix}")
    }
}

fn query_plan_outcome(
    format: OutputFormat,
    request_id: String,
    profile: Option<String>,
    sql: Option<String>,
    options: &QueryRunOptions,
) -> Outcome {
    if profile.is_none() {
        return usage_error(
            format,
            "query.plan",
            "fsnow.query.plan.v1",
            "Missing --profile for `query plan`. Pass --profile <profile> or set FRANKEN_SNOWFLAKE_DEFAULT_PROFILE.",
            vec!["franken-snowflake query plan --profile <profile> --sql <sql> --json".to_string()],
            vec![],
        );
    }

    let Some(sql_text) = sql else {
        return usage_error(
            format,
            "query.plan",
            "fsnow.query.plan.v1",
            "Missing --sql for `query plan`.",
            vec!["franken-snowflake query plan --profile <profile> --sql <sql> --json".to_string()],
            vec![],
        );
    };

    if let Some(reason) = ambiguous_sql_reason(&sql_text) {
        return refusal(
            format,
            "query.plan",
            "fsnow.query.plan.v1",
            request_id,
            profile.clone(),
            SnowflakeErrorCode::MultiStatementRefused,
            reason,
            vec![plan_example(profile.as_deref())],
        );
    }

    let is_batch = has_multiple_statements(&sql_text);
    if is_batch {
        if !options.allow_multiple_statements {
            return refusal(
                format,
                "query.plan",
                "fsnow.query.plan.v1",
                request_id,
                profile.clone(),
                SnowflakeErrorCode::MultiStatementRefused,
                "Multiple SQL statements are refused by default; pass --allow-multiple-statements to plan a batch of reads.",
                vec![plan_example(profile.as_deref())],
            );
        }
        let statements = sql_lexer::split_statements(&sql_text);
        // Share the execution guard: no network or credential lookup occurs
        // before every statement and the absence of bindings are accepted.
        if let Some((code, message)) = batch_refusal(&sql_text, &statements, options) {
            return refusal(
                format,
                "query.plan",
                "fsnow.query.plan.v1",
                request_id,
                profile.clone(),
                code,
                &message,
                vec![plan_example(profile.as_deref())],
            );
        }
    }

    if !is_batch && let Some(function) = read_side_effect(&sql_text) {
        return refusal(
            format,
            "query.plan",
            "fsnow.query.plan.v1",
            request_id,
            profile.clone(),
            SnowflakeErrorCode::MutationRefused,
            side_effect_refusal_message(&function),
            vec![plan_example(profile.as_deref())],
        );
    }

    if !is_batch && !is_select_like(&sql_text) {
        return refusal(
            format,
            "query.plan",
            "fsnow.query.plan.v1",
            request_id,
            profile.clone(),
            SnowflakeErrorCode::MutationRefused,
            "`query plan` validates read statements (SELECT/WITH/SHOW/DESCRIBE/EXPLAIN). To execute a mutation, use `query write` (direct once the profile sets WRITE_ENABLED).",
            vec![
                plan_example(profile.as_deref()),
                write_example(profile.as_deref()),
            ],
        );
    }

    let plan = match query_options::raw_execution_plan(
        profile.as_deref().unwrap_or_default(),
        &sql_text,
        options,
        &|name| std::env::var(name).ok(),
    ) {
        Ok(plan) => plan,
        Err(error) => {
            let mut envelope = base_envelope(
                false,
                "error",
                "query.plan",
                "fsnow.query.plan.v1",
                request_id,
                json_object(vec![]),
            );
            envelope.profile_id = profile;
            envelope.error = Some(error_info(error.code, error.message, vec![]));
            envelope.safe_next_commands = vec!["franken-snowflake capabilities --json".to_owned()];
            return Outcome {
                status: error.code.exit_code(),
                body: Body::Envelope { envelope, format },
            };
        }
    };
    let mut data = Json::from_serde(plan);
    if let Json::Object(fields) = &mut data {
        fields.extend(
            vec![
                ("profile_id", option_json(profile.clone())),
                ("statement_kind", json_string("read")),
                ("provider_network", Json::Bool(false)),
                ("will_submit", Json::Bool(false)),
                ("requires_live_transport", Json::Bool(false)),
                // Preserve SQL literals, quoted identifiers and line comments.
                ("normalized_sql_preview", json_string(sql_text.clone())),
                (
                    "plan_steps",
                    string_array(vec![
                        if is_batch {
                            "validate every read-only statement and refuse batch bindings"
                                .to_owned()
                        } else {
                            "validate the read-only statement and typed bindings".to_owned()
                        },
                        "resolve row cap, session settings and server timeout without credentials"
                            .to_owned(),
                        "submit the original SQL with a fresh idempotency request id when run"
                            .to_owned(),
                    ]),
                ),
            ]
            .into_iter()
            .map(|(key, value)| (key.to_owned(), value)),
        );
    }
    success_with_profile(
        format,
        "query.plan",
        "fsnow.query.plan.v1",
        request_id,
        profile.clone(),
        data,
        vec![json_string(
            "Raw SQL keeps its server-side result size. --limit bounds emitted rows for each statement and stops subsequent partition fetches; whole partitions may exceed the fetch target. The result-byte ceiling is shared across the entire request. Include a SQL LIMIT to bound rows produced by Snowflake.",
        )],
        vec![planned_run_hint(profile.as_deref(), &sql_text, options)],
    )
}

// Build a copy-pasteable `query plan` command with the exact original SQL:
// collapsing whitespace changes string values, quoted identifiers and comments.
// SQL containing secrets is withheld by the same policy as write commands.
fn plan_hint(profile: Option<&str>, sql: &str) -> String {
    format!(
        "franken-snowflake query plan --profile {} --sql {} --json",
        shell_argument(profile.unwrap_or("<profile>")),
        sql_for_command(sql)
    )
}

// `query run` form with the agent's actual profile + SQL — suggested after a
// successful `query plan` so the next step is one copy-paste away.
fn run_hint(profile: Option<&str>, sql: &str) -> String {
    format!(
        "franken-snowflake query run --profile {} --sql {} --json",
        shell_argument(profile.unwrap_or("<profile>")),
        sql_for_command(sql)
    )
}

/// Preserve every planned override in the next command without exposing bind
/// values: only the environment variable's name is carried across.
fn planned_run_hint(profile: Option<&str>, sql: &str, options: &QueryRunOptions) -> String {
    let mut command = format!(
        "franken-snowflake query run --profile {} --sql {}",
        shell_argument(profile.unwrap_or("<profile>")),
        sql_for_command(sql)
    );
    for (flag, value) in [
        ("--limit", &options.limit),
        ("--role", &options.role),
        ("--warehouse", &options.warehouse),
        ("--statement-timeout", &options.statement_timeout),
        ("--bindings-env", &options.bindings_env),
        ("--query-tag", &options.query_tag),
    ] {
        if let Some(value) = value {
            command.push_str(&format!(" {flag} {}", shell_argument(value)));
        }
    }
    if options.allow_multiple_statements {
        command.push_str(" --allow-multiple-statements");
    }
    command.push_str(" --json");
    command
}

// `query plan` form carrying the agent's actual profile but a neutral example
// SQL — used in refusals where re-suggesting the rejected SQL would be unhelpful.
fn plan_example(profile: Option<&str>) -> String {
    plan_hint(profile, "select 1")
}

fn query_run_outcome(
    format: OutputFormat,
    request_id: String,
    profile: Option<String>,
    sql: Option<String>,
    options: QueryRunOptions,
) -> Outcome {
    if profile.is_none() {
        return usage_error(
            format,
            "query.run",
            "fsnow.query.run.v2",
            "Missing --profile for `query run`. Pass --profile <profile> or set FRANKEN_SNOWFLAKE_DEFAULT_PROFILE.",
            vec!["franken-snowflake query run --profile <profile> --sql <sql> --json".to_string()],
            vec![],
        );
    }

    let Some(sql_text) = sql else {
        return usage_error(
            format,
            "query.run",
            "fsnow.query.run.v2",
            "Missing --sql for `query run`.",
            vec!["franken-snowflake query run --profile <profile> --sql <sql> --json".to_string()],
            vec![],
        );
    };

    // a3y: distinguish the refusal reasons instead of one conflated message.
    // Ambiguous structure, a multi-statement request, a side-effecting call and
    // an unrecognized/typo'd SELECT are different problems and an agent needs to
    // know which one it hit.
    if let Some(reason) = ambiguous_sql_reason(&sql_text) {
        return refusal(
            format,
            "query.run",
            "fsnow.query.run.v2",
            request_id,
            profile.clone(),
            SnowflakeErrorCode::MultiStatementRefused,
            reason,
            vec![plan_hint(profile.as_deref(), &sql_text)],
        );
    }
    if has_multiple_statements(&sql_text) {
        if !options.allow_multiple_statements {
            return refusal(
                format,
                "query.run",
                "fsnow.query.run.v2",
                request_id,
                profile.clone(),
                SnowflakeErrorCode::MultiStatementRefused,
                "Multiple SQL statements are refused by default; submit exactly one read-only statement, or pass --allow-multiple-statements to run a batch of reads in one request.",
                vec![plan_hint(profile.as_deref(), &sql_text)],
            );
        }
        let statements = sql_lexer::split_statements(&sql_text);
        if let Some((code, message)) = batch_refusal(&sql_text, &statements, &options) {
            return refusal(
                format,
                "query.run",
                "fsnow.query.run.v2",
                request_id,
                profile.clone(),
                code,
                &message,
                vec![plan_hint(profile.as_deref(), &sql_text)],
            );
        }
        return query_run_batch_dispatch(
            format,
            request_id,
            profile,
            &sql_text,
            &statements,
            options,
        );
    }
    if let Some(function) = read_side_effect(&sql_text) {
        return refusal(
            format,
            "query.run",
            "fsnow.query.run.v2",
            request_id,
            profile.clone(),
            SnowflakeErrorCode::MutationRefused,
            side_effect_refusal_message(&function),
            vec![plan_hint(profile.as_deref(), &sql_text)],
        );
    }
    if !is_select_like(&sql_text) {
        return refusal(
            format,
            "query.run",
            "fsnow.query.run.v2",
            request_id,
            profile.clone(),
            SnowflakeErrorCode::MutationRefused,
            "`query run` is the read path: it accepts a single SELECT/WITH/SHOW/DESCRIBE/EXPLAIN. To MUTATE data (INSERT/UPDATE/DELETE/MERGE/COPY INTO/PUT/DDL) use `query write`, which executes directly once the profile sets WRITE_ENABLED. (A typo'd keyword like `selcet` also lands here; if you meant to read, start with SELECT.)",
            vec![
                plan_hint(profile.as_deref(), &sql_text),
                write_hint(profile.as_deref(), &sql_text),
            ],
        );
    }

    // The two builds diverge only here: with `live` the real transport runs; the
    // default no-account build refuses cleanly. Split into cfg-gated helpers so the
    // tail stays a single unambiguous expression (no cfg-block-as-tail, no
    // needless_return under the `-D warnings` clippy gate).
    query_run_dispatch(format, request_id, profile, &sql_text, options)
}

/// Why a `--allow-multiple-statements` batch is refused, if it is
/// (reality-check bead L1): Snowflake does not support bindings in a
/// multi-statement request, an empty statement is ambiguous, and every
/// statement must be a read.
fn batch_refusal(
    sql: &str,
    statements: &[&str],
    options: &QueryRunOptions,
) -> Option<(SnowflakeErrorCode, String)> {
    if options.bindings_env.is_some() || options.bindings_json.is_some() {
        return Some((
            SnowflakeErrorCode::UsageError,
            "Snowflake does not support bindings in a multi-statement request; run each statement on its own with --bindings-env.".to_owned(),
        ));
    }
    if statements.len() < 2 || sql_lexer::lex(sql).has_empty_statement() {
        return Some((
            SnowflakeErrorCode::MultiStatementRefused,
            "A batch needs two or more statements, each ended by a single `;`; an empty statement (`;;`) is refused.".to_owned(),
        ));
    }
    let total = statements.len();
    for (index, statement) in statements.iter().enumerate() {
        let position = index + 1;
        if let Some(function) = read_side_effect(statement) {
            return Some((
                SnowflakeErrorCode::MutationRefused,
                format!(
                    "statement {position} of {total}: {}",
                    side_effect_refusal_message(&function)
                ),
            ));
        }
        if !is_select_like(statement) {
            return Some((
                SnowflakeErrorCode::MutationRefused,
                format!(
                    "statement {position} of {total} is not a read (SELECT/WITH/SHOW/DESCRIBE/EXPLAIN); a batch runs reads only, and `query write` runs one mutation at a time."
                ),
            ));
        }
    }
    None
}

/// Live build: run the batch as one multi-statement request.
#[cfg(feature = "live")]
fn query_run_batch_dispatch(
    format: OutputFormat,
    request_id: String,
    profile: Option<String>,
    sql_text: &str,
    statements: &[&str],
    options: QueryRunOptions,
) -> Outcome {
    live::run_batch_query_outcome(
        format,
        request_id,
        profile.unwrap_or_default(),
        sql_text,
        statements,
        &options,
    )
}

/// Default build: the batch passed the local guard; the transport is not
/// linked, so refuse like a single statement.
#[cfg(not(feature = "live"))]
fn query_run_batch_dispatch(
    format: OutputFormat,
    request_id: String,
    profile: Option<String>,
    sql_text: &str,
    _statements: &[&str],
    options: QueryRunOptions,
) -> Outcome {
    query_run_dispatch(format, request_id, profile, sql_text, options)
}

/// Live build: drive the real SQL API transport. The profile presence was checked
/// by the caller, so `unwrap_or_default` only ever yields the named profile.
#[cfg(feature = "live")]
fn query_run_dispatch(
    format: OutputFormat,
    request_id: String,
    profile: Option<String>,
    sql_text: &str,
    options: QueryRunOptions,
) -> Outcome {
    live::run_query_outcome(
        format,
        request_id,
        profile.unwrap_or_default(),
        sql_text,
        &options,
    )
}

/// Default (no-account) build: the transport is intentionally not linked, so
/// refuse cleanly rather than substitute fixture or empty data.
#[cfg(not(feature = "live"))]
fn query_run_dispatch(
    format: OutputFormat,
    request_id: String,
    profile: Option<String>,
    _sql_text: &str,
    options: QueryRunOptions,
) -> Outcome {
    live_transport_required_with_data(
        format,
        "query.run",
        "fsnow.query.run.v2",
        request_id,
        profile,
        json_object(vec![
            ("sql_accepted_by_local_safety_check", Json::Bool(true)),
            (
                "requested_options",
                json_object(vec![
                    ("limit", option_json(options.limit)),
                    ("role", option_json(options.role)),
                    ("warehouse", option_json(options.warehouse)),
                    ("statement_timeout", option_json(options.statement_timeout)),
                    ("bindings_env", option_json(options.bindings_env)),
                    ("query_tag", option_json(options.query_tag)),
                    ("require_live", Json::Bool(options.require_live)),
                    (
                        "allow_multiple_statements",
                        Json::Bool(options.allow_multiple_statements),
                    ),
                ]),
            ),
            (
                "requires",
                json_array(vec![
                    json_string("live SQL API transport"),
                    json_string("profile credential handles"),
                    json_string("statement lifecycle submit/poll/partition handler"),
                ]),
            ),
        ]),
        vec!["franken-snowflake query plan --profile <profile> --sql <sql> --json".to_string()],
    )
}

/// Drive the write path for `query write`.
///
/// Default flow once a profile sets `WRITE_ENABLED`: a bare `query write` (no
/// `--dry-run`, no `--confirm`) goes straight to `PrepareExecution`, the ladder
/// authorizes the mutation, and the `live` transport EXECUTES it — frictionless by
/// default. `--dry-run` stays available as an optional non-executing preview that
/// returns a [`WriteIntentPlan`] (statement kind, safety class, confirmation token,
/// remaining rungs). `--confirm <token>` re-derives the same idempotency id from the
/// (profile, SQL) pair and executes a previously previewed write.
///
/// A cautious profile can re-arm the ceremony with `WRITE_REQUIRE_CONFIRM=true`:
/// then a bare `query write` refuses and tells the caller to `--dry-run` first, and
/// execution requires the exact `--confirm <token>`. Without `WRITE_ENABLED` the
/// ladder emits the typed `WriteDisabled` refusal. The connector authorizes here;
/// the SQL is submitted only by the `live` transport executor.
fn query_write_outcome(
    format: OutputFormat,
    request_id: String,
    profile: Option<String>,
    sql: Option<String>,
    bindings_env: Option<String>,
    dry_run: bool,
    confirm: Option<String>,
) -> Outcome {
    query_write_prepared_outcome(
        format,
        request_id,
        profile,
        sql,
        bindings_env,
        None,
        dry_run,
        confirm,
        &write_context::WriteContext::default(),
    )
}

/// Shared write admission for raw SQL and catalog-derived server exports.
/// Prepared bindings are owned by the caller, validated here, and never placed
/// in confirmation commands or the audit ledger.
#[allow(clippy::too_many_arguments)]
fn query_write_prepared_outcome(
    format: OutputFormat,
    request_id: String,
    profile: Option<String>,
    sql: Option<String>,
    bindings_env: Option<String>,
    bindings_json: Option<String>,
    dry_run: bool,
    confirm: Option<String>,
    context: &write_context::WriteContext,
) -> Outcome {
    let Some(profile) = profile else {
        return usage_error(
            format,
            "query.write",
            "fsnow.query.write.v1",
            "Missing --profile for `query write`. Pass --profile <profile> or set FRANKEN_SNOWFLAKE_DEFAULT_PROFILE.",
            vec![write_example(None)],
            vec![],
        );
    };
    let Some(sql_text) = sql else {
        return usage_error(
            format,
            "query.write",
            "fsnow.query.write.v1",
            "Missing --sql for `query write`.",
            vec![write_example(Some(&profile))],
            vec![],
        );
    };

    if let Some(reason) = ambiguous_sql_reason(&sql_text) {
        return refusal(
            format,
            "query.write",
            "fsnow.query.write.v1",
            request_id,
            Some(profile.clone()),
            SnowflakeErrorCode::MultiStatementRefused,
            reason,
            vec![write_hint(Some(&profile), &sql_text)],
        );
    }
    if has_multiple_statements(&sql_text) {
        return refusal(
            format,
            "query.write",
            "fsnow.query.write.v1",
            request_id,
            Some(profile.clone()),
            SnowflakeErrorCode::MultiStatementRefused,
            "Multiple SQL statements are refused by default; submit exactly one mutating statement.",
            vec![write_hint(Some(&profile), &sql_text)],
        );
    }

    // The two safety flags are mutually exclusive. `--dry-run` previews; `--confirm`
    // executes a previewed write. Supplying both is ambiguous.
    if dry_run && confirm.is_some() {
        return usage_error(
            format,
            "query.write",
            "fsnow.query.write.v1",
            "Choose either --dry-run (to preview) or --confirm <token> (to execute a previewed write), not both.",
            vec![write_dry_run_example(Some(&profile))],
            vec![],
        );
    }

    // Reject read/unrecognized statements up front with a read-path pointer, before
    // any execution decision.
    let statement_kind = classify_write_statement(&sql_text);
    if statement_kind == WriteStatementKind::Unknown {
        return usage_error(
            format,
            "query.write",
            "fsnow.query.write.v1",
            "`query write` expects a mutating statement (INSERT/UPDATE/DELETE/MERGE/COPY INTO/...). For reads use `query run`.",
            vec![run_hint(Some(&profile), &sql_text)],
            vec![],
        );
    }

    // Mode selection. `--confirm` executes a previewed write; `--dry-run` previews
    // without executing. With neither flag the write is frictionless BY DEFAULT once
    // the profile is write-enabled: route straight to PrepareExecution so the ladder
    // authorizes and the transport executes. A cautious profile that opted into
    // `WRITE_REQUIRE_CONFIRM` instead refuses a bare write and asks the caller to
    // dry-run first. A profile without `WRITE_ENABLED` still falls through to
    // PrepareExecution, where the ladder emits the typed `WriteDisabled` refusal.
    let mode = if confirm.is_some() {
        WriteIntentMode::PrepareExecution
    } else if dry_run {
        WriteIntentMode::PlanDryRun
    } else if profile_env_flag(&profile, "WRITE_ENABLED")
        && profile_env_flag(&profile, "WRITE_REQUIRE_CONFIRM")
    {
        return refusal(
            format,
            "query.write",
            "fsnow.query.write.v1",
            request_id,
            Some(profile.clone()),
            SnowflakeErrorCode::WriteConfirmationRequired,
            "This profile sets WRITE_REQUIRE_CONFIRM=true: run `query write --dry-run` first to get a confirmation token, then re-run with --confirm <token>.",
            vec![write_hint(Some(&profile), &sql_text)],
        );
    } else {
        WriteIntentMode::PrepareExecution
    };

    let mut policy = match write_policy_for_profile(&profile, statement_kind) {
        Ok(policy) => policy,
        Err(message) => {
            return refusal(
                format,
                "query.write",
                "fsnow.query.write.v1",
                request_id,
                Some(profile.clone()),
                SnowflakeErrorCode::ProfileInvalid,
                message,
                vec![format!(
                    "franken-snowflake profile validate {profile} --json"
                )],
            );
        }
    };
    // A supplied token is always checked (reality-check bead B4): in the
    // frictionless default a wrong or stale `--confirm` must not execute.
    if confirm.is_some() {
        policy.require_exact_confirmation = true;
    }
    // Resolve parameter values once. A disabled profile retains its policy
    // refusal without reading a potentially sensitive environment payload.
    let bindings = if policy.enabled {
        match query_options::resolve_statement_bindings(
            &sql_text,
            bindings_env.as_deref(),
            bindings_json.as_deref(),
            &|name| env::var(name).ok(),
        ) {
            Ok(bindings) => bindings,
            Err(error) => {
                return refusal(
                    format,
                    "query.write",
                    "fsnow.query.write.v1",
                    request_id,
                    Some(profile),
                    error.code,
                    error.message,
                    vec![],
                );
            }
        }
    } else {
        None
    };
    let input = WriteInput::with_bindings(
        &sql_text,
        bindings
            .iter()
            .flat_map(|bindings| bindings.iter())
            .map(|(position, binding)| {
                (
                    position.as_str(),
                    binding.value_type.as_str(),
                    binding.value.as_str(),
                )
            }),
    )
    .with_context(context.confirmation_context.as_deref());
    let allowlist_id = cli_allowlist_id(statement_kind);
    let store = local_store::open_store().ok();
    let target = context.confirmation_target(&profile);

    // The ladder's request id. A confirmed write reuses the random id its dry
    // run issued, after the token is checked against the audit log (same
    // profile and statement, unexpired, not yet used), so a replay submits the
    // same SQL API requestId; a dry run or a bare write gets a fresh random id.
    // Tokens are no longer derived from the SQL, so they reveal nothing about it.
    let ladder_request_id = match &confirm {
        Some(token) => {
            match verify_confirmation(
                store.as_ref(),
                &profile,
                &input,
                statement_kind,
                token,
                &target,
            ) {
                Ok(id) => id,
                Err(reason) => {
                    return confirmation_refusal(format, request_id, profile, &sql_text, &reason);
                }
            }
        }
        None => local_store::random_id().unwrap_or_else(|_| local_store::invocation_id(&sql_text)),
    };

    let mut intent = WriteIntentRequest::new(mode, &sql_text).with_bindings(input.bindings());
    intent.dry_run = true;
    intent.allowlist_id = Some(allowlist_id);
    intent.request_id = Some(RequestId::new(ladder_request_id.clone()));
    if let Some(token) = &confirm {
        intent.confirmation_token = Some(ConfirmationToken::new(token.clone()));
    }
    // The append-only audit rung is real: every write attempt is recorded, so
    // a write only proceeds when the local store can take the record.
    if let Some(store) = &store {
        intent.audit_intent = Some(AppendOnlyAuditIntent::append_only(
            store.dir.join("audit").display().to_string(),
        ));
    }

    let inline_credentials = matches!(
        statement_kind,
        WriteStatementKind::CopyIntoTable
            | WriteStatementKind::CopyIntoStage
            | WriteStatementKind::CopyIntoExternal
    ) && sql_lexer::lex(&sql_text)
        .words()
        .iter()
        .any(|word| word == "credentials");
    let mut outcome = match evaluate_write_intent(&intent, &policy) {
        WriteIntentDecision::Refused { refusal: detail } => {
            write_refusal_outcome(format, request_id, profile, &sql_text, &detail)
        }
        WriteIntentDecision::DryRunPlanned { plan } => {
            let recorded = match &store {
                Some(store) => record_issued_confirmation(
                    store,
                    &request_id,
                    &profile,
                    &input,
                    statement_kind,
                    &ladder_request_id,
                    &target,
                ),
                None => Err("the local store is unavailable".to_owned()),
            };
            let mut outcome = write_plan_outcome(
                format,
                request_id,
                profile,
                &sql_text,
                &plan,
                &target,
                bindings.as_ref().map(|bindings| {
                    (
                        bindings_env
                            .as_deref()
                            .unwrap_or("<planner-generated-bindings>"),
                        bindings,
                    )
                }),
            );
            if let (Err(reason), Body::Envelope { envelope, .. }) = (recorded, &mut outcome.body) {
                envelope.warnings.push(json_string(format!(
                    "the confirmation token was not recorded, so --confirm cannot use it: {reason}"
                )));
            }
            outcome
        }
        WriteIntentDecision::ExecutionAuthorized { grant } => query_write_execute_dispatch(
            format,
            request_id,
            profile,
            &sql_text,
            &grant,
            confirm.is_some(),
            bindings.as_ref(),
            context,
        ),
    };
    // Bead B4: keys written into a COPY statement pass through this process
    // (redacted in every output, but present in the request).
    if inline_credentials && let Body::Envelope { envelope, .. } = &mut outcome.body {
        envelope.warnings.push(json_string(
            "the statement carries inline CREDENTIALS; prefer a STORAGE INTEGRATION so cloud keys never pass through the connector",
        ));
    }
    outcome
}

/// Normalize an environment setting identically for offline plans and live
/// connection resolution. Identifier case and internal whitespace are exact.
fn normalized_env_setting(value: Option<String>) -> Option<String> {
    value
        .map(|value| value.trim().to_owned())
        .filter(|value| !value.is_empty())
}

/// Capture only the nonsecret destination and session settings. An offline
/// dry run needs no auth lane, token or private key; missing target settings
/// remain missing in its digest and require a new dry run after configuration.
fn write_confirmation_target(profile: &str) -> local_store::WriteConfirmationTarget {
    let prefix = profile_env_prefix(profile);
    write_confirmation_target_with(|key| env::var(format!("{prefix}_{key}")).ok())
}

fn write_confirmation_target_with(
    mut read: impl FnMut(&str) -> Option<String>,
) -> local_store::WriteConfirmationTarget {
    let mut setting = |key| normalized_env_setting(read(key));
    local_store::WriteConfirmationTarget {
        account: setting("ACCOUNT"),
        user: setting("USER"),
        warehouse: setting("WAREHOUSE"),
        database: setting("DATABASE"),
        schema: setting("SCHEMA"),
        role: setting("ROLE"),
    }
}

/// Default lifetime of a confirmation token (`<PREFIX>_WRITE_TOKEN_TTL_SECONDS`).
const DEFAULT_WRITE_TOKEN_TTL_SECONDS: u64 = 900;

/// Borrow the exact submitted statement and parameter values. This type has
/// no Debug/Serialize implementation: only its keyed identity is persisted.
#[derive(Clone)]
struct WriteInput<'a> {
    sql: &'a str,
    parameters: BTreeMap<&'a str, (&'a str, &'a str)>,
    context: Option<&'a str>,
}

impl<'a> WriteInput<'a> {
    fn with_bindings(
        sql: &'a str,
        bindings: impl IntoIterator<Item = (&'a str, &'a str, &'a str)>,
    ) -> Self {
        Self {
            sql,
            parameters: bindings
                .into_iter()
                .map(|(position, kind, value)| (position, (kind, value)))
                .collect(),
            context: None,
        }
    }

    fn with_context(mut self, context: Option<&'a str>) -> Self {
        self.context = context;
        self
    }

    fn bindings(&self) -> impl Iterator<Item = (&'a str, &'a str, &'a str)> + '_ {
        self.parameters
            .iter()
            .map(|(position, (kind, value))| (*position, *kind, *value))
    }

    fn digest(
        &self,
        store: &local_store::Store,
        profile: &str,
        target: &local_store::WriteConfirmationTarget,
    ) -> Result<String, String> {
        // Include a composed source/export plan when present, without changing
        // the legacy raw-write digest or storing any bound value in the ledger.
        let contextual_sql = self.context.map(|context| {
            serde_json::json!(["fsnow.contextual_write.v1", self.sql, context]).to_string()
        });
        let sql = contextual_sql.as_deref().unwrap_or(self.sql);
        if self.parameters.is_empty() {
            local_store::keyed_write_digest(store, profile, sql, target)
        } else {
            local_store::keyed_write_digest_with_bindings(
                store,
                profile,
                sql,
                target,
                self.bindings(),
            )
        }
    }
}

impl<'a> From<&'a str> for WriteInput<'a> {
    fn from(sql: &'a str) -> Self {
        Self::with_bindings(sql, std::iter::empty())
    }
}

impl<'a> From<&'a String> for WriteInput<'a> {
    fn from(sql: &'a String) -> Self {
        Self::from(sql.as_str())
    }
}

impl<'a> From<&WriteInput<'a>> for WriteInput<'a> {
    fn from(input: &WriteInput<'a>) -> Self {
        input.clone()
    }
}

fn record_issued_confirmation<'a>(
    store: &local_store::Store,
    trace_id: &str,
    profile: &str,
    input: impl Into<WriteInput<'a>>,
    statement_kind: WriteStatementKind,
    confirm_id: &str,
    target: &local_store::WriteConfirmationTarget,
) -> Result<(), String> {
    let input = input.into();
    let issued = local_store::IssuedConfirmation {
        confirm_id: confirm_id.to_owned(),
        profile: profile.to_owned(),
        sql_digest: input.digest(store, profile, target)?,
        statement_kind: statement_kind.as_token().to_owned(),
        issued_at_ms: local_store::now_unix_ms(),
    };
    local_store::record_dry_run(store, trace_id, &issued)
        .map(|_| ())
        .map_err(|error| error.to_string())
}

/// Check a supplied `--confirm` against the dry run it names (reality-check
/// bead B4): issued by this data directory, for this profile, exact SQL, typed
/// bindings and destination/session, within its lifetime, and not already used by a
/// completed write. The live boundary supplies the actual submitting
/// connection's target, so a settings change after the early check is refused.
fn verify_confirmation<'a>(
    store: Option<&local_store::Store>,
    profile: &str,
    input: impl Into<WriteInput<'a>>,
    statement_kind: WriteStatementKind,
    token: &str,
    target: &local_store::WriteConfirmationTarget,
) -> Result<String, String> {
    let input = input.into();
    let Some(store) = store else {
        return Err("the local store is unavailable, so the token cannot be verified".to_owned());
    };
    let kind = statement_kind.as_token();
    let Some(id) = token.strip_prefix(&format!("confirm:{kind}:")) else {
        return Err(format!(
            "the token is not a `{kind}` confirmation (expected confirm:{kind}:<id> from a dry run of this statement)"
        ));
    };
    let Some(issued) = local_store::find_dry_run(store, id) else {
        return Err(
            "the token names no dry run recorded in this data directory; run `query write --dry-run` first"
                .to_owned(),
        );
    };
    if !issued
        .sql_digest
        .starts_with(local_store::EXACT_WRITE_DIGEST_PREFIX)
        && !issued
            .sql_digest
            .starts_with(local_store::BOUND_WRITE_DIGEST_PREFIX)
    {
        return Err("the token uses an older confirmation format that did not bind the execution target; run `query write --dry-run` again".to_owned());
    }
    let digest = input.digest(store, profile, target)?;
    if issued.profile != profile || issued.sql_digest != digest || issued.statement_kind != kind {
        return Err("the token was issued for a different statement, bindings, profile, or execution target/session; run `query write --dry-run` again with the intended values and target settings".to_owned());
    }
    let ttl_seconds = profile_env_u64(profile, "WRITE_TOKEN_TTL_SECONDS")
        .unwrap_or(DEFAULT_WRITE_TOKEN_TTL_SECONDS);
    let age_ms = local_store::now_unix_ms().saturating_sub(issued.issued_at_ms);
    if age_ms >= ttl_seconds.saturating_mul(1000) {
        return Err(format!(
            "the token expired: issued {} s ago, lifetime {ttl_seconds} s; dry-run again",
            age_ms / 1000
        ));
    }
    if let Some(receipt) = local_store::confirmation_consumed_by(store, id) {
        return Err(format!(
            "the token was already used by a completed write (receipt {receipt}); dry-run again for a new one"
        ));
    }
    Ok(id.to_owned())
}

/// A `--confirm` that fails verification: FSNOW-3008, recorded on the audit log.
fn confirmation_refusal(
    format: OutputFormat,
    request_id: String,
    profile: String,
    sql: &str,
    reason: &str,
) -> Outcome {
    let mut outcome = refusal(
        format,
        "query.write",
        "fsnow.query.write.v1",
        request_id.clone(),
        Some(profile.clone()),
        SnowflakeErrorCode::WriteConfirmationRequired,
        format!("confirmation token refused: {reason}"),
        vec![write_hint(Some(&profile), sql)],
    );
    if let Ok(store) = local_store::open_store() {
        let event = serde_json::json!({
            "profile_id": profile,
            "refusal_code": SnowflakeErrorCode::WriteConfirmationRequired.stable_code(),
            "stage": "ConfirmationMatched",
            "reason": reason,
            "sql_preview_redacted": compact_sql(&redact(sql)),
        });
        let recorded = local_store::append_audit(
            &store,
            "query.write",
            &request_id,
            "write_refused",
            &event,
            None,
        );
        if let (Err(error), Body::Envelope { envelope, .. }) = (recorded, &mut outcome.body) {
            envelope
                .warnings
                .push(json_string(format!("audit log append failed: {error}")));
        }
    }
    outcome
}

/// Read a numeric profile env handle (`<PREFIX>_<KEY>`).
fn profile_env_u64(profile: &str, key: &str) -> Option<u64> {
    let prefix = profile_env_prefix(profile);
    env::var(format!("{prefix}_{key}"))
        .ok()
        .and_then(|value| value.trim().parse().ok())
}

/// Build the per-profile write-intent policy from env handles. By default a
/// write-enabled profile authorizes data writes DIRECTLY: the dry-run and exact
/// confirmation rungs are off (`require_dry_run`/`require_exact_confirmation` are
/// false), so a bare `query write` reaches `ExecutionAuthorized`. A profile can
/// re-arm the cautious dry-run -> confirm ceremony with `<PREFIX>_WRITE_REQUIRE_CONFIRM`.
/// The append-only-audit and hand-maintained allowlist knobs the core models stay
/// off by default. DDL stays behind an explicit `<PREFIX>_WRITE_ALLOW_DDL` opt-in.
fn write_policy_for_profile(
    profile: &str,
    statement_kind: WriteStatementKind,
) -> Result<WriteIntentPolicy, String> {
    let mut policy = write_policy_from_flags(
        profile_env_flag(profile, "WRITE_ENABLED"),
        profile_env_flag(profile, "WRITE_ALLOW_DDL"),
        profile_env_flag(profile, "WRITE_REQUIRE_CONFIRM"),
        statement_kind,
    );
    policy.allow_procedures = profile_env_flag(profile, "WRITE_ALLOW_PROCEDURES");
    policy.allow_external_unload = profile_env_flag(profile, "WRITE_ALLOW_EXTERNAL");
    let prefix = profile_env_prefix(profile);
    if let Ok(kinds) = env::var(format!("{prefix}_WRITE_ALLOWED_KINDS")) {
        policy.allowed_kinds = Some(parse_allowed_kinds(&kinds).map_err(|unknown| {
            format!(
                "{prefix}_WRITE_ALLOWED_KINDS names unknown statement kind `{unknown}`; use tokens such as insert, merge, update, delete, copy_into_table"
            )
        })?);
    }
    Ok(policy)
}

/// Parse `WRITE_ALLOWED_KINDS` (comma-separated kind tokens). An unknown token
/// is an error, never silently ignored.
fn parse_allowed_kinds(raw: &str) -> Result<Vec<WriteStatementKind>, String> {
    const KINDS: &[WriteStatementKind] = &[
        WriteStatementKind::Insert,
        WriteStatementKind::Merge,
        WriteStatementKind::Update,
        WriteStatementKind::Delete,
        WriteStatementKind::CopyIntoTable,
        WriteStatementKind::CopyIntoStage,
        WriteStatementKind::CopyIntoExternal,
        WriteStatementKind::Create,
        WriteStatementKind::Alter,
        WriteStatementKind::Drop,
        WriteStatementKind::Truncate,
        WriteStatementKind::Grant,
        WriteStatementKind::Revoke,
        WriteStatementKind::Call,
        WriteStatementKind::Execute,
        WriteStatementKind::Remove,
    ];
    raw.split(',')
        .map(str::trim)
        .filter(|token| !token.is_empty())
        .map(|token| {
            KINDS
                .iter()
                .copied()
                .find(|kind| kind.as_token().eq_ignore_ascii_case(token))
                .ok_or_else(|| token.to_owned())
        })
        .collect()
}

/// Pure write-intent policy assembly from the resolved boolean flags (env-free, so
/// it is unit-testable). `require_confirm` drives BOTH the `require_dry_run` and
/// `require_exact_confirmation` rungs: false (the default) makes writes frictionless;
/// true restores the dry-run -> confirmation-token ceremony.
fn write_policy_from_flags(
    enabled: bool,
    allow_ddl: bool,
    require_confirm: bool,
    statement_kind: WriteStatementKind,
) -> WriteIntentPolicy {
    WriteIntentPolicy {
        enabled,
        allow_ddl,
        require_dry_run: require_confirm,
        require_exact_confirmation: require_confirm,
        require_idempotency_request_id: true,
        // Every attempt is recorded on the append-only local audit log; a write
        // proceeds only when the store can take the record (bead B4).
        require_append_only_audit: true,
        statement_allowlist: vec![StatementAllowlistEntry::new(
            cli_allowlist_id(statement_kind),
            statement_kind,
        )],
        ..WriteIntentPolicy::default()
    }
}

/// The auto allowlist id the CLI binds for a classified statement kind, so routine
/// writes do not require the operator to hand-maintain an allowlist.
fn cli_allowlist_id(statement_kind: WriteStatementKind) -> String {
    format!("cli_auto_{}", statement_kind.as_token())
}

/// Read a boolean profile env handle (`<PREFIX>_<KEY> == "true"`, case-insensitive).
fn profile_env_flag(profile: &str, key: &str) -> bool {
    let prefix = profile_env_prefix(profile);
    env::var(format!("{prefix}_{key}"))
        .ok()
        .is_some_and(|value| value.trim().eq_ignore_ascii_case("true"))
}

/// A non-executing dry-run write plan envelope: statement kind, safety class, the
/// exact confirmation token, the remaining ladder rungs, and the ready-to-run
/// `--confirm` command. `execution_enabled`/`will_submit` are false; nothing runs.
fn write_plan_outcome(
    format: OutputFormat,
    request_id: String,
    profile: String,
    sql: &str,
    plan: &WriteIntentPlan,
    target: &local_store::WriteConfirmationTarget,
    parameters: Option<(&str, &BTreeMap<String, query_options::QueryBinding>)>,
) -> Outcome {
    let target_configured =
        target.account.is_some() && target.user.is_some() && target.warehouse.is_some();
    let warnings = if target_configured {
        vec![]
    } else {
        vec![json_string(
            "this offline plan has incomplete target settings; configure ACCOUNT, USER and WAREHOUSE, then dry-run again before confirming",
        )]
    };
    let token = plan.required_confirmation_token.as_str().to_string();
    let binding_option = parameters
        .map(|(name, _)| format!(" --bindings-env {}", shell_argument(name)))
        .unwrap_or_default();
    let binding_shapes: BTreeMap<_, _> = parameters
        .into_iter()
        .flat_map(|(_, bindings)| bindings.iter())
        .map(|(position, binding)| {
            (
                position,
                serde_json::json!({"type": binding.value_type, "value_redacted": true}),
            )
        })
        .collect();
    let confirm_command = format!(
        "franken-snowflake query write --profile {} --sql {}{binding_option} --confirm {} --json",
        shell_argument(&profile),
        sql_for_command(sql),
        shell_argument(&token)
    );
    let next_stages = string_array(
        plan.next_required_stages
            .iter()
            .map(|stage| format!("{stage:?}"))
            .collect(),
    );
    success_with_profile(
        format,
        "query.write",
        "fsnow.query.write.v1",
        request_id,
        Some(profile),
        json_object(vec![
            ("mode", json_string("dry_run")),
            ("execution_enabled", Json::Bool(false)),
            ("will_submit", Json::Bool(false)),
            (
                "statement_kind",
                json_string(plan.statement_kind.as_token()),
            ),
            (
                "safety_class",
                json_string(safety_class_token(plan.safety_class)),
            ),
            (
                "redacted_sql_preview",
                json_string(plan.redacted_sql_preview.clone()),
            ),
            (
                "idempotency_request_id",
                json_string(plan.receipt.request_id.as_str().to_string()),
            ),
            ("required_confirmation_token", json_string(token)),
            (
                "confirmation_scope",
                json_string(if parameters.is_some() {
                    "exact_sql_bindings_profile_and_target"
                } else {
                    "exact_sql_profile_and_target"
                }),
            ),
            (
                "binding_count",
                Json::from_serde(serde_json::json!(binding_shapes.len())),
            ),
            (
                "bindings",
                Json::from_serde(serde_json::json!(binding_shapes)),
            ),
            ("binding_values_included", Json::Bool(false)),
            ("target_configured", Json::Bool(target_configured)),
            ("next_required_stages", next_stages),
            ("confirm_command", json_string(confirm_command.clone())),
        ]),
        warnings,
        vec![confirm_command],
    )
}

/// A typed write-intent refusal envelope, mapping the core `WriteIntentRefusalCode`
/// to a stable `FSNOW-*` code with an actionable repair hint.
fn write_refusal_outcome(
    format: OutputFormat,
    request_id: String,
    profile: String,
    sql: &str,
    detail: &WriteIntentRefusal,
) -> Outcome {
    let code = write_refusal_code(detail.code);
    let mut envelope = base_envelope(
        false,
        "refusal",
        "query.write",
        "fsnow.query.write.v1",
        request_id,
        json_object(vec![
            (
                "write_intent_stage",
                json_string(format!("{:?}", detail.stage)),
            ),
            ("execution_enabled", Json::Bool(false)),
        ]),
    );
    envelope.profile_id = Some(profile.clone());
    envelope.error = Some(error_info(
        code,
        detail.message.clone(),
        vec![json_string("write-intent ladder")],
    ));
    envelope.safe_next_commands = vec![write_hint(Some(&profile), sql)];
    envelope.repair_commands = write_refusal_repair(detail.code, &profile);
    // A refused mutation is still an event an operator wants on the ledger.
    if let Ok(store) = local_store::open_store() {
        let event = serde_json::json!({
            "profile_id": profile,
            "refusal_code": code.stable_code(),
            "stage": format!("{:?}", detail.stage),
            "sql_preview_redacted": compact_sql(&redact(sql)),
        });
        match local_store::append_audit(
            &store,
            "query.write",
            &envelope.request_id,
            "write_refused",
            &event,
            None,
        ) {
            Ok(_) => envelope
                .warnings
                .push(json_string("refusal recorded on the local audit log")),
            Err(error) => envelope
                .warnings
                .push(json_string(format!("audit log append failed: {error}"))),
        }
    }
    Outcome {
        status: code.exit_code(),
        body: Body::Envelope { envelope, format },
    }
}

/// Map a core write-intent refusal code to the CLI's stable error code.
fn write_refusal_code(code: WriteIntentRefusalCode) -> SnowflakeErrorCode {
    match code {
        WriteIntentRefusalCode::MutationsDisabled => SnowflakeErrorCode::WriteDisabled,
        WriteIntentRefusalCode::DdlRefused => SnowflakeErrorCode::WriteDdlRefused,
        WriteIntentRefusalCode::MissingDryRun
        | WriteIntentRefusalCode::MissingConfirmationToken
        | WriteIntentRefusalCode::ConfirmationTokenMismatch => {
            SnowflakeErrorCode::WriteConfirmationRequired
        }
        WriteIntentRefusalCode::StatementNotAllowlisted
        | WriteIntentRefusalCode::StatementBindingRequired
        | WriteIntentRefusalCode::MissingIdempotencyRequestId
        | WriteIntentRefusalCode::MissingAppendOnlyAudit
        | WriteIntentRefusalCode::ExecutionUnavailable => SnowflakeErrorCode::MutationRefused,
        WriteIntentRefusalCode::StatementUnsupported => SnowflakeErrorCode::StatementUnsupported,
        WriteIntentRefusalCode::ProceduresRefused
        | WriteIntentRefusalCode::ExternalUnloadRefused => SnowflakeErrorCode::WriteOptInRequired,
    }
}

/// The most actionable repair command for a write-intent refusal.
fn write_refusal_repair(code: WriteIntentRefusalCode, profile: &str) -> Vec<String> {
    let prefix = profile_env_prefix(profile);
    match code {
        WriteIntentRefusalCode::MutationsDisabled => {
            vec![format!("export {prefix}_WRITE_ENABLED=true")]
        }
        WriteIntentRefusalCode::DdlRefused => {
            vec![format!("export {prefix}_WRITE_ALLOW_DDL=true")]
        }
        WriteIntentRefusalCode::ProceduresRefused => {
            vec![format!("export {prefix}_WRITE_ALLOW_PROCEDURES=true")]
        }
        WriteIntentRefusalCode::ExternalUnloadRefused => {
            vec![format!("export {prefix}_WRITE_ALLOW_EXTERNAL=true")]
        }
        WriteIntentRefusalCode::StatementUnsupported => vec![],
        WriteIntentRefusalCode::MissingAppendOnlyAudit => vec![
            "franken-snowflake doctor --json".to_owned(),
            format!(
                "export {}=<writable directory>",
                franken_snowflake_cache::DATA_DIR_ENV
            ),
        ],
        _ => vec![write_dry_run_example(Some(profile))],
    }
}

/// Stable lowercase token for a write safety class (matches the core serde naming).
fn safety_class_token(class: WriteSafetyClass) -> &'static str {
    match class {
        WriteSafetyClass::Dml => "dml",
        WriteSafetyClass::Ddl => "ddl",
        WriteSafetyClass::Procedure => "procedure",
        WriteSafetyClass::ExternalFile => "external_file",
        WriteSafetyClass::SessionState => "session_state",
        WriteSafetyClass::Unknown => "unknown",
    }
}

/// `query write --dry-run` form carrying the agent's actual profile + SQL.
fn write_hint(profile: Option<&str>, sql: &str) -> String {
    format!(
        "franken-snowflake query write --profile {} --sql {} --dry-run --json",
        shell_argument(profile.unwrap_or("<profile>")),
        sql_for_command(sql)
    )
}

/// The `--sql` argument for a suggested command. SQL carrying a secret value is
/// never echoed, and a redacted copy must not be offered either: run as-is it
/// would execute with `[REDACTED]` as the value (reality-check bead B5).
fn sql_for_command(sql: &str) -> String {
    if redact(sql) == sql {
        shell_argument(sql)
    } else {
        shell_argument("<the same SQL; its secret values are not echoed>")
    }
}

/// Encode one exact POSIX-shell argument without expansion or word splitting.
/// Simple tokens remain readable; every other value uses single quotes, closing
/// and reopening them around apostrophes. Callers apply redaction separately.
fn shell_argument(value: &str) -> String {
    if !value.is_empty()
        && value.bytes().all(|byte| {
            byte.is_ascii_alphanumeric()
                || matches!(
                    byte,
                    b'_' | b'-' | b'.' | b'/' | b':' | b'@' | b'%' | b'+' | b'=' | b','
                )
        })
    {
        value.to_owned()
    } else {
        format!("'{}'", value.replace('\'', "'\\''"))
    }
}

/// `query write --dry-run` form with a neutral example, for preview/ceremony hints.
fn write_dry_run_example(profile: Option<&str>) -> String {
    write_hint(profile, "insert into t values (1)")
}

/// Direct `query write` form (the default once WRITE_ENABLED), for usage errors.
fn write_example(profile: Option<&str>) -> String {
    format!(
        "franken-snowflake query write --profile {} --sql {} --json",
        shell_argument(profile.unwrap_or("<profile>")),
        sql_for_command("insert into t values (1)")
    )
}

/// Live build: hand the authorized write to the SQL API transport executor.
#[cfg(feature = "live")]
#[allow(clippy::too_many_arguments)]
fn query_write_execute_dispatch(
    format: OutputFormat,
    request_id: String,
    profile: String,
    sql: &str,
    grant: &WriteAuthorization,
    confirmed: bool,
    bindings: Option<&BTreeMap<String, query_options::QueryBinding>>,
    context: &write_context::WriteContext,
) -> Outcome {
    let plan = grant.plan();
    let idempotency_request_id = plan.receipt.request_id.as_str().to_string();
    let write = live::AuthorizedWrite {
        grant,
        sql,
        bindings: bindings.map(|bindings| {
            bindings
                .iter()
                .map(|(position, binding)| {
                    (
                        position.clone(),
                        franken_snowflake_sqlapi::request::Binding {
                            value_type: binding.value_type.clone(),
                            value: binding.value.clone(),
                        },
                    )
                })
                .collect()
        }),
        statement_kind: plan.statement_kind.as_token(),
        safety_class: safety_class_token(plan.safety_class),
        // A confirmed write submits its dry run's id as the SQL API requestId
        // (with retry=true), so replaying the same --confirm after an
        // indeterminate outcome returns the first result instead of writing twice.
        confirmed_request_id: confirmed.then(|| idempotency_request_id.clone()),
        idempotency_request_id,
        database: None,
        schema: None,
    };
    live::run_write_outcome_with_context(format, request_id, profile, &write, context)
}

/// Default (no-account) build: the write was authorized by the ladder, but no live
/// transport is linked, so refuse cleanly rather than pretend it executed.
#[cfg(not(feature = "live"))]
#[allow(clippy::too_many_arguments)]
fn query_write_execute_dispatch(
    format: OutputFormat,
    request_id: String,
    profile: String,
    _sql: &str,
    grant: &WriteAuthorization,
    _confirmed: bool,
    _bindings: Option<&BTreeMap<String, query_options::QueryBinding>>,
    _context: &write_context::WriteContext,
) -> Outcome {
    let plan = grant.plan();
    live_transport_required_with_data(
        format,
        "query.write",
        "fsnow.query.write.v1",
        request_id,
        Some(profile),
        json_object(vec![
            ("write_intent_authorized", Json::Bool(true)),
            ("execution_enabled", Json::Bool(false)),
            (
                "statement_kind",
                json_string(plan.statement_kind.as_token()),
            ),
            (
                "idempotency_request_id",
                json_string(plan.receipt.request_id.as_str().to_string()),
            ),
            (
                "requires",
                json_array(vec![
                    json_string("live SQL API transport (build with --features live)"),
                    json_string("profile credential handles"),
                ]),
            ),
        ]),
        vec!["franken-snowflake query plan --profile <profile> --sql <sql> --json".to_string()],
    )
}

/// Live build: run an `INFORMATION_SCHEMA.TABLES` discovery scan. `parse_catalog`
/// guarantees `database`/`schema` are present, so `unwrap_or_default` only ever
/// yields the supplied values.
#[cfg(feature = "live")]
fn catalog_scan_dispatch(
    format: OutputFormat,
    request_id: String,
    profile: String,
    database: Option<String>,
    schema: Option<String>,
    require_live: bool,
    relations: RelationOptions,
) -> Outcome {
    live::run_catalog_scan_outcome(
        format,
        request_id,
        profile,
        database.unwrap_or_default(),
        schema.unwrap_or_default(),
        require_live,
        relations,
    )
}

/// Default (no-account) build: catalog discovery needs live transport, so refuse
/// cleanly rather than substitute fixture or empty data.
#[cfg(not(feature = "live"))]
fn catalog_scan_dispatch(
    format: OutputFormat,
    request_id: String,
    profile: String,
    database: Option<String>,
    schema: Option<String>,
    require_live: bool,
    relations: RelationOptions,
) -> Outcome {
    live_transport_required_with_data(
        format,
        "catalog.scan",
        "fsnow.catalog.scan.v1",
        request_id,
        Some(profile),
        json_object(vec![
            ("requested_database", option_json(database)),
            ("requested_schema", option_json(schema)),
            ("require_live", Json::Bool(require_live)),
            (
                "requested_relations",
                json_object(vec![
                    (
                        "max_view_refs",
                        Json::Number(
                            i64::try_from(relations.view_reference_limit).unwrap_or(i64::MAX),
                        ),
                    ),
                    (
                        "max_stage_refs",
                        Json::Number(
                            i64::try_from(relations.stage_format_limit).unwrap_or(i64::MAX),
                        ),
                    ),
                    ("tags", Json::Bool(relations.tags)),
                ]),
            ),
            (
                "requires",
                json_array(vec![
                    json_string("live SQL API transport (build with --features live)"),
                    json_string("profile credential handles"),
                ]),
            ),
            (
                "offline_alternatives",
                json_array(vec![
                    json_string(
                        "dataset inspect <dataset-id> (from a previous scan in the local store)",
                    ),
                    json_string(
                        "catalog graph <profile> --database <db> (from the local snapshot)",
                    ),
                ]),
            ),
        ]),
        vec![
            "franken-snowflake dataset inspect <dataset-id> --json".to_string(),
            "franken-snowflake query plan --profile <profile> --sql \"select 1\" --json"
                .to_string(),
        ],
    )
}

#[allow(clippy::too_many_arguments)]
fn refusal(
    format: OutputFormat,
    command_id: &'static str,
    output_contract_id: &'static str,
    request_id: String,
    profile_id: Option<String>,
    code: SnowflakeErrorCode,
    message: impl Into<String>,
    safe_next_commands: Vec<String>,
) -> Outcome {
    let mut envelope = base_envelope(
        false,
        "refusal",
        command_id,
        output_contract_id,
        request_id,
        json_object(vec![]),
    );
    // mfw: name the agent's real profile in the repair command rather than the
    // literal `<profile>` placeholder (captured before profile_id is moved into
    // the envelope). `<sql>` stays a placeholder — the refusing SQL is the caller's
    // to correct, and the safe_next_commands already carry the compacted SQL.
    let profile_label = profile_id.as_deref().unwrap_or("<profile>").to_string();
    envelope.profile_id = profile_id;
    envelope.error = Some(error_info(
        code,
        message,
        vec![json_string("local SQL safety check")],
    ));
    envelope.safe_next_commands = safe_next_commands;
    envelope.repair_commands = vec![format!(
        "franken-snowflake query plan --profile {profile_label} --sql <sql> --json"
    )];
    Outcome {
        status: code.exit_code(),
        body: Body::Envelope { envelope, format },
    }
}

#[allow(clippy::too_many_arguments)]
fn catalog_graph_outcome(
    format: OutputFormat,
    request_id: String,
    profile: String,
    database: Option<String>,
    schema: Option<String>,
    graph_output: GraphOutput,
    refresh: bool,
) -> Outcome {
    catalog_graph_dispatch(
        format,
        request_id,
        profile,
        database,
        schema,
        graph_output,
        refresh,
    )
}

/// Live build: render from the local snapshot when one exists (unless
/// `--refresh`), otherwise run a live scan first and render that.
#[cfg(feature = "live")]
#[allow(clippy::too_many_arguments)]
fn catalog_graph_dispatch(
    format: OutputFormat,
    request_id: String,
    profile: String,
    database: Option<String>,
    schema: Option<String>,
    graph_output: GraphOutput,
    refresh: bool,
) -> Outcome {
    live::run_catalog_graph_outcome(
        format,
        request_id,
        profile,
        database,
        schema,
        graph_output,
        refresh,
    )
}

/// Validate a passive handle command before credentials or network access.
fn query_handle_dispatch(
    format: OutputFormat,
    request_id: String,
    profile: Option<String>,
    statement_handle: String,
    status_only: bool,
    options: QueryHandleOptions,
) -> Outcome {
    let (command_id, contract_id) = handle_command_ids(status_only);
    let failure = |error: franken_snowflake_core::error::SnowflakeError| {
        refusal(
            format,
            command_id,
            contract_id,
            request_id.clone(),
            profile.clone(),
            error.code,
            &error.message,
            vec![format!(
                "franken-snowflake query {} <statement-handle> --profile <profile> --json",
                if status_only { "status" } else { "fetch" },
            )],
        )
    };
    if let Err(error) = query_options::validate_statement_handle(&statement_handle) {
        return failure(error);
    }
    if let Err(error) = query_options::parse_wait_timeout(options.wait_timeout.as_deref()) {
        return failure(error);
    }
    if let Err(error) = query_options::parse_limit(options.limit.as_deref()) {
        return failure(error);
    }
    if let Err(error) = query_options::parse_fetch_offset(options.offset.as_deref()) {
        return failure(error);
    }
    if let Some(hash) = options.source_receipt.as_deref()
        && let Err(error) = query_options::validate_source_receipt_hash(hash)
    {
        return failure(error);
    }
    let Some(ref profile_id) = profile else {
        return usage_error(
            format,
            command_id,
            contract_id,
            "Missing --profile for handle retrieval. Pass --profile <profile> or set FRANKEN_SNOWFLAKE_DEFAULT_PROFILE.",
            vec![
                "franken-snowflake query status <statement-handle> --profile <profile> --json"
                    .to_owned(),
            ],
            vec![],
        );
    };
    if !is_valid_profile_id(profile_id) {
        return failure(franken_snowflake_core::error::SnowflakeError::new(
            SnowflakeErrorCode::ProfileInvalid,
            "profile id must be 1-128 ASCII letters, digits, dot, dash, or underscore",
        ));
    }
    query_handle_live_dispatch(
        format,
        request_id,
        profile_id.clone(),
        statement_handle,
        status_only,
        options,
    )
}

#[cfg(feature = "live")]
fn query_handle_live_dispatch(
    format: OutputFormat,
    request_id: String,
    profile: String,
    statement_handle: String,
    status_only: bool,
    options: QueryHandleOptions,
) -> Outcome {
    live::run_query_handle_outcome(
        format,
        request_id,
        profile,
        statement_handle,
        status_only,
        &options,
    )
}

#[cfg(not(feature = "live"))]
fn query_handle_live_dispatch(
    format: OutputFormat,
    request_id: String,
    profile: String,
    statement_handle: String,
    status_only: bool,
    options: QueryHandleOptions,
) -> Outcome {
    let (command_id, contract_id) = handle_command_ids(status_only);
    live_transport_required_with_data(
        format,
        command_id,
        contract_id,
        request_id,
        Some(profile),
        json_object(vec![
            ("statement_handle", json_string(statement_handle)),
            ("passive", Json::Bool(true)),
            ("statements_submitted", Json::Number(0)),
            (
                "requested_options",
                json_object(vec![
                    ("wait_timeout", option_json(options.wait_timeout)),
                    ("source_receipt", option_json(options.source_receipt)),
                    ("limit", option_json(options.limit)),
                    ("offset", option_json(options.offset)),
                    ("raw_cells", Json::Bool(options.raw_cells)),
                    ("progress", Json::Bool(options.progress)),
                    ("require_live", Json::Bool(options.require_live)),
                ]),
            ),
        ]),
        vec!["franken-snowflake doctor --json".to_owned()],
    )
}

/// `query cancel`: the live build posts to the SQL API cancel endpoint.
#[cfg(feature = "live")]
fn query_cancel_dispatch(
    format: OutputFormat,
    request_id: String,
    profile: Option<String>,
    statement_handle: String,
) -> Outcome {
    let Some(profile) = profile else {
        return usage_error(
            format,
            "query.cancel",
            "fsnow.query.cancel.v1",
            "Missing --profile for `query cancel` (the cancel endpoint needs the profile's credentials). Pass --profile <profile> or set FRANKEN_SNOWFLAKE_DEFAULT_PROFILE.",
            vec![
                "franken-snowflake query cancel <statement-handle> --profile <profile> --json"
                    .to_string(),
            ],
            vec![],
        );
    };
    live::run_query_cancel_outcome(format, request_id, profile, statement_handle)
}

/// Live build: re-read a receipt's rows with RESULT_SCAN (reality-check bead L5).
#[cfg(feature = "live")]
fn receipt_refetch_dispatch(
    format: OutputFormat,
    request_id: String,
    receipt_hash: String,
    profile: Option<String>,
    limit: Option<String>,
    raw_cells: bool,
) -> Outcome {
    live::run_receipt_refetch_outcome(
        format,
        request_id,
        receipt_hash,
        profile,
        limit.as_deref(),
        raw_cells,
    )
}

/// Default (no-account) build: RESULT_SCAN needs the live transport.
#[cfg(not(feature = "live"))]
fn receipt_refetch_dispatch(
    format: OutputFormat,
    request_id: String,
    receipt_hash: String,
    profile: Option<String>,
    _limit: Option<String>,
    _raw_cells: bool,
) -> Outcome {
    live_transport_required_with_data(
        format,
        "receipt.refetch",
        "fsnow.receipt.refetch.v1",
        request_id,
        profile,
        json_object(vec![
            ("receipt_hash", json_string(receipt_hash)),
            (
                "requires",
                json_array(vec![
                    json_string("live SQL API transport (build with --features live)"),
                    json_string("profile credential handles"),
                ]),
            ),
        ]),
        vec!["franken-snowflake receipt show <receipt-hash> --json".to_string()],
    )
}

/// Default (no-account) build: no transport to reach the cancel endpoint.
#[cfg(not(feature = "live"))]
fn query_cancel_dispatch(
    format: OutputFormat,
    request_id: String,
    profile: Option<String>,
    statement_handle: String,
) -> Outcome {
    live_transport_required_with_data(
        format,
        "query.cancel",
        "fsnow.query.cancel.v1",
        request_id,
        profile,
        json_object(vec![
            ("statement_handle", json_string(statement_handle)),
            (
                "requires",
                json_array(vec![
                    json_string("live SQL API transport (build with --features live)"),
                    json_string("profile credential handles"),
                ]),
            ),
        ]),
        vec!["franken-snowflake query plan --profile <profile> --sql <sql> --json".to_string()],
    )
}

/// Default (no-account) build: render the lineage graph from the newest catalog
/// snapshot in the local store (populated by a live `catalog scan`); a scope that
/// was never scanned is a typed metadata error, never a fake empty graph.
#[cfg(not(feature = "live"))]
#[allow(clippy::too_many_arguments)]
fn catalog_graph_dispatch(
    format: OutputFormat,
    request_id: String,
    profile: String,
    database: Option<String>,
    schema: Option<String>,
    graph_output: GraphOutput,
    _refresh: bool,
) -> Outcome {
    catalog_surface::catalog_graph_from_store_outcome(
        format,
        request_id,
        profile,
        database,
        schema,
        graph_output,
    )
}

/// `query run --dataset`: without the live feature, compile the plan and refuse
/// execution with the compiled SQL in the envelope so nothing is hidden.
#[cfg(not(feature = "live"))]
fn dataset_run_dispatch(
    format: OutputFormat,
    request_id: String,
    spec: dataset_mode::DatasetQuerySpec,
    options: QueryRunOptions,
) -> Outcome {
    let planned = match dataset_mode::plan_dataset(
        format,
        "query.run",
        "fsnow.query.run.v2",
        &request_id,
        &spec,
        &options,
    ) {
        Ok(planned) => planned,
        Err(outcome) => return outcome,
    };
    let mut data = dataset_mode::plan_json(&planned);
    data.push((
        "requires",
        json_array(vec![
            json_string("live SQL API transport (build with --features live)"),
            json_string("profile credential handles"),
        ]),
    ));
    live_transport_required_with_data(
        format,
        "query.run",
        "fsnow.query.run.v2",
        request_id,
        Some(planned.profile.clone()),
        json_object(data),
        vec![dataset_mode::run_command_for(
            &spec,
            &planned.profile,
            &options,
        )],
    )
}

#[cfg(feature = "live")]
fn dataset_run_dispatch(
    format: OutputFormat,
    request_id: String,
    spec: dataset_mode::DatasetQuerySpec,
    options: QueryRunOptions,
) -> Outcome {
    live::run_dataset_query_outcome(format, request_id, spec, &options)
}

/// `dataset profile`: plan-only without the live feature (an `--execute` request
/// is reported, not silently dropped).
#[cfg(not(feature = "live"))]
fn dataset_profile_dispatch(
    format: OutputFormat,
    request_id: String,
    dataset_id: String,
    columns: &[String],
    execute: bool,
) -> Outcome {
    catalog_surface::dataset_profile_plan_outcome(format, request_id, dataset_id, columns, execute)
}

#[cfg(feature = "live")]
fn dataset_profile_dispatch(
    format: OutputFormat,
    request_id: String,
    dataset_id: String,
    columns: &[String],
    execute: bool,
) -> Outcome {
    if execute {
        live::dataset_profile_execute_outcome(format, request_id, dataset_id, columns)
    } else {
        catalog_surface::dataset_profile_plan_outcome(
            format, request_id, dataset_id, columns, false,
        )
    }
}

/// `export run`: local CSV/JSONL export of a live result (live build only).
#[cfg(not(feature = "live"))]
fn export_run_dispatch(
    format: OutputFormat,
    request_id: String,
    spec: catalog_surface::ExportPlanSpec,
    out: Option<String>,
    _sandbox_out: bool,
) -> Outcome {
    let mut profile = spec.profile;
    let mut data = vec![
        ("out", option_json(out)),
        ("format", option_json(spec.format)),
        (
            "requires",
            json_array(vec![
                json_string("live SQL API transport (build with --features live)"),
                json_string("profile credential handles"),
            ]),
        ),
    ];
    if let Some(dataset) = &spec.dataset {
        let planned = match dataset_mode::plan_dataset_export(
            format,
            &request_id,
            dataset,
            spec.max_rows.as_deref(),
        ) {
            Ok(planned) => planned,
            Err(outcome) => return outcome,
        };
        profile = Some(planned.profile.clone());
        data.extend(dataset_mode::plan_json(&planned));
    }
    live_transport_required_with_data(
        format,
        "export.run",
        "fsnow.export.run.v1",
        request_id,
        profile,
        json_object(data),
        vec![
            "franken-snowflake export plan --profile <profile> --sql <select> --location @stage/path --json"
                .to_string(),
        ],
    )
}

#[cfg(feature = "live")]
fn export_run_dispatch(
    format: OutputFormat,
    request_id: String,
    spec: catalog_surface::ExportPlanSpec,
    out: Option<String>,
    sandbox_out: bool,
) -> Outcome {
    live::export_run_outcome(format, request_id, spec, out, sandbox_out)
}

fn exit_code_json() -> Json {
    Json::Array(vec![
        exit_code_entry(0, "success, including empty-but-valid results"),
        exit_code_entry(1, "completed with non-fatal findings or warnings"),
        exit_code_entry(
            2,
            "refusal (safety block or reserved/unimplemented surface)",
        ),
        exit_code_entry(3, "credential or profile error"),
        exit_code_entry(4, "upstream Snowflake error"),
        exit_code_entry(5, "network or retry budget exhausted"),
        exit_code_entry(6, "query still running"),
        exit_code_entry(7, "local cache or metadata error"),
        exit_code_entry(64, "usage error"),
        exit_code_entry(74, "I/O error"),
    ])
}

fn error_registry_json() -> Json {
    Json::Array(
        SnowflakeErrorCode::ALL
            .iter()
            .copied()
            .map(|code| {
                let entry = code.entry();
                json_object(vec![
                    ("code", json_string(entry.stable_code)),
                    ("exit_code", Json::Number(i64::from(entry.exit_code.code()))),
                    ("description", json_string(entry.summary)),
                    ("retryable", Json::Bool(entry.retryable)),
                    ("policy_boundary", Json::Bool(entry.policy_boundary)),
                    (
                        "safe_next_commands",
                        string_array(
                            entry
                                .safe_next_commands
                                .iter()
                                .map(|cmd| (*cmd).to_string())
                                .collect(),
                        ),
                    ),
                    (
                        "repair_commands",
                        string_array(
                            entry
                                .repair_commands
                                .iter()
                                .map(|cmd| (*cmd).to_string())
                                .collect(),
                        ),
                    ),
                ])
            })
            .collect(),
    )
}

fn error_codes() -> Vec<String> {
    SnowflakeErrorCode::ALL
        .iter()
        .map(|code| code.stable_code().to_string())
        .collect()
}

fn exit_code_entry(code: i64, meaning: &'static str) -> Json {
    json_object(vec![
        ("code", Json::Number(code)),
        ("meaning", json_string(meaning)),
    ])
}

fn envelope_key_json() -> Json {
    string_array(vec![
        "ok".to_string(),
        "outcome_kind".to_string(),
        "command_id".to_string(),
        "output_contract_id".to_string(),
        "schema_version".to_string(),
        "data_source".to_string(),
        "profile_id".to_string(),
        "request_id".to_string(),
        "query_id".to_string(),
        "statement_handle".to_string(),
        "receipt_hash".to_string(),
        "started_at".to_string(),
        "finished_at".to_string(),
        "duration_ms".to_string(),
        "warnings".to_string(),
        "safe_next_commands".to_string(),
        "repair_commands".to_string(),
        "did_you_mean".to_string(),
        "budget_consumed".to_string(),
        "redactions_applied".to_string(),
        "data".to_string(),
        "error".to_string(),
    ])
}

fn first_commands() -> Vec<String> {
    vec![
        "franken-snowflake onboard --json".to_string(),
        "franken-snowflake capabilities --json".to_string(),
        "franken-snowflake agent-handbook --json".to_string(),
        "franken-snowflake robot-docs guide".to_string(),
        "franken-snowflake doctor --json".to_string(),
        "franken-snowflake selftest --json".to_string(),
        "franken-snowflake profile validate <profile> --json".to_string(),
        "franken-snowflake catalog databases <profile> --json".to_string(),
        "franken-snowflake catalog schemas <profile> --database <db> --json".to_string(),
        "franken-snowflake query plan --profile <profile> --sql \"select 1\" --json".to_string(),
        "franken-snowflake dataset describe-operator between --jsonschema".to_string(),
        "franken-snowflake catalog graph <profile> --database <db> --mermaid".to_string(),
        "franken-snowflake query cancel <statement-handle> --json".to_string(),
    ]
}

fn extract_output_format(raw_args: Vec<String>) -> (OutputFormat, bool, Vec<String>) {
    let mut output = OutputFormat::Json;
    let mut explicit_json = false;
    let mut filtered = Vec::new();
    for arg in raw_args {
        match arg.as_str() {
            "--json" => {
                explicit_json = true;
                output = OutputFormat::Json;
            }
            "--toon" => output = OutputFormat::Toon,
            "--no-color" => {}
            _ => filtered.push(arg),
        }
    }
    (output, explicit_json, filtered)
}

fn validate_known_flags(output: OutputFormat, args: &[String]) -> Result<(), Outcome> {
    let known = known_flags();
    let mut skip_next = false;
    for (index, arg) in args.iter().enumerate() {
        if skip_next {
            skip_next = false;
            continue;
        }

        if !arg.starts_with('-') {
            continue;
        }

        let flag_name = arg
            .split_once('=')
            .map_or(arg.as_str(), |(name, _value)| name);
        if known.iter().any(|flag| flag == flag_name) {
            if flag_name == "--require-live" && arg.contains('=') {
                return Err(usage_error(
                    output,
                    "help",
                    "fsnow.help.v1",
                    "`--require-live` takes no value; pass it bare.",
                    vec![
                        "franken-snowflake capabilities --json".to_string(),
                        "franken-snowflake query run --profile <profile> --sql <sql> --require-live --json"
                            .to_string(),
                    ],
                    vec![],
                ));
            }
            if flag_requires_value(flag_name) {
                if let Some((_, value)) = arg.split_once('=') {
                    if value.is_empty() {
                        return Err(missing_flag_value_outcome(output, flag_name));
                    }
                } else {
                    let Some(next) = args.get(index + 1) else {
                        return Err(missing_flag_value_outcome(output, flag_name));
                    };
                    if next.is_empty()
                        || (next.starts_with('-') && !flag_allows_flag_like_value(flag_name))
                    {
                        return Err(missing_flag_value_outcome(output, flag_name));
                    }
                    skip_next = true;
                }
            }
            continue;
        }

        return Err(error_outcome(
            output,
            "help",
            "fsnow.help.v1",
            CoreExitCode::Usage,
            "error",
            error_info(
                SnowflakeErrorCode::UsageError,
                format!("Unknown flag `{arg}`."),
                vec![json_string(format!("flag={arg}"))],
            ),
            vec!["franken-snowflake capabilities --json".to_string()],
            vec!["franken-snowflake --help".to_string()],
            did_you_mean(
                flag_name,
                &known.iter().map(String::as_str).collect::<Vec<_>>(),
            ),
        ));
    }

    Ok(())
}

fn missing_flag_value_outcome(output: OutputFormat, flag_name: &str) -> Outcome {
    usage_error(
        output,
        "help",
        "fsnow.help.v1",
        &format!("Missing value for `{flag_name}`."),
        vec![
            "franken-snowflake capabilities --json".to_string(),
            format!("franken-snowflake <command> {flag_name} <value> --json"),
        ],
        vec![],
    )
}

/// Every flag some command accepts, plus the global ones. The first,
/// command-independent pass ([`validate_known_flags`]: typos, missing values)
/// uses it; [`validate_command_flags`] then narrows to the parsed command's own
/// flags.
fn known_flags() -> Vec<String> {
    let mut flags: std::collections::BTreeSet<String> =
        ["--help", "-h", "--json", "--toon", "--no-color"]
            .map(String::from)
            .into();
    for spec in COMMAND_SPECS {
        flags.extend(command_flags(spec.id));
    }
    flags.into_iter().collect()
}

/// The capabilities-registry id of a parsed command (`None` for help).
fn command_id(command: &Command) -> Option<&'static str> {
    Some(match command {
        Command::Help => return None,
        Command::Onboard => "onboard",
        Command::Capabilities { .. } => "capabilities",
        Command::RobotDocsGuide => "robot-docs.guide",
        Command::AgentHandbook => "agent-handbook",
        Command::Doctor => "doctor",
        Command::Selftest => "selftest",
        Command::ProfileValidate { .. } => "profile.validate",
        Command::ProfileDoctor { .. } => "profile.doctor",
        Command::CatalogDatabases { .. } => "catalog.databases",
        Command::CatalogSchemas { .. } => "catalog.schemas",
        Command::CatalogScan { .. } => "catalog.scan",
        Command::CatalogGraph { .. } => "catalog.graph",
        Command::CatalogDiff { .. } => "catalog.diff",
        Command::DatasetInspect { .. } => "dataset.inspect",
        Command::DatasetProfile { .. } => "dataset.profile",
        Command::DatasetValidateManifest => "dataset.validate_manifest",
        Command::DatasetDescribeOperator { .. } => "dataset.describe_operator",
        Command::QueryPlan { .. } => "query.plan",
        Command::QueryRun { .. } => "query.run",
        Command::QuerySubmit { .. } => "query.submit",
        Command::QueryRecover { .. } => "query.recover",
        Command::QueryWrite { .. } => "query.write",
        Command::QueryCancel { .. } => "query.cancel",
        Command::QueryHandle { status_only, .. } => handle_command_ids(*status_only).0,
        Command::ReceiptList { .. } => "receipt.list",
        Command::ReceiptShow { .. } => "receipt.show",
        Command::ReceiptRefetch { .. } => "receipt.refetch",
        Command::CatalogQuery { query, .. } => query.command_id(),
        Command::CatalogSearch { .. } => "catalog.search",
        Command::ExportVerify { .. } => "export.verify",
        Command::ExportPlan { .. } => "export.plan",
        Command::ExportCopy { .. } => "export.copy",
        Command::ExportRun { .. } => "export.run",
        Command::ExportFetch { .. } => "export.fetch",
        Command::Tui { .. } => "tui",
        Command::McpServe { .. } => "mcp.serve",
        Command::TextIndex { .. } => "text.index",
        Command::TextSearch { .. } => "text.search",
        Command::TextFetch { .. } => "text.fetch",
    })
}

/// The flags a command accepts, derived from its documented inputs (the
/// capabilities `input_schema`), so the parser and the registry cannot drift:
/// a command accepts a flag exactly when its schema documents it.
fn command_flags(command_id: &str) -> Vec<String> {
    let mut flags = Vec::new();
    for spec in command_inputs(command_id) {
        // --json/--toon are global; positionals are not flags.
        if spec.name == "output" || spec.description.starts_with("positional:") {
            continue;
        }
        match (command_id, spec.name) {
            ("catalog.graph", "format") => flags.extend(["--mermaid", "--svg"].map(String::from)),
            ("catalog.diff", "base") => {
                flags.extend(["--base", "--base-snapshot"].map(String::from));
            }
            ("catalog.diff", "target") => {
                flags.extend(["--target", "--target-snapshot"].map(String::from));
            }
            (_, name) => flags.push(format!("--{}", name.replace('_', "-"))),
        }
    }
    flags
}

/// Refuse any flag the parsed command does not document (reality-check bead
/// C3): an irrelevant flag is a usage error, never silently ignored.
fn validate_command_flags(
    output: OutputFormat,
    command: &Command,
    args: &[String],
) -> Result<(), Outcome> {
    let Some(id) = command_id(command) else {
        return Ok(());
    };
    let accepted = command_flags(id);
    let mut skip_next = false;
    for arg in args {
        if skip_next {
            skip_next = false;
            continue;
        }
        if !arg.starts_with('-') {
            continue;
        }
        let flag_name = arg
            .split_once('=')
            .map_or(arg.as_str(), |(name, _value)| name);
        if accepted.iter().any(|flag| flag == flag_name) {
            skip_next = flag_requires_value(flag_name) && !arg.contains('=');
            continue;
        }
        let spec = COMMAND_SPECS.iter().find(|spec| spec.id == id);
        let display = id.replace('.', " ").replace('_', "-");
        let candidates: Vec<&str> = accepted.iter().map(String::as_str).collect();
        return Err(error_outcome(
            output,
            id,
            spec.map_or("fsnow.help.v1", |spec| spec.output_contract_id),
            CoreExitCode::Usage,
            "error",
            error_info(
                SnowflakeErrorCode::UsageError,
                format!(
                    "`{flag_name}` is not a flag of `{display}`; it accepts {}.",
                    if accepted.is_empty() {
                        "no flags besides --json/--toon".to_string()
                    } else {
                        accepted.join(", ")
                    }
                ),
                vec![
                    json_string(format!("flag={flag_name}")),
                    json_string(format!("command={id}")),
                ],
            ),
            vec![
                spec.map_or_else(
                    || "franken-snowflake --help".to_string(),
                    |spec| spec.invocation.to_string(),
                ),
                "franken-snowflake capabilities --json".to_string(),
            ],
            vec!["franken-snowflake --help".to_string()],
            did_you_mean(flag_name, &candidates),
        ));
    }
    Ok(())
}

fn flag_requires_value(flag: &str) -> bool {
    // `--http` is intentionally excluded: it is exclusive to `mcp serve`, which
    // owns its own missing-address/conflict diagnostics in `parse_mcp` (with the
    // `mcp.serve` command id). Treating it as a generic value-flag here made the
    // global validator emit a less precise `help`-scoped "Missing value for
    // `--http`" *before* `parse_mcp` could run, shadowing the specific message.
    matches!(
        flag,
        "--allow-origin"
            | "--allow-tool"
            | "--as-of"
            | "--bindings-env"
            | "--column"
            | "--command-id"
            | "--statement-handle"
            | "--source-receipt"
            | "--trace-id"
            | "--columns"
            | "--compression"
            | "--confirm"
            | "--database"
            | "--dataset"
            | "--entity"
            | "--file"
            | "--filter"
            | "--format"
            | "--from"
            | "--header"
            | "--id-column"
            | "--limit"
            | "--location"
            | "--max-file-size"
            | "--max-chars"
            | "--max-rows"
            | "--max-stage-refs"
            | "--name"
            | "--order-by"
            | "--offset"
            | "--summarize"
            | "--out"
            | "--profile"
            | "--query-id"
            | "--query-tag"
            | "--role"
            | "--schema"
            | "--select"
            | "--sql"
            | "--statement-timeout"
            | "--to"
            | "--wait-timeout"
            | "--version"
            | "--warehouse"
    )
}

fn flag_allows_flag_like_value(flag: &str) -> bool {
    matches!(flag, "--sql" | "--filter")
}

fn has_any(args: &[String], needles: &[&str]) -> bool {
    args.iter()
        .any(|arg| needles.iter().any(|needle| arg == needle))
}

fn has_flag(args: &[String], flag: &str) -> bool {
    args.iter().any(|arg| arg == flag)
}

fn flag_present(args: &[String], flag: &str) -> bool {
    args.iter().any(|arg| {
        arg == flag
            || arg
                .strip_prefix(flag)
                .is_some_and(|suffix| suffix.starts_with('='))
    })
}

fn value_after(args: &[String], flag: &str) -> Option<String> {
    value_after_inner(args, flag, false)
}

fn raw_value_after(args: &[String], flag: &str) -> Option<String> {
    value_after_inner(args, flag, true)
}

fn value_after_inner(args: &[String], flag: &str, allow_flag_like_value: bool) -> Option<String> {
    for (index, arg) in args.iter().enumerate() {
        if arg == flag {
            let value = args.get(index + 1)?;
            if !allow_flag_like_value && value.starts_with('-') {
                return None;
            }
            return Some(value.clone());
        }

        if let Some(value) = arg
            .strip_prefix(flag)
            .and_then(|suffix| suffix.strip_prefix('='))
        {
            return (!value.is_empty()).then(|| value.to_string());
        }
    }

    None
}

/// Environment variable that supplies a default profile when `--profile` (or the
/// positional profile argument) is omitted. This is intentionally distinct from
/// the internal `FRANKEN_SNOWFLAKE_PROFILE` env-prefix fallback used by credential
/// lookup (see [`profile_env_prefix`]); reusing that name would conflate the two.
const DEFAULT_PROFILE_ENV: &str = "FRANKEN_SNOWFLAKE_DEFAULT_PROFILE";

/// Read `FRANKEN_SNOWFLAKE_DEFAULT_PROFILE`, treating an unset OR empty value as
/// absent. Centralizing the env read behind one indirection keeps the resolution
/// policy unit-testable as the pure [`resolve_profile_with`] (the workspace forbids
/// `env::set_var` in tests under edition 2024, so the policy is tested directly).
fn default_profile_env() -> Option<String> {
    std::env::var(DEFAULT_PROFILE_ENV)
        .ok()
        .filter(|value| !value.is_empty())
}

/// Resolve the active profile for any command that needs one: an explicit
/// `--profile <p>` (or positional `<profile>`) wins; otherwise fall back to
/// `FRANKEN_SNOWFLAKE_DEFAULT_PROFILE`. Returns `None` only when neither source
/// provides one, which routes into the typed Missing-profile usage error.
fn resolve_profile(explicit: Option<String>) -> Option<String> {
    resolve_profile_with(explicit, default_profile_env())
}

/// Pure resolution policy behind [`resolve_profile`]: the explicit value wins,
/// else the supplied env value. Kept side-effect free so the precedence is
/// directly unit-testable without touching process environment.
fn resolve_profile_with(explicit: Option<String>, env_value: Option<String>) -> Option<String> {
    explicit.or(env_value)
}

/// The positional profile argument (`args[2]`) for the positional-profile commands
/// (`profile validate|doctor`, `catalog scan|graph`). A flag-like token (starting
/// with `-`) is treated as "no positional profile" so the slot can fall back to
/// `FRANKEN_SNOWFLAKE_DEFAULT_PROFILE` rather than being mistaken for the profile.
fn positional_profile(args: &[String]) -> Option<String> {
    args.get(2).filter(|value| !value.starts_with('-')).cloned()
}

/// Statement-boundary check on the shared core lexer
/// (`franken_snowflake_core::sql_lexer`), which understands `$$`-quoted strings,
/// quoted identifiers, `--`/`//`/`/* */` comments and `$`-bearing identifiers.
/// True for two or more statements, or a second top-level separator
/// (`select 1;;`, an empty statement). A single trailing `;` is allowed.
/// Structurally ambiguous SQL is refused separately by
/// [`ambiguous_sql_reason`], which callers check first.
fn has_multiple_statements(sql: &str) -> bool {
    let lexed = sql_lexer::lex(sql);
    let separators = lexed
        .significant()
        .filter(|token| token.kind == SqlTokenKind::Semicolon)
        .count();
    lexed.is_unreliable() || lexed.statement_count() > 1 || separators > 1
}

/// Why the SQL's statement boundaries cannot be trusted, if they cannot: an
/// unterminated quote/comment, or a nested block comment (whether Snowflake
/// nests `/* */` is undocumented, and the two readings disagree about where
/// statements start). Guards refuse such input instead of guessing.
fn ambiguous_sql_reason(sql: &str) -> Option<&'static str> {
    let lexed = sql_lexer::lex(sql);
    if lexed.unterminated {
        Some(
            "The SQL has an unterminated string, quoted identifier, `$$` string or block comment, so its statement boundaries are ambiguous; it is refused. Close every quote and comment.",
        )
    } else if lexed.ambiguous {
        Some(
            "The SQL nests a block comment (`/* ... /* ... */`); Snowflake's handling of nested comments is undocumented and the two readings disagree about which statements run, so it is refused. Remove the inner `/*`.",
        )
    } else {
        None
    }
}

/// A read-path side effect (a non-allowlisted `SYSTEM$` function such as
/// `SYSTEM$CANCEL_ALL_QUERIES`, or a sequence `NEXTVAL`), if the SQL has one.
fn read_side_effect(sql: &str) -> Option<String> {
    sql_lexer::read_side_effect(&sql_lexer::lex(sql))
}

fn side_effect_refusal_message(function: &str) -> String {
    format!(
        "`{}` has side effects (system functions outside the read-only allowlist can cancel queries, abort sessions or change objects, and NEXTVAL advances a sequence), so the read path refuses it. The allowlisted read-only SYSTEM$ functions (e.g. SYSTEM$TYPEOF, SYSTEM$CLUSTERING_INFORMATION, SYSTEM$WAIT) are accepted.",
        function.to_ascii_uppercase()
    )
}

/// True for a single trustworthy read statement with no side-effecting call.
fn is_select_like(sql: &str) -> bool {
    let lexed = sql_lexer::lex(sql);
    !lexed.is_unreliable()
        && sql_lexer::is_read_statement(&lexed)
        && sql_lexer::read_side_effect(&lexed).is_none()
}

fn compact_sql(sql: &str) -> String {
    sql.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn top_level_commands() -> Vec<&'static str> {
    vec![
        "capabilities",
        "onboard",
        "robot-docs",
        "agent-handbook",
        "doctor",
        "selftest",
        "profile",
        "catalog",
        "dataset",
        "query",
        "write",
        "receipt",
        "export",
        "tui",
        "mcp",
        "text",
    ]
}

fn did_you_mean(value: &str, candidates: &[&str]) -> Vec<String> {
    let mut matches = Vec::new();
    for candidate in candidates {
        if levenshtein(value, candidate) <= 2 {
            matches.push((*candidate).to_string());
        }
    }
    matches
}

fn levenshtein(a: &str, b: &str) -> usize {
    let b_len = b.chars().count();
    let mut prev: Vec<usize> = (0..=b_len).collect();
    let mut curr = vec![0; b_len + 1];

    for (i, ac) in a.chars().enumerate() {
        curr[0] = i + 1;
        for (j, bc) in b.chars().enumerate() {
            let substitution = if ac == bc { prev[j] } else { prev[j] + 1 };
            let insertion = curr[j] + 1;
            let deletion = prev[j + 1] + 1;
            curr[j + 1] = substitution.min(insertion).min(deletion);
        }
        prev.clone_from(&curr);
    }

    prev[b_len]
}

fn json_string(value: impl Into<String>) -> Json {
    Json::String(value.into())
}

fn json_array(values: Vec<Json>) -> Json {
    Json::Array(values)
}

fn json_object(entries: Vec<(&'static str, Json)>) -> Json {
    Json::Object(
        entries
            .into_iter()
            .map(|(key, value)| (key.to_string(), value))
            .collect(),
    )
}

/// Object with runtime-owned keys (column names, dataset ids, env handles).
fn json_object_owned(entries: Vec<(String, Json)>) -> Json {
    Json::Object(entries)
}

fn string_array(values: Vec<String>) -> Json {
    Json::Array(values.into_iter().map(Json::String).collect())
}

fn option_json(value: Option<String>) -> Json {
    match value {
        Some(value) => json_string(value),
        None => Json::Null,
    }
}

fn render_json(value: &Json) -> String {
    let mut out = String::new();
    render_json_into(value, &mut out);
    out
}

fn render_envelope(envelope: &Envelope, format: OutputFormat) -> String {
    let value = envelope_json(envelope);
    match format {
        OutputFormat::Json => render_json(&value),
        OutputFormat::Toon => render_toon_payload(&value),
    }
}

/// TOON escapes only `\\`, `"`, and the line breaks and tab; any other
/// control character in the payload (catalog and result data can hold ESC)
/// would reach the terminal raw, so such a payload is printed as JSON, which
/// escapes them all, with a note on stderr (reality-check bead oj0.42).
#[cfg(feature = "toon")]
fn render_toon_payload(value: &Json) -> String {
    if has_control_toon_cannot_escape(value) {
        use std::io::Write as _;
        let _ = writeln!(
            std::io::stderr().lock(),
            "--toon: the output holds control characters TOON cannot escape; printed as JSON"
        );
        return render_json(value);
    }
    render_toon(value)
}

#[cfg(feature = "toon")]
fn has_control_toon_cannot_escape(value: &Json) -> bool {
    let unescapable = |text: &str| {
        text.chars()
            .any(|character| character.is_control() && !matches!(character, '\n' | '\r' | '\t'))
    };
    match value {
        Json::String(text) => unescapable(text),
        Json::Array(items) => items.iter().any(has_control_toon_cannot_escape),
        Json::Object(entries) => entries
            .iter()
            .any(|(key, item)| unescapable(key) || has_control_toon_cannot_escape(item)),
        Json::Null | Json::Bool(_) | Json::Number(_) | Json::ExactNumber(_) => false,
    }
}

#[cfg(not(feature = "toon"))]
fn render_toon_payload(value: &Json) -> String {
    render_json(value)
}

fn render_json_into(value: &Json, out: &mut String) {
    match value {
        Json::Null => out.push_str("null"),
        Json::Bool(value) => out.push_str(if *value { "true" } else { "false" }),
        Json::Number(value) => out.push_str(&value.to_string()),
        Json::ExactNumber(value) => out.push_str(&value.to_string()),
        Json::String(value) => {
            out.push('"');
            out.push_str(&escape_json_string(value));
            out.push('"');
        }
        Json::Array(values) => {
            out.push('[');
            for (index, item) in values.iter().enumerate() {
                if index > 0 {
                    out.push(',');
                }
                render_json_into(item, out);
            }
            out.push(']');
        }
        Json::Object(entries) => {
            out.push('{');
            for (index, (key, item)) in entries.iter().enumerate() {
                if index > 0 {
                    out.push(',');
                }
                out.push('"');
                out.push_str(&escape_json_string(key));
                out.push_str("\":");
                render_json_into(item, out);
            }
            out.push('}');
        }
    }
}

fn escape_json_string(value: &str) -> String {
    let mut out = String::new();
    for ch in value.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            ch if ch.is_control() => out.push_str(&format!("\\u{:04x}", ch as u32)),
            ch => out.push(ch),
        }
    }
    out
}

#[cfg(feature = "toon")]
fn render_toon(value: &Json) -> String {
    let Some(payload) = toon_json_value(value) else {
        use std::io::Write as _;
        let _ = writeln!(
            std::io::stderr().lock(),
            "--toon: a number cannot be represented exactly in TOON; printed as JSON"
        );
        return render_json(value);
    };
    toon::encode(
        payload,
        Some(toon::EncodeOptions {
            indent: Some(1),
            delimiter: None,
            key_folding: None,
            flatten_depth: None,
            replacer: None,
        }),
    )
}

/// Rendered output from the shared CLI contract path.
///
/// MCP tools use this instead of reimplementing command behavior; the returned
/// `stdout` is exactly the deterministic envelope/body the CLI would print.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CliContractOutput {
    /// Numeric process-style exit code.
    pub exit_code: i32,
    /// Rendered stdout payload, without the trailing newline the binary adds.
    pub stdout: String,
    /// Rendered diagnostic line, when the CLI would write one to stderr.
    pub stderr: Option<String>,
}

/// Execute the existing CLI command contract and render its body.
#[must_use]
pub fn execute_cli_contract(args: Vec<String>) -> CliContractOutput {
    let outcome = execute(args);
    let exit_code = outcome.status.code();
    match outcome.body {
        Body::Envelope { envelope, format } => {
            let stderr = if envelope.ok {
                None
            } else {
                Some(match &envelope.error {
                    Some(error) => format!("{}: {}", error.code.stable_code(), error.message),
                    None => format!(
                        "{}: command failed",
                        SnowflakeErrorCode::Internal.stable_code()
                    ),
                })
            };
            let stdout = render_envelope(&envelope, format);
            CliContractOutput {
                exit_code,
                stdout,
                stderr,
            }
        }
        Body::Raw { data } => CliContractOutput {
            exit_code,
            stdout: data,
            stderr: None,
        },
    }
}

#[cfg(feature = "mcp")]
mod mcp_surface;
mod text_surface;
#[cfg(feature = "tui")]
mod tui_surface;

#[cfg(feature = "mcp")]
pub use mcp_surface::run_mcp_serve_process;

#[cfg(feature = "live")]
mod live;

// Used by `export run` (live); compiled for tests in every build.
#[cfg(any(feature = "live", test))]
mod export_path;

pub mod adapter;
mod bearer_profile;
mod catalog_navigation;
mod catalog_surface;
mod dataset_mode;
mod export_fetch;
mod export_verify;
mod health;
mod local_store;
mod query_options;
mod query_recover;
mod query_submit;
mod server_copy;
mod wif_profile;
mod write_context;

fn toon_output_available() -> bool {
    cfg!(feature = "toon")
}

fn mcp_surface_available() -> bool {
    cfg!(feature = "mcp")
}

// Feature flags must report what is ACTUALLY compiled into this binary, computed
// from this crate's own `cfg!`. Hardcoding them (the prior `false` literals) made
// `capabilities.feature_flags.live` lie when built `--features live`, so an agent
// reading capabilities would never attempt a live command that in fact works.
fn live_transport_available() -> bool {
    cfg!(feature = "live")
}

// Shared by `capabilities` and the `onboard` mega-command so the two surfaces
// can never drift on what this binary actually has compiled in. Every flag is
// computed with `cfg!`. `testkit` is the test-only `testkit-endpoint` feature
// (a loopback SQL API endpoint for the socket e2e); a release build reports
// false, and docs/RELEASE.md requires it.
/// The commit and toolchain this binary was built from (reality-check bead
/// H1; see `build.rs`). `dirty` is null when unknown. With `exe_hash`, also the
/// SHA-256 of the running executable, computed from inside the process so a
/// harness cannot compare a build against itself unnoticed.
fn build_identity_json(exe_hash: bool) -> Json {
    let features: Vec<String> = [
        ("live", live_transport_available()),
        ("mcp", mcp_surface_available()),
        ("tui", cfg!(feature = "tui")),
        ("toon", toon_output_available()),
        ("frankenpandas", cfg!(feature = "frankenpandas")),
        ("frankensearch", cfg!(feature = "frankensearch")),
        ("sqlite-store", cfg!(feature = "sqlite-store")),
        ("testkit-endpoint", cfg!(feature = "testkit-endpoint")),
    ]
    .into_iter()
    .filter(|(_, enabled)| *enabled)
    .map(|(name, _)| name.to_string())
    .collect();
    let mut fields = vec![
        ("version", json_string(env!("CARGO_PKG_VERSION"))),
        ("git_sha", json_string(BUILD_GIT_SHA)),
        (
            "source_digest",
            json_string(env!("FSNOW_BUILD_SOURCE_DIGEST")),
        ),
        (
            "dirty",
            match env!("FSNOW_BUILD_DIRTY") {
                "true" => Json::Bool(true),
                "false" => Json::Bool(false),
                _ => Json::Null,
            },
        ),
        ("target", json_string(env!("FSNOW_BUILD_TARGET"))),
        ("profile", json_string(env!("FSNOW_BUILD_PROFILE"))),
        ("rustc", json_string(env!("FSNOW_BUILD_RUSTC"))),
        ("features", string_array(features)),
    ];
    if exe_hash {
        fields.push((
            "exe_sha256",
            match current_exe_sha256() {
                Ok(digest) => json_string(digest),
                Err(error) => json_string(format!("unavailable: {error}")),
            },
        ));
    }
    json_object(fields)
}

/// The commit this binary was built from, or `unknown`.
pub(crate) const BUILD_GIT_SHA: &str = env!("FSNOW_BUILD_GIT_SHA");

fn current_exe_sha256() -> std::io::Result<String> {
    use std::io::Read as _;

    use sha2::{Digest, Sha256};
    let mut file = std::fs::File::open(std::env::current_exe()?)?;
    let mut hasher = Sha256::new();
    let mut buf = [0_u8; 64 * 1024];
    loop {
        let read = file.read(&mut buf)?;
        if read == 0 {
            break;
        }
        hasher.update(&buf[..read]);
    }
    Ok(hasher
        .finalize()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect())
}

fn feature_flags_json() -> Json {
    json_object(vec![
        ("live", Json::Bool(live_transport_available())),
        ("testkit", Json::Bool(cfg!(feature = "testkit-endpoint"))),
        ("mcp", Json::Bool(mcp_surface_available())),
        ("tui", Json::Bool(cfg!(feature = "tui"))),
        ("toon", Json::Bool(toon_output_available())),
        ("frankenpandas", Json::Bool(cfg!(feature = "frankenpandas"))),
        ("frankensearch", Json::Bool(cfg!(feature = "frankensearch"))),
        ("sqlite_store", Json::Bool(cfg!(feature = "sqlite-store"))),
    ])
}

fn output_mode_usage() -> &'static str {
    if toon_output_available() {
        "franken-snowflake <command> [--json|--toon]"
    } else {
        "franken-snowflake <command> [--json]"
    }
}

#[cfg(feature = "toon")]
fn exact_toon_number(number: &serde_json::Number) -> Option<f64> {
    let value = number.as_f64()?;
    let encoded = toon::encode::primitives::encode_primitive(
        &toon::StringOrNumberOrBoolOrNull::Number(value),
        ',',
    );
    franken_snowflake_core::typed::same_decimal_value(&number.to_string(), &encoded)
        .then_some(value)
}

#[cfg(feature = "toon")]
fn toon_json_value(value: &Json) -> Option<toon::JsonValue> {
    use toon::{JsonValue, StringOrNumberOrBoolOrNull as Primitive};
    Some(match value {
        Json::Null => JsonValue::Primitive(Primitive::Null),
        Json::Bool(value) => JsonValue::Primitive(Primitive::Bool(*value)),
        // Every integer in this range survives binary64 conversion exactly.
        Json::Number(value) if value.unsigned_abs() <= 1_u64 << 53 => {
            JsonValue::Primitive(Primitive::Number(*value as f64))
        }
        Json::Number(value) => JsonValue::Primitive(Primitive::Number(exact_toon_number(
            &serde_json::Number::from(*value),
        )?)),
        Json::ExactNumber(value) => {
            JsonValue::Primitive(Primitive::Number(exact_toon_number(value)?))
        }
        Json::String(value) => JsonValue::Primitive(Primitive::String(value.clone())),
        Json::Array(values) => {
            JsonValue::Array(values.iter().map(toon_json_value).collect::<Option<_>>()?)
        }
        Json::Object(entries) => JsonValue::Object(
            entries
                .iter()
                .map(|(key, value)| Some((key.clone(), toon_json_value(value)?)))
                .collect::<Option<_>>()?,
        ),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Parse a suggested command with the real POSIX shell, but capture its
    /// argument vector with `set --` instead of executing the connector.
    #[cfg(unix)]
    pub(super) fn shell_command_arguments(command: &str) -> Result<Vec<String>, String> {
        let output = std::process::Command::new("sh")
            .arg("-c")
            .arg(format!("set -- {command}\nprintf '%s\\000' \"$@\""))
            .output()
            .map_err(|error| error.to_string())?;
        if !output.status.success() {
            return Err(format!(
                "command did not parse: {}",
                String::from_utf8_lossy(&output.stderr)
            ));
        }
        let text = String::from_utf8(output.stdout).map_err(|error| error.to_string())?;
        let text = text
            .strip_suffix('\0')
            .ok_or_else(|| "argument vector was not NUL-terminated".to_owned())?;
        Ok(text.split('\0').map(str::to_owned).collect())
    }

    #[cfg(unix)]
    #[test]
    fn raw_query_hints_preserve_sql_and_shell_arguments() -> Result<(), String> {
        let profile = "demo ' $(printf changed) `printf changed`; #\nprofile";
        for sql in [
            "",
            " \nselect 'left  right' as value\n ",
            "select $$left\nright$$ as value",
            "select \"two  spaces\" from \"table's name\"",
            "select 1 -- offset\n+ 2",
            r#"select '$(printf changed)', '`printf changed`', '\\'; -- ;"#,
        ] {
            for (verb, command) in [
                ("plan", plan_hint(Some(profile), sql)),
                ("run", run_hint(Some(profile), sql)),
            ] {
                assert_eq!(
                    shell_command_arguments(&command)?,
                    vec![
                        "franken-snowflake",
                        "query",
                        verb,
                        "--profile",
                        profile,
                        "--sql",
                        sql,
                        "--json",
                    ]
                );
            }
            assert_eq!(
                shell_command_arguments(&write_hint(Some(profile), sql))?,
                vec![
                    "franken-snowflake",
                    "query",
                    "write",
                    "--profile",
                    profile,
                    "--sql",
                    sql,
                    "--dry-run",
                    "--json",
                ]
            );
        }
        assert_eq!(
            shell_command_arguments(&plan_example(None))?,
            vec![
                "franken-snowflake",
                "query",
                "plan",
                "--profile",
                "<profile>",
                "--sql",
                "select 1",
                "--json",
            ]
        );
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn successful_query_plan_emits_an_exact_runnable_followup() -> Result<(), String> {
        // A successful plan uses an executable profile id. Adversarial profile
        // quoting is covered independently by the command-quoting tests.
        let profile = "demo-profile";
        let sql = "select 'left  right; $(printf changed)' as \"quoted value\", $$a\nb$$ as value -- keep this newline\nfrom \"data's table\"";
        let outcome = execute(
            [
                "query",
                "plan",
                "--profile",
                profile,
                "--sql",
                sql,
                "--json",
            ]
            .into_iter()
            .map(str::to_owned)
            .collect(),
        );
        assert_eq!(outcome.status.code(), 0);
        let Body::Envelope { envelope, .. } = outcome.body else {
            return Err("query plan did not return an envelope".to_owned());
        };
        assert_eq!(envelope.safe_next_commands.len(), 1);
        assert_eq!(
            shell_command_arguments(&envelope.safe_next_commands[0])?,
            vec![
                "franken-snowflake",
                "query",
                "run",
                "--profile",
                profile,
                "--sql",
                sql,
                "--json",
            ]
        );
        Ok(())
    }

    #[test]
    fn server_copy_parses_semantic_selection_and_effective_execution_options() -> Result<(), String>
    {
        for verb in ["plan", "copy"] {
            let mut args = vec![
                "export",
                verb,
                "--dataset",
                "orders",
                "--entity",
                "tenant 1",
                "--from",
                "2024-01-01",
                "--to",
                "2024-12-31",
                "--as-of",
                "2025-01-01T00:00:00Z",
                "--select",
                "EVENT_DATE,VALUE",
                "--filter",
                r#"{"column":"VALUE","op":"gte","value":42}"#,
                "--limit",
                "2000000",
                "--location",
                "@exports/selected",
                "--format",
                "parquet",
                "--compression",
                "snappy",
                "--role",
                "ANALYST",
                "--warehouse",
                "EXPORT_WH",
                "--statement-timeout",
                "600",
                "--query-tag",
                "selected-export",
                "--json",
            ];
            if verb == "copy" {
                args.extend(["--dry-run", "--progress"]);
            }
            let invocation = parse_invocation(args.into_iter().map(str::to_owned).collect())
                .map_err(|outcome| format!("{outcome:?}"))?;
            let (spec, options) = match invocation.command {
                Command::ExportPlan { spec, options } => {
                    assert_eq!(verb, "plan");
                    (spec, options)
                }
                Command::ExportCopy {
                    spec,
                    options,
                    dry_run,
                    confirm,
                } => {
                    assert_eq!(verb, "copy");
                    assert!(dry_run);
                    assert!(confirm.is_none());
                    (spec, options)
                }
                other => return Err(format!("wrong server COPY dispatch: {other:?}")),
            };
            assert!(
                spec.profile.is_none(),
                "a global default cannot override dataset authority"
            );
            let dataset = spec.dataset.ok_or("missing dataset source")?;
            assert_eq!(dataset.dataset_id, "orders");
            assert_eq!(dataset.entity.as_deref(), Some("tenant 1"));
            assert_eq!(dataset.limit.as_deref(), Some("2000000"));
            assert_eq!(dataset.select, ["EVENT_DATE", "VALUE"]);
            assert_eq!(options.role.as_deref(), Some("ANALYST"));
            assert_eq!(options.warehouse.as_deref(), Some("EXPORT_WH"));
            assert_eq!(options.statement_timeout.as_deref(), Some("600"));
            assert_eq!(options.query_tag.as_deref(), Some("selected-export"));
            assert_eq!(spec.location.as_deref(), Some("@exports/selected"));
            assert_eq!(spec.compression.as_deref(), Some("snappy"));
        }
        Ok(())
    }

    #[test]
    fn server_copy_rejects_conflicting_sources_and_local_export_controls() {
        for verb in ["plan", "copy"] {
            for flags in [
                vec!["--dataset", "orders", "--sql", "SELECT 1"],
                vec!["--dataset", "orders", "--query-id", "old-query"],
                vec!["--dataset", "orders", "--bindings-env", "EXTERNAL_VALUES"],
                vec![
                    "--query-id",
                    "old-query",
                    "--bindings-env",
                    "EXTERNAL_VALUES",
                ],
                vec!["--sql", "SELECT 1", "--limit", "10"],
                vec!["--sql", "SELECT 1", "--entity", "tenant"],
                vec!["--dataset", "orders", "--max-rows", "10"],
                vec!["--dataset", "orders", "--out", "local.csv"],
                vec!["--dataset", "orders", "--raw-cells"],
                vec!["--dataset", "orders", "--allow-multiple-statements"],
                vec!["--dataset", "orders", "--sandbox-out"],
            ] {
                let mut args = vec!["export".to_owned(), verb.to_owned()];
                args.extend(flags.into_iter().map(str::to_owned));
                args.extend(["--location".to_owned(), "@exports/selection".to_owned()]);
                assert!(parse_invocation(args.clone()).is_err(), "{args:?}");
            }
        }
        for flag in ["--dry-run", "--progress", "--confirm=token"] {
            assert!(
                parse_invocation(
                    [
                        "export",
                        "plan",
                        "--sql",
                        "SELECT 1",
                        "--location",
                        "@exports/a",
                        flag
                    ]
                    .into_iter()
                    .map(str::to_owned)
                    .collect()
                )
                .is_err()
            );
        }
    }

    #[test]
    fn dataset_export_parser_preserves_selection_and_rejects_ignored_flags() -> Result<(), String> {
        let filter = r#"{"column":"AMOUNT","op":"gte","value":"12345678901234567890.123"}"#;
        let invocation = parse_invocation(
            [
                "export",
                "run",
                "--dataset",
                "orders",
                "--entity",
                "customer ' 1",
                "--from",
                "2024-01-01",
                "--to",
                "2024-12-31",
                "--as-of",
                "2025-01-01T00:00:00Z",
                "--select",
                "EVENT_DATE,AMOUNT",
                "--filter",
                filter,
                "--limit",
                "100",
                "--max-rows",
                "200",
                "--out",
                "orders.jsonl.gz",
                "--format",
                "jsonl",
                "--compression",
                "gzip",
                "--sandbox-out",
                "--json",
            ]
            .into_iter()
            .map(str::to_owned)
            .collect(),
        )
        .map_err(|error| format!("{error:?}"))?;
        let Command::ExportRun {
            spec,
            out,
            sandbox_out,
        } = invocation.command
        else {
            return Err("dataset source did not select export run".to_owned());
        };
        // A global default must never become an explicit dataset-profile override.
        assert!(spec.profile.is_none());
        assert_eq!(out.as_deref(), Some("orders.jsonl.gz"));
        assert!(sandbox_out);
        assert_eq!(spec.max_rows.as_deref(), Some("200"));
        let dataset = spec.dataset.ok_or("missing dataset source")?;
        assert!(dataset.profile.is_none());
        assert_eq!(dataset.dataset_id, "orders");
        assert_eq!(dataset.entity.as_deref(), Some("customer ' 1"));
        assert_eq!(dataset.from.as_deref(), Some("2024-01-01"));
        assert_eq!(dataset.to.as_deref(), Some("2024-12-31"));
        assert_eq!(dataset.as_of.as_deref(), Some("2025-01-01T00:00:00Z"));
        assert_eq!(dataset.select, ["EVENT_DATE", "AMOUNT"]);
        assert_eq!(dataset.filter.as_deref(), Some(filter));
        assert_eq!(dataset.limit.as_deref(), Some("100"));
        for flags in [
            vec!["--dataset", "orders", "--sql", "select 1"],
            vec!["--dataset", "orders", "--query-id", "qid"],
            vec!["--sql", "select 1", "--entity", "customer"],
            vec!["--sql", "select 1", "--limit", "10"],
            vec!["--query-id", "qid", "--filter", filter],
            vec!["--dataset", "orders", "--bindings-env", "UNUSED_BINDINGS"],
            vec!["--dataset", "orders", "--select", ","],
            vec!["--dataset", "orders", "--select", " , "],
            vec!["--dataset", "orders", "--select", " "],
        ] {
            let mut args = vec!["export".to_owned(), "run".to_owned()];
            args.extend(flags.into_iter().map(str::to_owned));
            assert!(parse_invocation(args).is_err());
        }
        Ok(())
    }

    #[test]
    fn dataset_export_refuses_missing_selection_and_cap_values() {
        for flag in [
            "--dataset",
            "--entity",
            "--filter",
            "--limit",
            "--max-rows",
            "--from",
            "--to",
            "--as-of",
            "--select",
        ] {
            for value_args in [
                vec![format!("{flag}=")],
                vec![flag.to_owned(), String::new()],
                vec![flag.to_owned()],
            ] {
                let mut args: Vec<String> = [
                    "export",
                    "run",
                    "--dataset",
                    "orders",
                    "--out",
                    "orders.csv",
                ]
                .into_iter()
                .map(str::to_owned)
                .collect();
                args.extend(value_args);
                let error = parse_invocation(args).expect_err("empty values must be refused");
                let Body::Envelope { envelope, .. } = error.body else {
                    panic!("missing flag value must return an error envelope");
                };
                let error = envelope.error.expect("missing-value diagnostic");
                assert!(
                    error
                        .message
                        .contains(&format!("Missing value for `{flag}`")),
                    "{}",
                    error.message
                );
            }
        }

        let args = [
            "export",
            "run",
            "--dataset",
            "orders",
            "--max-rows",
            "--out",
            "orders.csv",
        ]
        .into_iter()
        .map(str::to_owned)
        .collect();
        assert!(parse_invocation(args).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn export_plan_emits_exact_sql_in_its_execution_command() -> Result<(), String> {
        let profile = "demo-prod_1.0";
        let sql = "select 'left  right; $(printf changed)' as value, $$a\nb$$ as other";
        let outcome = execute(
            [
                "export",
                "plan",
                "--profile",
                profile,
                "--sql",
                sql,
                "--location",
                "@exports/safe",
                "--json",
            ]
            .into_iter()
            .map(str::to_owned)
            .collect(),
        );
        assert_eq!(outcome.status.code(), 0, "{outcome:?}");
        let Body::Envelope { envelope, .. } = outcome.body else {
            return Err("export plan did not return an envelope".to_owned());
        };
        let value: serde_json::Value =
            serde_json::from_str(&render_json(&envelope_json(&envelope)))
                .map_err(|error| error.to_string())?;
        let plan_sql = value["data"]["plan_sql"]
            .as_str()
            .ok_or_else(|| "missing export SQL".to_owned())?;
        let command = value["data"]["execute_with"]["command"]
            .as_str()
            .ok_or_else(|| "missing export execution command".to_owned())?;
        assert_eq!(
            shell_command_arguments(command)?,
            vec![
                "franken-snowflake",
                "query",
                "write",
                "--profile",
                profile,
                "--sql",
                plan_sql,
                "--json",
            ]
        );
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn secret_sql_hints_withhold_values_without_shell_redirection() -> Result<(), String> {
        let sql = "select 'ghp_followupSecret0123' as credential_value";
        for command in [
            plan_hint(Some("demo"), sql),
            run_hint(Some("demo"), sql),
            write_hint(Some("demo"), sql),
        ] {
            assert!(!command.contains("ghp_followupSecret0123"));
            let arguments = shell_command_arguments(&command)?;
            assert_eq!(
                arguments.get(6).map(String::as_str),
                Some("<the same SQL; its secret values are not echoed>")
            );
        }
        Ok(())
    }

    fn envelope_for(args: &[&str]) -> Json {
        match execute(args.iter().map(|arg| (*arg).to_string()).collect()).body {
            Body::Envelope { envelope, .. } => envelope_json(&envelope),
            Body::Raw { data } => json_object(vec![("raw", json_string(data))]),
        }
    }

    fn error_code_for(args: &[&str]) -> Option<&'static str> {
        match execute(args.iter().map(|arg| (*arg).to_string()).collect()).body {
            Body::Envelope { envelope, .. } => envelope.error.map(|error| error.code.stable_code()),
            Body::Raw { .. } => None,
        }
    }

    #[test]
    fn capabilities_input_schemas_describe_every_command_and_flag() -> Result<(), String> {
        let rendered = render_json(&envelope_for(&["capabilities", "--json"]));
        let parsed: serde_json::Value =
            serde_json::from_str(&rendered).map_err(|e| e.to_string())?;
        let commands = parsed["data"]["commands"]
            .as_array()
            .ok_or_else(|| "commands array missing".to_string())?;
        assert_eq!(commands.len(), COMMAND_SPECS.len());
        let mut documented = std::collections::BTreeSet::new();
        for command in commands {
            let schema = &command["input_schema"];
            assert_eq!(
                schema["$schema"],
                "https://json-schema.org/draft/2020-12/schema"
            );
            let properties = schema["properties"]
                .as_object()
                .ok_or_else(|| "properties object missing".to_string())?;
            assert!(
                !properties.is_empty(),
                "{} has an empty input schema",
                command["command_id"]
            );
            for name in properties.keys() {
                documented.insert(name.replace('_', "-"));
            }
            if let Some(required) = schema["required"].as_array() {
                for req in required {
                    if let Some(name) = req.as_str() {
                        assert!(properties.contains_key(name));
                    }
                }
            }
        }
        // Every flag the parser reads is accepted by some command. A flag the
        // parser reads but no schema documents is unreachable: the validator
        // refuses it first (catalog diff `--base` was, before 2026-09-24).
        let known = known_flags();
        let source = include_str!("lib.rs");
        for reader in [
            "value_after(args, \"",
            "value_after(&args, \"",
            "has_flag(args, \"",
            "has_flag(&args, \"",
            "flag_present(args, \"",
            "values_after(args, \"",
        ] {
            for (index, _) in source.match_indices(reader) {
                let rest = &source[index + reader.len()..];
                let flag = rest.split('"').next().unwrap_or_default();
                assert!(
                    known.iter().any(|known| known == flag),
                    "the parser reads `{flag}` but no command documents it"
                );
            }
        }
        Ok(())
    }

    /// Reality-check bead C3: every flag a command documents is accepted by
    /// that command's parser (no documented flag is unreachable).
    #[test]
    fn every_documented_flag_is_accepted_by_its_command() {
        for spec in COMMAND_SPECS {
            let mut words: Vec<String> = spec
                .id
                .split('.')
                .map(|word| word.replace('_', "-"))
                .collect();
            for input in command_inputs(spec.id) {
                if input.description.starts_with("positional:") {
                    words.push("demo".to_string());
                }
            }
            for flag in command_flags(spec.id) {
                let mut args = words.clone();
                args.push(flag.clone());
                if flag_requires_value(&flag) {
                    args.push("1".to_string());
                }
                if let Err(outcome) = parse_invocation(args.clone()) {
                    let rendered = match outcome.body {
                        Body::Envelope { envelope, .. } => render_json(&envelope_json(&envelope)),
                        Body::Raw { data } => data,
                    };
                    assert!(
                        !rendered.contains("is not a flag of")
                            && !rendered.contains("Unknown flag"),
                        "{args:?} was refused as an unknown flag: {rendered}"
                    );
                }
            }
        }
    }

    /// Reality-check bead C3: a flag another command owns is refused with exit
    /// 64 / FSNOW-1002 and suggestions from this command's own flags; it is
    /// never accepted and ignored.
    #[test]
    fn irrelevant_flags_are_refused_per_command() {
        let refused = |args: &[&str]| {
            let outcome = execute(args.iter().map(|arg| (*arg).to_string()).collect());
            let rendered = match &outcome.body {
                Body::Envelope { envelope, .. } => render_json(&envelope_json(envelope)),
                Body::Raw { data } => data.clone(),
            };
            (outcome.status.code(), rendered)
        };
        // The reality-check evidence invocation: ok:true with zero warnings before.
        let (code, rendered) = refused(&[
            "query",
            "plan",
            "--profile",
            "demo",
            "--sql",
            "select 1",
            "--out",
            "/tmp/x",
            "--format",
            "parquet",
            "--role",
            "X",
            "--execute",
            "--online",
            "--dry-run",
            "--json",
        ]);
        assert_eq!(code, 64, "{rendered}");
        assert!(rendered.contains("\"code\":\"FSNOW-1002\""), "{rendered}");
        assert!(
            rendered.contains("`--out` is not a flag of `query plan`"),
            "{rendered}"
        );
        assert!(rendered.contains("\"ok\":false"), "{rendered}");
        // Suggestions come from the command's own flags.
        let (code, rendered) = refused(&["query", "run", "--sql", "select 1", "--svg"]);
        assert_eq!(code, 64, "{rendered}");
        assert!(
            rendered.contains("\"did_you_mean\":[\"--sql\"]"),
            "{rendered}"
        );
        let (code, rendered) = refused(&["catalog", "graph", "demo", "--sql", "x"]);
        assert_eq!(code, 64, "{rendered}");
        assert!(
            rendered.contains("\"did_you_mean\":[\"--svg\"]"),
            "{rendered}"
        );
        for args in [
            &["capabilities", "--profile", "demo"][..],
            &["profile", "validate", "demo", "--online"],
            &[
                "catalog",
                "scan",
                "demo",
                "--database",
                "D",
                "--schema",
                "S",
                "--profile",
                "x",
            ],
            &["dataset", "inspect", "d1", "--execute"],
            &[
                "query",
                "write",
                "--profile",
                "p",
                "--sql",
                "delete from t",
                "--role",
                "R",
            ],
            &[
                "write",
                "--profile",
                "p",
                "--sql",
                "delete from t",
                "--limit",
                "5",
            ],
            &[
                "export",
                "run",
                "--profile",
                "p",
                "--sql",
                "select 1",
                "--out",
                "x.csv",
                "--location",
                "@s",
            ],
            &["mcp", "serve", "--stdio", "--profile", "p"],
        ] {
            let (code, rendered) = refused(args);
            assert_eq!(code, 64, "{args:?}: {rendered}");
            assert!(
                rendered.contains("is not a flag of"),
                "{args:?}: {rendered}"
            );
        }
        // catalog diff's documented --base/--target were unreachable before.
        let (_, rendered) = refused(&["catalog", "diff", "demo", "--base", "a", "--target", "b"]);
        assert!(!rendered.contains("Unknown flag"), "{rendered}");
        assert!(!rendered.contains("is not a flag of"), "{rendered}");
    }

    /// Persist a small fixture snapshot (one dataset, three columns) into the
    /// per-process test store so dataset-mode commands can resolve it.
    fn seed_fixture_dataset(dataset_id: &str) -> Result<(), String> {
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
            profile_fingerprint: "profile:demo".to_owned(),
            object_fingerprint: "snowflake-object:DB.PUBLIC.EVENTS".to_owned(),
            command_id: "test".to_owned(),
            trace_id: "test".to_owned(),
            redactions_applied: Vec::new(),
        };
        let field = |column: &str, role: FieldRole, dtype: DtypeClass| DatasetField {
            column: column.to_owned(),
            role,
            dtype,
            required: matches!(role, FieldRole::EntityKey | FieldRole::TimeIndex),
            role_confidence: RoleConfidence::Confirmed,
        };
        let manifest = DatasetManifest {
            id: dataset_id.to_owned(),
            profile: "demo".to_owned(),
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
            fields: vec![
                field("EVENT_DATE", FieldRole::TimeIndex, DtypeClass::Date),
                field("ENTITY_ID", FieldRole::EntityKey, DtypeClass::String),
                field("VALUE", FieldRole::Feature, DtypeClass::Number),
            ],
        };
        let column = |name: &str, ordinal: u32, snowflake_type: &str, dtype: DtypeClass| {
            ColumnCatalogEntry {
                dataset_id: dataset_id.to_owned(),
                database: "DB".to_owned(),
                schema: "PUBLIC".to_owned(),
                object: "EVENTS".to_owned(),
                column: name.to_owned(),
                ordinal,
                snowflake_type: snowflake_type.to_owned(),
                dtype_class: dtype,
                nullable: true,
                precision: None,
                scale: None,
                length: None,
                aliases: Vec::new(),
                comment: None,
                tags: Vec::new(),
                provenance: Some(provenance.clone()),
            }
        };
        let mut snapshot = CatalogSnapshot::empty(provenance.clone());
        snapshot.datasets.push(manifest.clone());
        snapshot.columns = vec![
            column("EVENT_DATE", 1, "DATE", DtypeClass::Date),
            column("ENTITY_ID", 2, "TEXT", DtypeClass::String),
            column("VALUE", 3, "FIXED", DtypeClass::Number),
        ];
        snapshot.operators = built_in_operator_catalog();
        let store = local_store::open_store().map_err(|e| format!("{e:?}"))?;
        let canonical = serde_json::to_string(&snapshot).map_err(|e| format!("{e:?}"))?;
        store
            .cache
            .insert_catalog_snapshot(franken_snowflake_cache::CatalogSnapshotRecord {
                snapshot_id: provenance.snapshot_id.clone(),
                profile_id: "demo".to_owned(),
                source_kind: "fixture".to_owned(),
                database_name: Some("DB".to_owned()),
                schema_name: Some("PUBLIC".to_owned()),
                captured_at_ms: 1,
                payload: franken_snowflake_cache::VerifiedPayload {
                    address: franken_snowflake_cache::ContentAddress::blake3(canonical.as_bytes()),
                    canonical,
                },
            })
            .map_err(|e| format!("{e:?}"))?;
        let manifest_json = serde_json::to_string(&manifest).map_err(|e| format!("{e:?}"))?;
        store
            .cache
            .upsert_dataset_manifest(franken_snowflake_cache::DatasetManifestRecord {
                dataset_id: dataset_id.to_owned(),
                profile_id: "demo".to_owned(),
                snapshot_id: Some(provenance.snapshot_id.clone()),
                database_name: "DB".to_owned(),
                schema_name: "PUBLIC".to_owned(),
                object_name: "EVENTS".to_owned(),
                rights_class: "restricted".to_owned(),
                default_limit: 1000,
                max_rows_without_export: 50_000,
                manifest: franken_snowflake_cache::VerifiedPayload {
                    address: franken_snowflake_cache::ContentAddress::blake3(
                        manifest_json.as_bytes(),
                    ),
                    canonical: manifest_json,
                },
                created_at_ms: 1,
            })
            .map_err(|e| format!("{e:?}"))?;
        Ok(())
    }

    #[test]
    fn dataset_mode_plans_pushed_down_sql_with_typed_bindings_from_the_store() -> Result<(), String>
    {
        let dataset_id = "db_public_events_b3_plantest";
        seed_fixture_dataset(dataset_id)?;

        // dataset inspect resolves what catalog scan persisted.
        let inspect = execute(vec![
            "dataset".to_string(),
            "inspect".to_string(),
            dataset_id.to_string(),
            "--json".to_string(),
        ]);
        assert_eq!(inspect.status.code(), 0);
        let rendered = match inspect.body {
            Body::Envelope { envelope, .. } => render_json(&envelope_json(&envelope)),
            Body::Raw { data } => data,
        };
        assert!(rendered.contains("\"data_source\":\"cache\""));
        assert!(rendered.contains("\"approx_row_count\":42"));
        assert!(rendered.contains("\"time_index\":[\"EVENT_DATE\"]"));

        // query plan --dataset compiles SQL with bindings, offline.
        let plan = execute(vec![
            "query".to_string(),
            "plan".to_string(),
            "--dataset".to_string(),
            dataset_id.to_string(),
            "--entity".to_string(),
            "E1".to_string(),
            "--from".to_string(),
            "2024-01-01".to_string(),
            "--to".to_string(),
            "2024-01-31".to_string(),
            "--select".to_string(),
            "EVENT_DATE,VALUE".to_string(),
            "--filter".to_string(),
            r#"{"column":"VALUE","op":"gt","value":10}"#.to_string(),
            "--limit".to_string(),
            "50".to_string(),
            "--json".to_string(),
        ]);
        assert_eq!(plan.status.code(), 0, "{plan:?}");
        let rendered = match plan.body {
            Body::Envelope { envelope, .. } => render_json(&envelope_json(&envelope)),
            Body::Raw { data } => data,
        };
        assert!(rendered.contains("\"mode\":\"dataset\""));
        assert!(rendered.contains("\"profile_id\":\"demo\""));
        assert!(
            rendered.contains("\\\"DB\\\".\\\"PUBLIC\\\".\\\"EVENTS\\\""),
            "{rendered}"
        );
        assert!(rendered.contains("WHERE"), "{rendered}");
        assert!(rendered.contains("LIMIT ?"), "{rendered}");
        assert!(
            !rendered.contains("'E1'"),
            "values are bound, never interpolated: {rendered}"
        );
        assert!(rendered.contains("\"value\":\"E1\""));
        assert!(rendered.contains("\"value\":\"2024-01-01\""));
        assert!(rendered.contains("\\\"VALUE\\\" > ?"), "{rendered}");
        assert!(rendered.contains("\"value\":\"10\""), "{rendered}");
        assert!(rendered.contains("\"predicate_filters\":1"), "{rendered}");
        assert!(rendered.contains("\"will_submit\":false"));

        // Unknown column: usage error with did_you_mean over the real columns.
        let bad = execute(vec![
            "query".to_string(),
            "plan".to_string(),
            "--dataset".to_string(),
            dataset_id.to_string(),
            "--select".to_string(),
            "EVENT_DAT".to_string(),
            "--json".to_string(),
        ]);
        assert_eq!(bad.status.code(), 64, "{bad:?}");
        let rendered = match bad.body {
            Body::Envelope { envelope, .. } => render_json(&envelope_json(&envelope)),
            Body::Raw { data } => data,
        };
        assert!(rendered.contains("FSNOW_COLUMN_UNKNOWN"), "{rendered}");
        assert!(
            rendered.contains("EVENT_DATE"),
            "did_you_mean names the real column: {rendered}"
        );

        // Mixing --sql and --dataset, or axis flags without --dataset, is refused.
        for args in [
            vec![
                "query",
                "plan",
                "--dataset",
                dataset_id,
                "--sql",
                "select 1",
            ],
            vec![
                "query",
                "run",
                "--profile",
                "demo",
                "--sql",
                "select 1",
                "--from",
                "2024-01-01",
            ],
        ] {
            let outcome = execute(args.iter().map(|a| (*a).to_string()).collect());
            assert_eq!(outcome.status.code(), 64, "{args:?}");
        }
        Ok(())
    }

    #[test]
    fn dataset_preflight_honors_session_controls_and_preserves_them_in_next_command()
    -> Result<(), String> {
        let dataset_id = "db_public_events_b3_session_plan";
        seed_fixture_dataset(dataset_id)?;
        let plan = |extra: &[&str]| -> Result<serde_json::Value, String> {
            let mut args = vec![
                "query",
                "plan",
                "--dataset",
                dataset_id,
                "--limit",
                "5",
                "--json",
            ];
            args.extend_from_slice(extra);
            let outcome = execute(args.into_iter().map(str::to_owned).collect());
            assert_eq!(outcome.status.code(), 0, "{outcome:?}");
            match outcome.body {
                Body::Envelope { envelope, .. } => {
                    serde_json::from_str(&render_json(&envelope_json(&envelope)))
                        .map_err(|error| error.to_string())
                }
                Body::Raw { data } => Err(format!("expected dataset envelope: {data}")),
            }
        };
        let options = [
            "--warehouse",
            "RUN_WH",
            "--role",
            "ANALYST",
            "--statement-timeout",
            "5",
            "--query-tag",
            "dataset job",
        ];
        let first = plan(&options)?;
        assert_eq!(first["data"]["session"]["warehouse"], "RUN_WH");
        assert_eq!(first["data"]["session"]["role"], "ANALYST");
        assert_eq!(first["data"]["session"]["database"], "DB");
        assert_eq!(first["data"]["guardrails"]["statement_timeout_seconds"], 5);
        assert_eq!(first["data"]["guardrails"]["query_tag"], "dataset job");
        assert_eq!(first["data"]["query_tag_policy"]["mode"], "fixed");
        assert_eq!(first["data"]["provider_network"], false);
        let command = first["safe_next_commands"][0]
            .as_str()
            .ok_or("run command missing")?;
        for retained in [
            "--warehouse RUN_WH",
            "--role ANALYST",
            "--statement-timeout 5",
            "--query-tag 'dataset job'",
        ] {
            assert!(command.contains(retained), "{command}");
        }
        assert_eq!(first["data"]["plan_id"], plan(&options)?["data"]["plan_id"]);
        let generated = plan(&[])?;
        assert_eq!(generated["data"]["plan_id"], plan(&[])?["data"]["plan_id"]);
        assert_eq!(generated["data"]["query_tag_policy"]["mode"], "generated");
        assert_ne!(generated["data"]["plan_id"], first["data"]["plan_id"]);
        Ok(())
    }

    #[test]
    fn dataset_json_filters_are_applied_or_refused_before_execution() -> Result<(), String> {
        let dataset_id = "db_public_events_b3_json_filter_regression";
        seed_fixture_dataset(dataset_id)?;
        for (filter, expected_sql, expected_count) in [
            (
                r#"{"column":"VALUE","op":"gt","value":42}"#,
                " WHERE \"VALUE\" > ? LIMIT ?",
                1,
            ),
            (
                r#"{"or":[{"column":"VALUE","op":"lt","value":10},{"column":"VALUE","op":"gt","value":90}]}"#,
                " WHERE (\"VALUE\" < ? OR \"VALUE\" > ?) LIMIT ?",
                2,
            ),
        ] {
            let outcome = execute(
                [
                    "query",
                    "plan",
                    "--dataset",
                    dataset_id,
                    "--filter",
                    filter,
                    "--json",
                ]
                .into_iter()
                .map(str::to_owned)
                .collect(),
            );
            assert_eq!(outcome.status.code(), 0, "{outcome:?}");
            let rendered = match outcome.body {
                Body::Envelope { envelope, .. } => render_json(&envelope_json(&envelope)),
                Body::Raw { data } => data,
            };
            let value: serde_json::Value =
                serde_json::from_str(&rendered).map_err(|error| error.to_string())?;
            assert!(
                value["data"]["sql"]
                    .as_str()
                    .is_some_and(|sql| sql.ends_with(expected_sql)),
                "{value}"
            );
            assert_eq!(
                value["data"]["pushdown"]["predicate_filters"],
                expected_count
            );
            assert_eq!(value["data"]["will_submit"], false);
        }

        for filter in [
            r#"{"column":"MISSING","op":"eq","value":42}"#,
            r#"{"column":"VALUE","op":"unknown","value":42}"#,
            r#"{"column":"VALUE","op":"gt","value":42,"typo":true}"#,
            r#"{"and":[{"column":"VALUE","op":"gt","value":42},{}]}"#,
            r#"{}"#,
        ] {
            for command in ["plan", "run"] {
                let outcome = execute(
                    [
                        "query",
                        command,
                        "--dataset",
                        dataset_id,
                        "--filter",
                        filter,
                        "--json",
                    ]
                    .into_iter()
                    .map(str::to_owned)
                    .collect(),
                );
                assert_eq!(outcome.status.code(), 64, "{command} {filter}: {outcome:?}");
            }
        }
        Ok(())
    }

    #[test]
    fn dataset_queries_use_the_recorded_profile_and_refuse_overrides() -> Result<(), String> {
        let dataset_id = "db_public_events_b3_profile_isolation";
        seed_fixture_dataset(dataset_id)?;
        for profile_args in [vec![], vec!["--profile", "demo"]] {
            let mut args = vec!["query", "plan", "--dataset", dataset_id, "--json"];
            args.extend(profile_args);
            let outcome = execute(args.into_iter().map(str::to_owned).collect());
            assert_eq!(outcome.status.code(), 0, "{outcome:?}");
            let rendered = match outcome.body {
                Body::Envelope { envelope, .. } => render_json(&envelope_json(&envelope)),
                Body::Raw { data } => data,
            };
            let value: serde_json::Value =
                serde_json::from_str(&rendered).map_err(|error| error.to_string())?;
            assert_eq!(value["profile_id"], "demo");
            assert_eq!(value["data"]["profile_id"], "demo");
            assert_eq!(value["data"]["will_submit"], false);
        }

        for command in ["plan", "run"] {
            let outcome = execute(
                [
                    "query",
                    command,
                    "--dataset",
                    dataset_id,
                    "--profile",
                    "other-profile",
                    "--json",
                ]
                .into_iter()
                .map(str::to_owned)
                .collect(),
            );
            assert_eq!(outcome.status.code(), 64, "{outcome:?}");
            let rendered = match outcome.body {
                Body::Envelope { envelope, .. } => render_json(&envelope_json(&envelope)),
                Body::Raw { data } => data,
            };
            assert!(rendered.contains("belongs to profile"), "{rendered}");
            assert!(rendered.contains("demo"), "{rendered}");
            assert!(rendered.contains("other-profile"), "{rendered}");
        }
        Ok(())
    }

    #[test]
    fn capabilities_lists_every_required_surface() {
        let rendered = render_json(&envelope_for(&["capabilities", "--json"]));
        assert!(rendered.contains("\"command_id\":\"capabilities\""));
        assert!(rendered.contains("\"command_id\":\"robot-docs.guide\""));
        assert!(rendered.contains("\"command_id\":\"agent-handbook\""));
        assert!(rendered.contains("\"command_id\":\"doctor\""));
        assert!(rendered.contains("\"command_id\":\"profile.validate\""));
        assert!(rendered.contains("\"command_id\":\"query.plan\""));
        assert!(rendered.contains("\"command_id\":\"query.run\""));
        assert!(rendered.contains("\"command_id\":\"query.cancel\""));
        assert!(rendered.contains("\"command_id\":\"mcp.serve\""));
        assert!(rendered.contains("franken-snowflake query [run] --profile"));
        if mcp_surface_available() {
            assert!(rendered.contains("\"mcp\":true"));
        } else {
            assert!(rendered.contains("\"mcp\":false"));
        }
        if toon_output_available() {
            assert!(rendered.contains("\"alternate_outputs\":[\"toon\"]"));
            assert!(rendered.contains("\"toon\":true"));
        } else {
            assert!(rendered.contains("\"alternate_outputs\":[]"));
            assert!(rendered.contains("\"toon\":false"));
        }
        assert!(rendered.contains("\"error_registry\""));
        assert!(rendered.contains("FSNOW-1002"));
    }

    // Regression for the `feature_flags` accuracy fix: the reported flags must
    // reflect what is actually compiled into THIS binary (via `cfg!`), never a
    // hardcoded literal. Previously `live`/`testkit`/`tui` were hardcoded
    // `false`, so a `--features live` build advertised `live:false` and an agent
    // would never attempt a live command that in fact works.
    #[test]
    fn capabilities_feature_flags_reflect_compiled_features() {
        let rendered = render_json(&envelope_for(&["capabilities", "--json"]));
        let expect = |flag: &str, on: bool| {
            assert!(
                rendered.contains(&format!("\"{flag}\":{on}")),
                "feature_flags.{flag} should be {on} for this build"
            );
        };
        expect("live", cfg!(feature = "live"));
        // `testkit` is the test-only loopback endpoint (`testkit-endpoint`).
        expect("testkit", cfg!(feature = "testkit-endpoint"));
        expect("tui", cfg!(feature = "tui"));
        expect("mcp", cfg!(feature = "mcp"));
        expect("toon", cfg!(feature = "toon"));
        expect("frankenpandas", cfg!(feature = "frankenpandas"));
        expect("frankensearch", cfg!(feature = "frankensearch"));
        expect("sqlite_store", cfg!(feature = "sqlite-store"));
    }

    // Regression for the short-alias surface: capabilities advertises the
    // `fsnow` binary alias so an agent can discover the short form.
    #[test]
    fn capabilities_advertises_fsnow_alias() {
        let rendered = render_json(&envelope_for(&["capabilities", "--json"]));
        assert!(rendered.contains("\"binary_aliases\":[\"fsnow\"]"));
    }

    // Regression for the `onboard` mega-command: a single call must return every
    // orientation slice an agent would otherwise fetch across four round-trips
    // (feature flags, exit codes, first commands, command list, health), with a
    // success envelope and exit 0.
    #[test]
    fn onboard_returns_all_orientation_slices_in_one_call() {
        let outcome = execute(vec!["onboard".to_string(), "--json".to_string()]);
        assert_eq!(
            outcome.status.code(),
            0,
            "onboard is read-only and must exit 0"
        );
        let rendered = render_json(&envelope_for(&["onboard", "--json"]));
        assert!(rendered.contains("\"command_id\":\"onboard\""));
        assert!(rendered.contains("\"feature_flags\""));
        assert!(rendered.contains("\"exit_codes\""));
        assert!(rendered.contains("\"first_commands\""));
        assert!(rendered.contains("\"getting_started\""));
        assert!(rendered.contains("\"health\""));
        assert!(rendered.contains("\"binary_aliases\":[\"fsnow\"]"));
        // It is also discoverable from the registry and listed first.
        let caps = render_json(&envelope_for(&["capabilities", "--json"]));
        assert!(caps.contains("\"command_id\":\"onboard\""));
    }

    // a3y: the safety pre-check runs before any live dispatch, so these hold under
    // both builds. A typo'd SELECT is "unrecognized", NOT "multiple statements".
    #[test]
    fn query_run_distinguishes_multi_statement_from_unrecognized_sql() {
        let typo = render_json(&envelope_for(&[
            "query",
            "run",
            "--profile",
            "demo",
            "--sql",
            "selcet 1",
        ]));
        assert!(typo.contains("is the read path"));
        assert!(typo.contains("query write"));
        assert!(!typo.contains("Multiple SQL statements"));
        let multi = render_json(&envelope_for(&[
            "query",
            "run",
            "--profile",
            "demo",
            "--sql",
            "select 1; select 2",
        ]));
        assert!(multi.contains("Multiple SQL statements are refused"));
        assert!(!multi.contains("is the read path"));
    }

    /// Reality-check bead L1: `--allow-multiple-statements` admits a batch
    /// of reads only; a mutation anywhere, bindings, or an empty statement is
    /// refused before any transport.
    #[test]
    fn a_batch_admits_reads_only() {
        let run = |sql: &str, extra: &[&str]| {
            let mut args = vec![
                "query",
                "run",
                "--profile",
                "demo",
                "--sql",
                sql,
                "--allow-multiple-statements",
            ];
            args.extend_from_slice(extra);
            (error_code_for(&args), render_json(&envelope_for(&args)))
        };
        let (code, rendered) = run("select 1; select 2;", &[]);
        assert!(
            !matches!(code, Some("FSNOW-3001" | "FSNOW-3002" | "FSNOW-1002")),
            "{rendered}"
        );
        let (code, rendered) = run("select 1; delete from t", &[]);
        assert_eq!(code, Some("FSNOW-3001"), "{rendered}");
        assert!(rendered.contains("statement 2 of 2"), "{rendered}");
        let (code, rendered) = run("select 1; select system$cancel_all_queries(1)", &[]);
        assert_eq!(code, Some("FSNOW-3001"), "{rendered}");
        assert!(rendered.contains("statement 2 of 2"), "{rendered}");
        let (code, _) = run("select 1;; select 2", &[]);
        assert_eq!(code, Some("FSNOW-3002"));
        let (code, rendered) = run(
            "select ?; select 2",
            &["--bindings-env", "FSNOW_TEST_BINDINGS"],
        );
        assert_eq!(code, Some("FSNOW-1002"), "{rendered}");
        assert!(rendered.contains("bindings"), "{rendered}");
        // One statement with the flag is a single statement.
        let (code, rendered) = run("select 1", &[]);
        assert!(
            !matches!(code, Some("FSNOW-3001" | "FSNOW-3002" | "FSNOW-1002")),
            "{rendered}"
        );
    }

    // mfw: the refusal's next/repair command names the agent's real profile, not
    // the literal `<profile>` placeholder.
    #[test]
    fn query_refusal_interpolates_actual_profile_into_next_command() {
        let rendered = render_json(&envelope_for(&[
            "query",
            "run",
            "--profile",
            "demo",
            "--sql",
            "drop table t",
        ]));
        assert!(rendered.contains("--profile demo"));
        assert!(!rendered.contains("--profile <profile>"));
    }

    // ynp F6: clean local readiness is exit 0 so an agent can `doctor && proceed`.
    #[test]
    fn doctor_and_selftest_exit_zero_when_local_checks_pass() {
        assert_eq!(
            execute(vec!["doctor".to_string(), "--json".to_string()])
                .status
                .code(),
            0
        );
        assert_eq!(
            execute(vec!["selftest".to_string(), "--json".to_string()])
                .status
                .code(),
            0
        );
    }

    // A structurally-valid profile whose required env handles are absent is a
    // finding (exit 1) that names the missing handle names in repair_commands;
    // an invalid id is a finding too. (Exit 0 requires ACCOUNT/USER/AUTH/
    // WAREHOUSE plus the lane secret handle to be present by name.)
    #[test]
    fn profile_validate_exit_code_reflects_validity() {
        let outcome = execute(vec![
            "profile".to_string(),
            "validate".to_string(),
            "demo".to_string(),
            "--json".to_string(),
        ]);
        assert_eq!(outcome.status.code(), 1);
        let rendered = match outcome.body {
            Body::Envelope { envelope, .. } => render_json(&envelope_json(&envelope)),
            Body::Raw { data } => data,
        };
        assert!(rendered.contains("export FRANKEN_SNOWFLAKE_DEMO_ACCOUNT=<value>"));
        assert!(rendered.contains("\"missing_required_handles\""));
        assert_eq!(
            execute(vec![
                "profile".to_string(),
                "validate".to_string(),
                "bad!id".to_string(),
                "--json".to_string(),
            ])
            .status
            .code(),
            1
        );
    }

    // No CLI surface is "reserved" any more: every verb either does its job or
    // returns a typed, actionable error. `export plan` without a location is a
    // usage error (64); an unknown dataset/receipt is a local metadata error (7).
    #[test]
    fn former_reserved_surfaces_now_return_actionable_typed_errors() {
        let outcome = execute(vec![
            "export".to_string(),
            "plan".to_string(),
            "--json".to_string(),
        ]);
        assert_eq!(outcome.status.code(), 64);
        let rendered = match outcome.body {
            Body::Envelope { envelope, .. } => render_json(&envelope_json(&envelope)),
            Body::Raw { data } => data,
        };
        assert!(rendered.contains("Missing --location"));
        assert!(!rendered.contains("FSNOW-9002"));

        for args in [
            vec!["dataset", "inspect", "nope_b3_ffff"],
            vec!["dataset", "profile", "nope_b3_ffff"],
            vec!["receipt", "show", "0000"],
        ] {
            let outcome = execute(args.iter().map(|a| (*a).to_string()).collect());
            assert_eq!(outcome.status.code(), 7, "{args:?}");
            let rendered = match outcome.body {
                Body::Envelope { envelope, .. } => render_json(&envelope_json(&envelope)),
                Body::Raw { data } => data,
            };
            assert!(rendered.contains("FSNOW-7002"), "{args:?}: {rendered}");
            assert!(rendered.contains("catalog scan") || rendered.contains("query run"));
        }

        // A working export plan renders real COPY INTO SQL with a content hash.
        let outcome = execute(vec![
            "export".to_string(),
            "plan".to_string(),
            "--sql".to_string(),
            "select 1".to_string(),
            "--location".to_string(),
            "@stg/run".to_string(),
            "--format".to_string(),
            "jsonl".to_string(),
            "--json".to_string(),
        ]);
        assert_eq!(outcome.status.code(), 0);
        let rendered = match outcome.body {
            Body::Envelope { envelope, .. } => render_json(&envelope_json(&envelope)),
            Body::Raw { data } => data,
        };
        assert!(rendered.contains("COPY INTO @stg/run FROM (SELECT OBJECT_CONSTRUCT_KEEP_NULL(*) FROM (select 1)) FILE_FORMAT = (TYPE = JSON"));
        assert!(rendered.contains("\"plan_hash\""));
        assert!(rendered.contains("query write --profile '<profile>' --sql"));
    }

    // The no-account build renders `catalog graph` from the local snapshot store;
    // a scope that was never scanned is a typed metadata error naming the scan
    // command, never an empty graph an agent could mistake for a real catalog.
    #[cfg(not(feature = "live"))]
    #[test]
    fn catalog_graph_refuses_cleanly_without_live_transport() {
        let outcome = execute(vec![
            "catalog".to_string(),
            "graph".to_string(),
            "demo".to_string(),
            "--database".to_string(),
            "FRANKEN_TEST".to_string(),
            "--json".to_string(),
        ]);
        assert_ne!(
            outcome.status.code(),
            0,
            "no-account catalog graph must refuse"
        );
        let rendered = match outcome.body {
            Body::Envelope { envelope, .. } => render_json(&envelope_json(&envelope)),
            Body::Raw { data } => data,
        };
        assert!(rendered.contains("\"command_id\":\"catalog.graph\""));
        assert!(rendered.contains("FSNOW-7002"));
        assert!(rendered.contains("catalog scan demo --database FRANKEN_TEST"));
        assert!(
            !rendered.contains("requires catalog scan fixtures"),
            "the misleading empty-graph stub must be gone"
        );
    }

    #[test]
    fn query_plan_refuses_multiple_statements() {
        let outcome = execute(vec![
            "query".to_string(),
            "plan".to_string(),
            "--profile".to_string(),
            "demo".to_string(),
            "--sql".to_string(),
            "select 1; select 2".to_string(),
        ]);
        assert_eq!(outcome.status.code(), 2);
        let rendered = match outcome.body {
            Body::Envelope { envelope, .. } => render_json(&envelope_json(&envelope)),
            Body::Raw { data } => data,
        };
        assert!(rendered.contains("FSNOW-3002"));
    }

    fn top_level_profile_id(args: &[&str]) -> Option<String> {
        match execute(args.iter().map(|arg| (*arg).to_string()).collect()).body {
            Body::Envelope { envelope, .. } => envelope.profile_id,
            Body::Raw { .. } => None,
        }
    }

    #[test]
    fn successful_query_plan_and_catalog_graph_carry_top_level_profile_id() {
        // Regression: the envelope contract defines `profile_id` as "Profile
        // used". Previously the success paths for `query plan` and `catalog graph`
        // surfaced the profile only inside `data`, leaving the top-level field
        // null exactly when the command succeeded — while their refusal paths set
        // it — so an agent keyed on `profile_id` lost it on success.
        assert_eq!(
            top_level_profile_id(&["query", "plan", "--profile", "demo", "--sql", "select 1"]),
            Some("demo".to_string()),
            "query plan success must set top-level profile_id"
        );
        assert_eq!(
            top_level_profile_id(&["catalog", "graph", "demo", "--json"]),
            Some("demo".to_string()),
            "catalog graph success must set top-level profile_id"
        );
        // The refusal path already set it; success must agree, not diverge.
        assert_eq!(
            top_level_profile_id(&[
                "query",
                "plan",
                "--profile",
                "demo",
                "--sql",
                "delete from t"
            ]),
            Some("demo".to_string()),
            "query plan refusal still sets top-level profile_id"
        );
    }

    #[test]
    fn cte_fronted_selects_are_read_but_cte_fronted_dml_is_not() {
        assert!(is_select_like("with cte as (select 1) select * from cte"));
        assert!(is_select_like(
            "with recursive cte as (select 1) select * from cte"
        ));
        assert!(is_select_like(
            "with cte(id) as (select 1), c2 as (select id from cte) select * from c2"
        ));

        assert!(!is_select_like(
            "with cte as (select 1) delete from t using cte where t.id = cte.id"
        ));
        assert!(!is_select_like(
            "with cte as (select 1) update t set id = 2 from cte"
        ));
        assert!(!is_select_like(
            "with cte as (select 1) insert into t select * from cte"
        ));
        assert!(!is_select_like(
            "with cte as (select 1) merge into t using cte on t.id = cte.id"
        ));
    }

    #[test]
    fn sql_keyword_scan_is_panic_free_on_non_ascii_input() {
        // `consume_sql_keyword` sliced a fixed byte length; a multi-byte char
        // straddling that offset panicked (`end byte index N is not a char
        // boundary`). These must all return cleanly, never abort the process.
        for sql in [
            "€€",
            "x€€ from t",
            "naïve select",
            "  /* π */ select 1",
            "señor",
            "用户 select",
        ] {
            // The point is the absence of a panic; the boolean is incidental.
            let _ = is_select_like(sql);
            let _ = has_multiple_statements(sql);
        }
        // A leading multi-byte run is not SELECT-like, and a genuine select with
        // a non-ASCII tail still parses as read.
        assert!(!is_select_like("€€ select"));
        assert!(is_select_like("select 'café' as c"));
    }

    #[test]
    fn has_multiple_statements_ignores_semicolons_in_strings_and_comments() {
        // A semicolon inside a string literal, a `--` line comment, or a `/* */`
        // block comment is NOT a statement separator; a single read statement that
        // happens to contain one must not be refused as multi-statement.
        for sql in [
            "select 1",
            "select 1;",
            "select 1 ;  ",
            "select ';'",
            "where name = 'a;b'",
            "select 1 -- trailing; comment",
            "select 1 // trailing; comment",
            "select /* a; b */ 1",
            "select 'don\\'t; do that' from t",
            "select 1; -- trailing comment only",
            "select \"weird;col\" from t",
            "select $$a;b$$ from t",
        ] {
            assert!(
                !has_multiple_statements(sql),
                "single statement wrongly flagged as multiple: {sql:?}"
            );
        }
        // Genuine separators (real content after a top-level `;`, or an empty
        // statement) must still be detected, and so must nested block comments,
        // whose statement boundaries are ambiguous (fail closed; these two used
        // to be accepted on the unverified assumption that comments nest).
        for sql in [
            "select 1; select 2",
            "select 1;;",
            "select 1; -- c\nselect 2",
            "insert into t values (1); select 1",
            "select /* /* inner; */ outer */ 1",
            "select /* /* inner */ ; outer */ 1",
        ] {
            assert!(
                has_multiple_statements(sql),
                "multiple statements not detected: {sql:?}"
            );
        }
    }

    #[test]
    fn cte_reads_with_column_lists_and_escapes_stay_reads() {
        // Replaces the old paren-skipper unit test: the shared lexer handles the
        // same escapes inside CTE bodies.
        assert!(is_select_like(
            "with x (a, b) as (select 'don\\'t', /* c; */ 1) select * from x"
        ));
        assert!(!is_select_like(
            "with x (a, b) as (select 'don\\'t', 1) delete from t"
        ));
    }

    #[test]
    fn numeric_envelopes_preserve_nested_identifiers_and_decimals() -> Result<(), serde_json::Error>
    {
        let source = r#"{"rows":[[18446744073709551615,12345678901234567890123456789012345678,0.1234567890123456789012345678,1e-400,1e400]]}"#;
        let original: serde_json::Value = serde_json::from_str(source)?;
        let envelope = Json::from_value(&original);
        assert_eq!(render_json(&envelope), original.to_string());
        #[cfg(feature = "toon")]
        {
            assert_eq!(render_toon_payload(&envelope), render_json(&envelope));
            let large_id = Json::Number(9_007_199_254_740_993);
            assert!(toon_json_value(&large_id).is_none());
            for number in ["9007199254740992", "1.2500", "2.5e-3"] {
                assert!(
                    toon_json_value(&Json::from_serde(serde_json::from_str(number)?)).is_some()
                );
            }
        }
        Ok(())
    }

    #[cfg(feature = "toon")]
    #[test]
    fn toon_renderer_uses_same_envelope_keys() {
        let envelope = envelope_for(&["agent-handbook", "--toon"]);
        let rendered = render_toon(&envelope);
        assert!(rendered.contains("ok: true"));
        assert!(rendered.contains("output_contract_id: fsnow.agent_handbook.v1"));
        assert!(rendered.contains("schema_version: fsnow.envelope.v1"));
        assert!(rendered.contains("exit_codes["));
        assert!(rendered.contains("error_registry["));
        assert!(!rendered.contains("\"ok\""));
    }

    #[cfg(feature = "toon")]
    #[test]
    fn toon_output_round_trips_to_same_logical_envelope() -> Result<(), String> {
        let envelope = envelope_for(&["capabilities", "--json"]);
        let rendered = render_toon(&envelope);
        let decoded = toon::try_decode(
            &rendered,
            Some(toon::DecodeOptions {
                indent: Some(1),
                strict: Some(true),
                expand_paths: None,
            }),
        )
        .map_err(|e| format!("{e:?}"))?;
        assert_eq!(Some(decoded), toon_json_value(&envelope));
        Ok(())
    }

    #[test]
    fn query_plan_redacts_secret_shaped_sql_preview() {
        let rendered = render_json(&envelope_for(&[
            "query",
            "plan",
            "--profile",
            "demo",
            "--sql",
            "select * from t where token = 'ghp_realSecret0123'",
        ]));
        assert!(rendered.contains("\"normalized_sql_preview\""));
        assert!(rendered.contains("[REDACTED]"));
        assert!(rendered.contains("\"redactions_applied\":[\"core.redact\"]"));
        assert!(!rendered.contains("ghp_realSecret0123"));
    }

    #[test]
    fn unknown_flag_redacts_secret_shaped_value_in_message_and_evidence() {
        let rendered = render_json(&envelope_for(&["doctor", "--tokn=ghp_realSecret0123"]));
        assert!(rendered.contains("Unknown flag `--tokn=[REDACTED]`."));
        assert!(rendered.contains("\"flag=--tokn=[REDACTED]\""));
        assert!(rendered.contains("\"redactions_applied\":[\"core.redact\"]"));
        assert!(!rendered.contains("ghp_realSecret0123"));
    }

    #[test]
    fn did_you_mean_catches_near_miss() {
        let suggestions = did_you_mean("capabilties", &["capabilities", "catalog"]);
        assert_eq!(suggestions, vec!["capabilities".to_string()]);
    }

    // Regression: the new top-level `onboard` verb must be a did_you_mean
    // candidate, so a typo suggests it like every other command.
    #[test]
    fn onboard_typo_suggests_onboard() {
        let outcome = execute(vec!["onbord".to_string(), "--json".to_string()]);
        assert_eq!(outcome.status.code(), 64);
        let rendered = match outcome.body {
            Body::Envelope { envelope, .. } => render_json(&envelope_json(&envelope)),
            Body::Raw { data } => data,
        };
        assert!(rendered.contains("\"did_you_mean\":[\"onboard\"]"));
    }

    #[test]
    fn unknown_flag_teaches_json_typo() {
        let outcome = execute(vec!["capabilities".to_string(), "--jsno".to_string()]);
        assert_eq!(outcome.status.code(), 64);
        let rendered = match outcome.body {
            Body::Envelope { envelope, .. } => render_json(&envelope_json(&envelope)),
            Body::Raw { data } => data,
        };
        assert!(rendered.contains("FSNOW-1002"));
        assert!(rendered.contains("--json"));
    }

    #[test]
    fn missing_global_flag_value_cannot_swallow_following_flags() {
        let outcome = execute(vec![
            "capabilities".to_string(),
            "--profile".to_string(),
            "--bogus".to_string(),
        ]);
        assert_eq!(outcome.status.code(), 64);
        let rendered = match outcome.body {
            Body::Envelope { envelope, .. } => render_json(&envelope_json(&envelope)),
            Body::Raw { data } => data,
        };
        assert!(rendered.contains("Missing value for `--profile`."));
        assert!(!rendered.contains("\"command_id\":\"capabilities\""));
    }

    #[test]
    fn help_value_is_not_misparsed_as_global_help() {
        let profile_validate = render_json(&envelope_for(&["profile", "validate", "help"]));
        assert!(profile_validate.contains("\"command_id\":\"profile.validate\""));
        assert!(profile_validate.contains("\"profile_id\":\"help\""));
        assert!(!profile_validate.contains("\"command_id\":\"help\""));

        let query_plan = render_json(&envelope_for(&[
            "query",
            "plan",
            "--profile",
            "help",
            "--sql",
            "select 1",
        ]));
        assert!(query_plan.contains("\"command_id\":\"query.plan\""));
        assert!(query_plan.contains("\"profile_id\":\"help\""));
        assert!(!query_plan.contains("\"command_id\":\"help\""));
    }

    #[cfg(feature = "toon")]
    #[test]
    fn parse_errors_keep_requested_toon_format() {
        let outcome = execute(vec![
            "profile".to_string(),
            "validate".to_string(),
            "--toon".to_string(),
        ]);
        let is_toon = match outcome.body {
            Body::Envelope { format, .. } => format == OutputFormat::Toon,
            Body::Raw { .. } => false,
        };
        assert!(is_toon);
    }

    #[cfg(not(feature = "toon"))]
    #[test]
    fn toon_requests_return_json_feature_refusal_when_encoder_is_absent() {
        let output = execute_cli_contract(vec!["capabilities".to_string(), "--toon".to_string()]);

        assert_eq!(output.exit_code, CoreExitCode::Usage.code());
        assert!(output.stdout.starts_with("{\"ok\":false"));
        assert!(output.stdout.contains("\"command_id\":\"help\""));
        assert!(output.stdout.contains("\"feature_enabled\":false"));
        assert!(output.stdout.contains("\"context\":\"toon\""));
        assert!(output.stdout.contains("TOON output is feature-gated"));
        assert_eq!(
            output.stderr.as_deref(),
            Some(
                "FSNOW-1002: TOON output is feature-gated and not linked in this CLI build; retry with --json or rebuild with the `toon` feature."
            )
        );
    }

    #[test]
    fn catalog_graph_rejects_conflicting_output_formats() {
        let mermaid_svg = execute(vec![
            "catalog".to_string(),
            "graph".to_string(),
            "demo".to_string(),
            "--mermaid".to_string(),
            "--svg".to_string(),
        ]);
        assert_eq!(mermaid_svg.status.code(), 64);
        let rendered = match mermaid_svg.body {
            Body::Envelope { envelope, .. } => render_json(&envelope_json(&envelope)),
            Body::Raw { data } => data,
        };
        assert!(rendered.contains("Conflicting catalog graph output formats"));
        assert!(
            rendered.contains("franken-snowflake catalog graph &lt;profile&gt; --toon")
                || rendered.contains("franken-snowflake catalog graph <profile> --toon")
        );

        let json_mermaid = execute(vec![
            "catalog".to_string(),
            "graph".to_string(),
            "demo".to_string(),
            "--json".to_string(),
            "--mermaid".to_string(),
        ]);
        assert_eq!(json_mermaid.status.code(), 64);
        let rendered = match json_mermaid.body {
            Body::Envelope { envelope, .. } => render_json(&envelope_json(&envelope)),
            Body::Raw { data } => data,
        };
        assert!(rendered.contains("Conflicting catalog graph output formats"));
        assert!(!rendered.starts_with("graph TD"));

        let toon_mermaid = execute(vec![
            "catalog".to_string(),
            "graph".to_string(),
            "demo".to_string(),
            "--toon".to_string(),
            "--mermaid".to_string(),
        ]);
        assert_eq!(toon_mermaid.status.code(), 64);
        assert!(
            matches!(
                toon_mermaid.body,
                Body::Envelope {
                    format: OutputFormat::Toon,
                    ..
                }
            ),
            "conflicting graph output must return an envelope, got {toon_mermaid:?}"
        );
    }

    // No-account build: `query run` reaches the local-safety-check stub. Under the
    // `live` feature this same invocation drives the real transport instead, so the
    // assertion is gated and a `live` companion below covers that lane.
    #[cfg(not(feature = "live"))]
    #[test]
    fn query_shorthand_maps_to_run_surface() {
        let outcome = execute(vec![
            "query".to_string(),
            "--profile".to_string(),
            "demo".to_string(),
            "--sql".to_string(),
            "select 1".to_string(),
        ]);
        let rendered = match outcome.body {
            Body::Envelope { envelope, .. } => render_json(&envelope_json(&envelope)),
            Body::Raw { data } => data,
        };
        assert!(rendered.contains("\"command_id\":\"query.run\""));
        assert!(rendered.contains("sql_accepted_by_local_safety_check"));
    }

    #[test]
    fn query_run_parses_binding_env_and_query_tag_without_exposing_values() -> Result<(), String> {
        let invocation = parse_invocation(vec![
            "query".to_owned(),
            "run".to_owned(),
            "--profile".to_owned(),
            "integration".to_owned(),
            "--sql".to_owned(),
            "select ?".to_owned(),
            "--bindings-env".to_owned(),
            "ACME_TYPED_BINDINGS_JSON".to_owned(),
            "--query-tag".to_owned(),
            "acme.trace.123".to_owned(),
        ])
        .map_err(|e| format!("{e:?}"))?;

        match invocation.command {
            Command::QueryRun { options, .. } => {
                assert_eq!(
                    options.bindings_env.as_deref(),
                    Some("ACME_TYPED_BINDINGS_JSON")
                );
                assert_eq!(options.query_tag.as_deref(), Some("acme.trace.123"));
            }
            other => {
                assert!(
                    matches!(other, Command::QueryRun { .. }),
                    "unexpected command: {other:?}"
                );
            }
        }
        Ok(())
    }

    // Live build, credential-less profile: `query` shorthand still maps to the run
    // surface, but with no creds it must produce a typed refusal/error and NEVER
    // substitute fixture/empty data (`data_source:live` only appears on a real
    // success). This runs without network because credential resolution fails first.
    #[cfg(feature = "live")]
    #[test]
    fn query_shorthand_maps_to_run_surface_live() {
        let outcome = execute(vec![
            "query".to_string(),
            "--profile".to_string(),
            "no_creds_profile".to_string(),
            "--sql".to_string(),
            "select 1".to_string(),
        ]);
        assert_ne!(
            outcome.status.code(),
            0,
            "credential-less run must not succeed"
        );
        let rendered = match outcome.body {
            Body::Envelope { envelope, .. } => render_json(&envelope_json(&envelope)),
            Body::Raw { data } => data,
        };
        assert!(rendered.contains("\"command_id\":\"query.run\""));
        assert!(
            !rendered.contains("\"data_source\":\"live\""),
            "must never claim live data without credentials (no fixture substitution)"
        );
        assert!(rendered.contains("\"ok\":false"));
    }

    #[test]
    fn query_plan_requires_profile() {
        let outcome = execute(vec![
            "query".to_string(),
            "plan".to_string(),
            "--sql".to_string(),
            "select 1".to_string(),
        ]);
        assert_eq!(outcome.status.code(), 64);
        let rendered = match outcome.body {
            Body::Envelope { envelope, .. } => render_json(&envelope_json(&envelope)),
            Body::Raw { data } => data,
        };
        assert!(rendered.contains("Missing --profile for `query plan`."));
        assert!(rendered.contains("franken-snowflake query plan --profile"));
        // The recovery hint now also points at the env-var fallback.
        assert!(rendered.contains("FRANKEN_SNOWFLAKE_DEFAULT_PROFILE"));
    }

    // FRANKEN_SNOWFLAKE_DEFAULT_PROFILE resolution policy. The env read is behind
    // `default_profile_env`; the precedence itself is tested here as the pure
    // `resolve_profile_with` (edition 2024 forbids `env::set_var` in tests, so we
    // never mutate the process environment).
    #[test]
    fn resolve_profile_prefers_explicit_over_env() {
        assert_eq!(
            resolve_profile_with(Some("explicit".to_string()), Some("env".to_string())),
            Some("explicit".to_string()),
            "an explicit --profile/positional value always wins over the env default"
        );
        assert_eq!(
            resolve_profile_with(Some("explicit".to_string()), None),
            Some("explicit".to_string())
        );
        // `resolve_profile` itself returns the explicit value without consulting
        // the environment at all.
        assert_eq!(
            resolve_profile(Some("explicit".to_string())),
            Some("explicit".to_string())
        );
    }

    #[test]
    fn resolve_profile_falls_back_to_env_when_explicit_absent() {
        assert_eq!(
            resolve_profile_with(None, Some("env-default".to_string())),
            Some("env-default".to_string()),
            "FRANKEN_SNOWFLAKE_DEFAULT_PROFILE is used when --profile is omitted"
        );
    }

    #[test]
    fn resolve_profile_returns_none_when_both_absent() {
        assert_eq!(
            resolve_profile_with(None, None),
            None,
            "no explicit profile and no env default routes into the typed Missing-profile error"
        );
    }

    // No-account build: `catalog scan` reaches the stub that echoes
    // `requested_database`. Under `live` the same flags drive a real scan, so the
    // catalog-scan assertions are gated; the `live` companion checks the parser
    // (the part that is feature-independent) instead.
    #[cfg(not(feature = "live"))]
    #[test]
    fn equals_style_flags_are_read_by_command_parsers() {
        let rendered = render_json(&envelope_for(&[
            "query",
            "plan",
            "--profile=demo",
            "--sql=select 1",
        ]));
        assert!(rendered.contains("\"command_id\":\"query.plan\""));
        assert!(rendered.contains("\"ok\":true"));
        assert!(rendered.contains("\"normalized_sql_preview\":\"select 1\""));
        assert!(!rendered.contains("Missing --profile"));
        assert!(!rendered.contains("Missing --sql"));

        let outcome = execute(vec![
            "catalog".to_string(),
            "scan".to_string(),
            "demo".to_string(),
            "--database=ANALYTICS".to_string(),
            "--schema=PUBLIC".to_string(),
        ]);
        let rendered = match outcome.body {
            Body::Envelope { envelope, .. } => render_json(&envelope_json(&envelope)),
            Body::Raw { data } => data,
        };
        assert!(rendered.contains("\"requested_database\":\"ANALYTICS\""));
        assert!(rendered.contains("\"requested_schema\":\"PUBLIC\""));
        assert!(!rendered.contains("Missing --database"));
        assert!(!rendered.contains("Missing --schema"));
    }

    // Live build: equals-style flag parsing is feature-independent — `query plan`
    // (offline under both builds) proves `--profile=`/`--sql=` are read, and
    // `catalog scan` with credential-less flags is parsed (no "Missing --database")
    // before refusing cleanly without fixture substitution.
    #[cfg(feature = "live")]
    #[test]
    fn equals_style_flags_are_read_by_command_parsers_live() {
        let rendered = render_json(&envelope_for(&[
            "query",
            "plan",
            "--profile=demo",
            "--sql=select 1",
        ]));
        assert!(rendered.contains("\"command_id\":\"query.plan\""));
        assert!(rendered.contains("\"ok\":true"));
        assert!(rendered.contains("\"normalized_sql_preview\":\"select 1\""));

        let outcome = execute(vec![
            "catalog".to_string(),
            "scan".to_string(),
            "no_creds_profile".to_string(),
            "--database=ANALYTICS".to_string(),
            "--schema=PUBLIC".to_string(),
        ]);
        let rendered = match outcome.body {
            Body::Envelope { envelope, .. } => render_json(&envelope_json(&envelope)),
            Body::Raw { data } => data,
        };
        // Parsed (not a usage error about missing flags) and never fixture-backed.
        assert!(!rendered.contains("Missing --database"));
        assert!(!rendered.contains("Missing --schema"));
        assert!(!rendered.contains("\"data_source\":\"live\""));
    }

    #[test]
    fn missing_flag_value_is_not_swallowed_from_next_flag() {
        let outcome = execute(vec![
            "query".to_string(),
            "plan".to_string(),
            "--profile".to_string(),
            "--sql".to_string(),
            "select 1".to_string(),
        ]);
        assert_eq!(outcome.status.code(), 64);
        let rendered = match outcome.body {
            Body::Envelope { envelope, .. } => render_json(&envelope_json(&envelope)),
            Body::Raw { data } => data,
        };
        assert!(rendered.contains("Missing value for `--profile`."));
        assert!(!rendered.contains("\"profile_id\":\"--sql\""));
    }

    #[test]
    fn catalog_stage_reference_limit_is_bounded_and_discoverable() -> Result<(), String> {
        let base = || {
            [
                "catalog",
                "scan",
                "demo",
                "--database",
                "ANALYTICS",
                "--schema",
                "PUBLIC",
            ]
            .map(str::to_owned)
            .to_vec()
        };
        for (raw, expected) in [
            (None, 25),
            (Some("0"), 0),
            (Some("1"), 1),
            (Some("500"), 500),
        ] {
            let mut args = base();
            if let Some(raw) = raw {
                args.extend(["--max-stage-refs".to_owned(), raw.to_owned()]);
            }
            let invocation = parse_invocation(args).map_err(|error| format!("{error:?}"))?;
            let Command::CatalogScan { relations, .. } = invocation.command else {
                return Err("expected catalog scan".to_owned());
            };
            assert_eq!(relations.stage_format_limit, expected);
        }
        for raw in ["", "501", "-1", "many", "18446744073709551616"] {
            let mut args = base();
            args.push(format!("--max-stage-refs={raw}"));
            let refusal = parse_invocation(args).expect_err("invalid stage limit must refuse");
            assert_eq!(refusal.status.code(), 64);
        }
        let mut missing = base();
        missing.push("--max-stage-refs".to_owned());
        assert!(parse_invocation(missing).is_err());
        let documented = render_json(&input_schema_for("catalog.scan"));
        assert!(documented.contains("max_stage_refs"), "{documented}");
        assert!(documented.contains("--max-stage-refs"), "{documented}");
        Ok(())
    }

    #[cfg(not(feature = "live"))]
    #[test]
    fn offline_catalog_scan_preserves_requested_stage_reference_limit() {
        let outcome = execute(
            [
                "catalog",
                "scan",
                "demo",
                "--database",
                "ANALYTICS",
                "--schema",
                "PUBLIC",
                "--max-stage-refs",
                "0",
                "--json",
            ]
            .map(str::to_owned)
            .to_vec(),
        );
        let Body::Envelope { envelope, .. } = outcome.body else {
            panic!("expected catalog scan envelope");
        };
        let value: serde_json::Value =
            serde_json::from_str(&render_json(&envelope_json(&envelope))).unwrap();
        assert_eq!(value["data"]["requested_relations"]["max_stage_refs"], 0);
    }

    #[test]
    fn catalog_scan_requires_database_and_schema() {
        let outcome = execute(vec![
            "catalog".to_string(),
            "scan".to_string(),
            "demo".to_string(),
            "--database".to_string(),
            "ANALYTICS".to_string(),
        ]);
        assert_eq!(outcome.status.code(), 64);
        let rendered = match outcome.body {
            Body::Envelope { envelope, .. } => render_json(&envelope_json(&envelope)),
            Body::Raw { data } => data,
        };
        assert!(rendered.contains("Missing --schema for `catalog scan`."));
        assert!(
            rendered.contains("catalog scan &lt;profile&gt;")
                || rendered.contains("catalog scan <profile>")
        );
    }

    #[test]
    fn require_live_flag_parses_for_query_run_and_catalog_scan() -> Result<(), String> {
        let invocation = parse_invocation(vec![
            "query".to_string(),
            "run".to_string(),
            "--profile".to_string(),
            "demo".to_string(),
            "--sql".to_string(),
            "select 1".to_string(),
            "--require-live".to_string(),
        ])
        .map_err(|e| format!("{e:?}"))?;
        match invocation.command {
            Command::QueryRun { options, .. } => assert!(options.require_live),
            other => {
                assert!(
                    matches!(other, Command::QueryRun { .. }),
                    "unexpected command: {other:?}"
                );
            }
        }

        let invocation = parse_invocation(vec![
            "catalog".to_string(),
            "scan".to_string(),
            "demo".to_string(),
            "--database".to_string(),
            "ANALYTICS".to_string(),
            "--schema".to_string(),
            "PUBLIC".to_string(),
            "--require-live".to_string(),
        ])
        .map_err(|e| format!("{e:?}"))?;
        match invocation.command {
            Command::CatalogScan { require_live, .. } => assert!(require_live),
            other => {
                assert!(
                    matches!(other, Command::CatalogScan { .. }),
                    "unexpected command: {other:?}"
                );
            }
        }

        let invocation = parse_invocation(vec![
            "query".to_string(),
            "run".to_string(),
            "--profile".to_string(),
            "demo".to_string(),
            "--sql".to_string(),
            "select 1".to_string(),
        ])
        .map_err(|e| format!("{e:?}"))?;
        match invocation.command {
            Command::QueryRun { options, .. } => assert!(!options.require_live),
            other => {
                assert!(
                    matches!(other, Command::QueryRun { .. }),
                    "unexpected command: {other:?}"
                );
            }
        }
        Ok(())
    }

    // Default build: with the live transport absent, `query run --require-live`
    // must hard-refuse with FSNOW-3003 (exit 2) and echo the flag, never fall
    // back to fixture or empty data. (Under `live` the same invocation refuses
    // with the specific credential error instead — a hard refusal either way.)
    #[cfg(not(feature = "live"))]
    #[test]
    fn require_live_flag_refuses_hard_when_transport_absent() {
        let outcome = execute(vec![
            "query".to_string(),
            "run".to_string(),
            "--profile".to_string(),
            "demo".to_string(),
            "--sql".to_string(),
            "select 1".to_string(),
            "--require-live".to_string(),
        ]);
        assert_eq!(outcome.status.code(), 2);
        let rendered = match outcome.body {
            Body::Envelope { envelope, .. } => render_json(&envelope_json(&envelope)),
            Body::Raw { data } => data,
        };
        assert!(rendered.contains("\"require_live\":true"), "{rendered}");
        assert!(rendered.contains("FSNOW-3003"));
    }

    // Default build: `catalog scan --require-live` refuses the same way and
    // echoes the flag next to the requested scope.
    #[cfg(not(feature = "live"))]
    #[test]
    fn catalog_scan_require_live_refuses_with_flag_echo() {
        let outcome = execute(vec![
            "catalog".to_string(),
            "scan".to_string(),
            "demo".to_string(),
            "--database=ANALYTICS".to_string(),
            "--schema=PUBLIC".to_string(),
            "--require-live".to_string(),
        ]);
        assert_eq!(outcome.status.code(), 2);
        let rendered = match outcome.body {
            Body::Envelope { envelope, .. } => render_json(&envelope_json(&envelope)),
            Body::Raw { data } => data,
        };
        assert!(rendered.contains("\"require_live\":true"), "{rendered}");
        assert!(rendered.contains("\"requested_database\":\"ANALYTICS\""));
        assert!(rendered.contains("FSNOW-3003"));
    }

    #[test]
    fn mcp_serve_rejects_missing_http_address_and_conflicting_modes() {
        let missing_addr = execute(vec![
            "mcp".to_string(),
            "serve".to_string(),
            "--http".to_string(),
        ]);
        assert_eq!(missing_addr.status.code(), 64);
        let rendered = match missing_addr.body {
            Body::Envelope { envelope, .. } => render_json(&envelope_json(&envelope)),
            Body::Raw { data } => data,
        };
        assert!(rendered.contains("Missing address for `mcp serve --http`."));
        assert!(!rendered.contains("\"context\":null"));

        let conflicting = execute(vec![
            "mcp".to_string(),
            "serve".to_string(),
            "--stdio".to_string(),
            "--http".to_string(),
            "127.0.0.1:3000".to_string(),
        ]);
        assert_eq!(conflicting.status.code(), 64);
        let rendered = match conflicting.body {
            Body::Envelope { envelope, .. } => render_json(&envelope_json(&envelope)),
            Body::Raw { data } => data,
        };
        assert!(rendered.contains("Conflicting MCP serve modes"));
    }

    #[test]
    fn profile_validate_is_offline_and_secret_safe() {
        let outcome = execute(vec![
            "profile".to_string(),
            "validate".to_string(),
            "demo-prod".to_string(),
        ]);
        // No env handles are set in the test process, so the profile is a
        // finding (exit 1) that lists every expected handle by NAME only.
        assert_eq!(outcome.status.code(), 1);
        let rendered = match outcome.body {
            Body::Envelope { envelope, .. } => render_json(&envelope_json(&envelope)),
            Body::Raw { data } => data,
        };
        assert!(rendered.contains("\"command_id\":\"profile.validate\""));
        assert!(rendered.contains("\"profile_source\":\"environment\""));
        assert!(rendered.contains("\"secret_values_read\":false"));
        assert!(rendered.contains("FRANKEN_SNOWFLAKE_DEMO_PROD_PAT"));
        assert!(rendered.contains("FRANKEN_SNOWFLAKE_DEMO_PROD_WAREHOUSE"));
        assert!(rendered.contains("\"present\":false"));
    }

    // No-account build: `profile doctor --online` records the request but never
    // probes. Under `live` the same flag drives a real probe, so this is gated and
    // a `live` companion below covers the credential-less refusal lane.
    #[cfg(not(feature = "live"))]
    #[test]
    fn profile_doctor_online_never_attempts_live_probe_in_mvp() {
        let outcome = execute(vec![
            "profile".to_string(),
            "doctor".to_string(),
            "demo".to_string(),
            "--online".to_string(),
        ]);
        assert_eq!(outcome.status.code(), 1);
        let rendered = match outcome.body {
            Body::Envelope { envelope, .. } => render_json(&envelope_json(&envelope)),
            Body::Raw { data } => data,
        };
        assert!(rendered.contains("\"command_id\":\"profile.doctor\""));
        assert!(rendered.contains("\"live_probe_requested\":true"));
        assert!(rendered.contains("\"live_probe_attempted\":false"));
        assert!(rendered.contains("FRANKEN_SNOWFLAKE_DEMO_OAUTH_BEARER"));
    }

    // Live build, credential-less profile: `profile doctor --online` must refuse
    // cleanly (typed error, no fixture, no network — credential resolution fails
    // before any I/O). Robust invariants only, so the test is stable across the
    // exact error code.
    #[cfg(feature = "live")]
    #[test]
    fn profile_doctor_online_refuses_without_credentials_live() {
        let outcome = execute(vec![
            "profile".to_string(),
            "doctor".to_string(),
            "no_creds_profile".to_string(),
            "--online".to_string(),
        ]);
        let rendered = match outcome.body {
            Body::Envelope { envelope, .. } => render_json(&envelope_json(&envelope)),
            Body::Raw { data } => data,
        };
        assert!(rendered.contains("\"command_id\":\"profile.doctor\""));
        assert!(
            !rendered.contains("\"data_source\":\"live\""),
            "must not claim live data without credentials"
        );
    }

    #[test]
    fn profile_doctor_reports_lifetime_warnings_without_secret_values() {
        let rendered = render_json(&envelope_for(&["profile", "doctor", "demo-prod"]));
        assert!(rendered.contains("\"credential_lifetime_warnings\""));
        assert!(rendered.contains("\"secret_values_read\":false"));
        assert!(!rendered.contains("snowflake_pat_"));
        assert!(!rendered.contains("BEGIN PRIVATE KEY"));
        assert!(!rendered.contains("eyJ"));
    }

    /// Reality-check bead C5 addendum: lifetime guidance follows the configured
    /// lane instead of one canned list for every profile.
    #[test]
    fn credential_lifetime_guidance_follows_the_configured_lane() {
        let render = |lane: Option<&str>, validity: Option<&str>| {
            render_json(&Json::Array(credential_lifetime_warnings(lane, validity)))
        };
        let all = render(None, None);
        for lane in ["\"pat\"", "\"key_pair_jwt\"", "\"oauth_bearer\""] {
            assert!(all.contains(lane), "{all}");
        }
        let pat = render(Some("pat"), None);
        assert!(pat.contains("15 days by default"), "{pat}");
        assert!(
            !pat.contains("key_pair_jwt") && !pat.contains("oauth_bearer"),
            "{pat}"
        );
        let oauth = render(Some("oauth_bearer"), None);
        assert!(oauth.contains("cannot refresh"), "{oauth}");
        assert!(!oauth.contains("\"pat\""), "{oauth}");
        assert!(render(Some("jwt"), None).contains("3600 s (Snowflake's cap)"));
        let over = render(Some("key_pair_jwt"), Some("7200"));
        assert!(over.contains("\"severity\":\"warning\""), "{over}");
        assert!(
            over.contains("7200, above Snowflake's 3600 s cap"),
            "{over}"
        );
        let under = render(Some("key_pair_jwt"), Some(" 900 "));
        assert!(under.contains("signed for 900 s"), "{under}");
        assert!(!under.contains("warning"), "{under}");
        assert!(render(Some("key_pair_jwt"), Some("0")).contains("\"severity\":\"error\""));
        assert!(render(Some("key_pair_jwt"), Some("1h")).contains("not a whole number"));
        for lane in ["workload_identity", "workload_identity_federation", "oidc"] {
            let wif = render(Some(lane), None);
            assert!(
                wif.contains("provider attestations are sent directly"),
                "{wif}"
            );
            assert!(
                wif.contains("reread before expiry and once after a 401"),
                "{wif}"
            );
        }
        assert_eq!(render(Some("bogus_lane"), None), "[]");
    }

    #[test]
    fn workload_identity_profiles_advertise_direct_auth_and_validate_configuration() {
        assert_eq!(
            classify_auth_lane("workload_identity"),
            AuthLaneStatus::Supported
        );
        assert_eq!(classify_auth_lane("oidc"), AuthLaneStatus::Supported);
        assert_eq!(classify_auth_lane("pat"), AuthLaneStatus::Supported);
        assert_eq!(classify_auth_lane("bogus_lane"), AuthLaneStatus::Unknown);
        let lanes = render_json(&health::supported_auth_lanes());
        assert!(lanes.contains("workload_identity"), "{lanes}");
        let mut presence = health::HandlePresence {
            auth_lane: Some("workload_identity".to_owned()),
            required_missing: vec![],
            handles: vec![],
            account_error: None,
            auth_config_error: None,
            auth_config_detail: Some("direct oidc provider token from file".to_owned()),
        };
        let data = render_json(&profile_diagnostics_data(
            "demo-prod",
            false,
            "validated",
            &presence,
        ));
        assert!(
            data.contains("\"name\":\"auth_lane\",\"status\":\"pass\""),
            "{data}"
        );
        assert!(
            data.contains("direct oidc provider token from file"),
            "{data}"
        );
        assert!(!data.contains("quarantined"), "{data}");
        presence.auth_config_error = Some("multiple workload identity token sources".to_owned());
        let data = render_json(&profile_diagnostics_data(
            "demo-prod",
            false,
            "findings",
            &presence,
        ));
        assert!(
            data.contains("\"name\":\"auth_lane\",\"status\":\"fail\""),
            "{data}"
        );
        assert!(
            data.contains("multiple workload identity token sources"),
            "{data}"
        );
    }

    #[test]
    fn selftest_runs_real_fixtures_and_all_pass() {
        let rendered = render_json(&envelope_for(&["selftest", "--json"]));
        assert!(rendered.contains("\"command_id\":\"selftest\""));
        for fixture in [
            "json_envelope_round_trip",
            "secret_redaction",
            "read_only_guard",
            "write_intent_ladder",
            "operator_json_schemas",
            "local_store_round_trip",
            "export_plan_hardening",
            "frame_codec_mapping",
            "text_indexing_provenance",
        ] {
            assert!(
                rendered.contains(&format!("\"name\":\"{fixture}\"")),
                "{fixture}"
            );
        }
        assert!(!rendered.contains("\"status\":\"fail\""), "{rendered}");
        assert!(
            !rendered.contains("not_checked"),
            "selftest must execute every fixture"
        );
    }

    /// Reality-check bead C4: a check whose subject is not compiled into the
    /// binary must say so (`skipped`), never `pass`. Before 2026-09-24 both of
    /// these reported pass from hardcoded data in builds without the feature.
    #[test]
    fn selftest_reports_uncompiled_checks_as_skipped_not_pass() {
        let rendered = render_json(&envelope_for(&["selftest", "--json"]));
        let status_of = |name: &str| {
            let marker = format!("\"name\":\"{name}\",\"status\":\"");
            rendered
                .split(&marker)
                .nth(1)
                .and_then(|rest| rest.split('"').next())
                .map(str::to_owned)
        };
        let expect = |compiled: bool| if compiled { "pass" } else { "skipped" };
        assert_eq!(
            status_of("frame_codec_mapping").as_deref(),
            Some(expect(cfg!(feature = "frankenpandas"))),
            "{rendered}"
        );
        assert_eq!(
            status_of("text_indexing_provenance").as_deref(),
            Some(expect(cfg!(feature = "frankensearch"))),
            "{rendered}"
        );
        // Every compiled check really passes.
        assert_eq!(status_of("read_only_guard").as_deref(), Some("pass"));
    }

    #[test]
    fn read_guard_handles_nested_block_comments_fail_closed() {
        // Whether Snowflake nests block comments is undocumented, and the two
        // readings disagree about what runs: `/* /* nested */ select 1 */ delete
        // from t` is a DELETE if comments nest. The guard refuses every nested
        // comment (tightened 2026-09-24: the last two used to be accepted as
        // reads on the unverified nesting assumption; the reality-check live
        // probe D5 can relax this with evidence).
        assert!(!is_select_like("/* /* nested */ select 1 */ delete from t"));
        assert!(!is_select_like("/* /* nested */ delete from t */ select 1"));
        assert!(!is_select_like("select /* /* a */ b */ 1"));
        assert!(!is_select_like("/* unterminated select 1"));
        assert!(ambiguous_sql_reason("select /* /* a */ b */ 1").is_some());
        assert!(ambiguous_sql_reason("/* unterminated select 1").is_some());
        // Non-nested comments stay fine.
        assert!(is_select_like("/* hint */ select /* a */ 1"));
        assert!(ambiguous_sql_reason("/* hint */ select /* a */ 1").is_none());
    }

    #[test]
    fn read_guard_closes_the_dollar_quote_bypass_and_side_effects() {
        // 2026-09-23 audit: an apostrophe inside `$$...$$` opened a phantom
        // quoted string that hid the real separator on the read AND write paths.
        let drop = ["DR", "OP TABLE t"].concat();
        assert!(has_multiple_statements(&format!(
            "SELECT $$ it's $$; {drop}"
        )));
        assert!(has_multiple_statements(&format!(
            "INSERT INTO t VALUES ($$it's$$); {drop}"
        )));
        assert!(!has_multiple_statements("SELECT $$ ; not a separator $$"));
        // `$` inside identifiers and positional/variable refs is not a quote.
        assert!(is_select_like("select system$typeof(1), a$b, $1 from @s"));
        assert!(!has_multiple_statements("select $1, a$b from @s"));
        // Side-effecting system functions and NEXTVAL are refused on the read path.
        assert_eq!(
            read_side_effect("SELECT SYSTEM$CANCEL_ALL_QUERIES(1)").as_deref(),
            Some("system$cancel_all_queries")
        );
        assert!(!is_select_like("SELECT SYSTEM$CANCEL_ALL_QUERIES(1)"));
        assert!(!is_select_like("select seq1.nextval"));
        assert!(is_select_like("select system$wait(1)"));
        // A parenthesized query is a read; leading garbage is not.
        assert!(is_select_like("(select 1)"));
        assert!(!is_select_like("€€ select 1"));
    }

    #[test]
    fn query_plan_names_the_refusal_reason() {
        let ambiguous = render_json(&envelope_for(&[
            "query",
            "plan",
            "--profile",
            "demo",
            "--sql",
            "select /* /* a */ b */ 1",
            "--json",
        ]));
        assert!(ambiguous.contains("\"code\":\"FSNOW-3002\""), "{ambiguous}");
        assert!(ambiguous.contains("nests a block comment"), "{ambiguous}");
        assert!(
            !ambiguous.contains("Multiple SQL statements"),
            "{ambiguous}"
        );
        let side_effect = render_json(&envelope_for(&[
            "query",
            "plan",
            "--profile",
            "demo",
            "--sql",
            "select system$abort_session(1)",
            "--json",
        ]));
        assert!(
            side_effect.contains("\"code\":\"FSNOW-3001\""),
            "{side_effect}"
        );
        assert!(
            side_effect.contains("SYSTEM$ABORT_SESSION"),
            "{side_effect}"
        );
        let benign = render_json(&envelope_for(&[
            "query",
            "plan",
            "--profile",
            "demo",
            "--sql",
            "select system$typeof(1)",
            "--json",
        ]));
        assert!(benign.contains("\"ok\":true"), "{benign}");
    }

    #[test]
    fn existing_handle_commands_parse_and_publish_distinct_contracts() -> Result<(), String> {
        for (verb, status_only) in [("fetch", false), ("status", true)] {
            let invocation = parse_invocation(
                [
                    "query",
                    verb,
                    "01bcaafe-0000",
                    "--profile",
                    "demo",
                    "--wait-timeout",
                    "17",
                    "--source-receipt",
                    "ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12",
                    "--require-live",
                    "--json",
                ]
                .into_iter()
                .map(str::to_owned)
                .collect(),
            )
            .map_err(|error| format!("{error:?}"))?;
            let Command::QueryHandle {
                profile,
                statement_handle,
                status_only: actual,
                options,
            } = invocation.command
            else {
                return Err("handle command did not dispatch to passive retrieval".to_owned());
            };
            assert_eq!(profile.as_deref(), Some("demo"));
            assert_eq!(statement_handle, "01bcaafe-0000");
            assert_eq!(actual, status_only);
            assert_eq!(options.wait_timeout.as_deref(), Some("17"));
            assert_eq!(
                options.source_receipt.as_deref(),
                Some("ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12")
            );
            assert!(options.require_live);
            let spec = COMMAND_SPECS
                .iter()
                .find(|spec| spec.id == handle_command_ids(status_only).0)
                .ok_or_else(|| "missing command spec".to_owned())?;
            assert!(spec.read_only && spec.provider_network);
            assert_eq!(spec.output_contract_id, handle_command_ids(status_only).1);
        }
        Ok(())
    }

    #[test]
    fn fetch_pages_parse_explicit_offsets_and_publish_them_only_for_fetch() -> Result<(), String> {
        for raw in ["0", "100000", "9223372036854775807"] {
            let invocation = parse_invocation(
                [
                    "query",
                    "fetch",
                    "h1",
                    "--profile",
                    "demo",
                    "--offset",
                    raw,
                    "--limit",
                    "25",
                    "--json",
                ]
                .into_iter()
                .map(str::to_owned)
                .collect(),
            )
            .map_err(|error| format!("{error:?}"))?;
            let Command::QueryHandle { options, .. } = invocation.command else {
                return Err("expected handle retrieval".to_owned());
            };
            assert_eq!(options.offset.as_deref(), Some(raw));
            assert_eq!(options.limit.as_deref(), Some("25"));
        }
        let fetch = render_json(&input_schema_for("query.fetch"));
        let status = render_json(&input_schema_for("query.status"));
        assert!(fetch.contains(r#""offset""#));
        assert!(!status.contains(r#""offset""#));
        Ok(())
    }

    #[test]
    fn fetch_pages_reject_invalid_offsets_before_credentials() {
        for raw in ["-1", "+1", "1.5", "1e3", "bad", "9223372036854775808"] {
            let outcome = execute(vec![
                "query".to_owned(),
                "fetch".to_owned(),
                "h1".to_owned(),
                "--profile".to_owned(),
                "fsnow-no-creds-pages".to_owned(),
                format!("--offset={raw}"),
                "--json".to_owned(),
            ]);
            assert_eq!(outcome.status.code(), 64, "{raw:?}");
        }
        for args in [
            vec!["query", "fetch", "h1", "--offset"],
            vec!["query", "fetch", "h1", "--offset="],
            vec!["query", "status", "h1", "--offset", "0"],
            vec!["query", "submit", "--sql", "SELECT 1", "--offset", "0"],
        ] {
            let outcome = execute(args.into_iter().map(str::to_owned).collect());
            assert_eq!(outcome.status.code(), 64);
        }
    }

    #[test]
    fn handle_commands_reject_mutation_flags_and_missing_wait_values() {
        for args in [
            vec![
                "query",
                "status",
                "h1",
                "--profile",
                "demo",
                "--limit",
                "10",
            ],
            vec!["query", "status", "h1", "--profile", "demo", "--raw-cells"],
            vec!["query", "status", "h1", "--profile", "demo", "--progress"],
            vec![
                "query",
                "fetch",
                "h1",
                "--profile",
                "demo",
                "--sql",
                "select 1",
            ],
            vec![
                "query",
                "fetch",
                "h1",
                "--profile",
                "demo",
                "--role",
                "ADMIN",
            ],
            vec![
                "query",
                "fetch",
                "h1",
                "--profile",
                "demo",
                "--confirm",
                "token",
            ],
            vec![
                "query",
                "fetch",
                "h1",
                "--profile",
                "demo",
                "--wait-timeout",
            ],
            vec![
                "query",
                "fetch",
                "h1",
                "--profile",
                "demo",
                "--wait-timeout=",
            ],
            vec!["query", "fetch", "--profile", "demo"],
        ] {
            let outcome = execute(args.iter().map(|arg| (*arg).to_owned()).collect());
            assert_eq!(outcome.status.code(), 64, "{args:?}");
        }
    }

    #[test]
    fn malformed_handle_and_wait_bounds_fail_before_credentials() {
        for verb in ["fetch", "status"] {
            for handle in [
                "../escape",
                "h?partition=1",
                "https://host/h",
                "h\nheader",
                "",
            ] {
                let outcome = execute(
                    [
                        "query",
                        verb,
                        handle,
                        "--profile",
                        "fsnow-no-creds-handles",
                        "--json",
                    ]
                    .into_iter()
                    .map(str::to_owned)
                    .collect(),
                );
                assert_eq!(outcome.status.code(), 64, "{verb}: {handle:?}");
            }
            for seconds in ["0", "86401", "x", "4294967296"] {
                let outcome = execute(
                    [
                        "query",
                        verb,
                        "h1",
                        "--profile",
                        "fsnow-no-creds-handles",
                        "--wait-timeout",
                        seconds,
                        "--json",
                    ]
                    .into_iter()
                    .map(str::to_owned)
                    .collect(),
                );
                assert_eq!(outcome.status.code(), 64, "{verb}: {seconds}");
            }
        }
    }

    #[cfg(not(feature = "live"))]
    #[test]
    fn existing_handles_without_live_transport_are_explicit_refusals() {
        for verb in ["fetch", "status"] {
            let rendered = render_json(&envelope_for(&[
                "query",
                verb,
                "h1",
                "--profile",
                "demo",
                "--json",
            ]));
            assert!(
                rendered.contains(&format!("\"command_id\":\"query.{verb}\"")),
                "{rendered}"
            );
            assert!(
                rendered.contains(&format!("\"output_contract_id\":\"fsnow.query.{verb}.v1\"")),
                "{rendered}"
            );
            assert!(rendered.contains("FSNOW-3003"), "{rendered}");
            assert!(rendered.contains("\"passive\":true"), "{rendered}");
            assert!(
                rendered.contains("\"statements_submitted\":0"),
                "{rendered}"
            );
        }
    }

    #[cfg(not(feature = "live"))]
    #[test]
    fn query_cancel_surface_is_versioned_and_stable() {
        let rendered = render_json(&envelope_for(&["query", "cancel", "01bcaafe-0000"]));
        assert!(rendered.contains("\"command_id\":\"query.cancel\""));
        assert!(rendered.contains("\"output_contract_id\":\"fsnow.query.cancel.v1\""));
        assert!(rendered.contains("\"statement_handle\":\"01bcaafe-0000\""));
        assert!(rendered.contains("FSNOW-3003"));
    }

    #[cfg(feature = "live")]
    #[test]
    fn query_cancel_requires_a_profile_then_credentials_live() {
        let rendered = render_json(&envelope_for(&["query", "cancel", "01bcaafe-0000"]));
        assert!(rendered.contains("\"command_id\":\"query.cancel\""));
        assert!(rendered.contains("Missing --profile"));
        let rendered = render_json(&envelope_for(&[
            "query",
            "cancel",
            "01bcaafe-0000",
            "--profile",
            "fsnow-no-creds-cancel",
        ]));
        assert!(rendered.contains("FSNOW-2003"), "{rendered}");
        assert!(rendered.contains("FRANKEN_SNOWFLAKE_FSNOW_NO_CREDS_CANCEL_ACCOUNT"));
    }

    #[test]
    fn describe_operator_serves_the_catalog_crate_schema_for_every_operator() {
        let rendered = render_json(&envelope_for(&["dataset", "describe-operator", "between"]));
        assert!(rendered.contains("\"operator\":\"between\""));
        assert!(rendered.contains("\"arity_label\":\"2\""));
        assert!(rendered.contains("https://json-schema.org/draft/2020-12/schema"));
        assert!(rendered.contains("franken_snowflake.operator.between.v1"));
        assert!(rendered.contains("\"example_predicate\""));
        // Aliases resolve; unknown operators get did_you_mean over the real ids.
        let rendered = render_json(&envelope_for(&["dataset", "describe-operator", "equals"]));
        assert!(rendered.contains("\"operator\":\"eq\""));
        let outcome = execute(vec![
            "dataset".to_string(),
            "describe-operator".to_string(),
            "betwen".to_string(),
        ]);
        assert_eq!(outcome.status.code(), 64);
        let rendered = match outcome.body {
            Body::Envelope { envelope, .. } => render_json(&envelope_json(&envelope)),
            Body::Raw { data } => data,
        };
        assert!(
            rendered.contains("\"did_you_mean\":[\"between\"]"),
            "{rendered}"
        );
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
            let outcome = execute(vec![
                "dataset".to_string(),
                "describe-operator".to_string(),
                op.to_string(),
                "--jsonschema".to_string(),
            ]);
            assert_eq!(outcome.status.code(), 0, "{op}");
        }
    }

    #[test]
    fn error_registry_entries_have_default_recovery() {
        for code in SnowflakeErrorCode::ALL {
            let entry = code.entry();
            assert!(!entry.safe_next_commands.is_empty());
            assert!(!entry.repair_commands.is_empty());
            assert_eq!(
                SnowflakeErrorCode::from_stable_code(entry.stable_code),
                Some(*code)
            );
        }
    }

    #[test]
    fn cli_error_codes_resolve_against_core_registry() -> Result<(), String> {
        let emitted_codes = [
            error_code_for(&["capabilties"])
                .ok_or_else(|| "unknown command emits error".to_string())?,
            error_code_for(&["capabilities", "--jsno"])
                .ok_or_else(|| "unknown flag emits error".to_string())?,
            error_code_for(&[
                "query",
                "plan",
                "--profile",
                "demo",
                "--sql",
                "select 1; select 2",
            ])
            .ok_or_else(|| "multi-statement refusal emits error".to_string())?,
            error_code_for(&["dataset", "describe-operator", "bogus"])
                .ok_or_else(|| "unknown operator emits error".to_string())?,
        ];

        for code in emitted_codes {
            assert!(
                SnowflakeErrorCode::from_stable_code(code).is_some(),
                "{code} did not resolve against core registry"
            );
        }

        for code in error_codes() {
            assert!(
                SnowflakeErrorCode::from_stable_code(&code).is_some(),
                "{code} from CLI registry did not resolve against core registry"
            );
        }
        Ok(())
    }

    fn render_outcome(outcome: Outcome) -> String {
        match outcome.body {
            Body::Envelope { envelope, .. } => render_json(&envelope_json(&envelope)),
            Body::Raw { data } => data,
        }
    }

    fn enabled_write_policy(
        kind: WriteStatementKind,
        require_confirmation: bool,
    ) -> WriteIntentPolicy {
        WriteIntentPolicy {
            enabled: true,
            allow_ddl: false,
            require_dry_run: true,
            require_exact_confirmation: require_confirmation,
            require_idempotency_request_id: true,
            require_append_only_audit: false,
            statement_allowlist: vec![StatementAllowlistEntry::new(cli_allowlist_id(kind), kind)],
            ..WriteIntentPolicy::default()
        }
    }

    fn dry_run_insert_plan() -> Result<WriteIntentPlan, String> {
        let policy = enabled_write_policy(WriteStatementKind::Insert, true);
        let mut req =
            WriteIntentRequest::new(WriteIntentMode::PlanDryRun, "insert into t values (1)");
        req.dry_run = true;
        req.allowlist_id = Some(cli_allowlist_id(WriteStatementKind::Insert));
        req.request_id = Some(RequestId::new("plan-req"));
        match evaluate_write_intent(&req, &policy) {
            WriteIntentDecision::DryRunPlanned { plan } => Ok(plan),
            other => Err(format!("expected a dry-run plan, got {other:?}")),
        }
    }

    pub(crate) fn authorized_insert() -> Result<WriteAuthorization, String> {
        let policy = enabled_write_policy(WriteStatementKind::Insert, false);
        let mut req = WriteIntentRequest::new(
            WriteIntentMode::PrepareExecution,
            "insert into t values (1)",
        );
        req.dry_run = true;
        req.allowlist_id = Some(cli_allowlist_id(WriteStatementKind::Insert));
        req.request_id = Some(RequestId::new("exec-req"));
        match evaluate_write_intent(&req, &policy) {
            WriteIntentDecision::ExecutionAuthorized { grant } => Ok(grant),
            other => Err(format!("expected execution authorization, got {other:?}")),
        }
    }

    #[test]
    fn query_write_and_alias_preserve_bindings_handle_and_exact_sql() -> Result<(), String> {
        for prefix in [vec!["query", "write"], vec!["write"]] {
            let mut args = prefix;
            args.extend([
                "--profile",
                "bound-writes",
                "--sql",
                "insert into t values (?, ?)",
                "--bindings-env",
                "FSNOW_TEST_WRITE_BINDINGS",
                "--dry-run",
                "--json",
            ]);
            let invocation = parse_invocation(args.into_iter().map(str::to_owned).collect())
                .map_err(render_outcome)?;
            let Command::QueryWrite {
                sql,
                bindings_env,
                dry_run,
                ..
            } = invocation.command
            else {
                return Err("write command was not parsed as a write".to_owned());
            };
            assert_eq!(sql.as_deref(), Some("insert into t values (?, ?)"));
            assert_eq!(bindings_env.as_deref(), Some("FSNOW_TEST_WRITE_BINDINGS"));
            assert!(dry_run);
        }
        assert!(
            command_inputs("query.write")
                .iter()
                .any(|input| input.name == "bindings_env")
        );
        Ok(())
    }

    #[test]
    fn query_write_requires_profile_and_sql() {
        let missing_profile = execute(vec![
            "query".to_string(),
            "write".to_string(),
            "--sql".to_string(),
            "insert into t values (1)".to_string(),
            "--dry-run".to_string(),
        ]);
        assert_eq!(missing_profile.status.code(), 64);
        assert!(render_outcome(missing_profile).contains("Missing --profile for `query write`."));

        let missing_sql = execute(vec![
            "query".to_string(),
            "write".to_string(),
            "--profile".to_string(),
            "demo".to_string(),
            "--dry-run".to_string(),
        ]);
        assert_eq!(missing_sql.status.code(), 64);
        assert!(render_outcome(missing_sql).contains("Missing --sql for `query write`."));
    }

    // A bare `query write` (no --dry-run, no --confirm) is no longer a usage error:
    // it routes straight into the write-intent ladder. For a profile with no
    // WRITE_ENABLED handle (the distinctive id avoids colliding with a real env
    // var) the ladder emits the typed WriteDisabled refusal, never a fake execution.
    #[test]
    fn query_write_bare_invocation_routes_into_ladder() {
        let bare = execute(vec![
            "query".to_string(),
            "write".to_string(),
            "--profile".to_string(),
            "wmode_off_xyz".to_string(),
            "--sql".to_string(),
            "insert into t values (1)".to_string(),
        ]);
        assert_eq!(
            bare.status.code(),
            2,
            "bare write routes to the ladder, not a usage error"
        );
        let rendered = render_outcome(bare);
        assert!(
            rendered.contains("FSNOW-3007"),
            "disabled profile -> WriteDisabled"
        );
        assert!(!rendered.contains("\"data_source\":\"live\""));
    }

    #[test]
    fn query_write_rejects_both_mode_flags() {
        let both = execute(vec![
            "query".to_string(),
            "write".to_string(),
            "--profile".to_string(),
            "demo".to_string(),
            "--sql".to_string(),
            "insert into t values (1)".to_string(),
            "--dry-run".to_string(),
            "--confirm".to_string(),
            "confirm:insert:abc".to_string(),
        ]);
        assert_eq!(both.status.code(), 64);
        assert!(render_outcome(both).contains("not both"));
    }

    #[test]
    fn query_write_points_reads_to_query_run() {
        let outcome = execute(vec![
            "query".to_string(),
            "write".to_string(),
            "--profile".to_string(),
            "demo".to_string(),
            "--sql".to_string(),
            "select 1".to_string(),
            "--dry-run".to_string(),
        ]);
        assert_eq!(outcome.status.code(), 64);
        let rendered = render_outcome(outcome);
        assert!(rendered.contains("expects a mutating statement"));
        assert!(rendered.contains("franken-snowflake query run"));
    }

    #[test]
    fn query_write_refuses_multi_statement() {
        let outcome = execute(vec![
            "query".to_string(),
            "write".to_string(),
            "--profile".to_string(),
            "demo".to_string(),
            "--sql".to_string(),
            "insert into t values (1); insert into t values (2)".to_string(),
            "--dry-run".to_string(),
        ]);
        assert_eq!(outcome.status.code(), 2);
        assert!(render_outcome(outcome).contains("FSNOW-3002"));
    }

    // A profile with no WRITE_ENABLED handle (the default) cannot even plan a
    // write: the ladder refuses with the typed WriteDisabled code. The profile id
    // is distinctive so the test never collides with a real env handle.
    #[test]
    fn query_write_refuses_when_profile_not_write_enabled() {
        let outcome = execute(vec![
            "query".to_string(),
            "write".to_string(),
            "--profile".to_string(),
            "wcap_off_xyz".to_string(),
            "--sql".to_string(),
            "insert into t values (1)".to_string(),
            "--dry-run".to_string(),
        ]);
        assert_eq!(outcome.status.code(), 2);
        let rendered = render_outcome(outcome);
        assert!(rendered.contains("FSNOW-3007"));
        assert!(rendered.contains("\"command_id\":\"query.write\""));
        assert!(rendered.contains("WRITE_ENABLED"));
        assert!(
            !rendered.contains("\"data_source\":\"live\""),
            "a disabled-write refusal must never claim live data"
        );
    }

    // The default once WRITE_ENABLED=true (no WRITE_REQUIRE_CONFIRM): a direct
    // PrepareExecution write with no dry-run and no confirmation token reaches
    // ExecutionAuthorized. This is the frictionless-by-default path.
    #[test]
    fn write_policy_default_authorizes_direct_execution() {
        let policy = write_policy_from_flags(true, false, false, WriteStatementKind::Insert);
        assert!(!policy.require_dry_run);
        assert!(!policy.require_exact_confirmation);
        let mut req = WriteIntentRequest::new(
            WriteIntentMode::PrepareExecution,
            "insert into t values (1)",
        );
        req.dry_run = true;
        req.allowlist_id = Some(cli_allowlist_id(WriteStatementKind::Insert));
        req.request_id = Some(RequestId::new("direct-req"));
        // The audit rung is real (bead B4): without an append-only audit
        // intent (no writable local store) the write does not proceed.
        let unaudited = evaluate_write_intent(&req, &policy);
        assert!(
            matches!(
                unaudited,
                WriteIntentDecision::Refused {
                    refusal: WriteIntentRefusal {
                        code: WriteIntentRefusalCode::MissingAppendOnlyAudit,
                        ..
                    }
                }
            ),
            "{unaudited:?}"
        );
        req.audit_intent = Some(AppendOnlyAuditIntent::append_only("test-audit"));
        // No confirmation token supplied — the default path needs none.
        let decision = evaluate_write_intent(&req, &policy);
        assert!(
            matches!(decision, WriteIntentDecision::ExecutionAuthorized { .. }),
            "write-enabled default profile must authorize a direct write, got {decision:?}"
        );
    }

    // WRITE_REQUIRE_CONFIRM=true restores the dry-run -> confirm ceremony: a direct
    // PrepareExecution write with no token is refused (MissingConfirmationToken), and
    // only the exact token authorizes execution.
    #[test]
    fn write_policy_require_confirm_restores_confirmation_requirement() {
        let policy = write_policy_from_flags(true, false, true, WriteStatementKind::Insert);
        assert!(policy.require_dry_run);
        assert!(policy.require_exact_confirmation);
        let mut req = WriteIntentRequest::new(
            WriteIntentMode::PrepareExecution,
            "insert into t values (1)",
        );
        req.dry_run = true;
        req.allowlist_id = Some(cli_allowlist_id(WriteStatementKind::Insert));
        req.request_id = Some(RequestId::new("confirm-req"));
        req.audit_intent = Some(AppendOnlyAuditIntent::append_only("test-audit"));

        let refused = evaluate_write_intent(&req, &policy);
        assert!(
            matches!(
                refused,
                WriteIntentDecision::Refused {
                    refusal: WriteIntentRefusal {
                        code: WriteIntentRefusalCode::MissingConfirmationToken,
                        ..
                    }
                }
            ),
            "require-confirm profile must refuse a token-less direct write, got {refused:?}"
        );

        req.confirmation_token = Some(ConfirmationToken::for_request(
            &RequestId::new("confirm-req"),
            WriteStatementKind::Insert,
        ));
        let authorized = evaluate_write_intent(&req, &policy);
        assert!(
            matches!(authorized, WriteIntentDecision::ExecutionAuthorized { .. }),
            "the exact confirmation token must authorize execution, got {authorized:?}"
        );
    }

    #[test]
    fn write_policy_from_flags_maps_handles() {
        let off = write_policy_from_flags(false, false, false, WriteStatementKind::Insert);
        assert!(!off.enabled);
        assert!(!off.allow_ddl);
        assert!(!off.require_dry_run);
        assert!(!off.require_exact_confirmation);
        assert!(off.require_append_only_audit);
        assert!(!off.allow_procedures && !off.allow_external_unload);
        assert_eq!(off.allowed_kinds, None);

        let strict = write_policy_from_flags(true, true, true, WriteStatementKind::Create);
        assert!(strict.enabled);
        assert!(strict.allow_ddl);
        assert!(strict.require_dry_run);
        assert!(strict.require_exact_confirmation);
        assert!(strict.require_append_only_audit);
    }

    /// Reality-check bead B4: a token whose write already completed is refused,
    /// as are a token for other SQL and a forged id; a fresh one is accepted.
    #[test]
    fn bound_write_confirmation_pins_values_types_and_positions() -> Result<(), String> {
        let store = local_store::open_store().map_err(|error| error.message())?;
        let profile = "bound-confirmation-profile";
        let sql = "insert into parameterized_t values (?, ?)";
        let kind = WriteStatementKind::Insert;
        let target = write_confirmation_target(profile);
        let secret = "private parameter value with two  spaces";
        let original = [("1", "TEXT", secret), ("2", "FIXED", "042")];
        let input = WriteInput::with_bindings(sql, original);
        let id = local_store::random_id()?;
        record_issued_confirmation(&store, "bound-plan", profile, &input, kind, &id, &target)?;
        let token = format!("confirm:insert:{id}");
        let reordered = WriteInput::with_bindings(sql, [original[1], original[0]]);
        assert_eq!(
            verify_confirmation(Some(&store), profile, &reordered, kind, &token, &target),
            Ok(id.clone())
        );
        for changed in [
            vec![
                ("1", "TEXT", "private parameter value with two spaces"),
                original[1],
            ],
            vec![original[0], ("2", "FIXED", "42")],
            vec![original[0], ("2", "TEXT", "042")],
            vec![original[0], ("3", "FIXED", "042")],
            vec![original[0]],
            vec![original[0], original[1], ("3", "TEXT", "added")],
            vec![],
        ] {
            let changed = WriteInput::with_bindings(sql, changed);
            let result =
                verify_confirmation(Some(&store), profile, &changed, kind, &token, &target);
            assert!(
                result.is_err(),
                "changed bindings must invalidate confirmation"
            );
            assert!(!format!("{result:?}").contains(secret));
        }
        let issued = local_store::find_dry_run(&store, &id)
            .ok_or_else(|| "bound dry run was not recorded".to_owned())?;
        assert!(
            issued
                .sql_digest
                .starts_with(local_store::BOUND_WRITE_DIGEST_PREFIX)
        );
        assert!(!issued.sql_digest.contains(secret));
        for event in store
            .cache
            .audit_events()
            .map_err(|error| error.to_string())?
        {
            assert!(!event.event_json.contains(secret));
        }
        // An earlier unbound confirmation cannot authorize adding parameters.
        let unbound_id = local_store::random_id()?;
        record_issued_confirmation(
            &store,
            "unbound-plan",
            profile,
            sql,
            kind,
            &unbound_id,
            &target,
        )?;
        let unbound_token = format!("confirm:insert:{unbound_id}");
        assert!(
            verify_confirmation(Some(&store), profile, &input, kind, &unbound_token, &target)
                .is_err()
        );
        assert_eq!(
            verify_confirmation(Some(&store), profile, sql, kind, &unbound_token, &target),
            Ok(unbound_id)
        );
        Ok(())
    }

    #[test]
    fn verify_confirmation_refuses_spent_foreign_and_unknown_tokens() -> Result<(), String> {
        let store = local_store::open_store().map_err(|error| error.message())?;
        let sql = "insert into spent_check values (1)";
        let kind = WriteStatementKind::Insert;
        let target = write_confirmation_target("spent_profile");
        let id = local_store::random_id()?;
        record_issued_confirmation(
            &store,
            "trace-spent",
            "spent_profile",
            sql,
            kind,
            &id,
            &target,
        )?;
        let token = format!("confirm:insert:{id}");
        assert_eq!(
            verify_confirmation(Some(&store), "spent_profile", sql, kind, &token, &target),
            Ok(id.clone())
        );
        let other = verify_confirmation(
            Some(&store),
            "spent_profile",
            "insert into spent_check values (2)",
            kind,
            &token,
            &target,
        );
        assert!(
            other
                .as_ref()
                .is_err_and(|reason| reason.contains("different statement")),
            "{other:?}"
        );
        let forged = verify_confirmation(
            Some(&store),
            "spent_profile",
            sql,
            kind,
            "confirm:insert:00000000-0000-4000-8000-000000000000",
            &target,
        );
        assert!(
            forged
                .as_ref()
                .is_err_and(|reason| reason.contains("no dry run")),
            "{forged:?}"
        );
        local_store::record_confirmation_consumed(&store, "trace-spent-2", &id, Some("receipt-x"))
            .map_err(|error| error.to_string())?;
        let spent = verify_confirmation(Some(&store), "spent_profile", sql, kind, &token, &target);
        assert!(
            spent.as_ref().is_err_and(
                |reason| reason.contains("already used") && reason.contains("receipt-x")
            ),
            "{spent:?}"
        );
        assert!(verify_confirmation(None, "spent_profile", sql, kind, &token, &target).is_err());
        Ok(())
    }

    #[test]
    fn confirmation_preserves_literal_identifier_and_comment_whitespace() -> Result<(), String> {
        let store = local_store::open_store().map_err(|error| error.message())?;
        let profile = "exact_binding_profile";
        let kind = WriteStatementKind::Insert;
        let target = write_confirmation_target(profile);
        let cases = [
            (
                "insert into exact_confirmation values ('left  right')",
                "insert into exact_confirmation values ('left right')",
            ),
            (
                "insert into exact_confirmation values ($$left\nright$$)",
                "insert into exact_confirmation values ($$left right$$)",
            ),
            (
                "insert into \"two  spaces\" values (1)",
                "insert into \"two spaces\" values (1)",
            ),
            (
                "insert into exact_confirmation select 1 -- offset\n+ 2",
                "insert into exact_confirmation select 1 -- offset + 2",
            ),
        ];
        for (original, changed) in cases {
            assert_eq!(compact_sql(original), compact_sql(changed));
            let id = local_store::random_id()?;
            record_issued_confirmation(
                &store,
                "trace-exact-sql",
                profile,
                original,
                kind,
                &id,
                &target,
            )?;
            let token = format!("confirm:insert:{id}");
            assert_eq!(
                verify_confirmation(Some(&store), profile, original, kind, &token, &target),
                Ok(id)
            );
            assert!(
                verify_confirmation(Some(&store), profile, changed, kind, &token, &target)
                    .is_err_and(|reason| reason.contains("different statement"))
            );
            let outcome = execute(
                [
                    "query",
                    "write",
                    "--profile",
                    profile,
                    "--sql",
                    changed,
                    "--confirm",
                    &token,
                    "--json",
                ]
                .into_iter()
                .map(str::to_owned)
                .collect(),
            );
            assert_eq!(outcome.status.code(), 2);
            let Body::Envelope { envelope, .. } = outcome.body else {
                return Err("expected a confirmation refusal envelope".to_owned());
            };
            let rendered = render_json(&envelope_json(&envelope));
            let value: serde_json::Value =
                serde_json::from_str(&rendered).map_err(|error| error.to_string())?;
            assert_eq!(value["error"]["code"], "FSNOW-3008");
        }
        Ok(())
    }

    #[test]
    fn confirmation_target_reads_only_nonsecret_settings_with_live_normalization() {
        let mut read = Vec::new();
        let target = write_confirmation_target_with(|key| {
            read.push(key.to_owned());
            Some(
                match key {
                    "ACCOUNT" => "  acme-prod  ",
                    "USER" => "  SVC_USER ",
                    "WAREHOUSE" => " WH ",
                    "DATABASE" => "  \"Case Sensitive Db\"  ",
                    "SCHEMA" => " ",
                    "ROLE" => "",
                    _ => panic!("confirmation identity must not read credential setting {key}"),
                }
                .to_owned(),
            )
        });
        assert_eq!(
            read,
            ["ACCOUNT", "USER", "WAREHOUSE", "DATABASE", "SCHEMA", "ROLE"]
        );
        assert_eq!(
            target,
            local_store::WriteConfirmationTarget {
                account: Some("acme-prod".to_owned()),
                user: Some("SVC_USER".to_owned()),
                warehouse: Some("WH".to_owned()),
                database: Some("\"Case Sensitive Db\"".to_owned()),
                schema: None,
                role: None,
            }
        );
        assert_eq!(
            write_confirmation_target_with(|_| None),
            local_store::WriteConfirmationTarget::default()
        );
    }

    #[test]
    fn confirmation_refuses_changed_account_database_or_schema() -> Result<(), String> {
        let store = local_store::open_store().map_err(|error| error.message())?;
        let profile = "target_binding_profile";
        let sql = "insert into t values (1)";
        let target = write_confirmation_target_with(|key| {
            Some(
                match key {
                    "ACCOUNT" => "org-original",
                    "USER" => "SVC_USER",
                    "WAREHOUSE" => "WH",
                    "DATABASE" => "DB",
                    "SCHEMA" => "PUBLIC",
                    "ROLE" => "WRITER",
                    _ => unreachable!(),
                }
                .to_owned(),
            )
        });
        let id = local_store::random_id()?;
        let kind = WriteStatementKind::Insert;
        record_issued_confirmation(&store, "target-issued", profile, sql, kind, &id, &target)?;
        let token = format!("confirm:insert:{id}");
        assert_eq!(
            verify_confirmation(Some(&store), profile, sql, kind, &token, &target),
            Ok(id)
        );
        for key in ["ACCOUNT", "USER", "WAREHOUSE", "DATABASE", "SCHEMA", "ROLE"] {
            let changed = write_confirmation_target_with(|candidate| {
                if candidate == key {
                    return Some("CHANGED".to_owned());
                }
                match candidate {
                    "ACCOUNT" => target.account.clone(),
                    "USER" => target.user.clone(),
                    "WAREHOUSE" => target.warehouse.clone(),
                    "DATABASE" => target.database.clone(),
                    "SCHEMA" => target.schema.clone(),
                    "ROLE" => target.role.clone(),
                    _ => unreachable!(),
                }
            });
            assert!(
                verify_confirmation(Some(&store), profile, sql, kind, &token, &changed)
                    .is_err_and(|reason| reason.contains("execution target/session")
                        && reason.contains("dry-run")),
                "{key}"
            );
        }
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn confirmation_command_sql_round_trips_without_shell_expansion() -> Result<(), String> {
        for sql in [
            "insert into t values ('left  right')",
            "insert into t values ($$left\nright$$)",
            "insert into \"two  spaces\" values (1)",
            "insert into t select 1 -- offset\n+ 2",
            r#"insert into t values ('$(printf changed)', '`printf changed`', '\\')"#,
        ] {
            let output = std::process::Command::new("sh")
                .arg("-c")
                .arg(format!("printf '%s' {}", sql_for_command(sql)))
                .output()
                .map_err(|error| error.to_string())?;
            assert!(output.status.success());
            assert_eq!(output.stdout, sql.as_bytes());
        }
        Ok(())
    }

    #[test]
    fn legacy_confirmation_digest_requires_a_new_dry_run() -> Result<(), String> {
        let store = local_store::open_store().map_err(|error| error.message())?;
        for sql_digest in ["a".repeat(64), format!("exact-sql-v1:{}", "a".repeat(64))] {
            let id = local_store::random_id()?;
            let issued = local_store::IssuedConfirmation {
                confirm_id: id.clone(),
                profile: "legacy_confirmation_profile".to_owned(),
                sql_digest,
                statement_kind: "insert".to_owned(),
                issued_at_ms: local_store::now_unix_ms(),
            };
            local_store::record_dry_run(&store, "trace-legacy-confirmation", &issued)
                .map_err(|error| error.to_string())?;
            assert!(
                verify_confirmation(
                    Some(&store),
                    &issued.profile,
                    "insert into legacy_confirmation values (1)",
                    WriteStatementKind::Insert,
                    &format!("confirm:insert:{id}"),
                    &write_confirmation_target(&issued.profile),
                )
                .is_err_and(|reason| reason.contains("older confirmation format")
                    && reason.contains("dry-run"))
            );
        }
        Ok(())
    }

    #[test]
    fn write_allowed_kinds_parse_strictly() {
        assert_eq!(
            parse_allowed_kinds("insert, MERGE,copy_into_table"),
            Ok(vec![
                WriteStatementKind::Insert,
                WriteStatementKind::Merge,
                WriteStatementKind::CopyIntoTable
            ])
        );
        // An unknown kind is an error, never silently dropped.
        assert_eq!(
            parse_allowed_kinds("insert,upsert"),
            Err("upsert".to_owned())
        );
        // Kinds the SQL API cannot run alone are not allowlistable at all.
        assert_eq!(parse_allowed_kinds("put"), Err("put".to_owned()));
    }

    #[test]
    fn bound_write_plan_reports_shapes_and_reuses_env_handle_without_values() -> Result<(), String>
    {
        let sql = "insert into staging.events values (?, ?)";
        let secret = "bound-write-private-value";
        let bindings =
            query_options::resolve_bindings(Some("FSNOW_WRITE_BINDINGS"), None, &|name| {
                assert_eq!(name, "FSNOW_WRITE_BINDINGS");
                Some(
                    serde_json::json!({
                        "2": {"type": "FIXED", "value": "042"},
                        "1": {"type": "TEXT", "value": secret},
                    })
                    .to_string(),
                )
            })
            .map_err(|error| error.to_string())?
            .ok_or_else(|| "no bindings".to_owned())?;
        let input = WriteInput::with_bindings(
            sql,
            bindings.iter().map(|(position, binding)| {
                (
                    position.as_str(),
                    binding.value_type.as_str(),
                    binding.value.as_str(),
                )
            }),
        );
        let mut intent = WriteIntentRequest::new(WriteIntentMode::PlanDryRun, sql)
            .with_bindings(input.bindings());
        intent.dry_run = true;
        intent.allowlist_id = Some(cli_allowlist_id(WriteStatementKind::Insert));
        intent.request_id = Some(RequestId::new("bound-plan-id"));
        let decision = evaluate_write_intent(
            &intent,
            &enabled_write_policy(WriteStatementKind::Insert, true),
        );
        let WriteIntentDecision::DryRunPlanned { plan } = decision else {
            return Err(format!("expected bound write plan: {decision:?}"));
        };
        let outcome = write_plan_outcome(
            OutputFormat::Json,
            "bound-plan".to_owned(),
            "demo".to_owned(),
            sql,
            &plan,
            &local_store::WriteConfirmationTarget::default(),
            Some(("FSNOW_WRITE_BINDINGS", &bindings)),
        );
        assert_eq!(outcome.status.code(), 0);
        let rendered = render_outcome(outcome);
        assert!(
            !rendered.contains(secret),
            "parameter values must never enter a plan"
        );
        let envelope: serde_json::Value =
            serde_json::from_str(&rendered).map_err(|error| error.to_string())?;
        assert_eq!(envelope["data"]["binding_count"], 2);
        assert_eq!(
            envelope["data"]["bindings"],
            serde_json::json!({
                "1": {"type": "TEXT", "value_redacted": true},
                "2": {"type": "FIXED", "value_redacted": true},
            })
        );
        assert_eq!(envelope["data"]["binding_values_included"], false);
        assert_eq!(
            envelope["data"]["confirmation_scope"],
            "exact_sql_bindings_profile_and_target"
        );
        assert_eq!(envelope["data"]["will_submit"], false);
        let command = envelope["data"]["confirm_command"]
            .as_str()
            .ok_or_else(|| "bound plan omitted confirmation command".to_owned())?;
        assert!(
            command.contains("--bindings-env FSNOW_WRITE_BINDINGS"),
            "{command}"
        );
        assert!(
            command.contains("--sql 'insert into staging.events values (?, ?)'"),
            "{command}"
        );
        Ok(())
    }

    #[test]
    fn write_plan_outcome_emits_confirmation_token_and_executes_nothing() -> Result<(), String> {
        let plan = dry_run_insert_plan()?;
        let token = plan.required_confirmation_token.as_str().to_string();
        let outcome = write_plan_outcome(
            OutputFormat::Json,
            "req-test".to_string(),
            "demo".to_string(),
            "insert into staging.events values (1)",
            &plan,
            &local_store::WriteConfirmationTarget::default(),
            None,
        );
        assert_eq!(outcome.status.code(), 0);
        let rendered = render_outcome(outcome);
        // Secret-free SQL is echoed runnable in the confirm command.
        assert!(
            rendered.contains("--sql 'insert into staging.events values (1)'"),
            "{rendered}"
        );
        assert!(rendered.contains("\"command_id\":\"query.write\""));
        assert!(rendered.contains("\"ok\":true"));
        assert!(rendered.contains("\"execution_enabled\":false"));
        assert!(rendered.contains("\"will_submit\":false"));
        assert!(rendered.contains("\"statement_kind\":\"insert\""));
        assert!(rendered.contains("\"required_confirmation_token\""));
        assert!(rendered.contains("\"target_configured\":false"));
        assert!(rendered.contains("incomplete target settings"));
        assert!(rendered.contains(&token));
        assert!(rendered.contains("--confirm"));
        Ok(())
    }

    // No-account build: an authorized write has nothing to run it, so it refuses
    // cleanly with the typed live-transport-required code instead of pretending to
    // execute or emitting fixture data.
    #[cfg(not(feature = "live"))]
    #[test]
    fn authorized_write_without_live_transport_refuses_cleanly() -> Result<(), String> {
        let grant = authorized_insert()?;
        let outcome = query_write_execute_dispatch(
            OutputFormat::Json,
            "req-test".to_string(),
            "demo".to_string(),
            "insert into t values (1)",
            &grant,
            false,
            None,
            &write_context::WriteContext::default(),
        );
        assert_ne!(outcome.status.code(), 0, "no-transport build must refuse");
        let rendered = render_outcome(outcome);
        assert!(rendered.contains("\"command_id\":\"query.write\""));
        assert!(rendered.contains("FSNOW-3003"));
        assert!(rendered.contains("live SQL API transport"));
        assert!(rendered.contains("\"write_intent_authorized\":true"));
        assert!(!rendered.contains("\"data_source\":\"live\""));
        Ok(())
    }

    // Bead oj0.29: an authorization covers only the statement the ladder
    // evaluated; any other statement is refused before anything else runs.
    #[cfg(feature = "live")]
    #[test]
    fn an_authorization_for_one_statement_refuses_another() -> Result<(), String> {
        let grant = authorized_insert()?;
        let outcome = query_write_execute_dispatch(
            OutputFormat::Json,
            "req-test".to_string(),
            "no_creds_profile".to_string(),
            "delete from t",
            &grant,
            false,
            None,
            &write_context::WriteContext::default(),
        );
        let rendered = render_outcome(outcome);
        assert!(rendered.contains("FSNOW-3001"), "{rendered}");
        assert!(rendered.contains("does not cover"), "{rendered}");
        Ok(())
    }

    // Live build, credential-less profile: the executor IS reachable behind the
    // `live` cfg, but with no credentials it must produce a typed error and never
    // claim live data. Credential resolution fails before any network I/O.
    #[cfg(feature = "live")]
    #[test]
    fn authorized_write_without_credentials_refuses_cleanly_live() -> Result<(), String> {
        let grant = authorized_insert()?;
        let outcome = query_write_execute_dispatch(
            OutputFormat::Json,
            "req-test".to_string(),
            "no_creds_profile".to_string(),
            "insert into t values (1)",
            &grant,
            false,
            None,
            &write_context::WriteContext::default(),
        );
        assert_ne!(
            outcome.status.code(),
            0,
            "credential-less write must not succeed"
        );
        let rendered = render_outcome(outcome);
        assert!(rendered.contains("\"command_id\":\"query.write\""));
        assert!(rendered.contains("\"ok\":false"));
        assert!(
            !rendered.contains("\"data_source\":\"live\""),
            "must never claim live data without credentials"
        );
        Ok(())
    }

    #[test]
    fn capabilities_lists_query_write_and_typed_write_codes() {
        let rendered = render_json(&envelope_for(&["capabilities", "--json"]));
        assert!(rendered.contains("\"command_id\":\"query.write\""));
        assert!(rendered.contains("FSNOW-3007"));
        assert!(rendered.contains("FSNOW-3008"));
        assert!(rendered.contains("FSNOW-3009"));
    }

    #[test]
    fn write_refusal_codes_resolve_against_core_registry() {
        for refusal_code in [
            WriteIntentRefusalCode::MutationsDisabled,
            WriteIntentRefusalCode::MissingDryRun,
            WriteIntentRefusalCode::DdlRefused,
            WriteIntentRefusalCode::StatementNotAllowlisted,
            WriteIntentRefusalCode::MissingIdempotencyRequestId,
            WriteIntentRefusalCode::MissingConfirmationToken,
            WriteIntentRefusalCode::ConfirmationTokenMismatch,
            WriteIntentRefusalCode::MissingAppendOnlyAudit,
            WriteIntentRefusalCode::ExecutionUnavailable,
        ] {
            let code = write_refusal_code(refusal_code);
            assert!(
                SnowflakeErrorCode::from_stable_code(code.stable_code()).is_some(),
                "{refusal_code:?} mapped to an unregistered code"
            );
        }
    }

    #[test]
    fn json_string_escape_is_deterministic() {
        assert_eq!(
            escape_json_string("a\"b\\c\n"),
            "a\\\"b\\\\c\\n".to_string()
        );
    }

    #[test]
    fn catalog_diff_invocation_requires_profile() {
        let outcome = execute(vec!["catalog".into(), "diff".into(), "--json".into()]);
        assert_eq!(outcome.status.code(), CoreExitCode::Usage.code());
        let rendered = render_outcome(outcome);
        assert!(rendered.contains("Missing profile for `catalog diff`"));
    }

    #[test]
    fn catalog_diff_missing_snapshot_returns_typed_metadata_error() {
        let outcome = execute(vec![
            "catalog".into(),
            "diff".into(),
            "unseen_profile_xyz".into(),
            "--database".into(),
            "DB".into(),
            "--schema".into(),
            "SCH".into(),
            "--json".into(),
        ]);
        assert_ne!(outcome.status.code(), 0);
        let rendered = render_outcome(outcome);
        assert!(rendered.contains("\"command_id\":\"catalog.diff\""));
        assert!(rendered.contains("no catalog snapshot for profile `unseen_profile_xyz`"));
    }

    #[test]
    fn capabilities_lists_catalog_diff() {
        let rendered = render_json(&envelope_for(&["capabilities", "--json"]));
        assert!(rendered.contains("\"command_id\":\"catalog.diff\""));
        assert!(rendered.contains("fsnow.catalog.diff.v1"));
    }
}
