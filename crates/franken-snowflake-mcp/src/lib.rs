//! Feature-gated MCP server surface for franken_snowflake.
//!
//! `franken-snowflake mcp serve [--stdio | --http <addr>]` exposes read verbs as
//! MCP tools. This crate stays a thin adapter: callers inject the CLI contract
//! runner, and every tool returns that runner's deterministic stdout payload.

/// Marker for builds that omit the optional MCP server dependency graph.
pub const MCP_SURFACE_STATUS: &str = "feature-gated: enable the `mcp` feature";

/// Rendered output from the shared CLI contract path.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CliContractOutput {
    /// Numeric process-style exit code.
    pub exit_code: i32,
    /// Rendered stdout payload, without the trailing newline the binary adds.
    pub stdout: String,
    /// Rendered diagnostic line, when the CLI would write one to stderr.
    pub stderr: Option<String>,
}

/// Asks whether the MCP request behind a running CLI invocation was
/// cancelled (a `notifications/cancelled` for it, or the client went away).
/// The CLI stops local work when it turns true. A statement submitted by that
/// invocation also receives remote cleanup until ownership is transferred by a
/// successful `query submit` or `query recover`; passive `query status` and
/// `query fetch` observers leave the existing statement running (reality-check bead E2).
pub type CancelProbe = std::sync::Arc<dyn Fn() -> bool + Send + Sync>;

/// Minimal contract this adapter needs from the CLI crate.
pub trait CliContractRunner: Send + Sync {
    /// Execute one CLI command invocation and render its contract output;
    /// `cancel` reports whether the MCP request was cancelled meanwhile.
    fn run_cli_contract(&self, args: Vec<String>, cancel: CancelProbe) -> CliContractOutput;
}

impl<F> CliContractRunner for F
where
    F: Fn(Vec<String>, CancelProbe) -> CliContractOutput + Send + Sync,
{
    fn run_cli_contract(&self, args: Vec<String>, cancel: CancelProbe) -> CliContractOutput {
        self(args, cancel)
    }
}

#[cfg(feature = "mcp")]
mod fastmcp_surface {
    use std::sync::Arc;

    use fastmcp_rust::{
        Content, McpContext, McpError, McpErrorCode, McpResult, Tool, ToolAnnotations, ToolHandler,
    };
    use fastmcp_server::Server;
    use franken_snowflake_core::redact::redact;
    use serde_json::{Map, Value, json};

    use super::{CancelProbe, CliContractOutput, CliContractRunner};

    const SERVER_NAME: &str = "franken-snowflake";

    /// Cancellations the client sent while tool calls ran, by FastMCP's
    /// request id, from either transport, and whether stdin closed.
    #[derive(Default)]
    struct RequestCancellations {
        cancelled: std::sync::Mutex<std::collections::BTreeSet<u64>>,
        closed: std::sync::atomic::AtomicBool,
    }

    impl RequestCancellations {
        /// Note a stdin line if it is a `notifications/cancelled`.
        fn observe(&self, line: &[u8]) {
            let Ok(message) = serde_json::from_slice::<Value>(line) else {
                return;
            };
            if message.get("method").and_then(Value::as_str) == Some("notifications/cancelled") {
                self.note(message.get("params"));
            }
        }

        /// Note the request a `notifications/cancelled` names.
        fn note(&self, params: Option<&Value>) {
            let id = params
                .and_then(|params| params.get("requestId"))
                .and_then(fastmcp_request_id);
            if let (Some(id), Ok(mut cancelled)) = (id, self.cancelled.lock()) {
                cancelled.insert(id);
            }
        }

        fn is_cancelled(&self, request_id: u64) -> bool {
            self.closed.load(std::sync::atomic::Ordering::SeqCst)
                || self
                    .cancelled
                    .lock()
                    .is_ok_and(|cancelled| cancelled.contains(&request_id))
        }

        /// Forget a finished call's cancellation: clients reuse ids.
        fn finish(&self, request_id: u64) {
            if let Ok(mut cancelled) = self.cancelled.lock() {
                cancelled.remove(&request_id);
            }
        }
    }

    /// Record a `notifications/cancelled` that arrived over HTTP (the HTTP
    /// front answers notifications itself instead of dispatching them).
    pub(crate) fn note_http_cancellation(params: Option<&Value>) {
        CANCELLATIONS.note(params);
    }

    /// Forget the cancellation of an HTTP call that has answered: a hang-up
    /// noted as the call ended would otherwise cancel the next call that
    /// reuses its JSON-RPC id.
    pub(crate) fn forget_http_cancellation(json_rpc_id: &Value) {
        if let Some(id) = fastmcp_request_id(json_rpc_id) {
            CANCELLATIONS.finish(id);
        }
    }

    /// FastMCP's request id for a JSON-RPC id: a number as itself, a string
    /// hashed.
    fn fastmcp_request_id(json_rpc_id: &Value) -> Option<u64> {
        match json_rpc_id {
            Value::Number(number) => number
                .as_u64()
                .or_else(|| number.as_i64().map(|signed| signed as u64)),
            Value::String(text) => Some(request_id_hash(text)),
            _ => None,
        }
    }

    /// FastMCP's request id for a string JSON-RPC id (FNV-1a, 0 remapped),
    /// so a cancellation matches the `McpContext::request_id` of its call.
    fn request_id_hash(value: &str) -> u64 {
        const OFFSET: u64 = 0xcbf2_9ce4_8422_2325;
        const PRIME: u64 = 0x0000_0100_0000_01b3;
        let mut hash = OFFSET;
        for byte in value.as_bytes() {
            hash ^= u64::from(*byte);
            hash = hash.wrapping_mul(PRIME);
        }
        if hash == 0 { OFFSET } else { hash }
    }

    /// The one handshake-era protocol version FastMCP 0.10 serves.
    const LEGACY_MCP_VERSION: &str = "2024-11-05";

    /// Version negotiation for a stdio `initialize`. FastMCP's stdio loop
    /// refuses (`-32600`) an `initialize` naming any version but 2024-11-05,
    /// yet MCP clients send later revisions (2025-03-26 ... 2025-11-25), and
    /// the MCP lifecycle says a server that does not support the requested
    /// version answers with one it does. So such an `initialize` (one without
    /// the 2026 per-request protocol metadata, which FastMCP classifies on its
    /// own) asks for 2024-11-05, and the result names that version for the
    /// client to accept or refuse, as the HTTP transport already answers.
    fn negotiate_initialize(line: Vec<u8>) -> Vec<u8> {
        let Ok(mut message) = serde_json::from_slice::<Value>(&line) else {
            return line;
        };
        if message.get("method").and_then(Value::as_str) != Some("initialize") {
            return line;
        }
        let Some(params) = message.get_mut("params").and_then(Value::as_object_mut) else {
            return line;
        };
        let modern = params
            .get("_meta")
            .and_then(|meta| meta.get("io.modelcontextprotocol/protocolVersion"))
            .is_some();
        let requested = params.get("protocolVersion").and_then(Value::as_str);
        if modern || requested.is_none_or(|version| version == LEGACY_MCP_VERSION) {
            return line;
        }
        params.insert(
            "protocolVersion".to_owned(),
            Value::from(LEGACY_MCP_VERSION),
        );
        let Ok(mut rewritten) = serde_json::to_vec(&message) else {
            return line;
        };
        let body_len = line.trim_ascii_end().len();
        rewritten.extend_from_slice(line.get(body_len..).unwrap_or_default());
        rewritten
    }

    static CANCELLATIONS: std::sync::LazyLock<std::sync::Arc<RequestCancellations>> =
        std::sync::LazyLock::new(std::sync::Arc::default);

    /// Stdin as the stdio transport sees it, read by a thread that notes
    /// cancellations and EOF the moment they arrive: FastMCP's stdio loop
    /// handles one request at a time, so it would read a
    /// `notifications/cancelled` only after the call it cancels had finished.
    struct WatchedStdin {
        lines: std::sync::mpsc::Receiver<Vec<u8>>,
        pending: Vec<u8>,
        offset: usize,
    }

    impl std::io::Read for WatchedStdin {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            if self.offset >= self.pending.len() {
                match self.lines.recv() {
                    Ok(line) => {
                        self.pending = line;
                        self.offset = 0;
                    }
                    Err(_) => return Ok(0),
                }
            }
            let available = self.pending.get(self.offset..).unwrap_or_default();
            let count = available.len().min(buf.len());
            if let (Some(target), Some(source)) = (buf.get_mut(..count), available.get(..count)) {
                target.copy_from_slice(source);
            }
            self.offset += count;
            Ok(count)
        }
    }

    fn watched_stdin(state: std::sync::Arc<RequestCancellations>) -> WatchedStdin {
        let (sender, lines) = std::sync::mpsc::channel::<Vec<u8>>();
        std::thread::spawn(move || {
            use std::io::BufRead as _;
            let stdin = std::io::stdin();
            let mut reader = stdin.lock();
            loop {
                let mut line = Vec::new();
                match reader.read_until(b'\n', &mut line) {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {
                        state.observe(&line);
                        if sender.send(negotiate_initialize(line)).is_err() {
                            break;
                        }
                    }
                }
            }
            // The client is gone: a call still running is cancelled.
            state
                .closed
                .store(true, std::sync::atomic::Ordering::SeqCst);
        });
        WatchedStdin {
            lines,
            pending: Vec::new(),
            offset: 0,
        }
    }

    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    enum ReadVerb {
        Capabilities,
        Onboard,
        Doctor,
        AgentHandbook,
        RobotDocsGuide,
        Selftest,
        ProfileValidate,
        ProfileDoctor,
        CatalogDatabases,
        CatalogSchemas,
        CatalogScan,
        CatalogGraph,
        CatalogDiff,
        CatalogSearch,
        CatalogRelates,
        CatalogLineage,
        CatalogCycles,
        DatasetInspect,
        DatasetProfile,
        DatasetValidateManifest,
        DatasetDescribeOperator,
        QueryPlan,
        QueryRun,
        QuerySubmit,
        QueryRecover,
        QueryFetch,
        QueryStatus,
        QueryCancel,
        ReceiptList,
        ReceiptShow,
        ReceiptRefetch,
        ExportPlan,
        ExportCopy,
        ExportRun,
        ExportVerify,
        ExportFetch,
        TextIndex,
        TextSearch,
        TextFetch,
    }

    const READ_VERBS: &[ReadVerb] = &[
        ReadVerb::Capabilities,
        ReadVerb::Onboard,
        ReadVerb::Doctor,
        ReadVerb::AgentHandbook,
        ReadVerb::RobotDocsGuide,
        ReadVerb::Selftest,
        ReadVerb::ProfileValidate,
        ReadVerb::ProfileDoctor,
        ReadVerb::CatalogDatabases,
        ReadVerb::CatalogSchemas,
        ReadVerb::CatalogScan,
        ReadVerb::CatalogGraph,
        ReadVerb::CatalogDiff,
        ReadVerb::CatalogSearch,
        ReadVerb::CatalogRelates,
        ReadVerb::CatalogLineage,
        ReadVerb::CatalogCycles,
        ReadVerb::DatasetInspect,
        ReadVerb::DatasetProfile,
        ReadVerb::DatasetValidateManifest,
        ReadVerb::DatasetDescribeOperator,
        ReadVerb::QueryPlan,
        ReadVerb::QueryRun,
        ReadVerb::QuerySubmit,
        ReadVerb::QueryRecover,
        ReadVerb::QueryFetch,
        ReadVerb::QueryStatus,
        ReadVerb::QueryCancel,
        ReadVerb::ReceiptList,
        ReadVerb::ReceiptShow,
        ReadVerb::ReceiptRefetch,
        ReadVerb::ExportPlan,
        ReadVerb::ExportCopy,
        ReadVerb::ExportRun,
        ReadVerb::ExportVerify,
        ReadVerb::ExportFetch,
        ReadVerb::TextIndex,
        ReadVerb::TextSearch,
        ReadVerb::TextFetch,
    ];

    #[derive(Clone, Copy)]
    struct ParamSpec {
        name: &'static str,
        description: &'static str,
        required: bool,
        kind: ParamKind,
    }

    #[derive(Clone, Copy)]
    enum ParamKind {
        String,
        Bool,
        Enum(&'static [&'static str]),
        Integer {
            minimum: u64,
            maximum: u64,
            default: Option<u64>,
        },
    }

    #[derive(Clone)]
    struct ToolSpec {
        name: &'static str,
        description: &'static str,
        open_world_hint: bool,
        read_only: bool,
        params: Vec<ParamSpec>,
        tags: &'static [&'static str],
    }

    impl ReadVerb {
        fn spec(self) -> ToolSpec {
            match self {
                Self::Capabilities => ToolSpec {
                    name: "capabilities",
                    description: "Return the franken-snowflake read-only capability registry as the CLI JSON envelope.",
                    open_world_hint: false,
                    read_only: true,
                    params: Vec::new(),
                    tags: &["discovery", "offline"],
                },
                Self::Onboard => ToolSpec {
                    name: "onboard",
                    description: "Mega-command: capabilities + exit codes + first commands + local health in one call, via the CLI onboard handler.",
                    open_world_hint: false,
                    read_only: true,
                    params: Vec::new(),
                    tags: &["discovery", "offline"],
                },
                Self::Doctor => ToolSpec {
                    name: "doctor",
                    description: "Run local, non-live readiness checks through the CLI doctor handler.",
                    open_world_hint: false,
                    read_only: true,
                    params: Vec::new(),
                    tags: &["diagnostics", "offline"],
                },
                Self::AgentHandbook => ToolSpec {
                    name: "agent_handbook",
                    description: "Return the embedded agent handbook with envelope, exit-code, and recovery contract details.",
                    open_world_hint: false,
                    read_only: true,
                    params: Vec::new(),
                    tags: &["discovery", "offline"],
                },
                Self::RobotDocsGuide => ToolSpec {
                    name: "robot_docs_guide",
                    description: "Return the first-contact robot guide through the CLI robot-docs handler.",
                    open_world_hint: false,
                    read_only: true,
                    params: Vec::new(),
                    tags: &["discovery", "offline"],
                },
                Self::Selftest => ToolSpec {
                    name: "selftest",
                    description: "Run the offline selftest surface and return the same CLI envelope.",
                    open_world_hint: false,
                    read_only: true,
                    params: Vec::new(),
                    tags: &["diagnostics", "offline"],
                },
                Self::ProfileValidate => ToolSpec {
                    name: "profile_validate",
                    description: "Validate a profile shape without reading secret values or performing live I/O.",
                    open_world_hint: false,
                    read_only: true,
                    params: vec![ParamSpec::string(
                        "profile",
                        "Profile id or profile path to validate.",
                        true,
                    )],
                    tags: &["profile", "offline"],
                },
                Self::ProfileDoctor => ToolSpec {
                    name: "profile_doctor",
                    description: "Inspect profile readiness using the CLI profile doctor contract; online probes remain explicit.",
                    open_world_hint: true,
                    read_only: true,
                    params: vec![
                        ParamSpec::string(
                            "profile",
                            "Profile id or profile path to inspect.",
                            true,
                        ),
                        ParamSpec::boolean(
                            "online",
                            "Set true to request explicit online probes.",
                            false,
                        ),
                    ],
                    tags: &["profile", "diagnostics"],
                },
                Self::CatalogDatabases => ToolSpec {
                    name: "catalog_databases",
                    description: "List a bounded page of databases visible to the profile role, without a warehouse. Return exact names, proven next-page cursors and commands to discover schemas.",
                    open_world_hint: true,
                    read_only: true,
                    params: vec![
                        ParamSpec::string(
                            "profile",
                            "Profile id for authenticated metadata discovery.",
                            true,
                        ),
                        ParamSpec::bounded_integer(
                            "limit",
                            "Names emitted per page.",
                            1,
                            1000,
                            100,
                        ),
                        ParamSpec::string(
                            "from",
                            "Exact exclusive cursor from the previous page.",
                            false,
                        ),
                    ],
                    tags: &["catalog", "snowflake"],
                },
                Self::CatalogSchemas => ToolSpec {
                    name: "catalog_schemas",
                    description: "List a bounded page of schemas visible in one exact database, without a warehouse. Return names, next-page cursors and commands to scan each schema.",
                    open_world_hint: true,
                    read_only: true,
                    params: vec![
                        ParamSpec::string(
                            "profile",
                            "Profile id for authenticated metadata discovery.",
                            true,
                        ),
                        ParamSpec::string(
                            "database",
                            "Exact database name returned by catalog_databases, without SQL quotes.",
                            true,
                        ),
                        ParamSpec::bounded_integer(
                            "limit",
                            "Names emitted per page.",
                            1,
                            1000,
                            100,
                        ),
                        ParamSpec::string(
                            "from",
                            "Exact exclusive cursor from the previous page.",
                            false,
                        ),
                    ],
                    tags: &["catalog", "snowflake"],
                },
                Self::CatalogScan => ToolSpec {
                    name: "catalog_scan",
                    description: "Scan catalog metadata through the CLI catalog scan handler and return its envelope.",
                    open_world_hint: true,
                    read_only: true,
                    params: vec![
                        ParamSpec::string(
                            "profile",
                            "Profile id to use for catalog discovery.",
                            true,
                        ),
                        ParamSpec::string("database", "Snowflake database name.", true),
                        ParamSpec::string("schema", "Snowflake schema name.", true),
                        ParamSpec::boolean(
                            "require_live",
                            "Set true to enforce a hard refusal if live transport is unavailable.",
                            false,
                        ),
                        ParamSpec::string(
                            "max_view_refs",
                            "Views whose dependencies are read, one statement each (0-500, default 25; 0 skips).",
                            false,
                        ),
                        ParamSpec::string(
                            "max_stage_refs",
                            "Stages whose named file formats are inspected with DESCRIBE STAGE, one statement each (0-500, default 25; 0 skips).",
                            false,
                        ),
                        ParamSpec::boolean(
                            "tags",
                            "Set true to also read tag assignments from SNOWFLAKE.ACCOUNT_USAGE.TAG_REFERENCES (needs GOVERNANCE_VIEWER; lags up to 2 h).",
                            false,
                        ),
                    ],
                    tags: &["catalog", "snowflake"],
                },
                Self::CatalogGraph => ToolSpec {
                    name: "catalog_graph",
                    description: "Render the catalog lineage graph from the local store's latest snapshot for the database (run catalog_scan first); set refresh=true to rescan live before rendering; format may be json, mermaid, or svg.",
                    open_world_hint: true,
                    read_only: true,
                    params: vec![
                        ParamSpec::string(
                            "profile",
                            "Profile id whose snapshot (or live rescan) to render.",
                            true,
                        ),
                        ParamSpec::boolean(
                            "refresh",
                            "Set true to run a live catalog scan before rendering (needs credentials).",
                            false,
                        ),
                        ParamSpec::string(
                            "database",
                            "Snowflake database name to scope the graph (required).",
                            true,
                        ),
                        ParamSpec::string(
                            "schema",
                            "Optional Snowflake schema name to narrow the graph.",
                            false,
                        ),
                        ParamSpec::string_enum(
                            "format",
                            "Graph output format.",
                            false,
                            &["json", "mermaid", "svg"],
                        ),
                    ],
                    tags: &["catalog", "graph"],
                },
                Self::CatalogDiff => ToolSpec {
                    name: "catalog_diff",
                    description: "Compare historical catalog scans from the local store with matching profile, account/user/role authority, and exact database/schema/object scope. Inconsistent provenance or dataset identity is a metadata error.",
                    open_world_hint: false,
                    read_only: true,
                    params: vec![
                        ParamSpec::string(
                            "profile",
                            "Profile id required for both snapshots.",
                            true,
                        ),
                        ParamSpec::string(
                            "database",
                            "Exact database scope required for both snapshots, including explicit IDs.",
                            false,
                        ),
                        ParamSpec::string(
                            "schema",
                            "Exact schema scope required for both snapshots, including explicit IDs.",
                            false,
                        ),
                        ParamSpec::string(
                            "base_snapshot",
                            "Explicit base ID permits either historical direction. Otherwise use the nearest earlier same-scope scan before any authority change, or an initial scan if none exists.",
                            false,
                        ),
                        ParamSpec::string(
                            "target_snapshot",
                            "Target snapshot ID. Defaults to the latest scan matching the requested profile and scope. Explicit historical pairs remain valid after later authority changes.",
                            false,
                        ),
                    ],
                    tags: &["catalog", "diff", "drift", "offline"],
                },
                Self::CatalogRelates => ToolSpec {
                    name: "catalog_relates",
                    description: "What relates to a catalog object (node key, dataset id, or DB.SCHEMA.OBJECT[.COLUMN]) within `depth` hops, from the local snapshot.",
                    open_world_hint: false,
                    read_only: true,
                    params: vec![
                        ParamSpec::string("profile", "Profile id whose snapshot to read.", true),
                        ParamSpec::string(
                            "object",
                            "Node key, dataset id, or DB.SCHEMA.OBJECT[.COLUMN].",
                            true,
                        ),
                        ParamSpec::string("depth", "Hops to follow, 1..=6 (default 2).", false),
                        ParamSpec::string("database", "Snapshot scope: database.", false),
                        ParamSpec::string("schema", "Snapshot scope: schema.", false),
                    ],
                    tags: &["catalog", "graph", "offline"],
                },
                Self::CatalogLineage => ToolSpec {
                    name: "catalog_lineage",
                    description: "Everything above (direction up) or below (down) a catalog object in the catalog graph, from the local snapshot.",
                    open_world_hint: false,
                    read_only: true,
                    params: vec![
                        ParamSpec::string("profile", "Profile id whose snapshot to read.", true),
                        ParamSpec::string(
                            "object",
                            "Node key, dataset id, or DB.SCHEMA.OBJECT[.COLUMN].",
                            true,
                        ),
                        ParamSpec::string_enum(
                            "direction",
                            "up (ancestors) or down (descendants).",
                            true,
                            &["up", "down"],
                        ),
                        ParamSpec::string("database", "Snapshot scope: database.", false),
                        ParamSpec::string("schema", "Snapshot scope: schema.", false),
                    ],
                    tags: &["catalog", "graph", "lineage", "offline"],
                },
                Self::CatalogSearch => ToolSpec {
                    name: "catalog_search",
                    description: "Find datasets in the local snapshot whose names, columns, comments, or tags contain the query's words; ranked, offline.",
                    open_world_hint: false,
                    read_only: true,
                    params: vec![
                        ParamSpec::string("profile", "Profile id whose snapshot to search.", true),
                        ParamSpec::string(
                            "query",
                            "Words to find (e.g. \"customer email\").",
                            true,
                        ),
                        ParamSpec::string(
                            "limit",
                            "Most hits to return, 1-100 (default 10).",
                            false,
                        ),
                        ParamSpec::string("database", "Snapshot scope: database.", false),
                        ParamSpec::string("schema", "Snapshot scope: schema.", false),
                    ],
                    tags: &["catalog", "search", "offline"],
                },
                Self::CatalogCycles => ToolSpec {
                    name: "catalog_cycles",
                    description: "Dependency cycles in the catalog graph, from the local snapshot.",
                    open_world_hint: false,
                    read_only: true,
                    params: vec![
                        ParamSpec::string("profile", "Profile id whose snapshot to read.", true),
                        ParamSpec::string("database", "Snapshot scope: database.", false),
                        ParamSpec::string("schema", "Snapshot scope: schema.", false),
                    ],
                    tags: &["catalog", "graph", "offline"],
                },
                Self::DatasetInspect => ToolSpec {
                    name: "dataset_inspect",
                    description: "Return the dataset manifest surface through the CLI dataset inspect handler.",
                    open_world_hint: false,
                    read_only: true,
                    params: vec![ParamSpec::string(
                        "dataset_id",
                        "Dataset identifier to inspect.",
                        true,
                    )],
                    tags: &["dataset", "offline"],
                },
                Self::DatasetProfile => ToolSpec {
                    name: "dataset_profile",
                    description: "Build the pushed-down APPROX_COUNT_DISTINCT / null-count / min-max profiling statement for a dataset from the local snapshot; set execute=true to run it live and return the stats.",
                    open_world_hint: true,
                    read_only: true,
                    params: vec![
                        ParamSpec::string("dataset_id", "Dataset identifier to profile.", true),
                        ParamSpec::string(
                            "columns",
                            "JSON array of up to 50 exact catalog column names, including columns beyond the default first 50.",
                            false,
                        ),
                        ParamSpec::boolean(
                            "execute",
                            "Set true to execute the profiling statement live (needs credentials).",
                            false,
                        ),
                    ],
                    tags: &["dataset", "snowflake"],
                },
                Self::DatasetValidateManifest => ToolSpec {
                    name: "dataset_validate_manifest",
                    description: "Parse the non-secret dataset manifest overlay (field roles, limits, rights class) and check each entry against the datasets in the local store.",
                    open_world_hint: false,
                    read_only: true,
                    params: Vec::new(),
                    tags: &["dataset", "offline"],
                },
                Self::DatasetDescribeOperator => ToolSpec {
                    name: "dataset_describe_operator",
                    description: "Return JSON Schema for a supported dataset predicate operator.",
                    open_world_hint: false,
                    read_only: true,
                    params: vec![ParamSpec::string(
                        "operator",
                        "Dataset predicate operator to describe.",
                        true,
                    )],
                    tags: &["dataset", "schema"],
                },
                Self::QueryPlan => ToolSpec {
                    name: "query_plan",
                    description: "Validate and explain a read-only plan without submitting it: raw sql, or dataset mode (dataset_id plus entity/from/to/as_of/select/filter/limit compiled through the catalog planner with typed positional bindings).",
                    open_world_hint: false,
                    read_only: true,
                    params: query_params(false),
                    tags: &["query", "offline"],
                },
                Self::QueryRun => ToolSpec {
                    name: "query_run",
                    description: "Run a read-only query through the CLI query run handler (raw sql or dataset mode); every flag is honored or rejected; write tools are not exposed here.",
                    open_world_hint: true,
                    read_only: true,
                    params: query_params(true),
                    tags: &["query", "snowflake"],
                },
                Self::QuerySubmit => ToolSpec {
                    name: "query_submit",
                    description: "Submit a raw read, explicitly allowed read batch, or semantic dataset read asynchronously and return its validated handle without polling or fetching rows. Dataset mode uses the catalog planner's typed bindings, provenance checks, pushed-down filters and SQL row limit. Success means accepted handoff; running/completed is reported separately. The finite statement_timeout continues on Snowflake; use query_status, query_fetch, export_fetch or query_cancel afterward. Client credit caps are refused because this mode cannot monitor them after handoff.",
                    open_world_hint: true,
                    read_only: true,
                    params: query_submit_params(),
                    tags: &["query", "snowflake", "submit"],
                },
                Self::QueryRecover => ToolSpec {
                    name: "query_recover",
                    description: "Recover an unconfirmed raw read or explicitly allowed read batch from a verified local receipt by retrying its original SQL API requestId with retry=true. This may execute the read if its first attempt was not executed. Supply the exact original SQL and typed bindings under the same profile, account, user, resolved session and server timeout; the original query tag is restored from the receipt. Writes, dataset receipts and known statement handles are refused. Returns an accepted asynchronous handle without polling or fetching rows; use query_status, query_fetch or query_cancel afterward.",
                    open_world_hint: true,
                    read_only: true,
                    params: query_recover_params(),
                    tags: &["query", "snowflake", "recovery"],
                },
                Self::QueryFetch => ToolSpec {
                    name: "query_fetch",
                    description: "Fetch an existing SQL API statement by handle using GET only. Optional source_receipt restores verified original query provenance and recorded output formats under the selected profile. Without it, temporal and binary cells retain wire strings; raw_cells keeps every cell as wire. Completed batch children appear in data.statements. Supply offset (including 0) to page one statement or batch child without downloading unrelated partitions; data.page returns has_more and next_offset. Omit offset to retain batch retrieval. Local cancellation or timeout stops observation only; no SQL is submitted or cancelled.",
                    open_world_hint: true,
                    read_only: true,
                    params: query_handle_params(true),
                    tags: &["query", "snowflake", "fetch"],
                },
                Self::QueryStatus => ToolSpec {
                    name: "query_status",
                    description: "Inspect an existing SQL API statement by handle using GET only. Optional source_receipt attaches verified original query provenance under the selected profile. Return running state or completed metadata without fetching later result partitions, submitting SQL, or cancelling the statement. A still-running answer is an ordinary result (CLI exit 6); local cancellation or timeout stops observation only.",
                    open_world_hint: true,
                    read_only: true,
                    params: query_handle_params(false),
                    tags: &["query", "snowflake", "status"],
                },
                Self::QueryCancel => ToolSpec {
                    name: "query_cancel",
                    description: "POST to the SQL API cancel endpoint for a statement handle with the profile's credentials.",
                    open_world_hint: true,
                    read_only: false,
                    params: vec![
                        ParamSpec::string(
                            "statement_handle",
                            "Statement handle returned by query run.",
                            true,
                        ),
                        ParamSpec::string(
                            "profile",
                            "Profile id whose credentials cancel the statement (defaults to FRANKEN_SNOWFLAKE_DEFAULT_PROFILE).",
                            false,
                        ),
                    ],
                    tags: &["query", "snowflake", "cancel"],
                },
                Self::ReceiptList => ToolSpec {
                    name: "receipt_list",
                    description: "Recover recent receipt hashes and statement handles from one profile's local ledger. Entries reflect recorded state; query_status checks current remote state.",
                    open_world_hint: false,
                    read_only: true,
                    params: vec![
                        ParamSpec::string(
                            "profile",
                            "Profile id (defaults to FRANKEN_SNOWFLAKE_DEFAULT_PROFILE).",
                            false,
                        ),
                        ParamSpec::string(
                            "command_id",
                            "Filter by exact command id, for example query.submit.",
                            false,
                        ),
                        ParamSpec::string(
                            "statement_handle",
                            "Restrict this profile's history to one exact Snowflake statement handle.",
                            false,
                        ),
                        ParamSpec::bounded_integer("limit", "Maximum recent receipts.", 1, 100, 20),
                    ],
                    tags: &["receipt", "offline"],
                },
                Self::ReceiptShow => ToolSpec {
                    name: "receipt_show",
                    description: "Recover a local query receipt by its content hash or exact crashpack trace id.",
                    open_world_hint: false,
                    read_only: true,
                    params: vec![
                        ParamSpec::string(
                            "receipt_hash",
                            "Receipt hash. Supply one of receipt_hash and trace_id.",
                            false,
                        ),
                        ParamSpec::string(
                            "trace_id",
                            "Exact crashpack trace id. Shared traces return candidate receipt hashes.",
                            false,
                        ),
                    ],
                    tags: &["receipt", "offline"],
                },
                Self::ReceiptRefetch => ToolSpec {
                    name: "receipt_refetch",
                    description: "Re-read a completed statement's rows from Snowflake's result cache (RESULT_SCAN on the receipt's query id, about 24 h) without running it again.",
                    open_world_hint: true,
                    read_only: true,
                    params: vec![
                        ParamSpec::string(
                            "receipt_hash",
                            "Receipt hash of a completed live statement.",
                            true,
                        ),
                        ParamSpec::string(
                            "profile",
                            "Profile whose credentials run RESULT_SCAN (defaults to the receipt's).",
                            false,
                        ),
                        ParamSpec::string("limit", "Rows to emit in the envelope.", false),
                        ParamSpec::boolean(
                            "raw_cells",
                            "Set true for the SQL API jsonv2 wire strings instead of typed.v1 cells.",
                            false,
                        ),
                    ],
                    tags: &["receipt", "snowflake"],
                },
                Self::ExportPlan => ToolSpec {
                    name: "export_plan",
                    description: "Build a content-addressed COPY INTO <stage> plan from raw SQL, RESULT_SCAN, or a semantic dataset selection. Preserves typed bindings, source authority and execution settings for export_copy; no SQL is submitted.",
                    open_world_hint: false,
                    read_only: true,
                    params: export_params(true),
                    tags: &["export", "offline"],
                },
                Self::ExportCopy => ToolSpec {
                    name: "export_copy",
                    description: "Unload raw SQL, RESULT_SCAN, or a semantic dataset selection directly to a Snowflake stage with COPY INTO. Preserves typed bindings and catalog authority, and uses the existing write policy, confirmation tokens and audit receipts. dry_run prepares the write without executing it. This writes remote stage files, not a local artifact.",
                    open_world_hint: true,
                    read_only: false,
                    params: export_copy_params(),
                    tags: &["export", "snowflake", "write"],
                },
                Self::ExportRun => ToolSpec {
                    name: "export_run",
                    description: "Run a read-only query live and write a content-addressed local CSV, JSONL, or Parquet file at `out`; records an export receipt in the local store.",
                    open_world_hint: true,
                    read_only: false,
                    params: export_params(false),
                    tags: &["export", "snowflake"],
                },
                Self::ExportVerify => ToolSpec {
                    name: "export_verify",
                    description: "Verify a completed local export against its recorded BLAKE3 digest and byte length. Reads only the named file inside the exports folder and returns no file content.",
                    open_world_hint: false,
                    read_only: true,
                    params: vec![
                        ParamSpec::string(
                            "export_id",
                            "The export_receipt.export_id returned by export_run or export_fetch.",
                            true,
                        ),
                        ParamSpec::string(
                            "file",
                            "A relative regular file below <data_dir>/exports.",
                            true,
                        ),
                    ],
                    tags: &["export", "offline"],
                },
                Self::ExportFetch => ToolSpec {
                    name: "export_fetch",
                    description: "Stream one existing SQL API statement handle by GET into an atomic local CSV, JSONL, or Parquet artifact. Optional source_receipt restores verified original query provenance and recorded output formats under the selected profile. No SQL is submitted; stopping this download leaves the remote statement unchanged. Records a passive observation and verified artifact receipt.",
                    open_world_hint: true,
                    read_only: false,
                    params: export_fetch_params(),
                    tags: &["export", "snowflake"],
                },
                Self::TextIndex => ToolSpec {
                    name: "text_index",
                    description: "Run a read-only query live and index the text of the named columns locally (Frankensearch hash + lexical), each document tied to the statement's receipt and row; `text_search` then ranks them offline. Needs a build with the frankensearch and live features.",
                    open_world_hint: true,
                    read_only: false,
                    params: vec![
                        ParamSpec::string("profile", "Profile id.", true),
                        ParamSpec::string("sql", "The read statement whose rows to index.", true),
                        ParamSpec::string(
                            "columns",
                            "Comma-separated result columns whose text to index (e.g. \"BODY,TITLE\").",
                            true,
                        ),
                        ParamSpec::string(
                            "id_column",
                            "A result column whose value each hit reports as its id.",
                            false,
                        ),
                        ParamSpec::string(
                            "name",
                            "Index name: 1-64 letters, digits, `_` or `-`.",
                            true,
                        ),
                        ParamSpec::string(
                            "max_rows",
                            "Refuse a result with more rows than this (default 1000000).",
                            false,
                        ),
                    ],
                    tags: &["text", "search", "snowflake"],
                },
                Self::TextFetch => ToolSpec {
                    name: "text_fetch",
                    description: "Retrieve the full indexed document behind a text_search handle without contacting Snowflake. Returns exact row, column, receipt and query provenance. Defaults to the current index version; use the version from a search result to retrieve a retained immutable version. max_chars bounds Unicode text and reports truthful truncation.",
                    open_world_hint: false,
                    read_only: true,
                    params: vec![
                        ParamSpec::string("index", "Index name.", true),
                        ParamSpec::string(
                            "handle",
                            "Exact document handle returned by text_search.",
                            true,
                        ),
                        ParamSpec::string(
                            "version",
                            "Immutable version from a search result; defaults to the current version.",
                            false,
                        ),
                        ParamSpec::bounded_integer(
                            "max_chars",
                            "Maximum Unicode characters to return; partial text reports exact counts and truncation.",
                            1,
                            1_000_000,
                            65_536,
                        ),
                    ],
                    tags: &["text", "retrieval", "offline"],
                },
                Self::TextSearch => ToolSpec {
                    name: "text_search",
                    description: "Rank the documents of a local text index (built by `text_index`) by the query's words, offline; each hit names its row, column, id, a snippet, and the index's receipt.",
                    open_world_hint: false,
                    read_only: true,
                    params: vec![
                        ParamSpec::string("index", "Index name.", true),
                        ParamSpec::string(
                            "query",
                            "Words to rank by (e.g. \"refund policy\").",
                            true,
                        ),
                        ParamSpec::string(
                            "limit",
                            "Most hits to return, 1-100 (default 10).",
                            false,
                        ),
                    ],
                    tags: &["text", "search", "offline"],
                },
            }
        }

        fn cli_args(self, arguments: &Value) -> McpResult<Vec<String>> {
            refuse_unknown_arguments(self.spec().name, &self.spec().params, arguments)?;
            match self {
                Self::Capabilities => Ok(json_args(&["capabilities"])),
                Self::Onboard => Ok(json_args(&["onboard"])),
                Self::Doctor => Ok(json_args(&["doctor"])),
                Self::AgentHandbook => Ok(json_args(&["agent-handbook"])),
                Self::RobotDocsGuide => Ok(json_args(&["robot-docs", "guide"])),
                Self::Selftest => Ok(json_args(&["selftest"])),
                Self::ProfileValidate => Ok(json_args_with(
                    &["profile", "validate"],
                    vec![required_string(arguments, "profile")?],
                )),
                Self::ProfileDoctor => {
                    let mut args = vec![
                        "profile".to_string(),
                        "doctor".to_string(),
                        required_string(arguments, "profile")?,
                    ];
                    if optional_bool(arguments, "online")?.unwrap_or(false) {
                        args.push("--online".to_string());
                    }
                    args.push("--json".to_string());
                    Ok(args)
                }
                Self::CatalogDatabases | Self::CatalogSchemas => {
                    let schemas = matches!(self, Self::CatalogSchemas);
                    let mut args = vec![
                        "catalog".to_string(),
                        if schemas { "schemas" } else { "databases" }.to_string(),
                        required_string(arguments, "profile")?,
                    ];
                    let push_name = |args: &mut Vec<String>, flag: &str, value: &str| {
                        if value.starts_with('-') {
                            args.push(format!("{flag}={value}"));
                        } else {
                            args.push(flag.to_string());
                            args.push(value.to_string());
                        }
                    };
                    if schemas {
                        let database = arguments
                            .get("database")
                            .and_then(Value::as_str)
                            .filter(|value| !value.is_empty())
                            .ok_or_else(|| {
                                invalid_params("database must be a non-empty exact name", None)
                            })?;
                        push_name(&mut args, "--database", database);
                    }
                    if let Some(limit) = optional_bounded_integer(arguments, "limit", 1, 1000)? {
                        args.push("--limit".to_string());
                        args.push(limit.to_string());
                    }
                    match arguments.get("from") {
                        None => {}
                        Some(Value::String(cursor)) if !cursor.is_empty() => {
                            push_name(&mut args, "--from", cursor);
                        }
                        Some(_) => {
                            return Err(invalid_params(
                                "from must be a non-empty exact cursor",
                                None,
                            ));
                        }
                    }
                    args.push("--json".to_string());
                    Ok(args)
                }
                Self::CatalogScan => {
                    let mut args = vec![
                        "catalog".to_string(),
                        "scan".to_string(),
                        required_string(arguments, "profile")?,
                        "--database".to_string(),
                        required_string(arguments, "database")?,
                        "--schema".to_string(),
                        required_string(arguments, "schema")?,
                    ];
                    if optional_bool(arguments, "require_live")?.unwrap_or(false) {
                        args.push("--require-live".to_string());
                    }
                    if let Some(limit) = optional_string(arguments, "max_view_refs")? {
                        args.push("--max-view-refs".to_string());
                        args.push(limit);
                    }
                    if let Some(limit) = optional_string(arguments, "max_stage_refs")? {
                        args.push("--max-stage-refs".to_string());
                        args.push(limit);
                    }
                    if optional_bool(arguments, "tags")?.unwrap_or(false) {
                        args.push("--tags".to_string());
                    }
                    args.push("--json".to_string());
                    Ok(args)
                }
                Self::CatalogGraph => {
                    let mut args = vec![
                        "catalog".to_string(),
                        "graph".to_string(),
                        required_string(arguments, "profile")?,
                        "--database".to_string(),
                        required_string(arguments, "database")?,
                    ];
                    if let Some(schema) = optional_string(arguments, "schema")? {
                        args.push("--schema".to_string());
                        args.push(schema);
                    }
                    if optional_bool(arguments, "refresh")?.unwrap_or(false) {
                        args.push("--refresh".to_string());
                    }
                    match optional_string(arguments, "format")?
                        .as_deref()
                        .unwrap_or("json")
                    {
                        "json" => args.push("--json".to_string()),
                        "mermaid" => args.push("--mermaid".to_string()),
                        "svg" => args.push("--svg".to_string()),
                        other => {
                            return Err(invalid_params(
                                format!("unsupported graph format `{other}`"),
                                Some(json!({"available_formats": ["json", "mermaid", "svg"]})),
                            ));
                        }
                    }
                    Ok(args)
                }
                Self::CatalogDiff => {
                    let mut args = vec![
                        "catalog".to_string(),
                        "diff".to_string(),
                        required_string(arguments, "profile")?,
                    ];
                    if let Some(database) = optional_string(arguments, "database")? {
                        args.push("--database".to_string());
                        args.push(database);
                    }
                    if let Some(schema) = optional_string(arguments, "schema")? {
                        args.push("--schema".to_string());
                        args.push(schema);
                    }
                    if let Some(base) = optional_string(arguments, "base_snapshot")? {
                        args.push("--base".to_string());
                        args.push(base);
                    }
                    if let Some(target) = optional_string(arguments, "target_snapshot")? {
                        args.push("--target".to_string());
                        args.push(target);
                    }
                    args.push("--json".to_string());
                    Ok(args)
                }
                Self::CatalogSearch => {
                    let mut args = vec![
                        "catalog".to_string(),
                        "search".to_string(),
                        required_string(arguments, "profile")?,
                        required_string(arguments, "query")?,
                    ];
                    for (key, flag) in [
                        ("limit", "--limit"),
                        ("database", "--database"),
                        ("schema", "--schema"),
                    ] {
                        if let Some(value) = optional_string(arguments, key)? {
                            args.push(flag.to_string());
                            args.push(value);
                        }
                    }
                    args.push("--json".to_string());
                    Ok(args)
                }
                Self::CatalogRelates | Self::CatalogLineage | Self::CatalogCycles => {
                    let verb = match self {
                        Self::CatalogRelates => "relates",
                        Self::CatalogLineage => "lineage",
                        _ => "cycles",
                    };
                    let mut args = vec![
                        "catalog".to_string(),
                        verb.to_string(),
                        required_string(arguments, "profile")?,
                    ];
                    if !matches!(self, Self::CatalogCycles) {
                        args.push(required_string(arguments, "object")?);
                    }
                    if matches!(self, Self::CatalogLineage) {
                        let direction = required_string(arguments, "direction")?;
                        args.push(if direction == "up" { "--up" } else { "--down" }.to_string());
                    }
                    for (key, flag) in [
                        ("depth", "--depth"),
                        ("database", "--database"),
                        ("schema", "--schema"),
                    ] {
                        if let Some(value) = optional_string(arguments, key)? {
                            args.push(flag.to_string());
                            args.push(value);
                        }
                    }
                    args.push("--json".to_string());
                    Ok(args)
                }
                Self::DatasetInspect => Ok(json_args_with(
                    &["dataset", "inspect"],
                    vec![required_string(arguments, "dataset_id")?],
                )),
                Self::DatasetProfile => {
                    let mut args = vec![
                        "dataset".to_string(),
                        "profile".to_string(),
                        required_string(arguments, "dataset_id")?,
                    ];
                    if let Some(columns) = optional_string(arguments, "columns")? {
                        args.extend(["--columns".to_owned(), columns]);
                    }
                    if optional_bool(arguments, "execute")?.unwrap_or(false) {
                        args.push("--execute".to_string());
                    }
                    args.push("--json".to_string());
                    Ok(args)
                }
                Self::DatasetValidateManifest => Ok(json_args(&["dataset", "validate-manifest"])),
                Self::DatasetDescribeOperator => Ok(vec![
                    "dataset".to_string(),
                    "describe-operator".to_string(),
                    required_string(arguments, "operator")?,
                    "--jsonschema".to_string(),
                ]),
                Self::QueryPlan => query_args("plan", arguments),
                Self::QueryRun => query_args("run", arguments),
                Self::QuerySubmit => query_submit_args(arguments),
                Self::QueryRecover => query_recover_args(arguments),
                Self::QueryFetch => query_handle_args("fetch", arguments),
                Self::QueryStatus => query_handle_args("status", arguments),
                Self::QueryCancel => {
                    let mut args = vec![
                        "query".to_string(),
                        "cancel".to_string(),
                        required_string(arguments, "statement_handle")?,
                    ];
                    if let Some(profile) = optional_string(arguments, "profile")? {
                        args.push("--profile".to_string());
                        args.push(profile);
                    }
                    args.push("--json".to_string());
                    Ok(args)
                }
                Self::ReceiptList => {
                    let mut args = vec!["receipt".to_owned(), "list".to_owned()];
                    for (key, flag) in [
                        ("profile", "--profile"),
                        ("command_id", "--command-id"),
                        ("statement_handle", "--statement-handle"),
                    ] {
                        if let Some(value) = optional_string(arguments, key)? {
                            args.push(format!("{flag}={value}"));
                        }
                    }
                    if let Some(limit) = optional_bounded_integer(arguments, "limit", 1, 100)? {
                        args.extend(["--limit".to_owned(), limit.to_string()]);
                    }
                    args.push("--json".to_owned());
                    Ok(args)
                }
                Self::ReceiptShow => {
                    let selector = match (
                        optional_string(arguments, "receipt_hash")?,
                        optional_string(arguments, "trace_id")?,
                    ) {
                        (Some(hash), None) if !hash.starts_with('-') => hash,
                        (None, Some(trace)) => format!("--trace-id={trace}"),
                        _ => {
                            return Err(invalid_params(
                                "Supply one receipt hash or trace id.",
                                None,
                            ));
                        }
                    };
                    Ok(json_args_with(&["receipt", "show"], vec![selector]))
                }
                Self::ReceiptRefetch => {
                    let mut args = vec![
                        "receipt".to_string(),
                        "refetch".to_string(),
                        required_string(arguments, "receipt_hash")?,
                    ];
                    for (key, flag) in [("profile", "--profile"), ("limit", "--limit")] {
                        if let Some(value) = optional_string(arguments, key)? {
                            args.push(flag.to_string());
                            args.push(value);
                        }
                    }
                    if optional_bool(arguments, "raw_cells")?.unwrap_or(false) {
                        args.push("--raw-cells".to_string());
                    }
                    args.push("--json".to_string());
                    Ok(args)
                }
                Self::ExportPlan => export_args("plan", arguments),
                Self::ExportCopy => export_args("copy", arguments),
                Self::ExportRun => export_args("run", arguments),
                Self::ExportVerify => Ok(vec![
                    "export".into(),
                    "verify".into(),
                    required_string(arguments, "export_id")?,
                    format!("--file={}", required_string(arguments, "file")?),
                    "--sandbox-in".into(),
                    "--json".into(),
                ]),
                Self::ExportFetch => export_fetch_args(arguments),
                Self::TextIndex => {
                    let mut args = vec![
                        "text".to_string(),
                        "index".to_string(),
                        "--profile".to_string(),
                        required_string(arguments, "profile")?,
                        "--sql".to_string(),
                        required_string(arguments, "sql")?,
                        "--name".to_string(),
                        required_string(arguments, "name")?,
                    ];
                    for column in required_string(arguments, "columns")?.split(',') {
                        let column = column.trim();
                        if !column.is_empty() {
                            args.push("--column".to_string());
                            args.push(column.to_string());
                        }
                    }
                    for (key, flag) in [("id_column", "--id-column"), ("max_rows", "--max-rows")] {
                        if let Some(value) = optional_string(arguments, key)? {
                            args.push(flag.to_string());
                            args.push(value);
                        }
                    }
                    args.push("--json".to_string());
                    Ok(args)
                }
                Self::TextFetch => {
                    let mut args = vec![
                        "text".to_owned(),
                        "fetch".to_owned(),
                        required_string(arguments, "index")?,
                        required_string(arguments, "handle")?,
                    ];
                    if let Some(version) = optional_string(arguments, "version")? {
                        args.push(format!("--version={version}"));
                    }
                    if let Some(max_chars) =
                        optional_bounded_integer(arguments, "max_chars", 1, 1_000_000)?
                    {
                        args.push(format!("--max-chars={max_chars}"));
                    }
                    args.push("--json".to_owned());
                    Ok(args)
                }
                Self::TextSearch => {
                    let mut args = vec![
                        "text".to_string(),
                        "search".to_string(),
                        required_string(arguments, "index")?,
                        required_string(arguments, "query")?,
                    ];
                    if let Some(limit) = optional_string(arguments, "limit")? {
                        args.push("--limit".to_string());
                        args.push(limit);
                    }
                    args.push("--json".to_string());
                    Ok(args)
                }
            }
        }
    }

    /// Existing-handle operations never accept SQL or session overrides. Their
    /// bounds control local observation and transfer, not remote execution.
    fn source_receipt_param() -> ParamSpec {
        ParamSpec::string(
            "source_receipt",
            "Optional local source receipt hash: 64 hexadecimal digits, optionally prefixed with blake3:. The CLI verifies receipt content, statement handle and authority before using its provenance or recorded output formats. Supplements the explicit/default profile; never selects or overrides a profile.",
            false,
        )
    }

    fn query_handle_params(fetch: bool) -> Vec<ParamSpec> {
        let mut params = vec![
            ParamSpec::string(
                "statement_handle",
                "Existing Snowflake SQL API statement handle to observe.",
                true,
            ),
            ParamSpec::string(
                "profile",
                "Profile id whose credentials read the statement (defaults to FRANKEN_SNOWFLAKE_DEFAULT_PROFILE).",
                false,
            ),
            source_receipt_param(),
            ParamSpec::bounded_integer(
                "wait_timeout",
                "Client observation timeout in seconds (1..86400, default 60); reaching it leaves the remote statement unchanged.",
                1,
                86_400,
                60,
            ),
            ParamSpec::boolean(
                "require_live",
                "Set true to enforce a hard refusal if live transport is unavailable.",
                false,
            ),
        ];
        if fetch {
            params.extend([
                ParamSpec::bounded_integer(
                    "limit",
                    "Rows to emit per statement or page (1..100000, default 1000); stop subsequent partition fetches once the target is reached.",
                    1,
                    100_000,
                    1_000,
                ),
                ParamSpec::optional_integer(
                    "offset",
                    "Explicit zero-based row offset for one statement or batch child. Supply 0 for the first page; omit for the existing prefix/batch behavior. Follow data.page.next_offset while has_more is true.",
                    0,
                    i64::MAX as u64,
                ),
                ParamSpec::boolean(
                    "raw_cells",
                    "Set true for the SQL API jsonv2 wire strings instead of typed.v1 cells.",
                    false,
                ),
                ParamSpec::boolean(
                    "progress",
                    "Emit bounded fetch progress through the shared CLI progress channel.",
                    false,
                ),
            ]);
        }
        params
    }

    fn query_handle_args(verb: &str, arguments: &Value) -> McpResult<Vec<String>> {
        let mut args = vec![
            "query".to_owned(),
            verb.to_owned(),
            required_string(arguments, "statement_handle")?,
        ];
        if let Some(profile) = optional_string(arguments, "profile")? {
            args.extend(["--profile".to_owned(), profile]);
        }
        if let Some(receipt) = optional_string(arguments, "source_receipt")? {
            // Keep caller data in one option value, including flag-like input.
            // The shared CLI validates the hash and the verified receipt.
            args.push(format!("--source-receipt={receipt}"));
        }
        if let Some(timeout) = optional_bounded_integer(arguments, "wait_timeout", 1, 86_400)? {
            args.extend(["--wait-timeout".to_owned(), timeout.to_string()]);
        }
        if optional_bool(arguments, "require_live")?.unwrap_or(false) {
            args.push("--require-live".to_owned());
        }
        if verb == "fetch" {
            if let Some(limit) = optional_bounded_integer(arguments, "limit", 1, 100_000)? {
                args.extend(["--limit".to_owned(), limit.to_string()]);
            }
            if let Some(offset) = optional_bounded_integer(arguments, "offset", 0, i64::MAX as u64)?
            {
                args.extend(["--offset".to_owned(), offset.to_string()]);
            }
            for (key, flag) in [("raw_cells", "--raw-cells"), ("progress", "--progress")] {
                if optional_bool(arguments, key)?.unwrap_or(false) {
                    args.push(flag.to_owned());
                }
            }
        }
        args.push("--json".to_owned());
        Ok(args)
    }

    fn query_submit_params() -> Vec<ParamSpec> {
        vec![
            ParamSpec::string(
                "profile",
                "Profile id; raw mode defaults to FRANKEN_SNOWFLAKE_DEFAULT_PROFILE, dataset mode to the profile recorded by its catalog scan.",
                false,
            ),
            ParamSpec::string(
                "sql",
                "Side-effect-free raw SQL to submit asynchronously; mutually exclusive with dataset_id.",
                false,
            ),
            ParamSpec::string(
                "dataset_id",
                "Dataset id from catalog_scan / dataset_inspect; mutually exclusive with sql. Uses typed bindings and the recorded catalog provenance.",
                false,
            ),
            ParamSpec::string(
                "entity",
                "Dataset mode: entity-key value to filter on (bound, never interpolated).",
                false,
            ),
            ParamSpec::string(
                "from",
                "Dataset mode: inclusive lower bound on the time index (ISO date/timestamp).",
                false,
            ),
            ParamSpec::string(
                "to",
                "Dataset mode: inclusive upper bound on the time index.",
                false,
            ),
            ParamSpec::string(
                "as_of",
                "Dataset mode: Time Travel AT(TIMESTAMP => ...) point.",
                false,
            ),
            ParamSpec::string(
                "select",
                "Dataset mode: comma-separated column list to project.",
                false,
            ),
            ParamSpec::string(
                "summarize",
                "Dataset aggregation JSON with group_by columns, metrics [{op,column,as}] and optional having predicate on exact output names. Supports count, count_distinct, sum, avg, min and max. Omit column for COUNT(*).",
                false,
            ),
            ParamSpec::string(
                "order_by",
                "Dataset sort keys as a JSON array of {column, direction, nulls}. Direction defaults to asc and nulls to last.",
                false,
            ),
            ParamSpec::string(
                "filter",
                "Dataset mode: predicate AST as JSON ({\"column\":..,\"op\":..,\"value\":..} or {\"and\":[..]}).",
                false,
            ),
            ParamSpec::string(
                "limit",
                "Dataset mode only: positive SQL row limit enforced by Snowflake after handoff; defaults to the dataset's configured limit and must satisfy its safety policy.",
                false,
            ),
            ParamSpec::string("role", "Session role override.", false),
            ParamSpec::string("warehouse", "Session warehouse override.", false),
            ParamSpec::bounded_integer(
                "statement_timeout",
                "Finite server execution timeout that remains in force after handoff; else profile value, else 60 seconds.",
                1,
                86_400,
                60,
            ),
            ParamSpec::string(
                "bindings_env",
                "Raw mode only: env var holding typed positional bindings; binding values are never echoed. Dataset bindings are supplied by the planner.",
                false,
            ),
            ParamSpec::boolean(
                "allow_multiple_statements",
                "Raw SQL mode: hand off a counted read-only batch without bindings.",
                false,
            ),
            ParamSpec::string("query_tag", "QUERY_TAG for the submitted read.", false),
            ParamSpec::boolean("require_live", "Require live SQL API transport.", false),
            ParamSpec::boolean(
                "progress",
                "Emit submission progress events on stderr.",
                false,
            ),
        ]
    }

    fn query_submit_args(arguments: &Value) -> McpResult<Vec<String>> {
        // cli_args already rejects unknown keys against query_submit_params.
        let mut args = vec!["query".to_owned(), "submit".to_owned()];
        if let Some(profile) = optional_string(arguments, "profile")? {
            args.extend(["--profile".to_owned(), profile]);
        }
        let sql = optional_string(arguments, "sql")?;
        let dataset = optional_string(arguments, "dataset_id")?;
        let dataset_mode = dataset.is_some();
        if optional_bool(arguments, "allow_multiple_statements")?.unwrap_or(false) {
            if dataset_mode {
                return Err(invalid_params(
                    "allow_multiple_statements requires raw SQL",
                    None,
                ));
            }
            args.push("--allow-multiple-statements".to_owned());
        }
        match (sql, dataset) {
            (Some(sql), None) => args.extend(["--sql".to_owned(), sql]),
            (None, Some(dataset)) => args.extend(["--dataset".to_owned(), dataset]),
            (Some(_), Some(_)) => {
                return Err(invalid_params(
                    "pass either `sql` (raw mode) or `dataset_id` (dataset mode), not both",
                    None,
                ));
            }
            (None, None) => {
                return Err(invalid_params(
                    "one of `sql` (raw mode) or `dataset_id` (dataset mode) is required",
                    None,
                ));
            }
        }
        for (key, flag) in [
            ("entity", "--entity"),
            ("from", "--from"),
            ("to", "--to"),
            ("as_of", "--as-of"),
            ("select", "--select"),
            ("summarize", "--summarize"),
            ("order_by", "--order-by"),
            ("filter", "--filter"),
            ("limit", "--limit"),
        ] {
            if let Some(value) = optional_string(arguments, key)? {
                if !dataset_mode {
                    return Err(invalid_params(
                        format!("`{key}` requires `dataset_id` for asynchronous submission"),
                        None,
                    ));
                }
                args.extend([flag.to_owned(), value]);
            }
        }
        for (key, flag) in [
            ("role", "--role"),
            ("warehouse", "--warehouse"),
            ("bindings_env", "--bindings-env"),
            ("query_tag", "--query-tag"),
        ] {
            if let Some(value) = optional_string(arguments, key)? {
                args.extend([flag.to_owned(), value]);
            }
        }
        if let Some(timeout) = optional_bounded_integer(arguments, "statement_timeout", 1, 86_400)?
        {
            args.extend(["--statement-timeout".to_owned(), timeout.to_string()]);
        }
        for (key, flag) in [
            ("require_live", "--require-live"),
            ("progress", "--progress"),
        ] {
            if optional_bool(arguments, key)?.unwrap_or(false) {
                args.push(flag.to_owned());
            }
        }
        args.push("--json".to_owned());
        Ok(args)
    }

    fn query_recover_params() -> Vec<ParamSpec> {
        vec![
            ParamSpec::string(
                "receipt_hash",
                "Verified local receipt hash for an unconfirmed raw query.run, query.submit or query.recover attempt with no known statement handle.",
                true,
            ),
            ParamSpec::string(
                "sql",
                "Exact original side-effect-free SQL bytes; a read batch requires allow_multiple_statements. The shared CLI verifies the recorded request identity before provider I/O.",
                true,
            ),
            ParamSpec::string(
                "profile",
                "Original profile id (defaults to FRANKEN_SNOWFLAKE_DEFAULT_PROFILE). Its resolved authority and session must match the receipt.",
                false,
            ),
            ParamSpec::string(
                "bindings_env",
                "Env var containing the original typed positional bindings. Exact types and values must match; binding values are never echoed.",
                false,
            ),
            ParamSpec::string("role", "Original session role override.", false),
            ParamSpec::string("warehouse", "Original session warehouse override.", false),
            ParamSpec::optional_integer(
                "statement_timeout",
                "Original finite server timeout in seconds; when omitted, the resolved profile/default value must match the source receipt.",
                1,
                86_400,
            ),
            ParamSpec::boolean(
                "allow_multiple_statements",
                "Explicitly recover a counted read-only batch without bindings.",
                false,
            ),
            ParamSpec::boolean(
                "progress",
                "Emit submission progress events on stderr.",
                false,
            ),
            ParamSpec::boolean("require_live", "Require live SQL API transport.", false),
        ]
    }

    fn query_recover_args(arguments: &Value) -> McpResult<Vec<String>> {
        let receipt_hash = required_string(arguments, "receipt_hash")?;
        if receipt_hash.starts_with('-') {
            return Err(invalid_params(
                "receipt_hash must name a receipt, not a CLI flag",
                None,
            ));
        }
        let mut args = vec!["query".to_owned(), "recover".to_owned(), receipt_hash];
        if let Some(profile) = optional_string(arguments, "profile")? {
            args.extend(["--profile".to_owned(), profile]);
        }
        args.extend(["--sql".to_owned(), required_string(arguments, "sql")?]);
        for (key, flag) in [
            ("bindings_env", "--bindings-env"),
            ("role", "--role"),
            ("warehouse", "--warehouse"),
        ] {
            if let Some(value) = optional_string(arguments, key)? {
                args.extend([flag.to_owned(), value]);
            }
        }
        if let Some(timeout) = optional_bounded_integer(arguments, "statement_timeout", 1, 86_400)?
        {
            args.extend(["--statement-timeout".to_owned(), timeout.to_string()]);
        }
        for (key, flag) in [
            ("allow_multiple_statements", "--allow-multiple-statements"),
            ("progress", "--progress"),
            ("require_live", "--require-live"),
        ] {
            if optional_bool(arguments, key)?.unwrap_or(false) {
                args.push(flag.to_owned());
            }
        }
        args.push("--json".to_owned());
        Ok(args)
    }

    /// Parameters shared by `query_plan` and `query_run`: raw `sql` or dataset
    /// mode (`dataset_id` plus axis flags). Plans accept the same session
    /// overrides as execution; binding handles and batches require raw mode.
    fn query_params(run: bool) -> Vec<ParamSpec> {
        let mut params = vec![
            ParamSpec::string(
                "profile",
                "Profile id (defaults to FRANKEN_SNOWFLAKE_DEFAULT_PROFILE; in dataset mode defaults to the profile the dataset was scanned under).",
                false,
            ),
            ParamSpec::string(
                "sql",
                "Read-only SQL statement, or a batch with allow_multiple_statements (raw mode). Mutually exclusive with dataset_id.",
                false,
            ),
            ParamSpec::string(
                "dataset_id",
                "Dataset id from catalog_scan / dataset_inspect (dataset mode). Mutually exclusive with sql.",
                false,
            ),
            ParamSpec::string(
                "entity",
                "Dataset mode: entity-key value to filter on (bound, never interpolated).",
                false,
            ),
            ParamSpec::string(
                "from",
                "Dataset mode: inclusive lower bound on the time index (ISO date/timestamp).",
                false,
            ),
            ParamSpec::string(
                "to",
                "Dataset mode: inclusive upper bound on the time index.",
                false,
            ),
            ParamSpec::string(
                "as_of",
                "Dataset mode: Time Travel AT(TIMESTAMP => ...) point.",
                false,
            ),
            ParamSpec::string(
                "select",
                "Dataset mode: comma-separated column list to project.",
                false,
            ),
            ParamSpec::string(
                "summarize",
                "Dataset aggregation JSON with group_by columns, metrics [{op,column,as}] and optional having predicate on exact output names. Supports count, count_distinct, sum, avg, min and max. Omit column for COUNT(*).",
                false,
            ),
            ParamSpec::string(
                "order_by",
                "Dataset sort keys as a JSON array of {column, direction, nulls}. Direction defaults to asc and nulls to last.",
                false,
            ),
            ParamSpec::string(
                "filter",
                "Dataset mode: predicate AST as JSON ({\"column\":..,\"op\":..,\"value\":..} or {\"and\":[..]}).",
                false,
            ),
            ParamSpec::string(
                "limit",
                "Row limit: dataset mode pushes it down; raw mode caps emitted rows and stops subsequent partition fetches (whole partitions may exceed the target; default 1000, max 100000).",
                false,
            ),
        ];
        params.extend([
            ParamSpec::string(
                "role",
                "Session role override; dataset execution must match its catalog's authority.",
                false,
            ),
            ParamSpec::string(
                "warehouse",
                "Session warehouse override for the planned or executed query.",
                false,
            ),
            ParamSpec::string(
                "statement_timeout",
                "SQL API statement timeout in seconds (1..86400); overrides profile settings.",
                false,
            ),
            ParamSpec::string(
                "query_tag",
                "Explicit QUERY_TAG for the planned or executed query; overrides the profile policy.",
                false,
            ),
            ParamSpec::string(
                "bindings_env",
                "Env var name holding positional typed bindings as JSON (raw mode).",
                false,
            ),
            ParamSpec::boolean(
                "allow_multiple_statements",
                "Set true to plan or run a batch of read statements in one request (raw mode); bindings are not supported in batches.",
                false,
            ),
        ]);
        if run {
            params.extend([
                ParamSpec::boolean(
                    "require_live",
                    "Set true to enforce a hard refusal if live transport is unavailable.",
                    false,
                ),
                ParamSpec::boolean(
                    "raw_cells",
                    "Set true for the SQL API jsonv2 wire strings instead of typed.v1 cells.",
                    false,
                ),
            ]);
        }
        params
    }

    fn query_args(verb: &str, arguments: &Value) -> McpResult<Vec<String>> {
        let mut args = vec!["query".to_string(), verb.to_string()];
        if let Some(profile) = optional_string(arguments, "profile")? {
            args.push("--profile".to_string());
            args.push(profile);
        }
        match (
            optional_string(arguments, "sql")?,
            optional_string(arguments, "dataset_id")?,
        ) {
            (Some(sql), None) => {
                args.push("--sql".to_string());
                args.push(sql);
            }
            (None, Some(dataset_id)) => {
                args.push("--dataset".to_string());
                args.push(dataset_id);
            }
            (Some(_), Some(_)) => {
                return Err(invalid_params(
                    "pass either `sql` (raw mode) or `dataset_id` (dataset mode), not both",
                    None,
                ));
            }
            (None, None) => {
                return Err(invalid_params(
                    "one of `sql` (raw mode) or `dataset_id` (dataset mode) is required",
                    None,
                ));
            }
        }
        for (key, flag) in [
            ("entity", "--entity"),
            ("from", "--from"),
            ("to", "--to"),
            ("as_of", "--as-of"),
            ("select", "--select"),
            ("summarize", "--summarize"),
            ("order_by", "--order-by"),
            ("filter", "--filter"),
            ("limit", "--limit"),
        ] {
            if let Some(value) = optional_string(arguments, key)? {
                args.push(flag.to_string());
                args.push(value);
            }
        }
        for (key, flag) in [
            ("role", "--role"),
            ("warehouse", "--warehouse"),
            ("statement_timeout", "--statement-timeout"),
            ("query_tag", "--query-tag"),
            ("bindings_env", "--bindings-env"),
        ] {
            if let Some(value) = optional_string(arguments, key)? {
                args.push(flag.to_string());
                args.push(value);
            }
        }
        if verb == "run" {
            if optional_bool(arguments, "require_live")?.unwrap_or(false) {
                args.push("--require-live".to_string());
            }
            if optional_bool(arguments, "raw_cells")?.unwrap_or(false) {
                args.push("--raw-cells".to_string());
            }
        }
        if optional_bool(arguments, "allow_multiple_statements")?.unwrap_or(false) {
            args.push("--allow-multiple-statements".to_string());
        }
        args.push("--json".to_string());
        Ok(args)
    }

    fn export_fetch_params() -> Vec<ParamSpec> {
        vec![
            ParamSpec::string(
                "statement_handle",
                "One existing SQL API statement handle; export batch children separately.",
                true,
            ),
            ParamSpec::string(
                "profile",
                "Profile whose credentials retrieve the result; defaults to FRANKEN_SNOWFLAKE_DEFAULT_PROFILE. No warehouse or session is required.",
                false,
            ),
            source_receipt_param(),
            ParamSpec::string(
                "out",
                "File path relative to <data_dir>/exports; absolute paths, .. and symlinks are refused.",
                true,
            ),
            ParamSpec::string_enum(
                "format",
                "Artifact format (default csv). A verified source_receipt can restore recorded temporal and binary output formats; otherwise those cells retain their wire strings.",
                false,
                &["csv", "jsonl", "parquet"],
            ),
            ParamSpec::string_enum(
                "compression",
                "CSV/JSONL: none (default) or gzip. Parquet: snappy (default), gzip, or none.",
                false,
                &["none", "gzip", "snappy"],
            ),
            ParamSpec::string(
                "max_rows",
                "Refuse results exceeding this row count; never publish a truncated file (default 1000000, or the profile's EXPORT_MAX_ROWS).",
                false,
            ),
            ParamSpec::bounded_integer(
                "wait_timeout",
                "Bound the whole local observation and download in seconds (1..86400, default 60); expiry leaves the remote statement unchanged.",
                1,
                86_400,
                60,
            ),
            ParamSpec::boolean(
                "overwrite",
                "Atomically replace an existing regular file only after complete retrieval; never follow a symlink.",
                false,
            ),
            ParamSpec::boolean("require_live", "Require live SQL API transport.", false),
            ParamSpec::boolean("progress", "Emit download progress on stderr.", false),
        ]
    }

    fn export_fetch_args(arguments: &Value) -> McpResult<Vec<String>> {
        let mut args = vec![
            "export".to_owned(),
            "fetch".to_owned(),
            required_string(arguments, "statement_handle")?,
        ];
        for (key, flag) in [
            ("profile", "--profile"),
            ("format", "--format"),
            ("compression", "--compression"),
            ("max_rows", "--max-rows"),
        ] {
            if let Some(value) = optional_string(arguments, key)? {
                args.extend([flag.to_owned(), value]);
            }
        }
        if let Some(receipt) = optional_string(arguments, "source_receipt")? {
            args.push(format!("--source-receipt={receipt}"));
        }
        args.extend(["--out".to_owned(), required_string(arguments, "out")?]);
        if let Some(timeout) = optional_bounded_integer(arguments, "wait_timeout", 1, 86_400)? {
            args.extend(["--wait-timeout".to_owned(), timeout.to_string()]);
        }
        for (key, flag) in [
            ("overwrite", "--overwrite"),
            ("require_live", "--require-live"),
            ("progress", "--progress"),
        ] {
            if optional_bool(arguments, key)?.unwrap_or(false) {
                args.push(flag.to_owned());
            }
        }
        // MCP callers choose a path within the server's export directory.
        // There is no argument that can disable this boundary.
        args.extend(["--sandbox-out".to_owned(), "--json".to_owned()]);
        Ok(args)
    }

    /// Shared source and output options for Snowflake stage plans/copies and local exports.
    fn export_params(stage: bool) -> Vec<ParamSpec> {
        let mut params = vec![
            ParamSpec::string(
                "profile",
                "Profile id; dataset exports default to their catalog profile, raw exports to FRANKEN_SNOWFLAKE_DEFAULT_PROFILE.",
                false,
            ),
            ParamSpec::string(
                "sql",
                "Read-only SELECT to export. Mutually exclusive with query_id and dataset_id.",
                false,
            ),
            ParamSpec::string(
                "query_id",
                "Snowflake query id to export via RESULT_SCAN. Mutually exclusive with sql and dataset_id.",
                false,
            ),
            if stage {
                ParamSpec::string_enum(
                    "format",
                    "Stage output format.",
                    false,
                    &["csv", "jsonl", "parquet"],
                )
            } else {
                ParamSpec::string_enum(
                    "format",
                    "Output format (csv, jsonl, parquet, or frame).",
                    false,
                    &["csv", "jsonl", "parquet", "frame"],
                )
            },
        ];
        params.extend([
            ParamSpec::string(
                "dataset_id",
                "Catalog dataset id; exclusive with sql and query_id. The planner supplies typed positional bindings and records source authority.",
                false,
            ),
            ParamSpec::string("entity", "Dataset entity-axis value.", false),
            ParamSpec::string("from", "Inclusive start of the dataset time range.", false),
            ParamSpec::string("to", "Inclusive end of the dataset time range.", false),
            ParamSpec::string("as_of", "Dataset Time Travel timestamp.", false),
            ParamSpec::string("select", "Comma-separated dataset projection columns.", false),
            ParamSpec::string(
                "summarize",
                "Dataset aggregation JSON with group_by columns, metrics [{op,column,as}] and optional having predicate on exact output names. Supports count, count_distinct, sum, avg, min and max. Omit column for COUNT(*).",
                false,
            ),
            ParamSpec::string(
                "order_by",
                "Dataset sort keys as a JSON array of {column, direction, nulls}. Direction defaults to asc and nulls to last.",
                false,
            ),
            ParamSpec::string(
                "filter",
                "Dataset predicate AST as a JSON string; values become typed bindings.",
                false,
            ),
            ParamSpec::string(
                "limit",
                if stage {
                    "Intentionally unload at most this many dataset rows through a SQL LIMIT. Without it, unload the full matching selection; the local export row cap does not apply."
                } else {
                    "Intentionally export at most this many dataset rows (must not exceed max_rows). Without it, export all matching rows or refuse if max_rows is exceeded."
                },
                false,
            ),
        ]);
        if stage {
            params.extend([
                ParamSpec::string(
                    "location",
                    "Stage location for COPY INTO, e.g. @my_stage/exports/run_001.",
                    true,
                ),
                ParamSpec::string("compression", "Stage file compression (e.g. gzip).", false),
                ParamSpec::string("header", "Emit a header row: true or false.", false),
                ParamSpec::boolean(
                    "overwrite",
                    "Allow overwriting existing stage files.",
                    false,
                ),
                ParamSpec::boolean("single", "Write a single file.", false),
                ParamSpec::string("max_file_size", "Maximum stage file size in bytes.", false),
                ParamSpec::string(
                    "role",
                    "Session role override; dataset exports must match the catalog's authority.",
                    false,
                ),
                ParamSpec::string(
                    "warehouse",
                    "Session warehouse override for the server-side unload.",
                    false,
                ),
                ParamSpec::optional_integer(
                    "statement_timeout",
                    "Finite server execution timeout in seconds; else the profile setting, else 60 seconds.",
                    1,
                    86_400,
                ),
                ParamSpec::string(
                    "query_tag",
                    "Explicit QUERY_TAG for the stage export; overrides the profile policy.",
                    false,
                ),
                ParamSpec::string(
                    "bindings_env",
                    "Raw SQL only: environment variable holding typed positional bindings. Dataset bindings come from the planner; values are not echoed.",
                    false,
                ),
            ]);
        } else {
            params.extend([
                ParamSpec::string(
                    "out",
                    "File path relative to the server's export directory (<data_dir>/exports); absolute paths, .. and symlinks are refused.",
                    true,
                ),
                ParamSpec::boolean(
                    "overwrite",
                    "Replace an existing regular file at out (never a symlink).",
                    false,
                ),
                ParamSpec::string_enum(
                    "compression",
                    "CSV/JSONL: none (default) or gzip. Parquet: snappy (default), gzip, or none. Frame: none.",
                    false,
                    &["snappy", "gzip", "none"],
                ),
                ParamSpec::string(
                    "max_rows",
                    "Refuse a result with more rows than this (default 1000000).",
                    false,
                ),
            ]);
        }
        params
    }

    fn export_copy_params() -> Vec<ParamSpec> {
        let mut params = export_params(true);
        params.extend([
            ParamSpec::boolean(
                "dry_run",
                "Prepare the stage write and confirmation token without submitting COPY INTO.",
                false,
            ),
            ParamSpec::string(
                "confirm",
                "Confirmation token for this exact write; always validated when supplied.",
                false,
            ),
            ParamSpec::boolean(
                "progress",
                "Emit statement lifecycle progress events on stderr.",
                false,
            ),
        ]);
        params
    }

    fn export_args(verb: &str, arguments: &Value) -> McpResult<Vec<String>> {
        let stage = verb != "run";
        let mut args = vec!["export".to_string(), verb.to_string()];
        // Preserve data beginning with '-' as a value, including values that
        // happen to spell write-control flags such as --overwrite or --confirm.
        let push_value = |args: &mut Vec<String>, flag: &str, value: String| {
            if value.starts_with('-') {
                args.push(format!("{flag}={value}"));
            } else {
                args.extend([flag.to_owned(), value]);
            }
        };
        if let Some(profile) = optional_string(arguments, "profile")? {
            push_value(&mut args, "--profile", profile);
        }
        let sql = optional_string(arguments, "sql")?;
        let query_id = optional_string(arguments, "query_id")?;
        let dataset = optional_string(arguments, "dataset_id")?;
        let raw_sql_mode = sql.is_some();
        let dataset_mode = dataset.is_some();
        match (sql, query_id, dataset) {
            (Some(sql), None, None) => push_value(&mut args, "--sql", sql),
            (None, Some(query_id), None) => push_value(&mut args, "--query-id", query_id),
            (None, None, Some(dataset)) => push_value(&mut args, "--dataset", dataset),
            (None, None, None) => {
                return Err(invalid_params(
                    "one of dataset_id, sql or query_id is required",
                    None,
                ));
            }
            _ => {
                return Err(invalid_params(
                    "pass exactly one of dataset_id, sql or query_id",
                    None,
                ));
            }
        }
        if let Some(format) = optional_string(arguments, "format")? {
            push_value(&mut args, "--format", format);
        }
        for (key, flag) in [
            ("entity", "--entity"),
            ("from", "--from"),
            ("to", "--to"),
            ("as_of", "--as-of"),
            ("select", "--select"),
            ("summarize", "--summarize"),
            ("order_by", "--order-by"),
            ("filter", "--filter"),
            ("limit", "--limit"),
        ] {
            if let Some(value) = optional_string(arguments, key)? {
                if !dataset_mode {
                    return Err(invalid_params(
                        "dataset selection fields require dataset_id",
                        Some(json!({"field": key})),
                    ));
                }
                push_value(&mut args, flag, value);
            }
        }
        if stage {
            push_value(
                &mut args,
                "--location",
                required_string(arguments, "location")?,
            );
            for (key, flag) in [
                ("compression", "--compression"),
                ("header", "--header"),
                ("max_file_size", "--max-file-size"),
                ("role", "--role"),
                ("warehouse", "--warehouse"),
                ("query_tag", "--query-tag"),
            ] {
                if let Some(value) = optional_string(arguments, key)? {
                    push_value(&mut args, flag, value);
                }
            }
            if let Some(bindings_env) = optional_string(arguments, "bindings_env")? {
                if !raw_sql_mode {
                    return Err(invalid_params(
                        "bindings_env requires raw sql; dataset bindings come from the planner and RESULT_SCAN accepts no caller bindings",
                        None,
                    ));
                }
                push_value(&mut args, "--bindings-env", bindings_env);
            }
            if let Some(timeout) =
                optional_bounded_integer(arguments, "statement_timeout", 1, 86_400)?
            {
                args.extend(["--statement-timeout".to_owned(), timeout.to_string()]);
            }
            if optional_bool(arguments, "overwrite")?.unwrap_or(false) {
                args.push("--overwrite".to_owned());
            }
            if optional_bool(arguments, "single")?.unwrap_or(false) {
                args.push("--single".to_owned());
            }
            if verb == "copy" {
                if let Some(confirm) = optional_string(arguments, "confirm")? {
                    push_value(&mut args, "--confirm", confirm);
                }
                for (key, flag) in [("dry_run", "--dry-run"), ("progress", "--progress")] {
                    if optional_bool(arguments, key)?.unwrap_or(false) {
                        args.push(flag.to_owned());
                    }
                }
            }
        } else {
            if let Some(compression) = optional_string(arguments, "compression")? {
                push_value(&mut args, "--compression", compression);
            }
            if let Some(max_rows) = optional_string(arguments, "max_rows")? {
                push_value(&mut args, "--max-rows", max_rows);
            }
            push_value(&mut args, "--out", required_string(arguments, "out")?);
            if optional_bool(arguments, "overwrite")?.unwrap_or(false) {
                args.push("--overwrite".to_owned());
            }
            // An MCP caller never chooses an arbitrary filesystem path.
            args.push("--sandbox-out".to_owned());
        }
        args.push("--json".to_owned());
        Ok(args)
    }

    impl ParamSpec {
        const fn string(name: &'static str, description: &'static str, required: bool) -> Self {
            Self {
                name,
                description,
                required,
                kind: ParamKind::String,
            }
        }

        const fn boolean(name: &'static str, description: &'static str, required: bool) -> Self {
            Self {
                name,
                description,
                required,
                kind: ParamKind::Bool,
            }
        }

        const fn bounded_integer(
            name: &'static str,
            description: &'static str,
            minimum: u64,
            maximum: u64,
            default: u64,
        ) -> Self {
            Self {
                name,
                description,
                required: false,
                kind: ParamKind::Integer {
                    minimum,
                    maximum,
                    default: Some(default),
                },
            }
        }

        const fn optional_integer(
            name: &'static str,
            description: &'static str,
            minimum: u64,
            maximum: u64,
        ) -> Self {
            Self {
                name,
                description,
                required: false,
                kind: ParamKind::Integer {
                    minimum,
                    maximum,
                    default: None,
                },
            }
        }

        const fn string_enum(
            name: &'static str,
            description: &'static str,
            required: bool,
            values: &'static [&'static str],
        ) -> Self {
            Self {
                name,
                description,
                required,
                kind: ParamKind::Enum(values),
            }
        }
    }

    struct ReadTool {
        verb: ReadVerb,
        runner: Arc<dyn CliContractRunner>,
    }

    impl ReadTool {
        fn new(verb: ReadVerb, runner: Arc<dyn CliContractRunner>) -> Self {
            Self { verb, runner }
        }
    }

    impl ToolHandler for ReadTool {
        fn definition(&self) -> Tool {
            let spec = self.verb.spec();
            Tool {
                name: spec.name.to_string(),
                description: Some(spec.description.to_string()),
                input_schema: input_schema(&spec.params),
                // No output schema: a tool answers with the CLI envelope as
                // text content, and an MCP output schema describes an object
                // `structuredContent` (FastMCP 0.10 refuses to register a tool
                // whose output schema is `{"type": "string"}`).
                output_schema: None,
                icon: None,
                version: Some(env!("CARGO_PKG_VERSION").to_string()),
                tags: spec.tags.iter().map(|tag| (*tag).to_string()).collect(),
                // Local artifact writers and remote cancellation have side
                // effects even when their Snowflake requests only read.
                annotations: Some(
                    ToolAnnotations::new()
                        .read_only(spec.read_only)
                        // Async handoff can execute a read. Recovery retains
                        // the original request ID but is not a passive lookup.
                        .idempotent(
                            spec.read_only
                                && !matches!(
                                    self.verb,
                                    ReadVerb::QuerySubmit | ReadVerb::QueryRecover
                                ),
                        )
                        .destructive(!spec.read_only)
                        .open_world_hint(spec.open_world_hint),
                ),
            }
        }

        fn call(&self, ctx: &McpContext, arguments: Value) -> McpResult<Vec<Content>> {
            ctx.checkpoint()?;
            let args = self.verb.cli_args(&arguments)?;
            // Narrow the request Cx to TransportCx (CapIo + CapTime + CapSpawn,
            // never CapRemote) and install the restricted capability mask on the
            // ambient thread-local stack for the duration of the tool call.
            let transport_cx = franken_snowflake_core::capabilities::narrow_to_transport(ctx.cx());
            let _restricted_guard = transport_cx.clone().set_current_restricted();
            // A cancellation arrives on the watched stdin or, over HTTP, on
            // another connection; both land in CANCELLATIONS. A cancelled
            // request Cx counts too.
            let request_cx = transport_cx;
            let request_id = ctx.request_id();
            let cancellations = std::sync::Arc::clone(&CANCELLATIONS);
            let cancel: CancelProbe = std::sync::Arc::new(move || {
                request_cx.is_cancel_requested() || cancellations.is_cancelled(request_id)
            });
            let output = self.runner.run_cli_contract(args, cancel);
            CANCELLATIONS.finish(request_id);
            // Preserve a completed handoff or published artifact even when
            // cancellation arrives just after the irreversible boundary. The
            // shared CLI checks cancellation before either boundary.
            let completed_effect = match self.verb {
                ReadVerb::QuerySubmit | ReadVerb::QueryRecover => {
                    successful_submit_handoff(self.verb, &output)
                }
                ReadVerb::ExportRun | ReadVerb::ExportFetch => {
                    successful_export_publication(self.verb, &output)
                }
                ReadVerb::ExportCopy => successful_stage_copy(self.verb, &output),
                _ => false,
            };
            if !completed_effect {
                ctx.checkpoint()?;
            }
            cli_output_to_mcp_result(self.verb, output)
        }
    }

    /// Build the feature-gated FastMCP server.
    pub fn build_mcp_server<R>(runner: R) -> Server
    where
        R: CliContractRunner + 'static,
    {
        let runner: Arc<dyn CliContractRunner> = Arc::new(runner);
        let mut builder = Server::new(SERVER_NAME, env!("CARGO_PKG_VERSION"))
            .instructions(
                "Snowflake SQL API tools. Each tool delegates to the same franken-snowflake \
                 CLI handler and returns the same deterministic envelope. `export_run` and \
                 `export_fetch` write local artifacts, `text_index` writes a local index, and \
                 `export_copy` writes Snowflake stage files under the configured write policy. \
                 `query_cancel` cancels a remote statement. `export_fetch` retrieves an \
                 existing handle without submitting SQL or owning its remote execution.",
            )
            .strict_input_validation(true)
            .mask_error_details(true);

        for verb in READ_VERBS {
            builder = builder.tool(ReadTool::new(*verb, runner.clone()));
        }

        builder.build()
    }

    /// The runtime the MCP server's request contexts come from: FastMCP 0.10
    /// runs a transport and dispatches a request under an explicit `Cx`, and
    /// Asupersync 0.5 mints production ones with `request_cx_with_budget`. It
    /// lives as long as the server (whose entry points never return).
    pub(crate) fn mcp_runtime() -> asupersync::runtime::Runtime {
        match asupersync::runtime::RuntimeBuilder::current_thread().build() {
            Ok(runtime) => runtime,
            Err(error) => {
                eprintln!("mcp serve: the async runtime did not start: {error}");
                std::process::exit(70)
            }
        }
    }

    /// How `mcp serve` listens.
    #[derive(Clone, Debug, Eq, PartialEq)]
    pub enum McpServeMode {
        /// JSON-RPC over stdin/stdout (the agent-spawn path).
        Stdio,
        /// The secured HTTP transport (see [`crate::http_front`]).
        Http(crate::http_front::HttpServeOptions),
    }

    /// Names of the tools that only read; the HTTP transport exposes these by
    /// default and the rest only via `--allow-tool`.
    #[must_use]
    pub fn read_only_tool_names() -> Vec<&'static str> {
        READ_VERBS
            .iter()
            .map(|verb| verb.spec())
            .filter(|spec| spec.read_only)
            .map(|spec| spec.name)
            .collect()
    }

    /// Run `franken-snowflake mcp serve` on stdio or HTTP.
    pub fn run_mcp_serve_process<R>(mode: McpServeMode, runner: R) -> !
    where
        R: CliContractRunner + 'static,
    {
        match mode {
            McpServeMode::Stdio => {
                let transport = fastmcp_rust::StdioTransport::new(
                    watched_stdin(std::sync::Arc::clone(&CANCELLATIONS)),
                    std::io::stdout(),
                );
                let runtime = mcp_runtime();
                let cx = runtime.request_cx_with_budget(fastmcp_rust::Budget::INFINITE);
                build_mcp_server(runner).run_transport_with_cx(&cx, transport)
            }
            McpServeMode::Http(options) => crate::http_front::run_secure_http(
                build_mcp_server(runner),
                &options,
                &read_only_tool_names(),
            ),
        }
    }

    /// Serialize the registered FastMCP tool schemas.
    pub fn mcp_tool_schema_json<R>(runner: R) -> Result<String, serde_json::Error>
    where
        R: CliContractRunner + 'static,
    {
        serde_json::to_string(&build_mcp_server(runner).tools())
    }

    fn json_args(prefix: &[&str]) -> Vec<String> {
        let mut args = prefix
            .iter()
            .map(|part| (*part).to_string())
            .collect::<Vec<_>>();
        args.push("--json".to_string());
        args
    }

    fn json_args_with(prefix: &[&str], values: Vec<String>) -> Vec<String> {
        let mut args = prefix
            .iter()
            .map(|part| (*part).to_string())
            .collect::<Vec<_>>();
        args.extend(values);
        args.push("--json".to_string());
        args
    }

    fn input_schema(params: &[ParamSpec]) -> Value {
        let mut properties = Map::new();
        let mut required = Vec::new();

        for param in params {
            properties.insert(param.name.to_string(), param_schema(param));
            if param.required {
                required.push(Value::String(param.name.to_string()));
            }
        }

        json!({
            "type": "object",
            "additionalProperties": false,
            "properties": Value::Object(properties),
            "required": required
        })
    }

    fn param_schema(param: &ParamSpec) -> Value {
        match param.kind {
            ParamKind::String => json!({
                "type": "string",
                "description": param.description
            }),
            ParamKind::Bool => json!({
                "type": "boolean",
                "description": param.description,
                "default": false
            }),
            ParamKind::Enum(values) => json!({
                "type": "string",
                "description": param.description,
                "enum": values
            }),
            ParamKind::Integer {
                minimum,
                maximum,
                default,
            } => {
                let mut schema = json!({
                    "type": "integer",
                    "description": param.description,
                    "minimum": minimum,
                    "maximum": maximum,
                });
                if let Some(default) = default {
                    schema["default"] = json!(default);
                }
                schema
            }
        }
    }

    fn required_string(arguments: &Value, key: &str) -> McpResult<String> {
        match arguments.get(key).and_then(Value::as_str) {
            Some(value) if !value.trim().is_empty() => Ok(value.to_string()),
            Some(_) => Err(invalid_params(
                format!("`{key}` must be a non-empty string"),
                None,
            )),
            None => Err(invalid_params(
                format!("missing required string parameter `{key}`"),
                None,
            )),
        }
    }

    fn optional_string(arguments: &Value, key: &str) -> McpResult<Option<String>> {
        match arguments.get(key) {
            Some(Value::String(value)) if !value.trim().is_empty() => Ok(Some(value.clone())),
            Some(Value::String(_)) => Err(invalid_params(
                format!("`{key}` must be a non-empty string when provided"),
                None,
            )),
            Some(_) => Err(invalid_params(
                format!("`{key}` must be a string when provided"),
                None,
            )),
            None => Ok(None),
        }
    }

    fn optional_bool(arguments: &Value, key: &str) -> McpResult<Option<bool>> {
        match arguments.get(key) {
            Some(Value::Bool(value)) => Ok(Some(*value)),
            Some(_) => Err(invalid_params(
                format!("`{key}` must be a boolean when provided"),
                None,
            )),
            None => Ok(None),
        }
    }

    fn optional_bounded_integer(
        arguments: &Value,
        key: &str,
        minimum: u64,
        maximum: u64,
    ) -> McpResult<Option<u64>> {
        match arguments.get(key) {
            None => Ok(None),
            Some(value) => value
                .as_u64()
                .filter(|value| (minimum..=maximum).contains(value))
                .map(Some)
                .ok_or_else(|| {
                    invalid_params(
                        format!("`{key}` must be an integer from {minimum} to {maximum}"),
                        None,
                    )
                }),
        }
    }

    /// An argument the tool's inputSchema does not declare is refused, never
    /// silently dropped (the schema says `additionalProperties: false`).
    fn refuse_unknown_arguments(
        tool: &str,
        params: &[ParamSpec],
        arguments: &Value,
    ) -> McpResult<()> {
        let Some(object) = arguments.as_object() else {
            return Ok(());
        };
        let unknown: Vec<&str> = object
            .keys()
            .map(String::as_str)
            .filter(|key| !params.iter().any(|param| param.name == *key))
            .collect();
        if unknown.is_empty() {
            return Ok(());
        }
        let accepted: Vec<&str> = params.iter().map(|param| param.name).collect();
        Err(invalid_params(
            format!(
                "`{tool}` does not take {}; it accepts {}",
                unknown
                    .iter()
                    .map(|key| format!("`{key}`"))
                    .collect::<Vec<_>>()
                    .join(", "),
                if accepted.is_empty() {
                    "no arguments".to_string()
                } else {
                    accepted.join(", ")
                }
            ),
            Some(json!({ "unknown_arguments": unknown, "accepted_arguments": accepted })),
        ))
    }

    fn invalid_params(message: impl Into<String>, data: Option<Value>) -> McpError {
        let message = redact(&message.into()).into_owned();
        let mut payload = Map::new();
        payload.insert("recoverable".to_string(), Value::Bool(true));
        payload.insert(
            "fix_hint".to_string(),
            Value::String("Call the tool with arguments matching its inputSchema.".to_string()),
        );
        if let Some(Value::Object(extra)) = data {
            for (key, value) in extra {
                payload.insert(key, value);
            }
        }
        McpError::with_data(McpErrorCode::InvalidParams, message, Value::Object(payload))
    }

    fn successful_submit_handoff(verb: ReadVerb, output: &CliContractOutput) -> bool {
        let (command_id, output_contract_id) = match verb {
            ReadVerb::QuerySubmit => ("query.submit", "fsnow.query.submit.v1"),
            ReadVerb::QueryRecover => ("query.recover", "fsnow.query.recover.v1"),
            _ => return false,
        };
        if output.exit_code != 0 {
            return false;
        }
        let Ok(envelope) = serde_json::from_str::<Value>(&output.stdout) else {
            return false;
        };
        envelope["ok"] == true
            && envelope["command_id"] == command_id
            && envelope["output_contract_id"] == output_contract_id
            && envelope["outcome_kind"] == "success"
            && envelope["data"]["accepted_by_snowflake"] == true
            && (verb != ReadVerb::QueryRecover
                || (envelope["data"]["request_id_reused"] == true
                    && envelope["data"]["execution_handed_off"] == true
                    && envelope["data"]["source_receipt_id"]
                        .as_str()
                        .is_some_and(|hash| {
                            hash.len() == 64 && hash.bytes().all(|byte| byte.is_ascii_hexdigit())
                        })))
            && matches!(
                envelope["data"]["statement_status"].as_str(),
                Some("running" | "completed")
            )
            && envelope["statement_handle"].as_str().is_some_and(|handle| {
                !handle.is_empty()
                    && handle.len() <= 128
                    && handle
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
            })
    }

    fn successful_stage_copy(verb: ReadVerb, output: &CliContractOutput) -> bool {
        if verb != ReadVerb::ExportCopy || output.exit_code != 0 {
            return false;
        }
        let Ok(envelope) = serde_json::from_str::<Value>(&output.stdout) else {
            return false;
        };
        let data = &envelope["data"];
        envelope["ok"] == true
            && envelope["command_id"] == "export.copy"
            && envelope["output_contract_id"] == "fsnow.export.copy.v1"
            && envelope["data_source"] == "live"
            // COPY can finish while its result rows exceed the envelope cap.
            // That partial presentation does not undo its remote side effect.
            && matches!(
                envelope["outcome_kind"].as_str(),
                Some("success" | "partial_success")
            )
            && data["server_copy"] == true
            && data["copy_completed"] == true
            && data["execution_enabled"] == true
            && data["safety_class"] == "external_file"
            && matches!(
                data["statement_kind"].as_str(),
                Some("copy_into_stage" | "copy_into_external")
            )
            && data["copy_plan_hash"].as_str().is_some_and(|hash| {
                hash.len() == 64
                    && hash.bytes().all(|byte| {
                        byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)
                    })
            })
            && data["sql_api_request_id"].as_str().is_some_and(|request_id| {
                request_id.len() == 36
                    && request_id.bytes().enumerate().all(|(position, byte)| {
                        if matches!(position, 8 | 13 | 18 | 23) {
                            byte == b'-'
                        } else {
                            byte.is_ascii_hexdigit()
                        }
                    })
            })
            && envelope["statement_handle"].as_str().is_some_and(|handle| {
                !handle.is_empty()
                    && handle.len() <= 128
                    && handle
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
            })
    }

    fn successful_export_publication(verb: ReadVerb, output: &CliContractOutput) -> bool {
        let (command_id, output_contract_id) = match verb {
            ReadVerb::ExportRun => ("export.run", "fsnow.export.run.v1"),
            ReadVerb::ExportFetch => ("export.fetch", "fsnow.export.fetch.v1"),
            _ => return false,
        };
        if output.exit_code != 0 {
            return false;
        }
        let Ok(envelope) = serde_json::from_str::<Value>(&output.stdout) else {
            return false;
        };
        let data = &envelope["data"];
        let receipt = &data["export_receipt"];
        envelope["ok"] == true
            && envelope["command_id"] == command_id
            && envelope["output_contract_id"] == output_contract_id
            && envelope["outcome_kind"] == "success"
            && data["artifact_published"] == true
            && (verb != ReadVerb::ExportFetch
                || (data["passive"] == true && data["status"] == "completed"))
            && envelope["statement_handle"].as_str().is_some_and(|handle| {
                !handle.is_empty()
                    && handle.len() <= 128
                    && handle
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
            })
            && data["resolved_path"]
                .as_str()
                .is_some_and(|path| !path.is_empty())
            && receipt["content_address"]["algorithm"] == "blake3"
            && receipt["content_address"]["byte_len"].as_u64().is_some()
            && receipt["content_address"]["digest_hex"]
                .as_str()
                .is_some_and(|digest| {
                    digest.len() == 64
                        && digest.bytes().all(|byte| byte.is_ascii_hexdigit())
                        && receipt["export_id"]
                            .as_str()
                            .is_some_and(|id| id.strip_prefix("fsnow-export-") == Some(digest))
                })
    }

    fn cli_output_to_mcp_result(
        verb: ReadVerb,
        output: CliContractOutput,
    ) -> McpResult<Vec<Content>> {
        // A passive observation that reports an existing query still running
        // is useful state, not a failed tool call. Other non-success CLI exits
        // continue to carry their exact envelope in the MCP error payload.
        let running = output.exit_code == 6 && verb == ReadVerb::QueryStatus;
        if (output.exit_code <= 1 || running) && output.stderr.is_none() {
            return Ok(vec![Content::text(output.stdout)]);
        }

        let mut payload = Map::new();
        payload.insert(
            "exit_code".to_string(),
            Value::Number(serde_json::Number::from(output.exit_code)),
        );
        payload.insert("stdout".to_string(), Value::String(output.stdout.clone()));
        if let Some(stderr) = &output.stderr {
            payload.insert("stderr".to_string(), Value::String(stderr.clone()));
        }

        Err(McpError::with_data(
            McpErrorCode::ToolExecutionError,
            output.stdout,
            Value::Object(payload),
        ))
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use crate::CliContractOutput;

        fn fake_runner(args: Vec<String>, _cancel: CancelProbe) -> CliContractOutput {
            CliContractOutput {
                exit_code: 0,
                stdout: args.join(" "),
                stderr: None,
            }
        }

        #[test]
        fn a_cancel_notification_marks_its_request_and_nothing_else() {
            let stdio = RequestCancellations::default();
            stdio.observe(br#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{}}"#);
            assert!(!stdio.is_cancelled(3), "a request is not a cancellation");
            stdio.observe(
                br#"{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":7,"reason":"user"}}"#,
            );
            assert!(stdio.is_cancelled(7));
            assert!(!stdio.is_cancelled(8));
            stdio.observe(
                br#"{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":"call-a"}}"#,
            );
            assert!(stdio.is_cancelled(request_id_hash("call-a")));
            stdio.observe(b"not json");
            // A finished call's id is forgotten: the next call reusing it runs.
            stdio.finish(7);
            assert!(!stdio.is_cancelled(7));
            stdio
                .closed
                .store(true, std::sync::atomic::Ordering::SeqCst);
            assert!(
                stdio.is_cancelled(8),
                "stdin closed: every call is cancelled"
            );
        }

        #[test]
        fn watched_stdin_hands_bytes_through_unchanged() {
            use std::io::Read as _;
            let (sender, lines) = std::sync::mpsc::channel::<Vec<u8>>();
            sender.send(b"{\"a\":1}\n".to_vec()).expect("send");
            sender.send(b"{\"b\":2}\n".to_vec()).expect("send");
            drop(sender);
            let mut reader = WatchedStdin {
                lines,
                pending: Vec::new(),
                offset: 0,
            };
            let mut text = String::new();
            reader.read_to_string(&mut text).expect("read");
            assert_eq!(text, "{\"a\":1}\n{\"b\":2}\n");
        }

        #[test]
        fn a_later_initialize_version_is_negotiated_down_to_the_served_one() {
            let later = negotiate_initialize(
                br#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"c","version":"1"}}}"#
                    .iter()
                    .copied()
                    .chain(*b"\r\n")
                    .collect(),
            );
            assert!(later.ends_with(b"}\r\n"), "line ending kept");
            let later: Value = serde_json::from_slice(&later).expect("json");
            assert_eq!(later["params"]["protocolVersion"], LEGACY_MCP_VERSION);
            assert_eq!(later["params"]["clientInfo"]["name"], "c");

            // Negatives: bytes pass through untouched.
            for line in [
                &br#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{}}}"#[..],
                br#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2026-07-28","_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28"}}}"#,
                br#"{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{"protocolVersion":"2025-06-18"}}"#,
                b"not json\n",
            ] {
                assert_eq!(negotiate_initialize(line.to_vec()), line.to_vec());
            }
        }

        #[test]
        fn tool_annotations_match_cli_contract_safety() {
            // Every verb registers: FastMCP logs and drops a tool it refuses.
            let tools = build_mcp_server(fake_runner).tools();
            assert_eq!(tools.len(), READ_VERBS.len());
            for tool in &tools {
                let read_only = tool
                    .annotations
                    .as_ref()
                    .and_then(|annotations| annotations.read_only);
                if matches!(
                    tool.name.as_str(),
                    "query_cancel" | "export_copy" | "export_run" | "export_fetch" | "text_index"
                ) {
                    assert_eq!(read_only, Some(false), "{} has side effects", tool.name);
                } else {
                    assert_eq!(
                        read_only,
                        Some(true),
                        "tool {} must be read-only",
                        tool.name
                    );
                }
            }
            assert!(tools.iter().any(|tool| tool.name == "query_run"));
            assert!(tools.iter().any(|tool| tool.name == "query_cancel"));
        }

        #[test]
        fn receipt_list_forwards_scoped_filters_and_enforces_its_bound() -> Result<(), String> {
            let args = ReadVerb::ReceiptList
                .cli_args(&json!({"profile":"history","command_id":"query.submit","limit":3}))
                .map_err(|e| format!("{e:?}"))?;
            assert_eq!(
                args,
                [
                    "receipt",
                    "list",
                    "--profile=history",
                    "--command-id=query.submit",
                    "--limit",
                    "3",
                    "--json"
                ]
            );
            for limit in [json!(0), json!(101), json!("2")] {
                assert!(
                    ReadVerb::ReceiptList
                        .cli_args(&json!({"limit":limit}))
                        .is_err()
                );
            }
            Ok(())
        }

        #[test]
        fn query_cancel_routes_to_the_cli_cancel_contract() -> Result<(), String> {
            let args = ReadVerb::QueryCancel
                .cli_args(&json!({"statement_handle": "01bcaafe-0000"}))
                .map_err(|e| format!("{e:?}"))?;
            assert_eq!(
                args,
                vec![
                    "query".to_string(),
                    "cancel".to_string(),
                    "01bcaafe-0000".to_string(),
                    "--json".to_string()
                ]
            );
            Ok(())
        }

        #[test]
        fn existing_handle_tools_forward_only_passive_observation_options() -> Result<(), String> {
            let handle = "01b2c3d4-0000-0000-0000-000000000001";
            for (tool, verb) in [
                (ReadVerb::QueryFetch, "fetch"),
                (ReadVerb::QueryStatus, "status"),
            ] {
                let args = tool
                    .cli_args(&json!({"statement_handle": handle}))
                    .map_err(|error| format!("{error:?}"))?;
                assert_eq!(args, vec!["query", verb, handle, "--json"]);
            }
            let fetch = ReadVerb::QueryFetch
                .cli_args(&json!({
                    "statement_handle": handle,
                    "profile": "demo",
                    "wait_timeout": 86400,
                    "require_live": true,
                    "limit": 100000,
                    "raw_cells": true,
                    "progress": true,
                }))
                .map_err(|error| format!("{error:?}"))?;
            assert_eq!(
                fetch,
                vec![
                    "query",
                    "fetch",
                    handle,
                    "--profile",
                    "demo",
                    "--wait-timeout",
                    "86400",
                    "--require-live",
                    "--limit",
                    "100000",
                    "--raw-cells",
                    "--progress",
                    "--json",
                ]
            );
            let status = ReadVerb::QueryStatus
                .cli_args(&json!({
                    "statement_handle": handle,
                    "profile": "demo",
                    "wait_timeout": 1,
                    "require_live": true,
                }))
                .map_err(|error| format!("{error:?}"))?;
            assert_eq!(
                status,
                vec![
                    "query",
                    "status",
                    handle,
                    "--profile",
                    "demo",
                    "--wait-timeout",
                    "1",
                    "--require-live",
                    "--json",
                ]
            );
            let minimal_fetch = ReadVerb::QueryFetch
                .cli_args(&json!({
                    "statement_handle": handle,
                    "limit": 1,
                    "wait_timeout": 1,
                    "require_live": false,
                    "raw_cells": false,
                    "progress": false,
                }))
                .map_err(|error| format!("{error:?}"))?;
            assert_eq!(
                minimal_fetch,
                vec![
                    "query",
                    "fetch",
                    handle,
                    "--wait-timeout",
                    "1",
                    "--limit",
                    "1",
                    "--json",
                ]
            );
            Ok(())
        }

        #[test]
        fn passive_observation_receipts_preserve_profile_choice_and_cannot_add_flags()
        -> Result<(), String> {
            for tool in [
                ReadVerb::QueryFetch,
                ReadVerb::QueryStatus,
                ReadVerb::ExportFetch,
            ] {
                for receipt in [
                    "a".repeat(64),
                    format!("blake3:{}", "ABCDEF01".repeat(8)),
                    "--profile=receipt-cannot-select-this".to_owned(),
                    "--require-live".to_owned(),
                ] {
                    for profile in [None, Some("selected-profile")] {
                        let mut arguments = json!({
                            "statement_handle": "accepted-handle",
                            "source_receipt": receipt,
                        });
                        if let Some(profile) = profile {
                            arguments["profile"] = json!(profile);
                        }
                        if tool == ReadVerb::ExportFetch {
                            arguments["out"] = json!("results.csv");
                        }
                        let args = tool
                            .cli_args(&arguments)
                            .map_err(|error| error.to_string())?;
                        let mut expected = match tool {
                            ReadVerb::QueryFetch => vec!["query", "fetch", "accepted-handle"],
                            ReadVerb::QueryStatus => vec!["query", "status", "accepted-handle"],
                            ReadVerb::ExportFetch => vec!["export", "fetch", "accepted-handle"],
                            _ => return Err("unexpected passive observation tool".to_owned()),
                        }
                        .into_iter()
                        .map(str::to_owned)
                        .collect::<Vec<_>>();
                        if let Some(profile) = profile {
                            expected.extend(["--profile".to_owned(), profile.to_owned()]);
                        }
                        expected.push(format!("--source-receipt={receipt}"));
                        if tool == ReadVerb::ExportFetch {
                            expected.extend(
                                ["--out", "results.csv", "--sandbox-out"].map(str::to_owned),
                            );
                        }
                        expected.push("--json".to_owned());
                        assert_eq!(args, expected, "{tool:?} {arguments}");
                    }
                }
            }
            Ok(())
        }

        #[test]
        fn passive_observation_receipts_require_nonempty_strings() {
            for tool in [
                ReadVerb::QueryFetch,
                ReadVerb::QueryStatus,
                ReadVerb::ExportFetch,
            ] {
                for receipt in [
                    json!(""),
                    json!(" \t\n"),
                    json!(64),
                    json!(false),
                    json!({"receipt_hash": "a".repeat(64)}),
                    Value::Null,
                ] {
                    let mut arguments = json!({
                        "statement_handle": "accepted-handle",
                        "source_receipt": receipt,
                    });
                    if tool == ReadVerb::ExportFetch {
                        arguments["out"] = json!("results.csv");
                    }
                    let error = tool
                        .cli_args(&arguments)
                        .expect_err("source receipt must be a nonempty string");
                    assert_eq!(
                        error.code,
                        McpErrorCode::InvalidParams,
                        "{tool:?} {arguments}"
                    );
                }
            }
        }

        #[test]
        fn fetch_pages_forward_explicit_zero_and_large_offsets_without_defaulting()
        -> Result<(), String> {
            for offset in [0_u64, 100_000, i64::MAX as u64] {
                let args = ReadVerb::QueryFetch
                    .cli_args(&json!({
                        "statement_handle": "h1",
                        "offset": offset,
                        "limit": 25,
                    }))
                    .map_err(|error| error.to_string())?;
                assert_eq!(
                    args,
                    vec![
                        "query".to_owned(),
                        "fetch".to_owned(),
                        "h1".to_owned(),
                        "--limit".to_owned(),
                        "25".to_owned(),
                        "--offset".to_owned(),
                        offset.to_string(),
                        "--json".to_owned(),
                    ]
                );
            }
            let args = ReadVerb::QueryFetch
                .cli_args(&json!({"statement_handle": "batch-parent"}))
                .map_err(|error| error.to_string())?;
            assert!(!args.iter().any(|arg| arg == "--offset"));
            Ok(())
        }

        #[test]
        fn fetch_pages_refuse_non_integer_negative_and_overflowing_offsets() {
            for offset in [
                json!(-1),
                json!((i64::MAX as u64) + 1),
                json!(1.5),
                json!("1000"),
                json!(true),
                Value::Null,
            ] {
                let error = ReadVerb::QueryFetch
                    .cli_args(&json!({"statement_handle": "h1", "offset": offset}))
                    .expect_err("invalid page offset");
                assert_eq!(error.code, McpErrorCode::InvalidParams);
            }
        }

        #[test]
        fn existing_handle_tools_refuse_invalid_bounds_and_execution_arguments() {
            for tool in [ReadVerb::QueryFetch, ReadVerb::QueryStatus] {
                for arguments in [
                    json!({}),
                    json!({"statement_handle": ""}),
                    json!({"statement_handle": " \t\n"}),
                    json!({"statement_handle": 42}),
                    json!({"statement_handle": null}),
                    json!({"statement_handle": "h", "profile": ""}),
                    json!({"statement_handle": "h", "require_live": "true"}),
                ] {
                    let error = tool
                        .cli_args(&arguments)
                        .expect_err("invalid handle options");
                    assert_eq!(
                        error.code,
                        McpErrorCode::InvalidParams,
                        "{tool:?} {arguments}"
                    );
                }
                for value in [
                    json!(0),
                    json!(-1),
                    json!(86401),
                    json!(1.5),
                    json!("60"),
                    json!(true),
                    Value::Null,
                ] {
                    let arguments = json!({"statement_handle": "h", "wait_timeout": value});
                    let error = tool
                        .cli_args(&arguments)
                        .expect_err("invalid observation bound");
                    assert_eq!(
                        error.code,
                        McpErrorCode::InvalidParams,
                        "{tool:?} {arguments}"
                    );
                }
                for key in [
                    "sql",
                    "dataset_id",
                    "role",
                    "warehouse",
                    "statement_timeout",
                    "bindings_env",
                    "query_tag",
                    "allow_multiple_statements",
                    "cancel",
                ] {
                    let mut arguments = json!({"statement_handle": "h"});
                    arguments[key] = json!("not accepted");
                    let error = tool
                        .cli_args(&arguments)
                        .expect_err("execution options are refused");
                    assert_eq!(error.code, McpErrorCode::InvalidParams, "{tool:?} {key}");
                }
            }
            for value in [
                json!(0),
                json!(-1),
                json!(100001),
                json!(1.5),
                json!("1000"),
                json!(true),
                Value::Null,
            ] {
                let error = ReadVerb::QueryFetch
                    .cli_args(&json!({
                        "statement_handle": "h", "limit": value,
                    }))
                    .expect_err("invalid result limit");
                assert_eq!(error.code, McpErrorCode::InvalidParams);
            }
            for key in ["limit", "offset", "raw_cells", "progress"] {
                let mut arguments = json!({"statement_handle": "h"});
                arguments[key] = json!(true);
                let error = ReadVerb::QueryStatus
                    .cli_args(&arguments)
                    .expect_err("status does not consume results or emit progress");
                assert_eq!(error.code, McpErrorCode::InvalidParams, "{key}");
            }
            for key in ["raw_cells", "progress"] {
                let mut arguments = json!({"statement_handle": "h"});
                arguments[key] = json!("true");
                let error = ReadVerb::QueryFetch
                    .cli_args(&arguments)
                    .expect_err("fetch switches must be booleans");
                assert_eq!(error.code, McpErrorCode::InvalidParams, "{key}");
            }
        }

        #[test]
        fn existing_handle_schemas_are_bounded_and_exposed_by_read_only_http() -> Result<(), String>
        {
            let tools = build_mcp_server(fake_runner).tools();
            let read_only_names = read_only_tool_names();
            for name in ["query_fetch", "query_status"] {
                let tool = tools
                    .iter()
                    .find(|tool| tool.name == name)
                    .ok_or_else(|| format!("{name} was not registered"))?;
                let annotations = serde_json::to_value(
                    tool.annotations
                        .as_ref()
                        .ok_or("missing safety annotations")?,
                )
                .map_err(|error| error.to_string())?;
                assert_eq!(annotations["readOnlyHint"], true);
                assert_eq!(annotations["idempotentHint"], true);
                assert_eq!(annotations["destructiveHint"], false);
                assert!(read_only_names.contains(&name));
                assert_eq!(tool.input_schema["additionalProperties"], false);
                assert_eq!(tool.input_schema["required"], json!(["statement_handle"]));
                let properties = &tool.input_schema["properties"];
                assert_eq!(properties["statement_handle"]["type"], "string");
                assert_eq!(properties["profile"]["type"], "string");
                assert_eq!(properties["source_receipt"]["type"], "string");
                assert!(properties["source_receipt"].get("default").is_none());
                let receipt_description = properties["source_receipt"]["description"]
                    .as_str()
                    .ok_or("missing source receipt contract")?;
                assert!(receipt_description.contains("64 hexadecimal digits"));
                assert!(receipt_description.contains("blake3:"));
                assert!(receipt_description.contains("never selects or overrides a profile"));
                assert_eq!(properties["require_live"]["type"], "boolean");
                assert_eq!(properties["wait_timeout"]["type"], "integer");
                assert_eq!(properties["wait_timeout"]["minimum"], 1);
                assert_eq!(properties["wait_timeout"]["maximum"], 86400);
                assert_eq!(properties["wait_timeout"]["default"], 60);
                assert!(properties.get("sql").is_none());
                assert!(properties.get("bindings_env").is_none());
                if name == "query_fetch" {
                    assert_eq!(properties["limit"]["type"], "integer");
                    assert_eq!(properties["limit"]["minimum"], 1);
                    assert_eq!(properties["limit"]["maximum"], 100000);
                    assert_eq!(properties["limit"]["default"], 1000);
                    assert_eq!(properties["offset"]["type"], "integer");
                    assert_eq!(properties["offset"]["minimum"], 0);
                    assert_eq!(properties["offset"]["maximum"], json!(i64::MAX));
                    assert!(properties["offset"].get("default").is_none());
                    assert_eq!(properties["raw_cells"]["type"], "boolean");
                    assert_eq!(properties["progress"]["type"], "boolean");
                } else {
                    for key in ["limit", "offset", "raw_cells", "progress"] {
                        assert!(
                            properties.get(key).is_none(),
                            "status schema includes {key}"
                        );
                    }
                }
            }
            Ok(())
        }

        #[test]
        fn async_submit_tool_preserves_options_and_rejects_result_arguments() -> Result<(), String>
        {
            let args = ReadVerb::QuerySubmit
                .cli_args(&json!({
                    "profile": "demo", "sql": "-- preserve ;\nSELECT ?",
                    "role": "ANALYST", "warehouse": "ASYNC_WH",
                    "bindings_env": "ASYNC_BINDS", "query_tag": "background-read",
                    "statement_timeout": 600, "require_live": true, "progress": true,
                }))
                .map_err(|error| format!("{error:?}"))?;
            assert_eq!(
                args,
                [
                    "query",
                    "submit",
                    "--profile",
                    "demo",
                    "--sql",
                    "-- preserve ;\nSELECT ?",
                    "--role",
                    "ANALYST",
                    "--warehouse",
                    "ASYNC_WH",
                    "--bindings-env",
                    "ASYNC_BINDS",
                    "--query-tag",
                    "background-read",
                    "--statement-timeout",
                    "600",
                    "--require-live",
                    "--progress",
                    "--json",
                ]
                .map(str::to_owned)
            );
            let args = ReadVerb::QuerySubmit
                .cli_args(&json!({
                    "sql": "select 1; select 2", "allow_multiple_statements": true
                }))
                .map_err(|error| error.to_string())?;
            assert!(args.iter().any(|arg| arg == "--allow-multiple-statements"));
            for key in ["dataset_id", "entity", "limit", "raw_cells", "wait_timeout"] {
                let mut arguments = json!({"sql": "SELECT 1"});
                arguments[key] = json!(true);
                let error = ReadVerb::QuerySubmit
                    .cli_args(&arguments)
                    .expect_err("unsupported option");
                assert_eq!(error.code, McpErrorCode::InvalidParams, "{key}");
            }
            for timeout in [
                json!(0),
                json!(86401),
                json!(-1),
                json!(1.5),
                json!("60"),
                Value::Null,
            ] {
                let error = ReadVerb::QuerySubmit
                    .cli_args(&json!({
                        "sql": "SELECT 1", "statement_timeout": timeout,
                    }))
                    .expect_err("timeout must be a bounded integer");
                assert_eq!(error.code, McpErrorCode::InvalidParams);
            }
            let tools = build_mcp_server(fake_runner).tools();
            let tool = tools
                .iter()
                .find(|tool| tool.name == "query_submit")
                .ok_or("submit tool missing")?;
            assert!(
                tool.input_schema["required"]
                    .as_array()
                    .is_none_or(Vec::is_empty),
                "the handler validates exactly one of sql and dataset_id"
            );
            for key in [
                "sql",
                "dataset_id",
                "entity",
                "from",
                "to",
                "as_of",
                "select",
                "order_by",
                "summarize",
                "filter",
                "limit",
            ] {
                assert_eq!(
                    tool.input_schema["properties"][key]["type"], "string",
                    "{key}"
                );
            }
            assert_eq!(tool.input_schema["additionalProperties"], false);
            assert_eq!(
                tool.input_schema["properties"]["statement_timeout"]["minimum"],
                1
            );
            assert_eq!(
                tool.input_schema["properties"]["statement_timeout"]["maximum"],
                86400
            );
            let annotations =
                serde_json::to_value(&tool.annotations).map_err(|error| error.to_string())?;
            assert_eq!(annotations["readOnlyHint"], true);
            assert_eq!(annotations["idempotentHint"], false);
            assert_eq!(annotations["destructiveHint"], false);
            assert!(read_only_tool_names().contains(&"query_submit"));
            Ok(())
        }

        #[test]
        fn recover_tool_preserves_exact_raw_inputs_and_optional_session_settings()
        -> Result<(), String> {
            let receipt = format!("blake3:{}", "a".repeat(64));
            let sql = "-- preserve the original bytes;\n SELECT ? AS \"Value\" ";
            let args = ReadVerb::QueryRecover
                .cli_args(&json!({
                    "receipt_hash": receipt, "sql": sql, "profile": "demo",
                    "bindings_env": "ORIGINAL_BINDS", "role": "ANALYST",
                    "warehouse": "ORIGINAL_WH", "statement_timeout": 600,
                    "progress": true, "require_live": true,
                }))
                .map_err(|error| format!("{error:?}"))?;
            assert_eq!(
                args,
                [
                    "query",
                    "recover",
                    receipt.as_str(),
                    "--profile",
                    "demo",
                    "--sql",
                    sql,
                    "--bindings-env",
                    "ORIGINAL_BINDS",
                    "--role",
                    "ANALYST",
                    "--warehouse",
                    "ORIGINAL_WH",
                    "--statement-timeout",
                    "600",
                    "--progress",
                    "--require-live",
                    "--json",
                ]
                .map(str::to_owned)
            );
            let args = ReadVerb::QueryRecover
                .cli_args(&json!({
                    "receipt_hash": receipt, "sql": "SELECT 1; SELECT 2",
                    "allow_multiple_statements": true, "progress": false,
                    "require_live": false,
                }))
                .map_err(|error| format!("{error:?}"))?;
            assert_eq!(
                args,
                [
                    "query",
                    "recover",
                    receipt.as_str(),
                    "--sql",
                    "SELECT 1; SELECT 2",
                    "--allow-multiple-statements",
                    "--json",
                ]
                .map(str::to_owned)
            );
            // Do not inject a profile, timeout, tag, or fresh request ID: the
            // shared handler must verify the original request's identity.
            for flag in [
                "--profile",
                "--statement-timeout",
                "--query-tag",
                "--request-id",
            ] {
                assert!(!args.iter().any(|arg| arg == flag));
            }
            Ok(())
        }

        #[test]
        fn recover_tool_schema_exposes_only_receipt_backed_raw_reads() -> Result<(), String> {
            let tools = build_mcp_server(fake_runner).tools();
            let tool = tools
                .iter()
                .find(|tool| tool.name == "query_recover")
                .ok_or("recover tool missing")?;
            assert_eq!(
                tool.input_schema["required"],
                json!(["receipt_hash", "sql"])
            );
            assert_eq!(tool.input_schema["additionalProperties"], false);
            let properties = tool.input_schema["properties"]
                .as_object()
                .ok_or("recover schema has no properties")?;
            assert_eq!(properties.len(), 10);
            for field in [
                "receipt_hash",
                "sql",
                "profile",
                "bindings_env",
                "role",
                "warehouse",
            ] {
                assert_eq!(properties[field]["type"], "string", "{field}");
            }
            for field in ["allow_multiple_statements", "progress", "require_live"] {
                assert_eq!(properties[field]["type"], "boolean", "{field}");
            }
            assert_eq!(properties["statement_timeout"]["type"], "integer");
            assert_eq!(properties["statement_timeout"]["minimum"], 1);
            assert_eq!(properties["statement_timeout"]["maximum"], 86_400);
            assert!(properties["statement_timeout"].get("default").is_none());
            let annotations =
                serde_json::to_value(&tool.annotations).map_err(|error| error.to_string())?;
            assert_eq!(annotations["readOnlyHint"], true);
            assert_eq!(annotations["openWorldHint"], true);
            assert_eq!(annotations["idempotentHint"], false);
            assert_eq!(annotations["destructiveHint"], false);
            assert!(read_only_tool_names().contains(&"query_recover"));
            for field in [
                "dataset_id",
                "entity",
                "from",
                "to",
                "as_of",
                "select",
                "filter",
                "limit",
                "raw_cells",
                "wait_timeout",
                "query_tag",
                "bindings_json",
                "statement_handle",
                "query_id",
                "request_id",
                "receipt_id",
            ] {
                assert!(
                    properties.get(field).is_none(),
                    "unexpected schema field {field}"
                );
                let mut arguments = json!({"receipt_hash": "a".repeat(64), "sql": "SELECT 1"});
                arguments[field] = json!("unexpected");
                let error = ReadVerb::QueryRecover
                    .cli_args(&arguments)
                    .expect_err("unsupported recovery inputs must never be ignored");
                assert_eq!(error.code, McpErrorCode::InvalidParams, "{field}");
            }
            Ok(())
        }

        #[test]
        fn recover_tool_rejects_missing_selectors_and_invalid_scalar_types() -> Result<(), String> {
            let valid = json!({"receipt_hash": "a".repeat(64), "sql": "SELECT 1"});
            for field in ["receipt_hash", "sql"] {
                let mut missing = valid.clone();
                missing
                    .as_object_mut()
                    .ok_or("object fixture")?
                    .remove(field);
                assert!(ReadVerb::QueryRecover.cli_args(&missing).is_err());
            }
            for field in [
                "receipt_hash",
                "sql",
                "profile",
                "bindings_env",
                "role",
                "warehouse",
            ] {
                for value in [json!(""), json!(" \n"), json!(true), json!(10), Value::Null] {
                    let mut arguments = valid.clone();
                    arguments[field] = value;
                    let error = ReadVerb::QueryRecover
                        .cli_args(&arguments)
                        .expect_err("string input must preserve a nonempty exact value");
                    assert_eq!(error.code, McpErrorCode::InvalidParams, "{field}");
                }
            }
            let mut flag = valid.clone();
            flag["receipt_hash"] = json!("--profile=other");
            assert!(ReadVerb::QueryRecover.cli_args(&flag).is_err());
            for value in [
                json!(0),
                json!(86_401),
                json!(-1),
                json!(1.5),
                json!("60"),
                Value::Null,
            ] {
                let mut arguments = valid.clone();
                arguments["statement_timeout"] = value;
                assert!(ReadVerb::QueryRecover.cli_args(&arguments).is_err());
            }
            for value in [1, 86_400] {
                let mut arguments = valid.clone();
                arguments["statement_timeout"] = json!(value);
                let args = ReadVerb::QueryRecover
                    .cli_args(&arguments)
                    .map_err(|error| format!("{error:?}"))?;
                assert!(args.windows(2).any(|pair| {
                    pair[0] == "--statement-timeout" && pair[1] == value.to_string()
                }));
            }
            for field in ["allow_multiple_statements", "progress", "require_live"] {
                for value in [json!("true"), json!(1), Value::Null] {
                    let mut arguments = valid.clone();
                    arguments[field] = value;
                    assert!(
                        ReadVerb::QueryRecover.cli_args(&arguments).is_err(),
                        "{field}"
                    );
                }
            }
            Ok(())
        }

        #[test]
        fn async_submit_dataset_forwards_axes_and_session_settings() -> Result<(), String> {
            let args = ReadVerb::QuerySubmit
                .cli_args(&json!({
                    "dataset_id": "orders",
                    "entity": "customer-17",
                    "from": "2025-01-01",
                    "to": "2025-02-01",
                    "as_of": "2025-02-02T00:00:00Z",
                    "select": "ORDER_ID,TOTAL",
                    "order_by": r#"[{"column":"TOTAL","direction":"desc"}]"#,
                    "filter": "{\"column\":\"TOTAL\",\"op\":\"gt\",\"value\":100}",
                    "limit": "25",
                    "warehouse": "ASYNC_WH",
                    "statement_timeout": 120,
                    "query_tag": "dataset-submit",
                    "require_live": true,
                }))
                .map_err(|error| format!("{error:?}"))?;
            assert_eq!(&args[..4], ["query", "submit", "--dataset", "orders"]);
            for (flag, value) in [
                ("--entity", "customer-17"),
                ("--from", "2025-01-01"),
                ("--to", "2025-02-01"),
                ("--as-of", "2025-02-02T00:00:00Z"),
                ("--select", "ORDER_ID,TOTAL"),
                ("--order-by", r#"[{"column":"TOTAL","direction":"desc"}]"#),
                (
                    "--filter",
                    "{\"column\":\"TOTAL\",\"op\":\"gt\",\"value\":100}",
                ),
                ("--limit", "25"),
                ("--warehouse", "ASYNC_WH"),
                ("--statement-timeout", "120"),
                ("--query-tag", "dataset-submit"),
            ] {
                assert!(
                    args.windows(2)
                        .any(|pair| pair[0] == flag && pair[1] == value)
                );
            }
            assert!(args.iter().any(|arg| arg == "--require-live"));
            assert!(!args.iter().any(|arg| arg == "--profile" || arg == "--sql"));
            for arguments in [
                json!({}),
                json!({"sql": "SELECT 1", "dataset_id": "orders"}),
            ] {
                let error = ReadVerb::QuerySubmit
                    .cli_args(&arguments)
                    .expect_err("submit requires one source");
                assert_eq!(error.code, McpErrorCode::InvalidParams);
            }
            Ok(())
        }

        #[test]
        fn async_dataset_submit_preserves_axes_and_requires_exactly_one_source()
        -> Result<(), String> {
            let predicate = r#"{"column":"TOTAL","op":"gte","value":10}"#;
            let args = ReadVerb::QuerySubmit
                .cli_args(&json!({
                    "dataset_id": "orders", "entity": "customer-7",
                    "from": "2026-01-01", "to": "2026-01-31",
                    "as_of": "2026-02-01T00:00:00Z", "select": "CUSTOMER_ID,TOTAL",
                    "filter": predicate, "limit": "5000", "role": "ANALYST",
                    "warehouse": "ASYNC_WH", "query_tag": "dataset-handoff",
                    "statement_timeout": 600, "require_live": true, "progress": true,
                }))
                .map_err(|error| format!("{error:?}"))?;
            assert_eq!(
                args,
                [
                    "query",
                    "submit",
                    "--dataset",
                    "orders",
                    "--entity",
                    "customer-7",
                    "--from",
                    "2026-01-01",
                    "--to",
                    "2026-01-31",
                    "--as-of",
                    "2026-02-01T00:00:00Z",
                    "--select",
                    "CUSTOMER_ID,TOTAL",
                    "--filter",
                    predicate,
                    "--limit",
                    "5000",
                    "--role",
                    "ANALYST",
                    "--warehouse",
                    "ASYNC_WH",
                    "--query-tag",
                    "dataset-handoff",
                    "--statement-timeout",
                    "600",
                    "--require-live",
                    "--progress",
                    "--json",
                ]
                .map(str::to_owned)
            );
            assert!(
                !args.iter().any(|arg| arg == "--profile"),
                "the handler must select the dataset's recorded profile"
            );
            for arguments in [
                json!({}),
                json!({"sql": "SELECT 1", "dataset_id": "orders"}),
                json!({"dataset_id": false}),
                json!({"dataset_id": "orders", "limit": 10}),
                json!({"dataset_id": "orders", "raw_cells": true}),
                json!({"dataset_id": "orders", "allow_multiple_statements": true}),
            ] {
                let error = ReadVerb::QuerySubmit
                    .cli_args(&arguments)
                    .expect_err("invalid asynchronous source or options");
                assert_eq!(error.code, McpErrorCode::InvalidParams);
            }
            for key in [
                "entity",
                "from",
                "to",
                "as_of",
                "select",
                "order_by",
                "summarize",
                "filter",
                "limit",
            ] {
                let mut arguments = json!({"sql": "SELECT 1"});
                arguments[key] = json!("10");
                let error = ReadVerb::QuerySubmit
                    .cli_args(&arguments)
                    .expect_err("dataset options must not be silently ignored in raw mode");
                assert_eq!(error.code, McpErrorCode::InvalidParams);
            }
            Ok(())
        }

        #[test]
        fn grouped_summary_arguments_reach_every_dataset_query_entry() -> Result<(), String> {
            let summary = r#"{"group_by":["region"],"metrics":[{"op":"count","as":"n"}],"having":{"column":"n","op":"gte","value":5}}"#;
            for verb in [
                ReadVerb::QueryPlan,
                ReadVerb::QueryRun,
                ReadVerb::QuerySubmit,
                ReadVerb::ExportPlan,
                ReadVerb::ExportCopy,
                ReadVerb::ExportRun,
            ] {
                let mut args = json!({"dataset_id":"sales","summarize":summary});
                if verb == ReadVerb::ExportRun {
                    args["out"] = json!("totals.csv");
                    args["format"] = json!("csv");
                } else if matches!(verb, ReadVerb::ExportPlan | ReadVerb::ExportCopy) {
                    args["location"] = json!("@exports/totals");
                }
                let cli = verb.cli_args(&args).map_err(|error| format!("{error:?}"))?;
                assert!(cli.windows(2).any(|pair| pair == ["--summarize", summary]));
            }
            Ok(())
        }

        #[test]
        fn dataset_submit_forwards_binding_handles_for_shared_typed_refusal() -> Result<(), String>
        {
            let args = ReadVerb::QuerySubmit
                .cli_args(&json!({
                    "dataset_id": "orders",
                    "bindings_env": "UNSET_DATASET_BINDINGS",
                }))
                .map_err(|error| format!("{error:?}"))?;
            assert_eq!(
                args,
                [
                    "query",
                    "submit",
                    "--dataset",
                    "orders",
                    "--bindings-env",
                    "UNSET_DATASET_BINDINGS",
                    "--json",
                ]
                .map(str::to_owned)
            );
            Ok(())
        }

        #[test]
        fn accepted_submit_results_remain_deliverable_after_ownership_transfer()
        -> Result<(), String> {
            let accepted = json!({
                "ok": true, "outcome_kind": "success", "command_id": "query.submit",
                "output_contract_id": "fsnow.query.submit.v1", "statement_handle": "01b2-accepted",
                "data": {"accepted_by_snowflake": true, "statement_status": "running", "rows_included": false},
            });
            for status in ["running", "completed"] {
                let mut envelope = accepted.clone();
                envelope["data"]["statement_status"] = json!(status);
                let output = CliContractOutput {
                    exit_code: 0,
                    stdout: envelope.to_string(),
                    stderr: None,
                };
                assert!(successful_submit_handoff(ReadVerb::QuerySubmit, &output));
                let content = cli_output_to_mcp_result(ReadVerb::QuerySubmit, output)
                    .map_err(|error| format!("{error:?}"))?;
                assert_eq!(
                    serde_json::to_value(content).map_err(|error| error.to_string())?[0]["text"],
                    envelope.to_string()
                );
            }
            for (pointer, value) in [
                ("/ok", json!(false)),
                ("/outcome_kind", json!("cancelled")),
                ("/command_id", json!("query.run")),
                ("/output_contract_id", json!("fsnow.query.run.v2")),
                ("/statement_handle", Value::Null),
                ("/statement_handle", json!("../invalid")),
                ("/data/accepted_by_snowflake", json!(false)),
                ("/data/statement_status", json!("unknown")),
            ] {
                let mut envelope = accepted.clone();
                *envelope.pointer_mut(pointer).ok_or("test field missing")? = value;
                assert!(
                    !successful_submit_handoff(
                        ReadVerb::QuerySubmit,
                        &CliContractOutput {
                            exit_code: 0,
                            stdout: envelope.to_string(),
                            stderr: None,
                        }
                    ),
                    "{pointer}"
                );
            }
            assert!(!successful_submit_handoff(
                ReadVerb::QuerySubmit,
                &CliContractOutput {
                    exit_code: 6,
                    stdout: accepted.to_string(),
                    stderr: None,
                }
            ));
            Ok(())
        }

        #[test]
        fn accepted_recovery_preserves_handoff_and_keeps_shared_cli_refusals() -> Result<(), String>
        {
            let accepted = json!({
                "ok": true, "outcome_kind": "success", "command_id": "query.recover",
                "output_contract_id": "fsnow.query.recover.v1", "statement_handle": "01b2-recovered",
                "data": {
                    "accepted_by_snowflake": true, "statement_status": "running", "rows_included": false,
                    "source_receipt_id": "a".repeat(64), "request_id_reused": true, "execution_handed_off": true,
                },
            });
            for status in ["running", "completed"] {
                let mut envelope = accepted.clone();
                envelope["data"]["statement_status"] = json!(status);
                let output = CliContractOutput {
                    exit_code: 0,
                    stdout: envelope.to_string(),
                    stderr: None,
                };
                assert!(successful_submit_handoff(ReadVerb::QueryRecover, &output));
                assert!(!successful_submit_handoff(ReadVerb::QuerySubmit, &output));
                let content = cli_output_to_mcp_result(ReadVerb::QueryRecover, output)
                    .map_err(|error| format!("{error:?}"))?;
                assert_eq!(
                    serde_json::to_value(content).map_err(|error| error.to_string())?[0]["text"],
                    envelope.to_string()
                );
            }
            for (pointer, value) in [
                ("/ok", json!(false)),
                ("/outcome_kind", json!("cancelled")),
                ("/command_id", json!("query.submit")),
                ("/output_contract_id", json!("fsnow.query.submit.v1")),
                ("/statement_handle", Value::Null),
                ("/statement_handle", json!("../invalid")),
                ("/data/accepted_by_snowflake", Value::Null),
                ("/data/statement_status", json!("unconfirmed")),
                ("/data/source_receipt_id", json!("not-a-receipt")),
                ("/data/request_id_reused", json!(false)),
                ("/data/execution_handed_off", json!(false)),
            ] {
                let mut envelope = accepted.clone();
                *envelope.pointer_mut(pointer).ok_or("test field missing")? = value;
                let output = CliContractOutput {
                    exit_code: 0,
                    stdout: envelope.to_string(),
                    stderr: None,
                };
                assert!(
                    !successful_submit_handoff(ReadVerb::QueryRecover, &output),
                    "{pointer}"
                );
            }
            let refused = json!({
                "ok": false, "command_id": "query.recover", "outcome_kind": "error",
                "output_contract_id": "fsnow.query.recover.v1",
                "error": {"code": "FSNOW-5001", "message": "recovery request identity does not match"},
            });
            let output = CliContractOutput {
                exit_code: 2,
                stdout: refused.to_string(),
                stderr: None,
            };
            assert!(!successful_submit_handoff(ReadVerb::QueryRecover, &output));
            let error = cli_output_to_mcp_result(ReadVerb::QueryRecover, output)
                .expect_err("the shared CLI refusal must remain an MCP error");
            assert_eq!(error.code, McpErrorCode::ToolExecutionError);
            assert_eq!(error.message, refused.to_string());
            Ok(())
        }

        fn completed_stage_copy_envelope() -> Value {
            json!({
                "ok": true,
                "outcome_kind": "success",
                "command_id": "export.copy",
                "output_contract_id": "fsnow.export.copy.v1",
                "data_source": "live",
                "statement_handle": "01b2-stage-copied",
                "data": {
                    "server_copy": true,
                    "copy_completed": true,
                    "execution_enabled": true,
                    "statement_kind": "copy_into_stage",
                    "safety_class": "external_file",
                    "copy_plan_hash": "a".repeat(64),
                    "sql_api_request_id": "12345678-1234-4234-8234-123456789abc",
                },
                // Durable receipt failure does not undo a completed remote write.
                "receipt_hash": null,
                "warnings": ["The COPY completed, but its receipt could not be persisted."],
            })
        }

        #[test]
        fn stage_copy_cancellation_requires_live_completed_write_evidence() -> Result<(), String> {
            let completed = completed_stage_copy_envelope();
            for kind in ["copy_into_stage", "copy_into_external"] {
                for outcome in ["success", "partial_success"] {
                    let mut envelope = completed.clone();
                    envelope["data"]["statement_kind"] = json!(kind);
                    envelope["outcome_kind"] = json!(outcome);
                    let output = CliContractOutput {
                        exit_code: 0,
                        stdout: envelope.to_string(),
                        stderr: None,
                    };
                    assert!(successful_stage_copy(ReadVerb::ExportCopy, &output));
                    assert!(!successful_stage_copy(ReadVerb::ExportPlan, &output));
                    assert!(!successful_stage_copy(ReadVerb::ExportRun, &output));
                }
            }
            for (pointer, value) in [
                ("/ok", json!(false)),
                ("/outcome_kind", json!("cancelled")),
                ("/command_id", json!("query.write")),
                ("/output_contract_id", json!("fsnow.query.write.v1")),
                ("/data_source", json!("local_cache")),
                ("/statement_handle", Value::Null),
                ("/statement_handle", json!("../invalid")),
                ("/data/server_copy", json!(false)),
                ("/data/copy_completed", json!(false)),
                ("/data/execution_enabled", json!(false)),
                ("/data/statement_kind", json!("select")),
                ("/data/safety_class", json!("read")),
                ("/data/copy_plan_hash", Value::Null),
                ("/data/copy_plan_hash", json!("g".repeat(64))),
                ("/data/copy_plan_hash", json!("a".repeat(63))),
                ("/data/sql_api_request_id", Value::Null),
                ("/data/sql_api_request_id", json!("not-a-request-id")),
                (
                    "/data/sql_api_request_id",
                    json!("123456781123412234132341123456789abc"),
                ),
            ] {
                let mut envelope = completed.clone();
                *envelope.pointer_mut(pointer).ok_or("test field missing")? = value;
                assert!(
                    !successful_stage_copy(
                        ReadVerb::ExportCopy,
                        &CliContractOutput {
                            exit_code: 0,
                            stdout: envelope.to_string(),
                            stderr: None,
                        }
                    ),
                    "{pointer}"
                );
            }
            assert!(!successful_stage_copy(
                ReadVerb::ExportCopy,
                &CliContractOutput {
                    exit_code: 130,
                    stdout: completed.to_string(),
                    stderr: None,
                }
            ));
            assert!(!successful_stage_copy(
                ReadVerb::ExportCopy,
                &CliContractOutput {
                    exit_code: 0,
                    stdout: "not an envelope".to_owned(),
                    stderr: None,
                }
            ));
            Ok(())
        }

        #[test]
        fn real_mcp_cancellation_preserves_completed_stage_copy_without_a_receipt()
        -> Result<(), String> {
            for completed in [false, true] {
                for outcome in ["success", "partial_success"] {
                    let runtime = mcp_runtime();
                    let cx = runtime.request_cx_with_budget(fastmcp_rust::Budget::INFINITE);
                    let context = McpContext::new(cx.clone(), 86754);
                    let mut envelope = completed_stage_copy_envelope();
                    envelope["data"]["copy_completed"] = json!(completed);
                    envelope["outcome_kind"] = json!(outcome);
                    let expected = envelope.to_string();
                    let output = CliContractOutput {
                        exit_code: 0,
                        stdout: expected.clone(),
                        stderr: None,
                    };
                    let runner = Arc::new(move |args: Vec<String>, cancel: CancelProbe| {
                        assert_eq!(args[0..2], ["export", "copy"]);
                        assert!(!cancel());
                        cx.cancel_with(
                            franken_snowflake_core::cancel::CancelKind::User,
                            Some("cancelled after COPY completion decision"),
                        );
                        assert!(cancel());
                        output.clone()
                    });
                    let result = ReadTool::new(ReadVerb::ExportCopy, runner).call(
                        &context,
                        json!({"profile":"demo", "sql":"SELECT 1", "location":"@exports/result"}),
                    );
                    assert!(context.checkpoint().is_err(), "cancellation must be real");
                    if completed {
                        let content = result.map_err(|error| format!("{error:?}"))?;
                        assert_eq!(
                            serde_json::to_value(content).map_err(|error| error.to_string())?[0]["text"],
                            expected,
                        );
                    } else {
                        assert!(result.is_err(), "an incomplete COPY must remain cancelled");
                    }
                }
            }
            Ok(())
        }

        fn published_export_envelope(passive: bool) -> Value {
            let digest = "d".repeat(64);
            let mut envelope = json!({
                "ok": true, "outcome_kind": "success",
                "command_id": if passive { "export.fetch" } else { "export.run" },
                "output_contract_id": if passive { "fsnow.export.fetch.v1" } else { "fsnow.export.run.v1" },
                "statement_handle": "01b2-exported",
                "data": {
                    "artifact_published": true,
                    "resolved_path": "/exports/result.csv",
                    "export_receipt": {
                        "export_id": format!("fsnow-export-{digest}"),
                        "content_address": {"algorithm": "blake3", "digest_hex": digest, "byte_len": 42},
                    },
                },
            });
            if passive {
                envelope["data"]["passive"] = json!(true);
                envelope["data"]["status"] = json!("completed");
            }
            envelope
        }

        #[test]
        fn a_published_export_remains_deliverable_after_the_final_cancellation_boundary()
        -> Result<(), String> {
            for verb in [ReadVerb::ExportRun, ReadVerb::ExportFetch] {
                let published = published_export_envelope(verb == ReadVerb::ExportFetch);
                let output = CliContractOutput {
                    exit_code: 0,
                    stdout: published.to_string(),
                    stderr: None,
                };
                assert!(successful_export_publication(verb, &output));
                let other_verb = if verb == ReadVerb::ExportRun {
                    ReadVerb::ExportFetch
                } else {
                    ReadVerb::ExportRun
                };
                assert!(!successful_export_publication(other_verb, &output));
                let content =
                    cli_output_to_mcp_result(verb, output).map_err(|error| format!("{error:?}"))?;
                assert_eq!(
                    serde_json::to_value(content).map_err(|error| error.to_string())?[0]["text"],
                    published.to_string()
                );
                for (pointer, value) in [
                    ("/ok", json!(false)),
                    ("/outcome_kind", json!("cancelled")),
                    ("/command_id", json!("query.run")),
                    ("/output_contract_id", json!("fsnow.query.fetch.v1")),
                    ("/statement_handle", json!("../invalid")),
                    ("/data/artifact_published", json!(false)),
                    ("/data/resolved_path", Value::Null),
                    ("/data/export_receipt", Value::Null),
                    (
                        "/data/export_receipt/content_address/algorithm",
                        json!("sha256"),
                    ),
                    ("/data/export_receipt/content_address/byte_len", json!(-1)),
                    (
                        "/data/export_receipt/content_address/digest_hex",
                        json!("invalid"),
                    ),
                    ("/data/export_receipt/export_id", json!("mismatched-id")),
                ] {
                    let mut envelope = published.clone();
                    *envelope.pointer_mut(pointer).ok_or("test field missing")? = value;
                    assert!(
                        !successful_export_publication(
                            verb,
                            &CliContractOutput {
                                exit_code: 0,
                                stdout: envelope.to_string(),
                                stderr: None,
                            }
                        ),
                        "{pointer}"
                    );
                }
                if verb == ReadVerb::ExportFetch {
                    for (field, value) in [("passive", json!(false)), ("status", json!("running"))]
                    {
                        let mut envelope = published.clone();
                        envelope["data"][field] = value;
                        assert!(!successful_export_publication(
                            verb,
                            &CliContractOutput {
                                exit_code: 0,
                                stdout: envelope.to_string(),
                                stderr: None,
                            }
                        ));
                    }
                }
                assert!(!successful_export_publication(
                    verb,
                    &CliContractOutput {
                        exit_code: 130,
                        stdout: published.to_string(),
                        stderr: None,
                    }
                ));
            }
            Ok(())
        }

        #[test]
        fn real_mcp_cancellation_retains_only_completed_export_publications() -> Result<(), String>
        {
            for verb in [ReadVerb::ExportRun, ReadVerb::ExportFetch] {
                for published in [false, true] {
                    let runtime = mcp_runtime();
                    let cx = runtime.request_cx_with_budget(fastmcp_rust::Budget::INFINITE);
                    let context = McpContext::new(cx.clone(), 86753);
                    let mut envelope = published_export_envelope(verb == ReadVerb::ExportFetch);
                    envelope["data"]["artifact_published"] = json!(published);
                    let expected = envelope.to_string();
                    let output = CliContractOutput {
                        exit_code: 0,
                        stdout: expected.clone(),
                        stderr: None,
                    };
                    let runner = Arc::new(move |_args: Vec<String>, cancel: CancelProbe| {
                        assert!(!cancel());
                        // Cancellation lands after the CLI has reached its
                        // publication decision but before ReadTool returns.
                        cx.cancel_with(
                            franken_snowflake_core::cancel::CancelKind::User,
                            Some("cancelled after export result"),
                        );
                        assert!(cancel());
                        output.clone()
                    });
                    let arguments = if verb == ReadVerb::ExportRun {
                        json!({"profile": "demo", "sql": "SELECT 1", "out": "result.csv"})
                    } else {
                        json!({"profile": "demo", "statement_handle": "01b2-exported", "out": "result.csv"})
                    };
                    let result = ReadTool::new(verb, runner).call(&context, arguments);
                    assert!(context.checkpoint().is_err(), "cancellation must be real");
                    if published {
                        let content = result.map_err(|error| format!("{error:?}"))?;
                        assert_eq!(
                            serde_json::to_value(content).map_err(|error| error.to_string())?[0]["text"],
                            expected,
                        );
                    } else {
                        assert!(
                            result.is_err(),
                            "an unpublished result must remain cancelled"
                        );
                    }
                }
            }
            Ok(())
        }

        #[test]
        fn query_tools_map_dataset_mode_and_session_flags_to_the_cli_contract() -> Result<(), String>
        {
            let dataset_settings = json!({
                "dataset_id": "analytics_public_events_b3_abc",
                "warehouse": "COMPUTE_WH", "role": "ANALYST",
                "statement_timeout": "5", "query_tag": "dataset workload",
            });
            let planned = ReadVerb::QueryPlan
                .cli_args(&dataset_settings)
                .map_err(|error| format!("{error:?}"))?;
            let mut executed = ReadVerb::QueryRun
                .cli_args(&dataset_settings)
                .map_err(|error| format!("{error:?}"))?;
            executed[1] = "plan".to_owned();
            assert_eq!(
                planned, executed,
                "dataset plan/run must forward identical session settings"
            );
            let args = ReadVerb::QueryRun
                .cli_args(&json!({
                    "dataset_id": "analytics_public_events_b3_abc",
                    "entity": "ENTITY123",
                    "from": "2024-01-01",
                    "to": "2024-12-31",
                    "select": "EVENT_DATE,VALUE",
                    "limit": "10",
                    "role": "ANALYST",
                    "statement_timeout": "120"
                }))
                .map_err(|e| format!("{e:?}"))?;
            assert_eq!(
                args,
                vec![
                    "query",
                    "run",
                    "--dataset",
                    "analytics_public_events_b3_abc",
                    "--entity",
                    "ENTITY123",
                    "--from",
                    "2024-01-01",
                    "--to",
                    "2024-12-31",
                    "--select",
                    "EVENT_DATE,VALUE",
                    "--limit",
                    "10",
                    "--role",
                    "ANALYST",
                    "--statement-timeout",
                    "120",
                    "--json",
                ]
                .into_iter()
                .map(str::to_string)
                .collect::<Vec<_>>()
            );
            // Raw plans carry every execution-setting override to the shared
            // CLI resolver; none is silently discarded.
            let raw_plan = ReadVerb::QueryPlan
                .cli_args(&json!({
                    "profile": "demo", "sql": "select ?", "role": "ANALYST",
                    "warehouse": "COMPUTE_WH", "limit": "4", "statement_timeout": "30",
                    "query_tag": "planned", "bindings_env": "PLAN_BINDS"
                }))
                .map_err(|e| format!("{e:?}"))?;
            for (flag, value) in [
                ("--role", "ANALYST"),
                ("--warehouse", "COMPUTE_WH"),
                ("--limit", "4"),
                ("--statement-timeout", "30"),
                ("--query-tag", "planned"),
                ("--bindings-env", "PLAN_BINDS"),
            ] {
                assert!(
                    raw_plan
                        .windows(2)
                        .any(|pair| pair[0] == flag && pair[1] == value),
                    "{raw_plan:?}"
                );
            }
            let plan = ReadVerb::QueryPlan
                .cli_args(&json!({"profile": "demo", "sql": "select 1"}))
                .map_err(|e| format!("{e:?}"))?;
            assert_eq!(
                plan,
                vec![
                    "query",
                    "plan",
                    "--profile",
                    "demo",
                    "--sql",
                    "select 1",
                    "--json"
                ]
                .into_iter()
                .map(str::to_string)
                .collect::<Vec<_>>()
            );
            let both =
                match ReadVerb::QueryRun.cli_args(&json!({"sql": "select 1", "dataset_id": "x"})) {
                    Err(err) => err,
                    Ok(_) => {
                        return Err("sql and dataset_id together must be refused".to_owned());
                    }
                };
            assert_eq!(both.code, McpErrorCode::InvalidParams);
            let neither = match ReadVerb::QueryPlan.cli_args(&json!({"profile": "demo"})) {
                Err(err) => err,
                Ok(_) => {
                    return Err("neither sql nor dataset_id must be refused".to_owned());
                }
            };
            assert_eq!(neither.code, McpErrorCode::InvalidParams);
            Ok(())
        }

        #[test]
        fn catalog_navigation_preserves_scopes_and_refuses_invalid_bounds() -> Result<(), String> {
            let args = ReadVerb::CatalogSchemas
                .cli_args(&json!({
                    "profile": "demo",
                    "database": "Mixed \"DB\"",
                    "limit": 2,
                    "from": "O'Brien Schema",
                }))
                .map_err(|error| format!("{error:?}"))?;
            assert_eq!(
                args,
                [
                    "catalog",
                    "schemas",
                    "demo",
                    "--database",
                    "Mixed \"DB\"",
                    "--limit",
                    "2",
                    "--from",
                    "O'Brien Schema",
                    "--json",
                ]
            );
            assert_eq!(
                ReadVerb::CatalogDatabases
                    .cli_args(&json!({"profile": "demo"}))
                    .map_err(|error| format!("{error:?}"))?,
                ["catalog", "databases", "demo", "--json"]
            );
            assert_eq!(
                ReadVerb::CatalogSchemas
                    .cli_args(&json!({
                        "profile": "demo", "database": "--json", "from": "--toon"
                    }))
                    .map_err(|error| format!("{error:?}"))?,
                [
                    "catalog",
                    "schemas",
                    "demo",
                    "--database=--json",
                    "--from=--toon",
                    "--json"
                ]
            );
            assert_eq!(
                ReadVerb::CatalogSchemas
                    .cli_args(&json!({
                        "profile": "demo", "database": " ", "from": " "
                    }))
                    .map_err(|error| format!("{error:?}"))?,
                [
                    "catalog",
                    "schemas",
                    "demo",
                    "--database",
                    " ",
                    "--from",
                    " ",
                    "--json"
                ]
            );
            for value in [
                json!(0),
                json!(1001),
                json!(-1),
                json!(1.5),
                json!("2"),
                Value::Null,
            ] {
                assert!(
                    ReadVerb::CatalogDatabases
                        .cli_args(&json!({"profile": "demo", "limit": value}))
                        .is_err()
                );
            }
            assert!(
                ReadVerb::CatalogSchemas
                    .cli_args(&json!({"profile": "demo"}))
                    .is_err()
            );
            for arguments in [
                json!({"profile": "demo", "from": ""}),
                json!({"profile": "demo", "database": "DB"}),
                json!({"profile": "demo", "warehouse": "WH"}),
                json!({"profile": "demo", "sql": "SHOW DATABASES"}),
            ] {
                assert!(ReadVerb::CatalogDatabases.cli_args(&arguments).is_err());
            }
            let tools = build_mcp_server(fake_runner).tools();
            for name in ["catalog_databases", "catalog_schemas"] {
                let tool = tools
                    .iter()
                    .find(|tool| tool.name == name)
                    .ok_or_else(|| format!("{name} was not registered"))?;
                assert!(read_only_tool_names().contains(&name));
                assert_eq!(tool.input_schema["properties"]["limit"]["type"], "integer");
                assert_eq!(tool.input_schema["properties"]["limit"]["minimum"], 1);
                assert_eq!(tool.input_schema["properties"]["limit"]["maximum"], 1000);
                assert_eq!(tool.input_schema["properties"]["limit"]["default"], 100);
                assert_eq!(tool.input_schema["additionalProperties"], false);
                assert!(tool.input_schema["properties"].get("warehouse").is_none());
            }
            Ok(())
        }

        #[test]
        fn catalog_scan_forwards_the_stage_description_budget() -> Result<(), String> {
            for limit in ["0", "25", "500"] {
                let args = ReadVerb::CatalogScan
                    .cli_args(&json!({
                        "profile": "demo",
                        "database": "DB",
                        "schema": "PUBLIC",
                        "max_stage_refs": limit,
                    }))
                    .map_err(|error| format!("{error:?}"))?;
                assert!(
                    args.windows(2)
                        .any(|pair| pair[0] == "--max-stage-refs" && pair[1] == limit),
                    "{args:?}"
                );
            }
            let defaults = ReadVerb::CatalogScan
                .cli_args(&json!({"profile": "demo", "database": "DB", "schema": "PUBLIC"}))
                .map_err(|error| format!("{error:?}"))?;
            assert!(!defaults.iter().any(|arg| arg == "--max-stage-refs"));
            Ok(())
        }

        #[test]
        fn dataset_export_tools_preserve_selection_and_refuse_mixed_sources() -> Result<(), String>
        {
            let filter = r#"{"column":"AMOUNT","op":"gte","value":"12345678901234567890.123"}"#;
            let args = ReadVerb::ExportRun
                .cli_args(&json!({
                    "dataset_id": "orders",
                    "entity": "customer ' 1",
                    "from": "2024-01-01",
                    "to": "2024-12-31",
                    "as_of": "2025-01-01T00:00:00Z",
                    "select": "EVENT_DATE,AMOUNT",
                    "filter": filter,
                    "limit": "100",
                    "max_rows": "200",
                    "format": "jsonl",
                    "compression": "gzip",
                    "out": "orders.jsonl.gz",
                }))
                .map_err(|error| format!("{error:?}"))?;
            assert!(!args.iter().any(|arg| arg == "--profile"));
            assert!(args.iter().any(|arg| arg == "--sandbox-out"));
            for (flag, value) in [
                ("--dataset", "orders"),
                ("--entity", "customer ' 1"),
                ("--from", "2024-01-01"),
                ("--to", "2024-12-31"),
                ("--as-of", "2025-01-01T00:00:00Z"),
                ("--select", "EVENT_DATE,AMOUNT"),
                ("--filter", filter),
                ("--limit", "100"),
                ("--max-rows", "200"),
                ("--compression", "gzip"),
            ] {
                assert!(
                    args.windows(2)
                        .any(|pair| pair[0] == flag && pair[1] == value)
                );
            }
            for arguments in [
                json!({"dataset_id":"orders", "sql":"select 1", "out":"x.csv"}),
                json!({"dataset_id":"orders", "query_id":"qid", "out":"x.csv"}),
                json!({"sql":"select 1", "filter":filter, "out":"x.csv"}),
                json!({"query_id":"qid", "limit":"10", "out":"x.csv"}),
                json!({"out":"x.csv"}),
            ] {
                assert!(
                    ReadVerb::ExportRun.cli_args(&arguments).is_err(),
                    "{arguments}"
                );
            }
            for stage in [false, true] {
                let params = export_params(stage);
                assert!(params.iter().any(|param| param.name == "dataset_id"));
                assert!(
                    params
                        .iter()
                        .any(|param| param.name == "profile" && !param.required)
                );
            }
            Ok(())
        }

        #[test]
        fn stage_dataset_tools_preserve_selection_and_session_contract() -> Result<(), String> {
            let filter = r#"{"column":"AMOUNT","op":"gte","value":"12345678901234567890.123"}"#;
            let order_by = r#"[{"column":"AMOUNT","direction":"desc","nulls":"last"}]"#;
            let source = json!({
                "dataset_id": "orders",
                "entity": "customer ' 1",
                "from": "2024-01-01",
                "to": "2024-12-31",
                "as_of": "2025-01-01T00:00:00Z",
                "select": "EVENT_DATE,AMOUNT",
                "filter": filter,
                "order_by": order_by,
                "limit": "5000000",
                "location": "@exports/orders",
                "format": "parquet",
                "compression": "snappy",
                "header": "false",
                "max_file_size": "500000000",
                "role": "READER",
                "warehouse": "COPY_WH",
                "statement_timeout": 300,
                "query_tag": "dataset stage export",
                "overwrite": true,
                "single": true,
            });
            let mut planned = ReadVerb::ExportPlan
                .cli_args(&source)
                .map_err(|error| format!("{error:?}"))?;
            let copied = ReadVerb::ExportCopy
                .cli_args(&source)
                .map_err(|error| format!("{error:?}"))?;
            planned[1] = "copy".to_owned();
            assert_eq!(
                planned, copied,
                "plan and copy must preserve the same source"
            );
            for (flag, value) in [
                ("--dataset", "orders"),
                ("--entity", "customer ' 1"),
                ("--from", "2024-01-01"),
                ("--to", "2024-12-31"),
                ("--as-of", "2025-01-01T00:00:00Z"),
                ("--select", "EVENT_DATE,AMOUNT"),
                ("--filter", filter),
                ("--order-by", order_by),
                ("--limit", "5000000"),
                ("--location", "@exports/orders"),
                ("--format", "parquet"),
                ("--compression", "snappy"),
                ("--header", "false"),
                ("--max-file-size", "500000000"),
                ("--role", "READER"),
                ("--warehouse", "COPY_WH"),
                ("--statement-timeout", "300"),
                ("--query-tag", "dataset stage export"),
            ] {
                assert!(
                    copied.windows(2).any(|pair| pair == [flag, value]),
                    "{flag}: {copied:?}"
                );
            }
            assert!(copied.iter().any(|arg| arg == "--overwrite"));
            assert!(copied.iter().any(|arg| arg == "--single"));
            for flag in [
                "--profile",
                "--sandbox-out",
                "--out",
                "--max-rows",
                "--bindings-env",
            ] {
                assert!(!copied.iter().any(|arg| arg == flag), "{copied:?}");
            }
            Ok(())
        }

        #[test]
        fn stage_copy_fields_obey_types_scope_and_write_controls() -> Result<(), String> {
            let raw = json!({
                "profile": "demo",
                "sql": "SELECT ? AS amount",
                "location": "@exports/amounts",
                "bindings_env": "ORIGINAL_TYPED_BINDINGS",
                "dry_run": true,
                "progress": true,
            });
            let cli = ReadVerb::ExportCopy
                .cli_args(&raw)
                .map_err(|error| format!("{error:?}"))?;
            assert!(
                cli.windows(2)
                    .any(|pair| pair == ["--bindings-env", "ORIGINAL_TYPED_BINDINGS"])
            );
            assert!(cli.iter().any(|arg| arg == "--dry-run"));
            assert!(cli.iter().any(|arg| arg == "--progress"));
            assert!(!cli.iter().any(|arg| arg == "--statement-timeout"));
            assert!(!cli.iter().any(|arg| arg == "--confirm"));
            let mut confirmed = raw.clone();
            confirmed["dry_run"] = json!(false);
            confirmed["confirm"] = json!("exact-copy-confirmation-token");
            let cli = ReadVerb::ExportCopy
                .cli_args(&confirmed)
                .map_err(|error| format!("{error:?}"))?;
            assert!(!cli.iter().any(|arg| arg == "--dry-run"));
            assert!(
                cli.windows(2)
                    .any(|pair| pair == ["--confirm", "exact-copy-confirmation-token"])
            );

            for verb in [ReadVerb::ExportPlan, ReadVerb::ExportCopy] {
                for arguments in [
                    json!({"dataset_id":"orders", "sql":"SELECT 1", "location":"@exports"}),
                    json!({"dataset_id":"orders", "query_id":"qid", "location":"@exports"}),
                    json!({"query_id":"qid", "sql":"SELECT 1", "location":"@exports"}),
                    json!({"dataset_id":"orders", "bindings_env":"UNREAD", "location":"@exports"}),
                    json!({"query_id":"qid", "bindings_env":"UNREAD", "location":"@exports"}),
                    json!({"location":"@exports"}),
                    json!({"dataset_id":"orders"}),
                ] {
                    let error = verb
                        .cli_args(&arguments)
                        .expect_err("invalid source or destination must be refused");
                    assert_eq!(error.code, McpErrorCode::InvalidParams, "{arguments}");
                }
                for field in [
                    "entity",
                    "from",
                    "to",
                    "as_of",
                    "select",
                    "summarize",
                    "order_by",
                    "filter",
                    "limit",
                ] {
                    let mut arguments = json!({"sql":"SELECT 1", "location":"@exports"});
                    arguments[field] = json!("selection");
                    assert!(verb.cli_args(&arguments).is_err(), "{arguments}");
                }
                for value in [
                    json!(0),
                    json!(86401),
                    json!(-1),
                    json!(1.5),
                    json!("60"),
                    Value::Null,
                ] {
                    let mut arguments = json!({"sql":"SELECT 1", "location":"@exports"});
                    arguments["statement_timeout"] = value;
                    assert!(verb.cli_args(&arguments).is_err(), "{arguments}");
                }
                for value in [1, 86400] {
                    let arguments =
                        json!({"sql":"SELECT 1", "location":"@exports", "statement_timeout":value});
                    let cli = verb
                        .cli_args(&arguments)
                        .map_err(|error| format!("{error:?}"))?;
                    assert!(cli.windows(2).any(|pair| {
                        pair[0] == "--statement-timeout" && pair[1] == value.to_string()
                    }));
                }
                for field in [
                    "out",
                    "sandbox_out",
                    "max_rows",
                    "raw_cells",
                    "allow_multiple_statements",
                    "bindings",
                    "request_id",
                    "sql_api_request_id",
                ] {
                    let mut arguments = json!({"sql":"SELECT 1", "location":"@exports"});
                    arguments[field] = json!(true);
                    assert!(verb.cli_args(&arguments).is_err(), "{arguments}");
                }
            }
            for field in ["dry_run", "confirm", "progress"] {
                let mut arguments = json!({"sql":"SELECT 1", "location":"@exports"});
                arguments[field] = json!(true);
                assert!(
                    ReadVerb::ExportPlan.cli_args(&arguments).is_err(),
                    "{arguments}"
                );
            }
            for field in ["dry_run", "progress", "overwrite", "single"] {
                for value in [json!("true"), json!(1), Value::Null] {
                    let mut arguments = json!({"sql":"SELECT 1", "location":"@exports"});
                    arguments[field] = value;
                    assert!(
                        ReadVerb::ExportCopy.cli_args(&arguments).is_err(),
                        "{arguments}"
                    );
                }
            }
            for value in [json!(""), json!(" \n"), json!(true), json!(10), Value::Null] {
                let mut arguments = json!({"sql":"SELECT 1", "location":"@exports"});
                arguments["confirm"] = value;
                assert!(
                    ReadVerb::ExportCopy.cli_args(&arguments).is_err(),
                    "{arguments}"
                );
            }
            Ok(())
        }

        #[test]
        fn stage_copy_data_values_cannot_become_cli_options() -> Result<(), String> {
            let args = ReadVerb::ExportCopy
                .cli_args(&json!({
                    "dataset_id":"--overwrite",
                    "profile":"--dry-run",
                    "entity":"--confirm=other",
                    "location":"--single",
                    "role":"--progress",
                    "warehouse":"--query-tag=changed",
                    "query_tag":"--confirm",
                    "confirm":"--overwrite",
                }))
                .map_err(|error| format!("{error:?}"))?;
            assert_eq!(
                args,
                [
                    "export",
                    "copy",
                    "--profile=--dry-run",
                    "--dataset=--overwrite",
                    "--entity=--confirm=other",
                    "--location=--single",
                    "--role=--progress",
                    "--warehouse=--query-tag=changed",
                    "--query-tag=--confirm",
                    "--confirm=--overwrite",
                    "--json",
                ]
            );
            for flag in ["--overwrite", "--dry-run", "--single", "--progress"] {
                assert!(!args.iter().any(|arg| arg == flag), "{args:?}");
            }
            Ok(())
        }

        #[test]
        fn stage_copy_schema_separates_planning_and_mutation() -> Result<(), String> {
            let tools = build_mcp_server(fake_runner).tools();
            for name in ["export_plan", "export_copy"] {
                let tool = tools.iter().find(|tool| tool.name == name).ok_or(name)?;
                let schema = &tool.input_schema;
                assert_eq!(schema["required"], json!(["location"]));
                assert_eq!(schema["additionalProperties"], false);
                let properties = &schema["properties"];
                for field in [
                    "profile",
                    "dataset_id",
                    "entity",
                    "from",
                    "to",
                    "as_of",
                    "select",
                    "summarize",
                    "order_by",
                    "filter",
                    "limit",
                    "role",
                    "warehouse",
                    "query_tag",
                    "bindings_env",
                ] {
                    assert_eq!(properties[field]["type"], "string", "{name}.{field}");
                }
                assert_eq!(properties["statement_timeout"]["type"], "integer");
                assert_eq!(properties["statement_timeout"]["minimum"], 1);
                assert_eq!(properties["statement_timeout"]["maximum"], 86400);
                assert!(properties["statement_timeout"].get("default").is_none());
                for field in ["out", "sandbox_out", "max_rows", "raw_cells", "bindings"] {
                    assert!(properties.get(field).is_none(), "{name}.{field}");
                }
                let annotations = tool.annotations.as_ref().ok_or("missing annotations")?;
                assert_eq!(annotations.read_only, Some(name == "export_plan"));
                assert_eq!(annotations.open_world_hint, Some(name == "export_copy"));
                if name == "export_copy" {
                    assert_eq!(annotations.idempotent, Some(false));
                    assert_eq!(properties["dry_run"]["type"], "boolean");
                    assert_eq!(properties["progress"]["type"], "boolean");
                    assert_eq!(properties["confirm"]["type"], "string");
                } else {
                    for field in ["dry_run", "confirm", "progress"] {
                        assert!(properties.get(field).is_none(), "{name}.{field}");
                    }
                }
            }
            Ok(())
        }

        #[test]
        fn receipt_show_accepts_a_single_selector() -> Result<(), String> {
            let args = ReadVerb::ReceiptShow
                .cli_args(&serde_json::json!({"trace_id": "my-trace"}))
                .map_err(|error| error.to_string())?;
            assert_eq!(args, ["receipt", "show", "--trace-id=my-trace", "--json"]);
            for invalid in [
                serde_json::json!({}),
                serde_json::json!({"trace_id":"x","receipt_hash":"a"}),
                serde_json::json!({"receipt_hash":"--help"}),
            ] {
                assert!(ReadVerb::ReceiptShow.cli_args(&invalid).is_err());
            }
            Ok(())
        }

        #[test]
        fn verify_always_confines_the_file_and_preserves_flag_like_names() -> Result<(), String> {
            let args = ReadVerb::ExportVerify
                .cli_args(
                    &serde_json::json!({"export_id": "fsnow-export-test", "file": "--profile"}),
                )
                .map_err(|error| error.to_string())?;
            assert_eq!(
                args,
                [
                    "export",
                    "verify",
                    "fsnow-export-test",
                    "--file=--profile",
                    "--sandbox-in",
                    "--json"
                ]
            );
            Ok(())
        }

        #[test]
        fn export_fetch_forwards_passive_download_controls_and_always_sandboxes()
        -> Result<(), String> {
            let args = ReadVerb::ExportFetch
                .cli_args(&json!({
                    "statement_handle": "accepted-handle",
                    "profile": "demo",
                    "format": "parquet",
                    "compression": "gzip",
                    "max_rows": "2000000",
                    "out": "results/events.parquet",
                    "wait_timeout": 120,
                    "overwrite": true,
                    "require_live": true,
                    "progress": true,
                }))
                .map_err(|error| format!("{error:?}"))?;
            assert_eq!(
                args,
                vec![
                    "export",
                    "fetch",
                    "accepted-handle",
                    "--profile",
                    "demo",
                    "--format",
                    "parquet",
                    "--compression",
                    "gzip",
                    "--max-rows",
                    "2000000",
                    "--out",
                    "results/events.parquet",
                    "--wait-timeout",
                    "120",
                    "--overwrite",
                    "--require-live",
                    "--progress",
                    "--sandbox-out",
                    "--json",
                ]
            );
            let minimal = ReadVerb::ExportFetch
                .cli_args(&json!({"statement_handle": "h", "out": "x.csv"}))
                .map_err(|error| format!("{error:?}"))?;
            assert_eq!(
                minimal,
                vec![
                    "export",
                    "fetch",
                    "h",
                    "--out",
                    "x.csv",
                    "--sandbox-out",
                    "--json"
                ]
            );

            for key in [
                "sql",
                "query_id",
                "dataset_id",
                "role",
                "warehouse",
                "statement_timeout",
                "bindings_env",
                "query_tag",
                "allow_multiple_statements",
                "limit",
                "raw_cells",
                "sandbox_out",
                "location",
                "header",
            ] {
                let mut arguments = json!({"statement_handle": "h", "out": "x.csv"});
                arguments[key] = json!(false);
                assert_eq!(
                    ReadVerb::ExportFetch
                        .cli_args(&arguments)
                        .expect_err("unsupported controls")
                        .code,
                    McpErrorCode::InvalidParams,
                    "{key}",
                );
            }
            for arguments in [
                json!({"out": "x.csv"}),
                json!({"statement_handle": "h"}),
                json!({"statement_handle": "h", "out": ""}),
                json!({"statement_handle": "h", "out": "x", "wait_timeout": 0}),
                json!({"statement_handle": "h", "out": "x", "wait_timeout": 86401}),
                json!({"statement_handle": "h", "out": "x", "wait_timeout": "60"}),
                json!({"statement_handle": "h", "out": "x", "wait_timeout": 1.5}),
                json!({"statement_handle": "h", "out": "x", "overwrite": "true"}),
                json!({"statement_handle": "h", "out": "x", "progress": 1}),
            ] {
                assert_eq!(
                    ReadVerb::ExportFetch
                        .cli_args(&arguments)
                        .expect_err("invalid download controls")
                        .code,
                    McpErrorCode::InvalidParams,
                    "{arguments}",
                );
            }
            Ok(())
        }

        #[test]
        fn export_fetch_schema_marks_local_writes_and_requires_http_opt_in() -> Result<(), String> {
            let tools = build_mcp_server(fake_runner).tools();
            let tool = tools
                .iter()
                .find(|tool| tool.name == "export_fetch")
                .ok_or("export_fetch was not registered")?;
            let annotations = serde_json::to_value(
                tool.annotations
                    .as_ref()
                    .ok_or("missing export annotations")?,
            )
            .map_err(|error| error.to_string())?;
            assert_eq!(annotations["readOnlyHint"], false);
            assert_eq!(annotations["destructiveHint"], true);
            assert_eq!(annotations["idempotentHint"], false);
            assert_eq!(annotations["openWorldHint"], true);
            assert!(!read_only_tool_names().contains(&"export_fetch"));
            assert_eq!(tool.input_schema["additionalProperties"], false);
            assert_eq!(
                tool.input_schema["required"],
                json!(["statement_handle", "out"])
            );
            let properties = &tool.input_schema["properties"];
            assert_eq!(properties["source_receipt"]["type"], "string");
            assert!(properties["source_receipt"].get("default").is_none());
            let receipt_description = properties["source_receipt"]["description"]
                .as_str()
                .ok_or("missing source receipt contract")?;
            assert!(receipt_description.contains("64 hexadecimal digits"));
            assert!(receipt_description.contains("blake3:"));
            assert!(receipt_description.contains("never selects or overrides a profile"));
            assert_eq!(
                properties["format"]["enum"],
                json!(["csv", "jsonl", "parquet"])
            );
            assert_eq!(properties["wait_timeout"]["type"], "integer");
            assert_eq!(properties["wait_timeout"]["minimum"], 1);
            assert_eq!(properties["wait_timeout"]["maximum"], 86400);
            assert_eq!(properties["overwrite"]["type"], "boolean");
            for key in ["sql", "dataset_id", "query_id", "warehouse", "sandbox_out"] {
                assert!(properties.get(key).is_none(), "{key}");
            }
            Ok(())
        }

        #[test]
        fn export_tools_map_to_the_cli_contract() -> Result<(), String> {
            let plan = ReadVerb::ExportPlan
                .cli_args(&json!({
                    "profile": "demo",
                    "sql": "select * from events",
                    "location": "@my_stage/exports/run_001",
                    "format": "jsonl",
                    "compression": "gzip",
                    "header": "false",
                    "overwrite": true,
                    "single": true,
                    "max_file_size": "1000000"
                }))
                .map_err(|e| format!("{e:?}"))?;
            assert_eq!(
                plan,
                vec![
                    "export",
                    "plan",
                    "--profile",
                    "demo",
                    "--sql",
                    "select * from events",
                    "--format",
                    "jsonl",
                    "--location",
                    "@my_stage/exports/run_001",
                    "--compression",
                    "gzip",
                    "--header",
                    "false",
                    "--max-file-size",
                    "1000000",
                    "--overwrite",
                    "--single",
                    "--json",
                ]
                .into_iter()
                .map(str::to_string)
                .collect::<Vec<_>>()
            );
            let run = ReadVerb::ExportRun
                .cli_args(&json!({"profile": "demo", "query_id": "01b2-qid", "out": "events.csv"}))
                .map_err(|e| format!("{e:?}"))?;
            assert_eq!(
                run,
                vec![
                    "export",
                    "run",
                    "--profile",
                    "demo",
                    "--query-id",
                    "01b2-qid",
                    "--out",
                    "events.csv",
                    "--sandbox-out",
                    "--json",
                ]
                .into_iter()
                .map(str::to_string)
                .collect::<Vec<_>>()
            );
            let run_frame = ReadVerb::ExportRun
                .cli_args(&json!({"profile": "demo", "sql": "select 1", "format": "frame", "out": "events.json"}))
                .map_err(|e| format!("{e:?}"))?;
            assert_eq!(
                run_frame,
                vec![
                    "export",
                    "run",
                    "--profile",
                    "demo",
                    "--sql",
                    "select 1",
                    "--format",
                    "frame",
                    "--out",
                    "events.json",
                    "--sandbox-out",
                    "--json",
                ]
                .into_iter()
                .map(str::to_string)
                .collect::<Vec<_>>()
            );
            let run_parquet = ReadVerb::ExportRun
                .cli_args(&json!({
                    "profile": "demo",
                    "sql": "select 1",
                    "format": "parquet",
                    "compression": "gzip",
                    "out": "events.parquet"
                }))
                .map_err(|e| format!("{e:?}"))?;
            assert_eq!(
                run_parquet,
                vec![
                    "export",
                    "run",
                    "--profile",
                    "demo",
                    "--sql",
                    "select 1",
                    "--format",
                    "parquet",
                    "--compression",
                    "gzip",
                    "--out",
                    "events.parquet",
                    "--sandbox-out",
                    "--json",
                ]
                .into_iter()
                .map(str::to_string)
                .collect::<Vec<_>>()
            );
            let missing_location = match ReadVerb::ExportPlan
                .cli_args(&json!({"profile": "demo", "sql": "select 1"}))
            {
                Err(err) => err,
                Ok(_) => {
                    return Err("export plan needs a stage location".to_owned());
                }
            };
            assert_eq!(missing_location.code, McpErrorCode::InvalidParams);
            Ok(())
        }

        #[test]
        fn text_fetch_preserves_version_and_output_bound_as_an_offline_read() -> Result<(), String>
        {
            let args = ReadVerb::TextFetch
                .cli_args(&json!({
                    "index": "notes", "handle": "fsnow-text:v1:query:receipt:BODY:0",
                    "version": "v123-old", "max_chars": 400,
                }))
                .map_err(|error| format!("{error:?}"))?;
            assert_eq!(
                args,
                [
                    "text",
                    "fetch",
                    "notes",
                    "fsnow-text:v1:query:receipt:BODY:0",
                    "--version=v123-old",
                    "--max-chars=400",
                    "--json"
                ]
            );
            for invalid in [json!(0), json!(1_000_001), json!(1.5), json!("400")] {
                assert!(ReadVerb::TextFetch.cli_args(&json!({
                    "index": "notes", "handle": "fsnow-text:v1:query:receipt:BODY:0", "max_chars": invalid,
                })).is_err());
            }
            assert!(ReadVerb::TextFetch.cli_args(&json!({
                "index": "notes", "handle": "fsnow-text:v1:query:receipt:BODY:0", "sql": "select 1",
            })).is_err());
            let tools = build_mcp_server(fake_runner).tools();
            let tool = tools
                .iter()
                .find(|tool| tool.name == "text_fetch")
                .ok_or("missing text_fetch")?;
            assert_eq!(tool.input_schema["required"], json!(["index", "handle"]));
            assert_eq!(
                tool.input_schema["properties"]["max_chars"]["default"],
                65_536
            );
            assert_eq!(
                tool.input_schema["properties"]["max_chars"]["maximum"],
                1_000_000
            );
            let annotations =
                serde_json::to_value(tool.annotations.as_ref().ok_or("missing annotations")?)
                    .map_err(|error| error.to_string())?;
            assert_eq!(annotations["readOnlyHint"], true);
            assert_eq!(annotations["openWorldHint"], false);
            assert!(read_only_tool_names().contains(&"text_fetch"));
            Ok(())
        }

        #[test]
        fn graph_profile_and_cancel_tools_forward_their_new_flags() -> Result<(), String> {
            let graph = ReadVerb::CatalogGraph
                .cli_args(&json!({"profile": "demo", "database": "DB", "refresh": true, "format": "mermaid"}))
                .map_err(|e| format!("{e:?}"))?;
            assert!(graph.contains(&"--refresh".to_string()));
            assert!(graph.contains(&"--mermaid".to_string()));
            let profile = ReadVerb::DatasetProfile
                .cli_args(&json!({"dataset_id": "ds", "execute": true}))
                .map_err(|e| format!("{e:?}"))?;
            assert_eq!(
                profile,
                vec!["dataset", "profile", "ds", "--execute", "--json"]
                    .into_iter()
                    .map(str::to_string)
                    .collect::<Vec<_>>()
            );
            let cancel = ReadVerb::QueryCancel
                .cli_args(&json!({"statement_handle": "01bc", "profile": "demo"}))
                .map_err(|e| format!("{e:?}"))?;
            assert_eq!(
                cancel,
                vec!["query", "cancel", "01bc", "--profile", "demo", "--json"]
                    .into_iter()
                    .map(str::to_string)
                    .collect::<Vec<_>>()
            );

            let profile_doc = ReadVerb::ProfileDoctor
                .cli_args(&json!({"profile": "demo", "online": true}))
                .map_err(|e| format!("{e:?}"))?;
            assert_eq!(
                profile_doc,
                vec!["profile", "doctor", "demo", "--online", "--json"]
                    .into_iter()
                    .map(str::to_string)
                    .collect::<Vec<_>>()
            );

            let cat_scan = ReadVerb::CatalogScan
                .cli_args(&json!({"profile": "demo", "database": "DB", "schema": "SCH", "require_live": true}))
                .map_err(|e| format!("{e:?}"))?;
            assert_eq!(
                cat_scan,
                vec![
                    "catalog",
                    "scan",
                    "demo",
                    "--database",
                    "DB",
                    "--schema",
                    "SCH",
                    "--require-live",
                    "--json"
                ]
                .into_iter()
                .map(str::to_string)
                .collect::<Vec<_>>()
            );

            let cat_diff = ReadVerb::CatalogDiff
                .cli_args(&json!({"profile": "demo", "database": "DB", "schema": "SCH", "base_snapshot": "snap1", "target_snapshot": "snap2"}))
                .map_err(|e| format!("{e:?}"))?;
            assert_eq!(
                cat_diff,
                vec![
                    "catalog",
                    "diff",
                    "demo",
                    "--database",
                    "DB",
                    "--schema",
                    "SCH",
                    "--base",
                    "snap1",
                    "--target",
                    "snap2",
                    "--json"
                ]
                .into_iter()
                .map(str::to_string)
                .collect::<Vec<_>>()
            );

            let query_live = ReadVerb::QueryRun
                .cli_args(&json!({"profile": "demo", "sql": "select 1", "require_live": true}))
                .map_err(|e| format!("{e:?}"))?;
            assert!(query_live.contains(&"--require-live".to_string()));
            assert_eq!(query_live.iter().filter(|a| *a == "--json").count(), 1);
            Ok(())
        }

        #[test]
        fn tool_schema_json_is_stable_json() -> Result<(), String> {
            let schemas = mcp_tool_schema_json(fake_runner)
                .map_err(|err| format!("tool schemas serialize: {err}"))?;
            assert!(schemas.contains("\"name\":\"capabilities\""));
            assert!(schemas.contains("\"name\":\"profile_validate\""));
            assert!(schemas.contains("\"name\":\"catalog_diff\""));
            assert!(schemas.contains("\"inputSchema\""));
            Ok(())
        }

        #[test]
        fn cli_refusals_become_mcp_tool_errors_with_cli_envelope() -> Result<(), String> {
            let stdout = "{\"ok\":false,\"error\":{\"code\":\"FSNOW-3001\"}}".to_string();
            let stderr = "FSNOW-3001: mutation refused".to_string();

            let err = match cli_output_to_mcp_result(
                ReadVerb::QueryRun,
                CliContractOutput {
                    exit_code: 2,
                    stdout: stdout.clone(),
                    stderr: Some(stderr.clone()),
                },
            ) {
                Err(err) => err,
                Ok(_) => {
                    return Err(
                        "CLI refusal must not be returned as successful MCP content".to_owned()
                    );
                }
            };

            assert_eq!(err.code, McpErrorCode::ToolExecutionError);
            assert_eq!(err.message, stdout);
            let Some(Value::Object(data)) = err.data else {
                return Err("tool error should carry CLI parity data".to_owned());
            };
            assert_eq!(data.get("exit_code").and_then(Value::as_i64), Some(2));
            assert_eq!(
                data.get("stdout").and_then(Value::as_str),
                Some(stdout.as_str())
            );
            assert_eq!(
                data.get("stderr").and_then(Value::as_str),
                Some(stderr.as_str())
            );
            Ok(())
        }

        #[test]
        fn cli_findings_remain_successful_mcp_content() -> Result<(), String> {
            let content = cli_output_to_mcp_result(
                ReadVerb::Doctor,
                CliContractOutput {
                    exit_code: 1,
                    stdout: "{\"ok\":true,\"outcome_kind\":\"partial_success\"}".to_string(),
                    stderr: None,
                },
            )
            .map_err(|err| {
                format!("CLI findings are ok=true and should stay successful: {err:?}")
            })?;

            assert_eq!(content.len(), 1);
            Ok(())
        }

        #[test]
        fn query_status_running_is_content_without_hiding_other_cli_failures() -> Result<(), String>
        {
            let running = json!({
                "ok": true,
                "outcome_kind": "partial_success",
                "command_id": "query.status",
                "output_contract_id": "fsnow.query.status.v1",
                "data": {"status": "running"},
            })
            .to_string();
            let content = cli_output_to_mcp_result(
                ReadVerb::QueryStatus,
                CliContractOutput {
                    exit_code: 6,
                    stdout: running.clone(),
                    stderr: None,
                },
            )
            .map_err(|error| format!("running observation must be content: {error:?}"))?;
            assert_eq!(
                serde_json::to_value(content).map_err(|error| error.to_string())?[0]["text"],
                running
            );

            for tool in [ReadVerb::QueryStatus, ReadVerb::QueryFetch] {
                let command = if tool == ReadVerb::QueryStatus {
                    "status"
                } else {
                    "fetch"
                };
                for code in [2, 3, 4, 5, 7, 64, 74] {
                    let stdout = json!({
                        "ok": false,
                        "command_id": format!("query.{command}"),
                        "output_contract_id": format!("fsnow.query.{command}.v1"),
                        "error": {"message": "shared CLI refusal"},
                    })
                    .to_string();
                    let error = cli_output_to_mcp_result(
                        tool,
                        CliContractOutput {
                            exit_code: code,
                            stdout: stdout.clone(),
                            stderr: None,
                        },
                    )
                    .expect_err("CLI failures must remain tool errors");
                    assert_eq!(error.code, McpErrorCode::ToolExecutionError);
                    assert_eq!(error.message, stdout);
                    let data = error.data.ok_or("missing original CLI envelope")?;
                    assert_eq!(data["exit_code"], code);
                    assert_eq!(data["stdout"], stdout);
                }
            }
            for (tool, stderr) in [
                (
                    ReadVerb::QueryStatus,
                    Some("observation diagnostic".to_owned()),
                ),
                (ReadVerb::QueryFetch, None),
                (ReadVerb::QueryRun, None),
            ] {
                assert!(
                    cli_output_to_mcp_result(
                        tool,
                        CliContractOutput {
                            exit_code: 6,
                            stdout: running.clone(),
                            stderr,
                        }
                    )
                    .is_err(),
                    "only a diagnostic-free query_status exit6 is ordinary content"
                );
            }
            Ok(())
        }

        #[test]
        fn invalid_params_redacts_secret_shaped_argument_values() -> Result<(), String> {
            let raw_secret = "sfpat_mcpBadFormat001";
            // `database` is now required for catalog_graph and is validated before
            // `format`; supply it so the unsupported-format (secret-shaped) value is
            // the failure under test.
            let err = match ReadVerb::CatalogGraph
                .cli_args(&json!({"profile": "demo", "database": "DB", "format": raw_secret}))
            {
                Err(err) => err,
                Ok(_) => {
                    return Err(
                        "secret-shaped unsupported graph format should be rejected".to_owned()
                    );
                }
            };

            assert_eq!(err.code, McpErrorCode::InvalidParams);
            assert!(!err.message.contains(raw_secret));
            assert!(err.message.contains("[REDACTED]"));
            let data = serde_json::to_string(&err.data).map_err(|e| e.to_string())?;
            assert!(!data.contains(raw_secret));
            Ok(())
        }
    }
}

#[cfg(feature = "mcp")]
pub mod http_front;

#[cfg(feature = "mcp")]
pub use fastmcp_surface::{
    McpServeMode, build_mcp_server, mcp_tool_schema_json, read_only_tool_names,
    run_mcp_serve_process,
};
#[cfg(feature = "mcp")]
pub use http_front::{HttpServeOptions, MCP_TOKEN_ENV};
