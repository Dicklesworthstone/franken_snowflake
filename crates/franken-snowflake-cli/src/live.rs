//! Live SQL API transport wiring for the CLI (`feature = "live"`).
//!
//! Only compiled with `--features live`. It reuses the crate-root envelope
//! machinery and the published transport stack (`franken-snowflake-{auth,http,
//! sqlapi}` + Asupersync), driving the exact submit -> poll -> partition ->
//! assemble flow the opt-in `live_proof` integration test proves end-to-end.
//!
//! What every live command does after a successful execution:
//! - stamps `data_source = "live"`, the real statement handle, and the
//!   poll/row budget it consumed;
//! - writes a content-addressed (BLAKE3) receipt, partition evidence, and an
//!   append-only audit event to the local store, and puts the receipt hash on
//!   the envelope (a store failure is a warning, never a fabricated hash);
//! - caps the rows it *emits* (the manifest default for dataset reads,
//!   [`ROW_EMIT_CAP`] for raw reads, or an explicit `--limit`) with a
//!   `truncated` flag.
//!
//! Provenance and safety contract:
//! - a missing credential env handle is a typed error (exit 3), never a silent
//!   empty result;
//! - secrets are never read into any message; auth/transport errors arrive
//!   already redacted and the crate-root `sanitize_envelope` pass runs the
//!   secret-leak redactor over the whole envelope before output.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::path::PathBuf;
#[cfg(test)]
use std::sync::atomic::AtomicUsize;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use asupersync::runtime::RuntimeBuilder;
use asupersync::{Cx, Outcome};
use franken_snowflake_auth::{
    AuthLane, AuthMechanism, AuthProfile, CredentialLifetime, KEYPAIR_JWT_TOKEN_TYPE,
    OAUTH_TOKEN_TYPE, OidcTokenSource, PROGRAMMATIC_ACCESS_TOKEN_TYPE, ProcessSecretResolver,
    ReauthDecision, SecretSource, SnowflakeAuth, WORKLOAD_IDENTITY_FEDERATION_TOKEN_TYPE,
    WifProvider,
};
use franken_snowflake_cache::{
    CatalogSnapshotRecord, ContentAddress as CacheAddress, ExportKind, ExportRecord,
    QueryReceiptRecord, VerifiedPayload,
};
use franken_snowflake_catalog::discovery::{
    CatalogDiscoveryInput, CatalogDiscoveryTables, DiscoveryStatementKind,
    build_information_schema_requests, build_snapshot_from_information_schema, persist_snapshot,
};
use franken_snowflake_catalog::model::{
    CatalogSnapshot, DataSourceClass, DatasetKind, DiscoveryGap, DiscoveryGapKind,
};
use franken_snowflake_catalog::relations::{
    RelationOptions, RelationOutcome, RelationSource, apply_relation_results,
    plan_relation_discovery,
};
use franken_snowflake_catalog::stage_formats::{
    STAGE_FORMAT_DOCUMENTATION, STAGE_FORMAT_SOURCE, apply_stage_format_results,
    plan_stage_format_discovery,
};
use franken_snowflake_core::cancel::{
    CancelKind, attempts_remote_cancel, cancel_outcome_kind, cancel_policy,
};
use franken_snowflake_core::error::{SnowflakeError, SnowflakeErrorCode};
use franken_snowflake_core::exit::ExitCode as CoreExitCode;
use franken_snowflake_core::guardrails::enforce_require_live;
use franken_snowflake_core::ids::{
    DatabaseName, RoleName, SchemaName, StatementHandle, WarehouseName,
};
use franken_snowflake_core::outcome::{DataSource, OutcomeKind};
use franken_snowflake_core::redact::redact;
use franken_snowflake_core::typed::{ColumnCodec, JsonRepr, TYPED_ROW_ENCODING, WIRE_ROW_ENCODING};
use franken_snowflake_export::{
    CopySource, ExportColumn, ExportReceipt, StreamingTextExport, TextCompression, TextFormat,
};
use franken_snowflake_http::{
    AuthorizationDescriptor, SnowflakeAuthTokenType, SnowflakeEndpoint, SnowflakeHttpClient,
    StatusClass, TlsRootPolicy, TransportConfig, TransportError,
    capture::{CAPTURE_DIR_ENV, TranscriptRecorder},
};
use franken_snowflake_sqlapi::driver::{
    AuthProvider, DriverEvent, DriverObserver, DriverStats, RowSink, StatementHooks,
    run_multi_statement_hooked, run_read_statement_with_transport_cx,
    run_write_statement_with_write_cx,
};
use franken_snowflake_sqlapi::lifecycle::{
    CompletedStatement, CostQuota, DEFAULT_PARTITION_CONCURRENCY, MAX_PARTITION_CONCURRENCY,
    PollPlan,
};
use franken_snowflake_sqlapi::request::{Binding, SubmitQueryParams, SubmitStatementRequest};
use franken_snowflake_sqlapi::response::ResultSet;

use crate::catalog_surface::{self, DATA_SOURCE_CACHE, ExportPlanSpec};
use crate::local_store::{self, ExecutionFacts, RequestIdentity, ResultCompleteness, Store};
pub(crate) use crate::query_options::ROW_EMIT_CAP;
#[cfg(test)]
use crate::query_options::{
    DEFAULT_EXPORT_MAX_ROWS, DEFAULT_STATEMENT_TIMEOUT_SECONDS, is_safe_env_name,
};
use crate::query_options::{
    MAX_ROW_EMIT_CAP, QueryTagPolicy, SessionOverrides, export_max_rows, parse_limit,
    query_tag_policy, resolve_statement_timeout, session_overrides, validate_query_tag,
};
use crate::{
    Body, GraphOutput, Json, OutputFormat, QueryRunOptions, base_envelope, error_info, json_array,
    json_object, json_object_owned, json_string, option_json,
};

mod cancel_query;
mod cancel_receipt;
mod catalog_list;
#[cfg(test)]
mod copy_tests;
mod export_fetch;
mod handle_query;
mod observation_source;
mod parquet_export;
mod recover_query;
mod submit_query;

pub(crate) use catalog_list::catalog_list_outcome;
pub(crate) use export_fetch::export_fetch_outcome;
pub(crate) use handle_query::run_query_handle_outcome;
pub(crate) use recover_query::recover_query_outcome;
pub(crate) use submit_query::{submit_dataset_query_outcome, submit_query_outcome};

/// Poll budget if a profile does not override `<PREFIX>_MAX_POLLS`.
const DEFAULT_MAX_POLLS: u32 = 120;
/// How long past the statement timeout the client waits before cancelling on
/// its own: a healthy server reports its own timeout first.
const CLIENT_DEADLINE_MARGIN: Duration = Duration::from_secs(5);
#[derive(Default)]
struct QueryRequestOptions {
    /// A fixed SQL API `requestId` (all authorized writes); a fresh one otherwise.
    sql_api_request_id: Option<String>,
    bindings: Option<BTreeMap<String, Binding>>,
    query_tag: Option<String>,
    /// Stop fetching partitions once this many rows are assembled (the
    /// envelope's emit cap); `None` downloads every partition.
    row_cap: Option<usize>,
    /// Aggregate decompressed result responses, including metadata and wrappers.
    result_byte_cap: Option<u64>,
}

impl QueryRequestOptions {
    fn for_dataset(plan: &franken_snowflake_catalog::planner::QueryPlan) -> Self {
        let bindings: BTreeMap<String, Binding> = plan
            .bindings
            .iter()
            .map(|(position, binding)| {
                (
                    position.clone(),
                    Binding::new(binding.binding_type.clone(), binding.value.clone()),
                )
            })
            .collect();
        Self {
            bindings: (!bindings.is_empty()).then_some(bindings),
            query_tag: (!plan.guardrails.query_tag.is_empty())
                .then(|| plan.guardrails.query_tag.clone()),
            result_byte_cap: Some(plan.guardrails.result_byte_cap),
            ..Self::default()
        }
    }
}

/// Every writer receives either an owned execution or a passive existing handle.
/// The latter never acquires the remote statement's cancellation obligation.
enum ExportQuery<'a> {
    Sql {
        sql: &'a str,
        options: QueryRequestOptions,
    },
    Existing {
        statement_handle: &'a str,
        poll_plan: PollPlan,
        stats: &'a mut DriverStats,
        known_output_formats: bool,
    },
}

impl ExportQuery<'_> {
    fn is_passive(&self) -> bool {
        matches!(self, Self::Existing { .. })
    }

    fn wire_preserving(&self) -> bool {
        matches!(
            self,
            Self::Existing {
                known_output_formats: false,
                ..
            }
        )
    }

    fn publication_deadline(&self) -> Option<Instant> {
        match self {
            Self::Existing { poll_plan, .. } => poll_plan
                .execution_timeout
                .and_then(|timeout| Instant::now().checked_add(timeout)),
            Self::Sql { .. } => None,
        }
    }
}

fn execute_export_streaming<S: RowSink + 'static>(
    conn: &LiveConn,
    query: ExportQuery<'_>,
    sink: S,
) -> Result<(LiveRows, S), SnowflakeError> {
    match query {
        ExportQuery::Sql { sql, options } => execute_streaming(conn, sql, options, sink),
        ExportQuery::Existing {
            statement_handle,
            poll_plan,
            stats,
            ..
        } => export_fetch::fetch_streaming(conn, statement_handle, poll_plan, stats, sink),
    }
}

/// Original output parameters are unknown for attached statements. Preserve
/// temporal/binary cells as text instead of interpreting plausible wire values
/// using an unverified epoch, timezone, or binary encoding.
fn passive_export_uses_wire(type_name: &str, precision: Option<i64>, scale: Option<i64>) -> bool {
    type_name
        .trim()
        .split('(')
        .next()
        .is_some_and(|base| base.trim().eq_ignore_ascii_case("TIMESTAMP"))
        || matches!(
            ColumnCodec::new(type_name, precision, scale).json_repr(),
            JsonRepr::Date
                | JsonRepr::Time
                | JsonRepr::TimestampNtz
                | JsonRepr::TimestampUtc
                | JsonRepr::TimestampOffset
                | JsonRepr::Hex
        )
}

fn export_column(
    column: &franken_snowflake_sqlapi::response::ColumnType,
    passive: bool,
) -> ExportColumn {
    let wire = passive
        && passive_export_uses_wire(
            &column.column_type,
            column.precision.map(i64::from),
            column.scale.map(i64::from),
        );
    ExportColumn::new(
        column.name.clone(),
        if wire { "TEXT" } else { &column.column_type },
    )
    .nullable(column.nullable)
    .precision_scale(
        if wire {
            None
        } else {
            column.precision.and_then(|p| u32::try_from(p).ok())
        },
        if wire {
            None
        } else {
            column.scale.and_then(|s| u32::try_from(s).ok())
        },
    )
}

fn validate_export_result(result_set: &ResultSet, passive: bool) -> Result<(), SnowflakeError> {
    if passive && result_set.is_multi_statement() {
        let handles = result_set.statement_handles.as_deref().unwrap_or_default();
        let children = handles
            .iter()
            .map(|handle| handle.as_str())
            .collect::<Vec<_>>()
            .join(", ");
        return Err(SnowflakeError::new(
            SnowflakeErrorCode::UsageError,
            format!(
                "this is a multi-statement parent; export one child handle at a time with `export fetch <child-handle>`. Child handles: {children}"
            ),
        ));
    }
    Ok(())
}

/// A column's name/type/nullability/precision/scale, projected from the
/// result-set metadata. `type_name` is the bare SQL API type (`"fixed"`); the
/// numeric shape lives in `precision`/`scale`, which typed writers must use.
struct LiveColumn {
    name: String,
    type_name: String,
    nullable: bool,
    precision: Option<u32>,
    scale: Option<u32>,
}

/// The assembled rows plus the metadata an agent needs to interpret them.
struct LiveRows {
    statement_handle: String,
    sql_api_request_id: String,
    columns: Vec<LiveColumn>,
    rows: Vec<Vec<Option<String>>>,
    total_rows: i64,
    partition_count: usize,
    /// Partitions actually downloaded (inline partition 0 included); fewer than
    /// `partition_count` when the row cap stopped the fetch early.
    fetched_partitions: u32,
    partitions: Vec<(u32, u64, Option<u64>, Option<u64>)>,
    stats: DriverStats,
    /// The full completed statement (metadata + rows) for consumers that read
    /// the SQL API shape directly (the catalog crate's row normalizer).
    completed: CompletedStatement,
    /// The QUERY_TAG the statement ran with, for the receipt.
    query_tag: Option<String>,
    request_identity: Option<RequestIdentity>,
}

impl LiveRows {
    /// Whether the returned prefix represents every row of the server result.
    /// Reaching the cap exactly is still truncation when partitions remain.
    fn completeness(&self, emit_cap: usize) -> ResultCompleteness {
        let fetched_rows = u64::try_from(self.rows.len()).unwrap_or(u64::MAX);
        let returned_rows = u64::try_from(self.rows.len().min(emit_cap)).unwrap_or(u64::MAX);
        ResultCompleteness {
            returned_rows,
            fetched_rows,
            partitions_fetched: u64::from(self.fetched_partitions),
            partition_count: u64::try_from(self.partition_count).unwrap_or(u64::MAX),
            row_emit_cap: Some(u64::try_from(emit_cap).unwrap_or(u64::MAX)),
            truncated: self.completed.is_partial()
                || returned_rows < fetched_rows
                || u64::try_from(self.total_rows).is_ok_and(|total| returned_rows < total),
        }
    }

    fn column_pairs(&self) -> Vec<(String, String)> {
        self.columns
            .iter()
            .map(|column| (column.name.clone(), column.type_name.clone()))
            .collect()
    }
}

// ---------------------------------------------------------------------------
// query run
// ---------------------------------------------------------------------------

/// Run one read-only statement live and return a `query run` envelope. Caller
/// guarantees `profile` is present and `sql` already passed the local read-only
/// safety check; credential and transport failures collapse to typed errors.
pub fn run_query_outcome(
    format: OutputFormat,
    request_id: String,
    profile: String,
    sql: &str,
    options: &QueryRunOptions,
) -> crate::Outcome {
    let fail = |error: &SnowflakeError, profile: String| {
        failure_outcome(
            format,
            "query.run",
            "fsnow.query.run.v2",
            request_id.clone(),
            profile,
            error,
        )
    };
    let mut request_options = match query_request_options(
        sql,
        options.bindings_env.as_deref(),
        options.bindings_json.as_deref(),
        options.query_tag.as_deref(),
    ) {
        Ok(request_options) => request_options,
        Err(error) => return fail(&error, profile),
    };
    let emit_cap = match parse_limit(options.limit.as_deref()) {
        Ok(cap) => cap,
        Err(error) => return fail(&error, profile),
    };
    // Do not download partitions the envelope will never show.
    request_options.row_cap = Some(emit_cap);
    let overrides = match session_overrides(options, None, None) {
        Ok(overrides) => overrides,
        Err(error) => return fail(&error, profile),
    };
    let conn = match LiveConn::resolve(&profile, &overrides) {
        Ok(conn) => conn
            .tagged("query.run", &request_id)
            .with_statement_tag(request_options.query_tag.as_deref())
            .with_progress(options.progress),
        Err(error) => return fail(&error, profile),
    };
    request_options.result_byte_cap = match crate::query_options::planned_result_byte_cap(
        conn.result_byte_cap,
        options.result_byte_cap,
    ) {
        Ok(cap) => Some(cap),
        Err(error) => return fail(&error, profile),
    };
    if let Some(expected) = &options.catalog_profile_fingerprint
        && let Err(error) = conn.require_catalog_target(expected)
    {
        return fail(&error, profile);
    }
    match execute(&conn, sql, request_options) {
        Ok(rows) => {
            if let Err(error) = enforce_require_live(options.require_live, DataSource::Live) {
                return fail(&error, profile);
            }
            let (receipt_hash, warnings) = record_receipt_with_result(
                "query.run",
                &conn,
                &request_id,
                sql,
                &rows,
                "statement_executed",
                serde_json::json!({}),
                Some(rows.completeness(emit_cap)),
            );
            rows_success(
                format,
                request_id,
                profile.clone(),
                "query.run",
                "fsnow.query.run.v2",
                Vec::new(),
                &rows,
                emit_cap,
                RowEncoding::from_raw_cells(options.raw_cells),
                receipt_hash.clone(),
                warnings,
                vec![
                    receipt_show_command(receipt_hash.as_deref()),
                    format!("franken-snowflake query plan --profile {profile} --sql <sql> --json"),
                ],
            )
        }
        Err(error) => with_terminal_receipt(
            fail(&error, profile),
            "query.run",
            &conn,
            &request_id,
            sql,
            &error,
        ),
    }
}

/// `query run --allow-multiple-statements` (reality-check bead L1): run a
/// batch of reads as one multi-statement request (`MULTI_STATEMENT_COUNT` =
/// the batch size) and answer each statement's rows, in order, under
/// `data.statements[]`. The caller already refused bindings, empty
/// statements, and anything but reads.
pub fn run_batch_query_outcome(
    format: OutputFormat,
    request_id: String,
    profile: String,
    sql: &str,
    statements: &[&str],
    options: &QueryRunOptions,
) -> crate::Outcome {
    let fail = |error: &SnowflakeError, profile: String| {
        failure_outcome(
            format,
            "query.run",
            "fsnow.query.run.v2",
            request_id.clone(),
            profile,
            error,
        )
    };
    let mut request_options =
        match query_request_options(sql, None, None, options.query_tag.as_deref()) {
            Ok(request_options) => request_options,
            Err(error) => return fail(&error, profile),
        };
    let emit_cap = match parse_limit(options.limit.as_deref()) {
        Ok(cap) => cap,
        Err(error) => return fail(&error, profile),
    };
    // Per statement: do not download partitions the envelope will never show.
    request_options.row_cap = Some(emit_cap);
    let overrides = match session_overrides(options, None, None) {
        Ok(overrides) => overrides,
        Err(error) => return fail(&error, profile),
    };
    let conn = match LiveConn::resolve(&profile, &overrides) {
        Ok(conn) => conn
            .tagged("query.run", &request_id)
            .with_statement_tag(request_options.query_tag.as_deref())
            .with_progress(options.progress),
        Err(error) => return fail(&error, profile),
    };
    request_options.result_byte_cap = match crate::query_options::planned_result_byte_cap(
        conn.result_byte_cap,
        options.result_byte_cap,
    ) {
        Ok(cap) => Some(cap),
        Err(error) => return fail(&error, profile),
    };
    match execute_batch(&conn, sql, statements.len(), request_options) {
        Ok((parent, results)) => {
            if let Err(error) = enforce_require_live(options.require_live, DataSource::Live) {
                return fail(&error, profile);
            }
            let per_statement: Vec<serde_json::Value> = results
                .iter()
                .map(|rows| {
                    serde_json::json!({
                        "statement_handle": rows.statement_handle,
                        "row_count": rows.total_rows,
                        "result_completeness": rows.completeness(emit_cap),
                        "columns": rows
                            .column_pairs()
                            .into_iter()
                            .map(|(name, snowflake_type)| {
                                serde_json::json!({ "name": name, "type": snowflake_type })
                            })
                            .collect::<Vec<_>>(),
                    })
                })
                .collect();
            let (receipt_hash, warnings) = record_receipt_with_result(
                "query.run",
                &conn,
                &request_id,
                sql,
                &parent,
                "statement_executed",
                serde_json::json!({ "statements": per_statement }),
                Some(batch_completeness(&results, emit_cap)),
            );
            batch_success(
                format,
                request_id,
                profile,
                "query.run",
                "fsnow.query.run.v2",
                &parent,
                &results,
                Some(statements),
                emit_cap,
                RowEncoding::from_raw_cells(options.raw_cells),
                receipt_hash.clone(),
                warnings,
                vec![receipt_show_command(receipt_hash.as_deref())],
            )
        }
        Err(error) => with_terminal_receipt(
            fail(&error, profile),
            "query.run",
            &conn,
            &request_id,
            sql,
            &error,
        ),
    }
}

/// Run `sql`, a batch of `count` statements, as one multi-statement request
/// and assemble each statement's rows (reality-check bead L1). Returns the
/// parent (its `total_rows` is the batch's total; its own row is Snowflake's
/// status message) and each statement in order.
fn execute_batch(
    conn: &LiveConn,
    sql: &str,
    count: usize,
    options: QueryRequestOptions,
) -> Result<(LiveRows, Vec<LiveRows>), SnowflakeError> {
    let row_cap = options.row_cap;
    let result_byte_cap = options.result_byte_cap.unwrap_or(conn.result_byte_cap);
    let mut request = build_request(conn, sql, options);
    set_statement_count(&mut request, count);
    let identity = request_identity(conn, &request);
    let query_tag = request
        .parameters
        .as_ref()
        .and_then(|parameters| parameters.get("QUERY_TAG"))
        .cloned();
    let sql_api_request_id = unique_request_id();
    LAST_RUN.with(RefCell::take);
    #[cfg(test)]
    if conn.script.is_some() {
        return Err(SnowflakeError::new(
            SnowflakeErrorCode::Internal,
            "the scripted test transport does not model multi-statement requests",
        ));
    }
    let params = SubmitQueryParams {
        request_id: Some(sql_api_request_id.clone()),
        retry: true,
        asynchronous: false,
        nullable: None,
    };
    let poll_plan = PollPlan::with_max_polls(conn.max_polls)
        .with_partition_concurrency(conn.partition_concurrency)
        .with_row_cap(row_cap)
        .with_result_byte_cap(Some(result_byte_cap))
        .with_execution_timeout(conn.execution_timeout_for(count))
        .with_cost_quota(statement_cost_quota(conn, &identity, query_tag.as_deref())?);
    let progress = conn.progress;
    let observer_request_id = sql_api_request_id.clone();
    let observer_identity = identity.clone();
    let observer_query_tag = query_tag.clone();
    let (outcome, stats, facts) =
        with_runtime(conn, Some(result_byte_cap), move |cx, client, auth| {
            Box::pin(async move {
                let mut observer = RunObserver::for_request(progress, observer_request_id)
                    .with_request_identity(observer_identity, observer_query_tag);
                let (outcome, stats) = run_multi_statement_hooked(
                    cx,
                    client,
                    auth,
                    request,
                    params,
                    poll_plan,
                    Some(&mut observer),
                )
                .await;
                Ok((outcome, stats, observer.facts))
            })
        })?;
    LAST_RUN.with(|slot| {
        *slot.borrow_mut() = RunFacts { stats, ..facts };
    });
    let result = outcome_into_result(outcome, "the statements", true)?;
    let statements: Vec<LiveRows> = result
        .statements
        .into_iter()
        .map(|done| {
            let mut rows = into_rows(done, DriverStats::default(), sql_api_request_id.clone());
            rows.query_tag.clone_from(&query_tag);
            rows
        })
        .collect();
    let mut parent = into_rows(result.parent, stats, sql_api_request_id);
    parent.query_tag = query_tag;
    parent.request_identity = Some(identity);
    parent.total_rows = statements.iter().map(|rows| rows.total_rows).sum();
    Ok((parent, statements))
}

fn batch_completeness(results: &[LiveRows], emit_cap: usize) -> ResultCompleteness {
    results
        .iter()
        .fold(ResultCompleteness::default(), |mut total, rows| {
            let result = rows.completeness(emit_cap);
            total.returned_rows = total.returned_rows.saturating_add(result.returned_rows);
            total.fetched_rows = total.fetched_rows.saturating_add(result.fetched_rows);
            total.partitions_fetched = total
                .partitions_fetched
                .saturating_add(result.partitions_fetched);
            total.partition_count = total.partition_count.saturating_add(result.partition_count);
            total.truncated |= result.truncated;
            total
        })
}

/// A batch's envelope: each statement's columns and rows, projected like a
/// single statement's and capped at `emit_cap` each, under
/// `data.statements[]` in order.
#[allow(clippy::too_many_arguments)]
fn batch_success(
    format: OutputFormat,
    request_id: String,
    profile: String,
    command_id: &'static str,
    output_contract_id: &'static str,
    parent: &LiveRows,
    results: &[LiveRows],
    statements: Option<&[&str]>,
    emit_cap: usize,
    encoding: RowEncoding,
    receipt_hash: Option<String>,
    mut warnings: Vec<Json>,
    safe_next_commands: Vec<String>,
) -> crate::Outcome {
    let completeness = batch_completeness(results, emit_cap);
    let mut entries = Vec::with_capacity(results.len());
    for (index, rows) in results.iter().enumerate() {
        let position = index + 1;
        let returned = rows.rows.len().min(emit_cap);
        let result = rows.completeness(emit_cap);
        let truncated = result.truncated;
        let projected = project_rows(rows, returned, encoding);
        warnings.extend(projected.warnings.into_iter().map(|warning| match warning {
            Json::String(text) => json_string(format!("statement {position}: {text}")),
            other => other,
        }));
        if truncated {
            warnings.push(json_string(format!(
                "statement {position}: returned {returned} of {} server-result rows; fetched {} of {} partitions (raise --limit up to {MAX_ROW_EMIT_CAP}, or use a Snowflake-side LIMIT / COPY INTO)",
                rows.total_rows, rows.fetched_partitions, rows.partition_count
            )));
        }
        let statement = statements.and_then(|statements| statements.get(index).copied());
        entries.push(json_object(vec![
            ("index", Json::Number(index as i64)),
            (
                "statement_handle",
                json_string(rows.statement_handle.clone()),
            ),
            (
                "sql_preview_redacted",
                statement.map_or(Json::Null, |sql| {
                    json_string(crate::compact_sql(&redact(sql)))
                }),
            ),
            ("columns", projected.columns),
            ("rows", projected.rows),
            ("row_count", Json::Number(rows.total_rows)),
            ("returned_rows", Json::Number(returned as i64)),
            ("partition_count", Json::Number(rows.partition_count as i64)),
            (
                "partitions_fetched",
                Json::Number(i64::from(rows.fetched_partitions)),
            ),
            ("truncated", Json::Bool(truncated)),
            ("outcome_kind", json_string(result.outcome_kind())),
        ]));
    }
    let data = json_object(vec![
        ("row_encoding", json_string(encoding.token())),
        ("statement_count", Json::Number(results.len() as i64)),
        ("statements", json_array(entries)),
        ("truncated", Json::Bool(completeness.truncated)),
        ("row_emit_cap", Json::Number(emit_cap as i64)),
        (
            "sql_api_request_id",
            known_request_id(&parent.sql_api_request_id),
        ),
    ]);
    let mut envelope = base_envelope(
        true,
        completeness.outcome_kind(),
        command_id,
        output_contract_id,
        request_id,
        data,
    );
    stamp_live(&mut envelope, &profile, parent, receipt_hash);
    envelope.safe_next_commands = safe_next_commands;
    envelope.warnings = warnings;
    crate::Outcome {
        status: CoreExitCode::Success,
        body: Body::Envelope { envelope, format },
    }
}

// ---------------------------------------------------------------------------
// receipt refetch (reality-check bead L5)
// ---------------------------------------------------------------------------

/// How long Snowflake keeps a query's result for `RESULT_SCAN` ("persisted
/// query results" are kept 24 hours; docs.snowflake.com/en/user-guide/querying-persisted-results,
/// consulted 2026-09-24).
const RESULT_RETENTION_MS: u64 = 24 * 60 * 60 * 1000;

/// Whether `id` has the shape of a Snowflake query id (a UUID, 8-4-4-4-12 hex).
fn is_query_id(id: &str) -> bool {
    let parts: Vec<&str> = id.split('-').collect();
    parts.len() == 5
        && parts.iter().zip([8, 4, 4, 4, 12]).all(|(part, len)| {
            part.len() == len && part.bytes().all(|byte| byte.is_ascii_hexdigit())
        })
}

/// The query id a receipt's rows can be re-read with, or the typed reason not.
fn refetch_query_id(record: &QueryReceiptRecord, now_ms: u64) -> Result<String, SnowflakeError> {
    if !record.is_successful_result_scan_candidate() {
        return Err(SnowflakeError::new(
            SnowflakeErrorCode::MetadataError,
            format!(
                "receipt `{}` ({}, receipt_state {}) has no completed result to refetch",
                record.receipt_id, record.command_id, record.receipt_state
            ),
        ));
    }
    let query_id = record.snowflake_query_id.clone().unwrap_or_default();
    if !is_query_id(&query_id) {
        return Err(SnowflakeError::new(
            SnowflakeErrorCode::MetadataError,
            format!(
                "receipt `{}` records a query id that is not a Snowflake query id; refusing to build RESULT_SCAN",
                record.receipt_id
            ),
        ));
    }
    let age_ms = now_ms.saturating_sub(record.created_at_ms);
    if age_ms > RESULT_RETENTION_MS {
        return Err(SnowflakeError::new(
            SnowflakeErrorCode::CacheError,
            format!(
                "receipt `{}` is {} h old; Snowflake keeps a query's result for RESULT_SCAN about 24 h, so it has likely expired; run the statement again",
                record.receipt_id,
                age_ms / 3_600_000
            ),
        ));
    }
    Ok(query_id)
}

/// Re-read a completed statement's rows from Snowflake's result cache with
/// `RESULT_SCAN` on the query id its receipt recorded, without running the
/// statement again. The refetch itself gets a receipt.
pub fn run_receipt_refetch_outcome(
    format: OutputFormat,
    request_id: String,
    receipt_hash: String,
    profile_override: Option<String>,
    limit: Option<&str>,
    raw_cells: bool,
) -> crate::Outcome {
    let fail = |error: &SnowflakeError, profile: String| {
        failure_outcome(
            format,
            "receipt.refetch",
            "fsnow.receipt.refetch.v1",
            request_id.clone(),
            profile,
            error,
        )
    };
    let receipt_id = receipt_hash
        .trim()
        .strip_prefix("blake3:")
        .unwrap_or(receipt_hash.trim())
        .to_ascii_lowercase();
    let fallback_profile = profile_override.clone().unwrap_or_default();
    let store = match local_store::open_store() {
        Ok(store) => store,
        Err(error) => {
            return fail(
                &SnowflakeError::new(SnowflakeErrorCode::CacheError, error.message()),
                fallback_profile,
            );
        }
    };
    let record = match store.cache.query_receipt(&receipt_id) {
        Ok(Some(record)) => record,
        Ok(None) => {
            return fail(
                &SnowflakeError::new(
                    SnowflakeErrorCode::MetadataError,
                    format!(
                        "receipt `{receipt_id}` is not in the local store at {}",
                        store.dir.display()
                    ),
                ),
                fallback_profile,
            );
        }
        Err(error) => {
            return fail(
                &SnowflakeError::new(SnowflakeErrorCode::CacheError, error.to_string()),
                fallback_profile,
            );
        }
    };
    let profile = profile_override.unwrap_or_else(|| record.profile_id.clone());
    let query_id = match refetch_query_id(&record, local_store::now_unix_ms()) {
        Ok(query_id) => query_id,
        Err(error) => return fail(&error, profile),
    };
    let emit_cap = match parse_limit(limit) {
        Ok(cap) => cap,
        Err(error) => return fail(&error, profile),
    };
    let conn = match LiveConn::resolve(&profile, &SessionOverrides::default()) {
        Ok(conn) => conn.tagged("receipt.refetch", &request_id),
        Err(error) => return fail(&error, profile),
    };
    // The id was checked to be UUID-shaped above, so it is inlined as a
    // literal: RESULT_SCAN takes a string, and a bind variable in that
    // position is not confirmed for the SQL API.
    let sql = format!("SELECT * FROM TABLE(RESULT_SCAN('{query_id}'))");
    let request_options = QueryRequestOptions {
        row_cap: Some(emit_cap),
        ..QueryRequestOptions::default()
    };
    match execute(&conn, &sql, request_options) {
        Ok(rows) => {
            let (receipt_hash, warnings) = record_receipt_with_result(
                "receipt.refetch",
                &conn,
                &request_id,
                &sql,
                &rows,
                "statement_executed",
                serde_json::json!({
                    "source_receipt_id": record.receipt_id,
                    "source_query_id": query_id,
                }),
                Some(rows.completeness(emit_cap)),
            );
            rows_success(
                format,
                request_id,
                profile,
                "receipt.refetch",
                "fsnow.receipt.refetch.v1",
                vec![
                    ("source_receipt_id", json_string(record.receipt_id.clone())),
                    ("source_query_id", json_string(query_id)),
                ],
                &rows,
                emit_cap,
                RowEncoding::from_raw_cells(raw_cells),
                receipt_hash.clone(),
                warnings,
                vec![receipt_show_command(receipt_hash.as_deref())],
            )
        }
        Err(error) => with_terminal_receipt(
            fail(&error, profile),
            "receipt.refetch",
            &conn,
            &request_id,
            &sql,
            &error,
        ),
    }
}

// ---------------------------------------------------------------------------
// query run --dataset (planned, typed bindings)
// ---------------------------------------------------------------------------

/// Execute a dataset-mode plan live: the catalog planner's SQL runs with its
/// positional typed bindings and guardrails (statement timeout, QUERY_TAG),
/// under the dataset's database/schema and the requested session overrides.
pub fn run_dataset_query_outcome(
    format: OutputFormat,
    request_id: String,
    spec: crate::dataset_mode::DatasetQuerySpec,
    options: &QueryRunOptions,
) -> crate::Outcome {
    let planned = match crate::dataset_mode::plan_dataset(
        format,
        "query.run",
        "fsnow.query.run.v2",
        &request_id,
        &spec,
        options,
    ) {
        Ok(planned) => planned,
        Err(outcome) => return outcome,
    };
    let profile = planned.profile.clone();
    let fail = |error: &SnowflakeError| {
        failure_outcome(
            format,
            "query.run",
            "fsnow.query.run.v2",
            request_id.clone(),
            profile.clone(),
            error,
        )
    };
    // The planner already applied the manifest default and interactive
    // ceiling. Use that bound for SQL LIMIT, partition fetches, emitted
    // rows and the receipt. Only raw queries default to ROW_EMIT_CAP here.
    let emit_cap = match usize::try_from(planned.plan.guardrails.result_row_cap) {
        Ok(cap @ 1..=MAX_ROW_EMIT_CAP) => cap,
        _ => {
            return fail(&SnowflakeError::new(
                SnowflakeErrorCode::RowCapExceeded,
                format!("dataset result limit must be 1..={MAX_ROW_EMIT_CAP} rows"),
            ));
        }
    };
    if let Some(limit) = &options.limit
        && spec.limit.as_ref() != Some(limit)
    {
        return fail(&SnowflakeError::new(
            SnowflakeErrorCode::UsageError,
            "query run --limit must match the dataset plan's explicit limit",
        ));
    }
    let manifest = &planned.dataset.manifest;
    let mut conn = match LiveConn::resolve(&profile, &planned.settings.session) {
        Ok(conn) => conn.with_progress(options.progress),
        Err(error) => return fail(&error),
    };
    // The plan has already resolved fixed/generated/off policy. In particular,
    // an off policy must clear the tag instead of falling back to the profile.
    conn.query_tag = (!planned.plan.guardrails.query_tag.is_empty())
        .then(|| planned.plan.guardrails.query_tag.clone());
    // Every planner binding becomes a positional SQL API binding; values never
    // enter the SQL text.
    if let Err(error) = conn.require_catalog_target(&manifest.provenance.profile_fingerprint) {
        return fail(&error);
    }
    let request_options = QueryRequestOptions {
        row_cap: Some(emit_cap),
        ..QueryRequestOptions::for_dataset(&planned.plan)
    };
    let rows = match execute(&conn, &planned.plan.sql, request_options) {
        Ok(rows) => {
            if let Err(error) = enforce_require_live(options.require_live, DataSource::Live) {
                return fail(&error);
            }
            rows
        }
        Err(error) => {
            return with_terminal_receipt_context(
                fail(&error),
                "query.run",
                &conn,
                &request_id,
                &planned.plan.sql,
                &error,
                Some(&crate::dataset_mode::submission_summary(&planned)),
            );
        }
    };
    let (receipt_hash, warnings) = record_receipt_with_result(
        "query.run",
        &conn,
        &request_id,
        &planned.plan.sql,
        &rows,
        "statement_executed",
        serde_json::json!({
            "mode": "dataset",
            "dataset_id": manifest.id,
            "plan_id": planned.plan.plan_id,
        }),
        Some(rows.completeness(emit_cap)),
    );
    rows_success(
        format,
        request_id,
        profile,
        "query.run",
        "fsnow.query.run.v2",
        crate::dataset_mode::plan_json(&planned),
        &rows,
        emit_cap,
        RowEncoding::from_raw_cells(options.raw_cells),
        receipt_hash.clone(),
        warnings,
        vec![
            receipt_show_command(receipt_hash.as_deref()),
            format!("franken-snowflake dataset inspect {} --json", manifest.id),
        ],
    )
}

// ---------------------------------------------------------------------------
// query write
// ---------------------------------------------------------------------------

/// The authorized-write facts the live executor stamps into the execution
/// receipt. Built by the CLI from a core `WriteIntentDecision::ExecutionAuthorized`
/// plan; the core authorized the mutation, this struct carries the (non-secret)
/// identifiers the receipt envelope surfaces. No SQL is submitted until the CLI
/// has the authorized plan in hand.
pub struct AuthorizedWrite<'a> {
    /// The ladder's proof: only core's write-intent ladder mints one, so no
    /// read path can build an `AuthorizedWrite` (reality-check bead oj0.29).
    pub grant: &'a franken_snowflake_core::write_intent::WriteAuthorization,
    /// The exact mutating statement the ladder authorized.
    pub sql: &'a str,
    /// Exact typed values authorized with the statement; never receipt payloads.
    pub bindings: Option<BTreeMap<String, Binding>>,
    /// Stable statement-kind token (e.g. `insert`, `copy_into_table`).
    pub statement_kind: &'a str,
    /// Coarse safety class token (e.g. `dml`, `external_file`).
    pub safety_class: &'a str,
    /// The write-intent ladder receipt / SQL API request id (non-secret).
    pub idempotency_request_id: String,
    /// For a confirmed write: the dry run's id, submitted as the SQL API
    /// `requestId` with `retry=true` so a replay cannot write twice.
    pub confirmed_request_id: Option<String>,
    /// Optional session database/schema overrides (else the profile env applies).
    pub database: Option<String>,
    /// Optional session schema override.
    pub schema: Option<String>,
}

/// Execute an authorized mutating statement live and return an execution-receipt
/// envelope. The caller guarantees the write-intent ladder already authorized this
/// statement and that the profile is write-enabled. Reuses the exact submit ->
/// poll -> assemble transport as the read path; the SQL API does not distinguish
/// read from write. Credential/transport failures collapse to typed errors and
/// never claim `data_source = "live"`.
#[cfg(test)]
pub fn run_write_outcome(
    format: OutputFormat,
    request_id: String,
    profile: String,
    write: &AuthorizedWrite<'_>,
) -> crate::Outcome {
    run_write_outcome_with_context(
        format,
        request_id,
        profile,
        write,
        &crate::write_context::WriteContext::default(),
    )
}

/// Execute the same authorized write with a pinned semantic source/session.
pub(crate) fn run_write_outcome_with_context(
    format: OutputFormat,
    request_id: String,
    profile: String,
    write: &AuthorizedWrite<'_>,
    context: &crate::write_context::WriteContext,
) -> crate::Outcome {
    let (command_id, contract_id) = context.command_ids();
    let row_cap = context.result_row_cap.unwrap_or(ROW_EMIT_CAP);
    let input = crate::WriteInput::with_bindings(
        write.sql,
        write
            .bindings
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
    if !write.grant.covers_bindings(write.sql, input.bindings()) {
        return failure_outcome(
            format,
            command_id,
            contract_id,
            request_id,
            profile,
            &SnowflakeError::new(
                SnowflakeErrorCode::MutationRefused,
                "the write authorization does not cover this statement and its bindings",
            ),
        );
    }
    let mut overrides = context.session.clone();
    if write.database.is_some() {
        overrides.database = write.database.clone();
    }
    if write.schema.is_some() {
        overrides.schema = write.schema.clone();
    }
    let mut conn = match LiveConn::resolve(&profile, &overrides) {
        Ok(conn) => conn
            .tagged(command_id, &request_id)
            .with_progress(context.progress),
        Err(error) => {
            // An authorized write that never reached Snowflake is still an
            // attempt on the ledger (bead B4: audit every attempt).
            if let Ok(store) = local_store::open_store() {
                let _ = local_store::append_audit(
                    &store,
                    command_id,
                    &request_id,
                    "write_not_submitted",
                    &serde_json::json!({
                        "profile_id": profile,
                        "statement_kind": write.statement_kind,
                        "idempotency_request_id": write.idempotency_request_id,
                        "error_code": error.stable_code(),
                    }),
                    None,
                );
            }
            return failure_outcome(format, command_id, contract_id, request_id, profile, &error);
        }
    };
    if let Some(policy) = &context.query_tag_policy {
        conn.query_tag = policy.for_request(command_id, &request_id);
    }
    if let Some(expected) = &context.catalog_profile_fingerprint
        && let Err(error) = conn.require_catalog_target(expected)
    {
        return failure_outcome(format, command_id, contract_id, request_id, profile, &error);
    }
    conn.result_byte_cap = match crate::query_options::planned_result_byte_cap(
        conn.result_byte_cap,
        context.result_byte_cap,
    ) {
        Ok(cap) => cap,
        Err(error) => {
            return failure_outcome(format, command_id, contract_id, request_id, profile, &error);
        }
    };
    if let Some(confirm_id) = &write.confirmed_request_id {
        // The early CLI check used profile settings. Recheck against this
        // exact resolved connection, which is also passed to execution below:
        // configuration or session overrides cannot redirect a confirmed write.
        let store = local_store::open_store().ok();
        let kind = write.grant.plan().statement_kind;
        let token = format!("confirm:{}:{confirm_id}", kind.as_token());
        let verified = if confirm_id == &write.idempotency_request_id {
            crate::verify_confirmation(
                store.as_ref(),
                &profile,
                &input,
                kind,
                &token,
                &conn.confirmation_target(),
            )
        } else {
            Err("the confirmed request ID does not match the submission; dry-run again".to_owned())
        };
        if let Err(reason) = verified {
            return crate::confirmation_refusal(format, request_id, profile, write.sql, &reason);
        }
    }
    // The ladder's audit intent is not evidence that the store accepted a
    // record. Refuse before transport if this append fails, and record the
    // actual SQL API requestId even for a write without a confirmation token.
    // An indeterminate outcome (a killed process, a lost response) can then be
    // correlated with the submission that really left the process.
    let audited = local_store::open_store()
        .map_err(|error| error.message())
        .and_then(|store| {
            local_store::append_audit(
                &store,
                command_id,
                &request_id,
                "write_submitted",
                &serde_json::json!({
                    "profile_id": profile,
                    "statement_kind": write.statement_kind,
                    "idempotency_request_id": write.idempotency_request_id,
                    "sql_api_request_id": write.idempotency_request_id,
                    "sql_preview_redacted": crate::compact_sql(&redact(write.sql)),
                }),
                None,
            )
            .map_err(|error| error.to_string())
        });
    if let Err(message) = audited {
        return failure_outcome(
            format,
            command_id,
            contract_id,
            request_id,
            profile,
            &SnowflakeError::new(
                SnowflakeErrorCode::CacheError,
                format!(
                    "write not submitted: the required audit record could not be saved: {message}"
                ),
            ),
        );
    }
    let options = QueryRequestOptions {
        sql_api_request_id: Some(write.idempotency_request_id.clone()),
        bindings: write.bindings.clone(),
        row_cap: Some(row_cap),
        ..QueryRequestOptions::default()
    };
    match execute_authorized_write(&conn, write.grant, write.sql, options) {
        Ok(rows) => {
            let (receipt_hash, mut warnings) = record_receipt_with_result(
                command_id,
                &conn,
                &request_id,
                write.sql,
                &rows,
                "write_executed",
                {
                    let mut extra = serde_json::json!({
                        "statement_kind": write.statement_kind,
                        "safety_class": write.safety_class,
                        "idempotency_request_id": write.idempotency_request_id,
                        "rows_affected": rows.completed.result_set.affected_rows(write.grant.plan().statement_kind, &rows.rows),
                    });
                    if let Some(source) = &context.receipt_context {
                        extra["export_copy"] = source.clone();
                    }
                    extra
                },
                Some(rows.completeness(row_cap)),
            );
            // The confirmation is single-use once its write completed.
            if let Some(confirm_id) = &write.confirmed_request_id {
                let consumed = local_store::open_store()
                    .map_err(|error| error.message())
                    .and_then(|store| {
                        local_store::record_confirmation_consumed(
                            &store,
                            &request_id,
                            confirm_id,
                            receipt_hash.as_deref(),
                        )
                        .map_err(|error| error.to_string())
                    });
                if let Err(message) = consumed {
                    warnings.push(json_string(format!(
                        "the confirmation could not be marked used: {message}"
                    )));
                }
            }
            write_success(
                format,
                request_id,
                profile,
                write,
                &rows,
                receipt_hash,
                warnings,
                context,
            )
        }
        Err(error) => with_terminal_receipt_full_details(
            failure_outcome(
                format,
                command_id,
                contract_id,
                request_id.clone(),
                profile,
                &error,
            ),
            command_id,
            &conn,
            &request_id,
            write.sql,
            &error,
            None,
            None,
            context.receipt_context.as_ref(),
        ),
    }
}

#[allow(clippy::too_many_arguments)]
fn write_success(
    format: OutputFormat,
    request_id: String,
    profile: String,
    write: &AuthorizedWrite<'_>,
    rows: &LiveRows,
    receipt_hash: Option<String>,
    mut warnings: Vec<Json>,
    context: &crate::write_context::WriteContext,
) -> crate::Outcome {
    let (command_id, contract_id) = context.command_ids();
    let row_cap = context.result_row_cap.unwrap_or(ROW_EMIT_CAP);
    let returned = rows.rows.len().min(row_cap);
    let completeness = rows.completeness(row_cap);
    let truncated = completeness.truncated;
    let rows_affected = rows
        .completed
        .result_set
        .affected_rows(write.grant.plan().statement_kind, &rows.rows);
    let projected = project_rows(rows, returned, RowEncoding::Typed);
    warnings.extend(projected.warnings);

    let mut envelope = base_envelope(
        true,
        completeness.outcome_kind(),
        command_id,
        contract_id,
        request_id,
        json_object(vec![
            ("profile_id", json_string(profile.clone())),
            ("execution_enabled", Json::Bool(true)),
            (
                "statement_kind",
                json_string(write.statement_kind.to_string()),
            ),
            ("safety_class", json_string(write.safety_class.to_string())),
            (
                "write_intent_receipt_id",
                json_string(write.idempotency_request_id.clone()),
            ),
            (
                "idempotency_request_id",
                json_string(write.idempotency_request_id.clone()),
            ),
            (
                "rows_affected",
                rows_affected.map_or(Json::Null, Json::Number),
            ),
            ("row_encoding", json_string(RowEncoding::Typed.token())),
            ("columns", projected.columns),
            ("rows", projected.rows),
            ("result_row_count", Json::Number(rows.total_rows)),
            ("returned_rows", Json::Number(returned as i64)),
            ("partition_count", Json::Number(rows.partition_count as i64)),
            (
                "partitions_fetched",
                Json::Number(i64::from(rows.fetched_partitions)),
            ),
            ("row_emit_cap", Json::Number(row_cap as i64)),
            ("truncated", Json::Bool(truncated)),
            (
                "sql_api_request_id",
                json_string(rows.sql_api_request_id.clone()),
            ),
        ]),
    );
    stamp_live(&mut envelope, &profile, rows, receipt_hash.clone());
    envelope.safe_next_commands = vec![
        receipt_show_command(receipt_hash.as_deref()),
        format!("franken-snowflake query run --profile {profile} --sql <select-to-verify> --json"),
    ];
    if truncated {
        let handle = crate::shell_argument(&rows.statement_handle);
        let profile = crate::shell_argument(&profile);
        envelope.safe_next_commands.insert(
            0,
            format!(
                "franken-snowflake query fetch {handle} --profile {profile} --limit {MAX_ROW_EMIT_CAP} --json"
            ),
        );
        warnings.push(json_string(format!(
            "The write completed. Showing {returned} of {} result rows. Fetch the existing statement handle to read more.",
            rows.total_rows
        )));
    }
    envelope.warnings = warnings;
    crate::Outcome {
        status: CoreExitCode::Success,
        body: Body::Envelope { envelope, format },
    }
}

// ---------------------------------------------------------------------------
// catalog scan / catalog graph
// ---------------------------------------------------------------------------

/// A live discovery scan: the snapshot, its store record, the TABLES/COLUMNS
/// row sets, the relation pass's statement count and polls, and what happened
/// to persistence.
struct ScanResult {
    input: CatalogDiscoveryInput,
    snapshot: CatalogSnapshot,
    record: CatalogSnapshotRecord,
    tables: LiveRows,
    columns: LiveRows,
    relation_statements: usize,
    relation_polls: u32,
    store_dir: Option<String>,
    drift: Option<franken_snowflake_catalog::diff::CatalogDiff>,
    warnings: Vec<Json>,
}

/// Run the catalog crate's bound INFORMATION_SCHEMA discovery statements
/// (TABLES + COLUMNS) live, then its relation pass (keys, view dependencies,
/// stages, file formats, external tables, opt-in tags), build the snapshot,
/// and persist it to the local store. `schema = None` scans every schema in
/// the database. A relation statement Snowflake rejects (privilege, edition,
/// a view it cannot resolve) becomes a gap in the snapshot; any other error
/// ends the scan.
fn scan_catalog(
    conn: &LiveConn,
    profile: &str,
    database: &str,
    schema: Option<&str>,
    trace_id: &str,
    relation_options: RelationOptions,
) -> Result<ScanResult, SnowflakeError> {
    let now_ms = local_store::now_unix_ms();
    let profile_fingerprint = conn.catalog_profile_fingerprint();
    let snapshot_id = format!(
        "snap-{}",
        &local_store::blake3_hex(&format!(
            "{profile}|{profile_fingerprint}|{database}|{}|{now_ms}",
            schema.unwrap_or("*")
        ))[..24]
    );
    let input = CatalogDiscoveryInput {
        profile_id: profile.to_owned(),
        profile_fingerprint,
        database: Some(database.to_owned()),
        schema: schema.map(str::to_owned),
        object: None,
        snapshot_id,
        discovered_at: local_store::rfc3339_utc(local_store::now_unix_seconds()),
        data_source: DataSourceClass::Live,
        command_id: "catalog.scan".to_owned(),
        trace_id: trace_id.to_owned(),
        redactions_applied: Vec::new(),
    };
    let requests = build_information_schema_requests(&input);
    let mut tables = None;
    let mut columns = None;
    for discovery in requests {
        match discovery.kind {
            DiscoveryStatementKind::Tables | DiscoveryStatementKind::Columns => {}
            DiscoveryStatementKind::Databases | DiscoveryStatementKind::Schemas => continue,
        }
        let mut request = discovery.request;
        apply_session(conn, &mut request);
        let rows = into_request_rows(execute_request(conn, request, None, None)?);
        match discovery.kind {
            DiscoveryStatementKind::Tables => tables = Some(rows),
            DiscoveryStatementKind::Columns => columns = Some(rows),
            DiscoveryStatementKind::Databases | DiscoveryStatementKind::Schemas => {}
        }
    }
    let (Some(tables), Some(columns)) = (tables, columns) else {
        return Err(SnowflakeError::new(
            SnowflakeErrorCode::Internal,
            "discovery did not produce both TABLES and COLUMNS statements",
        ));
    };
    let discovery_tables = CatalogDiscoveryTables {
        databases: None,
        schemas: None,
        tables: tables.completed_view(),
        columns: columns.completed_view(),
    };
    let mut snapshot = build_snapshot_from_information_schema(&input, &discovery_tables);
    let stage_format_limit = relation_options.stage_format_limit;
    let plan = plan_relation_discovery(&input, &snapshot, relation_options);
    let mut relation_statements = plan.statements.len();
    let mut relation_polls = 0_u32;
    let mut relation_results = Vec::with_capacity(relation_statements);
    for statement in plan.statements {
        let mut request = statement.request.clone();
        apply_session(conn, &mut request);
        let outcome = match execute_request(conn, request, None, None) {
            Ok(execution) => {
                relation_polls = relation_polls.saturating_add(execution.stats.polls);
                RelationOutcome::Completed(execution.completed)
            }
            Err(error) if error.code == SnowflakeErrorCode::StatementFailed => {
                RelationOutcome::Failed(error.message)
            }
            Err(error) => return Err(error),
        };
        relation_results.push((statement, outcome));
    }
    apply_relation_results(&mut snapshot, plan.gaps, relation_results);
    // Stage listings do not expose their configured file format. Inspect the
    // bounded set selected from this fresh inventory before persisting it.
    let stage_plan = plan_stage_format_discovery(&input, &snapshot, stage_format_limit);
    relation_statements = relation_statements.saturating_add(stage_plan.statements.len());
    let mut stage_results = Vec::with_capacity(stage_plan.statements.len());
    for statement in stage_plan.statements {
        let mut request = statement.request.clone();
        apply_session(conn, &mut request);
        let outcome = match execute_request(conn, request, None, None) {
            Ok(execution) => {
                relation_polls = relation_polls.saturating_add(execution.stats.polls);
                RelationOutcome::Completed(execution.completed)
            }
            Err(error) if error.code == SnowflakeErrorCode::StatementFailed => {
                RelationOutcome::Failed(error.message)
            }
            Err(error) => return Err(error),
        };
        stage_results.push((statement, outcome));
    }
    apply_stage_format_results(&mut snapshot, stage_plan.gaps, stage_results);
    append_base_catalog_gaps(&mut snapshot, &discovery_tables);
    let canonical = serde_json::to_string(&snapshot).map_err(|error| {
        SnowflakeError::new(
            SnowflakeErrorCode::Internal,
            format!("snapshot serialization failed: {error}"),
        )
    })?;
    let record = CatalogSnapshotRecord {
        snapshot_id: input.snapshot_id.clone(),
        profile_id: profile.to_owned(),
        source_kind: "information_schema".to_owned(),
        database_name: Some(database.to_owned()),
        schema_name: schema.map(str::to_owned),
        captured_at_ms: now_ms,
        payload: VerifiedPayload {
            address: CacheAddress::blake3(canonical.as_bytes()),
            canonical,
        },
    };
    let mut warnings = Vec::new();
    let (drift, store_dir) = match local_store::open_store() {
        Ok(store) => {
            let drift = match catalog_surface::current_scan_for_drift(
                &store,
                profile,
                database,
                schema,
                &input.profile_fingerprint,
            ) {
                Ok(Some(previous)) => Some(franken_snowflake_catalog::diff::diff_snapshots(
                    &previous, &snapshot,
                )),
                Ok(None) => Some(franken_snowflake_catalog::diff::CatalogDiff::initial_scan(
                    &snapshot,
                )),
                Err(_) => {
                    warnings.push(json_string(
                        "automatic drift is unavailable because the previous catalog authority could not be verified",
                    ));
                    None
                }
            };
            let dir = match persist_snapshot(&*store.cache, &input, &snapshot, now_ms) {
                Ok(()) => Some(store.dir.display().to_string()),
                Err(error) => {
                    warnings.push(json_string(format!(
                        "snapshot was not persisted to the local store: {error}"
                    )));
                    None
                }
            };
            (drift, dir)
        }
        Err(error) => {
            warnings.push(json_string(format!(
                "snapshot was not persisted: {}",
                error.message()
            )));
            (None, None)
        }
    };
    Ok(ScanResult {
        input,
        snapshot,
        record,
        tables,
        columns,
        relation_statements,
        relation_polls,
        store_dir,
        drift,
        warnings,
    })
}

/// Keep the base scan's coverage refusals alongside relation gaps before the
/// snapshot is persisted. The relation pass replaces its own gap collection,
/// so annotate base coverage only after that pass has finished.
fn append_base_catalog_gaps(snapshot: &mut CatalogSnapshot, tables: &CatalogDiscoveryTables) {
    let Some(scope) = &snapshot.discovery_scope else {
        return;
    };
    for (source, complete, statement) in [
        ("tables", scope.tables_complete, &tables.tables),
        (
            "columns",
            scope.columns_complete == Some(true),
            &tables.columns,
        ),
    ] {
        if complete {
            continue;
        }
        let truncated = statement.is_partial()
            || usize::try_from(statement.result_set.total_rows()).ok()
                != Some(statement.rows.len());
        let detail = if truncated {
            "the base Information Schema source did not deliver every reported partition and row"
        } else {
            "the base Information Schema source has missing or duplicate required headers, missing identities, invalid column ordinals, tables without column evidence, or columns naming an unlisted table"
        };
        snapshot.gaps.push(DiscoveryGap {
            source: source.to_owned(),
            kind: if truncated {
                DiscoveryGapKind::Truncated
            } else {
                DiscoveryGapKind::Unresolved
            },
            detail: format!(
                "{detail}; rescan before treating absent objects or columns as authoritative"
            ),
        });
    }
}

/// Preserve the requested scope and optional sources in the recovery command.
/// When a per-object limit omitted known views or stages, recommend enough
/// work to cover the observed inventory, still within the public hard bounds.
fn catalog_rescan_command(
    profile: &str,
    database: &str,
    schema: &str,
    snapshot: &CatalogSnapshot,
    options: RelationOptions,
) -> String {
    let truncated = |source: &str| {
        snapshot
            .gaps
            .iter()
            .any(|gap| gap.source == source && gap.kind == DiscoveryGapKind::Truncated)
    };
    let view_limit = if truncated(RelationSource::ObjectReferences.as_str()) {
        options.view_reference_limit.max(
            snapshot
                .datasets
                .iter()
                .filter(|dataset| matches!(dataset.kind, DatasetKind::View))
                .count()
                .min(franken_snowflake_catalog::relations::MAX_VIEW_REFERENCE_LIMIT),
        )
    } else {
        options.view_reference_limit
    }
    .min(franken_snowflake_catalog::relations::MAX_VIEW_REFERENCE_LIMIT);
    let stage_limit = if truncated(STAGE_FORMAT_SOURCE) {
        options.stage_format_limit.max(
            snapshot
                .stages
                .len()
                .min(franken_snowflake_catalog::stage_formats::MAX_STAGE_FORMAT_LIMIT),
        )
    } else {
        options.stage_format_limit
    }
    .min(franken_snowflake_catalog::stage_formats::MAX_STAGE_FORMAT_LIMIT);
    format!(
        "franken-snowflake catalog scan {} {} {} --max-view-refs {view_limit} --max-stage-refs {stage_limit}{} --json",
        crate::shell_argument(profile),
        crate::catalog_navigation::name_option("--database", database),
        crate::catalog_navigation::name_option("--schema", schema),
        if options.tags { " --tags" } else { "" },
    )
}

/// `catalog scan <profile> --database <db> --schema <schema>`: live discovery
/// through the catalog crate, persisted locally, summarized in the envelope.
/// A failed, truncated or unresolved metadata source makes the scan
/// `partial_success` (exit 1) with its typed gap and a recovery command; the
/// snapshot is still kept. Intentionally skipped optional sources do not.
pub fn run_catalog_scan_outcome(
    format: OutputFormat,
    request_id: String,
    profile: String,
    database: String,
    schema: String,
    require_live: bool,
    relations: RelationOptions,
) -> crate::Outcome {
    let fail = |error: &SnowflakeError| {
        failure_outcome(
            format,
            "catalog.scan",
            "fsnow.catalog.scan.v1",
            request_id.clone(),
            profile.clone(),
            error,
        )
    };
    if let Err(error) =
        franken_snowflake_catalog::navigation::validate_catalog_name("--database", &database)
    {
        return fail(&error);
    }
    if let Err(error) =
        franken_snowflake_catalog::navigation::validate_catalog_name("--schema", &schema)
    {
        return fail(&error);
    }
    let overrides = SessionOverrides {
        database: Some(database.clone()),
        schema: Some(schema.clone()),
        ..SessionOverrides::default()
    };
    let conn = match LiveConn::resolve(&profile, &overrides) {
        Ok(conn) => conn.tagged("catalog.scan", &request_id),
        Err(error) => return fail(&error),
    };
    let scan = match scan_catalog(
        &conn,
        &profile,
        &database,
        Some(&schema),
        &request_id,
        relations,
    ) {
        Ok(scan) => scan,
        Err(error) => return fail(&error),
    };
    if let Err(error) = enforce_require_live(require_live, DataSource::Live) {
        return fail(&error);
    }
    let incomplete = scan
        .snapshot
        .gaps
        .iter()
        .any(|gap| gap.kind != DiscoveryGapKind::Skipped);
    let catalog_outcome_kind = if incomplete {
        "partial_success"
    } else {
        "success"
    };
    let rescan_command =
        catalog_rescan_command(&profile, &database, &schema, &scan.snapshot, relations);
    let (receipt_hash, mut warnings) = record_receipt_with_catalog_coverage(
        "catalog.scan",
        &conn,
        &request_id,
        &format!(
            "INFORMATION_SCHEMA.TABLES + INFORMATION_SCHEMA.COLUMNS discovery and {} relation statements",
            scan.relation_statements
        ),
        &scan.tables,
        "catalog_scanned",
        serde_json::json!({
            "snapshot_id": scan.input.snapshot_id,
            "columns_statement_handle": scan.columns.statement_handle,
            "dataset_count": scan.snapshot.datasets.len(),
            "column_count": scan.snapshot.columns.len(),
            "catalog_outcome_kind": catalog_outcome_kind,
            "catalog_discovery_scope": scan.snapshot.discovery_scope,
            "catalog_gaps": scan.snapshot.gaps,
        }),
        None,
        Some(incomplete),
    );
    warnings.extend(scan.warnings.iter().cloned());
    for gap in &scan.snapshot.gaps {
        let what = match gap.kind {
            DiscoveryGapKind::Skipped => continue,
            DiscoveryGapKind::Failed => "was refused",
            DiscoveryGapKind::Truncated => "was truncated",
            DiscoveryGapKind::Unresolved => "left rows unresolved",
        };
        let documentation = relation_source_documentation(&gap.source);
        warnings.push(json_string(format!(
            "catalog metadata source `{}` {what}: {}{}",
            gap.source,
            gap.detail,
            documentation
                .map(|url| format!(" (see {url})"))
                .unwrap_or_default()
        )));
    }

    let mut data = vec![
        ("profile_id", json_string(profile.clone())),
        ("database", json_string(database.clone())),
        ("schema", json_string(schema)),
        (
            "discovery_scope",
            Json::from_value(&scan.snapshot.discovery_scope),
        ),
    ];
    data.extend(catalog_surface::snapshot_summary_json(&scan.snapshot));
    if let Some(drift) = &scan.drift {
        data.push(("drift", Json::from_value(drift)));
        if drift.is_breaking() {
            warnings.push(json_string(format!(
                "Catalog scan detected breaking schema changes: {}",
                drift.summary_text()
            )));
        } else if drift.has_changes() && drift.base_snapshot_id.is_some() {
            warnings.push(json_string(format!(
                "Catalog drift detected: {}",
                drift.summary_text()
            )));
        }
    }
    data.push((
        "statements",
        json_object(vec![
            (
                "tables",
                json_object(vec![
                    (
                        "statement_handle",
                        json_string(scan.tables.statement_handle.clone()),
                    ),
                    ("rows", Json::Number(scan.tables.total_rows)),
                    ("polls", Json::Number(i64::from(scan.tables.stats.polls))),
                ]),
            ),
            (
                "columns",
                json_object(vec![
                    (
                        "statement_handle",
                        json_string(scan.columns.statement_handle.clone()),
                    ),
                    ("rows", Json::Number(scan.columns.total_rows)),
                    ("polls", Json::Number(i64::from(scan.columns.stats.polls))),
                ]),
            ),
        ]),
    ));
    data.push((
        "store",
        json_object(vec![
            ("persisted", Json::Bool(scan.store_dir.is_some())),
            ("data_dir", option_json(scan.store_dir.clone())),
            ("snapshot_id", json_string(scan.input.snapshot_id.clone())),
        ]),
    ));
    let mut envelope = base_envelope(
        true,
        catalog_outcome_kind,
        "catalog.scan",
        "fsnow.catalog.scan.v1",
        request_id,
        json_object(data),
    );
    stamp_live(&mut envelope, &profile, &scan.tables, receipt_hash);
    envelope.budget_consumed = budget_consumed(
        scan.tables
            .stats
            .polls
            .saturating_add(scan.columns.stats.polls)
            .saturating_add(scan.relation_polls),
        &scan.tables.stats,
        scan.tables
            .total_rows
            .saturating_add(scan.columns.total_rows),
    );
    envelope.warnings = warnings;
    let example_dataset = scan
        .snapshot
        .datasets
        .first()
        .map(|d| d.id.as_str())
        .unwrap_or("<dataset-id>");
    envelope.safe_next_commands = vec![
        format!("franken-snowflake dataset inspect {example_dataset} --json"),
        format!(
            "franken-snowflake catalog graph {} {} --mermaid",
            crate::shell_argument(&profile),
            crate::catalog_navigation::name_option("--database", &database),
        ),
        format!("franken-snowflake catalog lineage {profile} <DB.SCHEMA.OBJECT> --down --json"),
        format!("franken-snowflake dataset profile {example_dataset} --json"),
    ];
    if incomplete {
        envelope
            .safe_next_commands
            .insert(0, rescan_command.clone());
        envelope.repair_commands = vec![rescan_command];
    }
    crate::Outcome {
        status: if incomplete {
            CoreExitCode::Findings
        } else {
            CoreExitCode::Success
        },
        body: Body::Envelope { envelope, format },
    }
}

/// The documentation URL of a relation source named in a gap.
fn relation_source_documentation(source: &str) -> Option<&'static str> {
    match source {
        "tables" => return Some("https://docs.snowflake.com/en/sql-reference/info-schema/tables"),
        "columns" => {
            return Some("https://docs.snowflake.com/en/sql-reference/info-schema/columns");
        }
        _ => {}
    }
    if source == STAGE_FORMAT_SOURCE {
        return Some(STAGE_FORMAT_DOCUMENTATION);
    }
    [
        RelationSource::PrimaryKeys,
        RelationSource::ImportedKeys,
        RelationSource::TableConstraints,
        RelationSource::ReferentialConstraints,
        RelationSource::Stages,
        RelationSource::FileFormats,
        RelationSource::ExternalTables,
        RelationSource::ObjectReferences,
        RelationSource::TagReferences,
    ]
    .into_iter()
    .find(|candidate| candidate.as_str() == source)
    .map(RelationSource::documentation)
}

/// `catalog graph` in the live build: render from the local snapshot when one
/// exists (and `--refresh` was not passed); otherwise scan live, persist, and
/// render that.
#[allow(clippy::too_many_arguments)]
pub fn run_catalog_graph_outcome(
    format: OutputFormat,
    request_id: String,
    profile: String,
    database: Option<String>,
    schema: Option<String>,
    graph_output: GraphOutput,
    refresh: bool,
) -> crate::Outcome {
    let fail = |error: &SnowflakeError| {
        failure_outcome(
            format,
            "catalog.graph",
            "fsnow.catalog.graph.v1",
            request_id.clone(),
            profile.clone(),
            error,
        )
    };
    if !refresh {
        let cached = match local_store::open_store() {
            Ok(store) => match catalog_surface::current_catalog_snapshot(
                &store,
                &profile,
                database.as_deref(),
                schema.as_deref(),
            ) {
                Ok(cached) => cached,
                Err(error) => {
                    return catalog_surface::dataset_lookup_error_outcome(
                        format,
                        "catalog.graph",
                        "fsnow.catalog.graph.v1",
                        request_id,
                        error,
                    );
                }
            },
            Err(_) => None,
        };
        if let Some((snapshot, record)) = cached {
            return catalog_surface::render_graph_outcome(
                format,
                request_id,
                profile,
                database,
                schema,
                &snapshot,
                &record,
                "local_store",
                DATA_SOURCE_CACHE,
                graph_output,
            );
        }
    }
    let Some(database) = database else {
        return fail(&SnowflakeError::new(
            SnowflakeErrorCode::UsageError,
            "catalog graph needs --database (and optionally --schema) to scope the live scan; nothing is cached for this profile yet",
        ));
    };
    if let Err(error) =
        franken_snowflake_catalog::navigation::validate_catalog_name("--database", &database)
    {
        return fail(&error);
    }
    if let Some(schema_name) = &schema
        && let Err(error) =
            franken_snowflake_catalog::navigation::validate_catalog_name("--schema", schema_name)
    {
        return fail(&error);
    }
    let overrides = SessionOverrides {
        database: Some(database.clone()),
        schema: schema.clone(),
        ..SessionOverrides::default()
    };
    let conn = match LiveConn::resolve(&profile, &overrides) {
        Ok(conn) => conn.tagged("catalog.graph", &request_id),
        Err(error) => return fail(&error),
    };
    let scan = match scan_catalog(
        &conn,
        &profile,
        &database,
        schema.as_deref(),
        &request_id,
        RelationOptions::default(),
    ) {
        Ok(scan) => scan,
        Err(error) => return fail(&error),
    };
    let _ = record_receipt(
        "catalog.graph",
        &conn,
        &request_id,
        "INFORMATION_SCHEMA.TABLES + INFORMATION_SCHEMA.COLUMNS discovery",
        &scan.tables,
        "catalog_scanned",
        serde_json::json!({ "snapshot_id": scan.input.snapshot_id }),
    );
    let mut outcome = catalog_surface::render_graph_outcome(
        format,
        request_id,
        profile.clone(),
        Some(database),
        schema,
        &scan.snapshot,
        &scan.record,
        "live_scan",
        "live",
        graph_output,
    );
    if let Body::Envelope { envelope, .. } = &mut outcome.body {
        envelope.statement_handle = Some(scan.tables.statement_handle.clone());
        envelope.query_id = Some(scan.tables.statement_handle.clone());
        envelope.warnings.extend(scan.warnings);
    }
    outcome
}

// ---------------------------------------------------------------------------
// query cancel
// ---------------------------------------------------------------------------

/// `query cancel <handle> --profile <profile>`: POST to the SQL API cancel
/// endpoint with the profile's credentials.
pub fn run_query_cancel_outcome(
    format: OutputFormat,
    request_id: String,
    profile: String,
    statement_handle: String,
) -> crate::Outcome {
    let fail = |error: &SnowflakeError| {
        let mut outcome = failure_outcome(
            format,
            "query.cancel",
            "fsnow.query.cancel.v1",
            request_id.clone(),
            profile.clone(),
            error,
        );
        if crate::query_options::validate_statement_handle(&statement_handle).is_ok()
            && let Body::Envelope { envelope, .. } = &mut outcome.body
        {
            envelope.statement_handle = Some(statement_handle.clone());
            envelope.query_id = Some(statement_handle.clone());
            if let Json::Object(fields) = &mut envelope.data {
                fields.push((
                    "statement_handle".to_owned(),
                    json_string(statement_handle.clone()),
                ));
                fields.push(("acknowledged".to_owned(), Json::Bool(false)));
            }
            envelope.safe_next_commands.insert(
                0,
                format!(
                    "franken-snowflake query status {} --profile {} --json",
                    crate::shell_argument(&statement_handle),
                    crate::shell_argument(&profile),
                ),
            );
        }
        outcome
    };
    if let Err(error) = crate::query_options::validate_statement_handle(&statement_handle) {
        return fail(&error);
    }
    let conn = match LiveConn::resolve_for_cancel(&profile) {
        Ok(conn) => conn,
        Err(error) => return fail(&error),
    };
    let handle = StatementHandle::new(statement_handle.clone());
    let response = match with_runtime(&conn, None, |cx, client, auth| {
        Box::pin(cancel_query::cancel_with_auth(cx, client, auth, handle))
    }) {
        Ok(response) => response,
        Err(error) => {
            let mut outcome = fail(&error);
            cancel_receipt::attach(
                &mut outcome,
                &conn,
                &statement_handle,
                "unconfirmed",
                Some(&error),
            );
            return outcome;
        }
    };
    let status_label = status_class_label(response.status);
    // CancelStatus bodies can echo opaque credentials or unrelated account
    // details. Retain the established field without copying untrusted text.
    let preview = match response.status {
        StatusClass::Completed => "cancellation acknowledgement validated",
        StatusClass::Unauthorized => "authentication rejection body omitted",
        _ => "cancellation response body omitted",
    };
    let failure_code = if response.status == StatusClass::Unauthorized {
        SnowflakeErrorCode::CredentialExpired
    } else {
        SnowflakeErrorCode::UpstreamError
    };
    let acknowledged = matches!(response.status, StatusClass::Completed);
    let mut envelope = base_envelope(
        acknowledged,
        if acknowledged { "success" } else { "error" },
        "query.cancel",
        "fsnow.query.cancel.v1",
        request_id,
        json_object(vec![
            ("profile_id", json_string(profile.clone())),
            ("statement_handle", json_string(statement_handle.clone())),
            ("cancel_status", json_string(status_label)),
            ("acknowledged", Json::Bool(acknowledged)),
            ("response_preview", json_string(preview)),
            ("audit_event_id", Json::Null),
        ]),
    );
    envelope.data_source = "live";
    envelope.profile_id = Some(profile.clone());
    envelope.query_id = Some(statement_handle.clone());
    envelope.statement_handle = Some(statement_handle.clone());
    if !acknowledged {
        envelope.error = Some(error_info(
            failure_code,
            if failure_code == SnowflakeErrorCode::CredentialExpired {
                "cancel endpoint rejected the credential after its permitted refresh; obtain a valid credential and retry cancellation".to_owned()
            } else {
                format!(
                    "cancel endpoint returned {status_label}; remote termination is unconfirmed"
                )
            },
            vec![json_string("live SQL API transport")],
        ));
        envelope.repair_commands = vec![format!(
            "franken-snowflake profile doctor {profile} --online --json"
        )];
    }
    envelope.safe_next_commands = vec![format!(
        "franken-snowflake profile doctor {profile} --online --json"
    )];
    let mut outcome = crate::Outcome {
        status: if acknowledged {
            CoreExitCode::Success
        } else {
            failure_code.exit_code()
        },
        body: Body::Envelope { envelope, format },
    };
    cancel_receipt::attach(&mut outcome, &conn, &statement_handle, status_label, None);
    outcome
}

fn status_class_label(status: StatusClass) -> &'static str {
    match status {
        StatusClass::Completed => "completed",
        StatusClass::Running => "running",
        StatusClass::StatementTimeout => "statement_timeout",
        StatusClass::QueryFailure => "query_failure",
        StatusClass::RateLimited => "rate_limited",
        StatusClass::ServerErrorRetryable => "server_error",
        StatusClass::Unauthorized => "unauthorized",
        StatusClass::Unexpected => "unexpected",
    }
}

// ---------------------------------------------------------------------------
// dataset profile --execute
// ---------------------------------------------------------------------------

/// `dataset profile <id> --execute`: run the pushdown profiling statement live
/// and return per-column statistics.
pub fn dataset_profile_execute_outcome(
    format: OutputFormat,
    request_id: String,
    dataset_id: String,
    requested: &[String],
) -> crate::Outcome {
    let plan =
        match catalog_surface::resolve_profile_plan(format, &request_id, &dataset_id, requested) {
            Ok(plan) => plan,
            Err(outcome) => return outcome,
        };
    let fail = |error: &SnowflakeError| {
        failure_outcome(
            format,
            "dataset.profile",
            "fsnow.dataset.profile.v1",
            request_id.clone(),
            plan.profile.clone(),
            error,
        )
    };
    let overrides = SessionOverrides {
        database: Some(plan.database.clone()),
        schema: Some(plan.schema.clone()),
        statement_timeout: Some(plan.statement_timeout_seconds),
        ..SessionOverrides::default()
    };
    let conn = match LiveConn::resolve(&plan.profile, &overrides) {
        Ok(conn) => conn.tagged("dataset.profile", &request_id),
        Err(error) => return fail(&error),
    };
    if let Err(error) = conn.require_catalog_target(&plan.profile_fingerprint) {
        return fail(&error);
    }
    let rows = match execute(&conn, &plan.sql, QueryRequestOptions::default()) {
        Ok(rows) => rows,
        Err(error) => {
            return with_terminal_receipt(
                fail(&error),
                "dataset.profile",
                &conn,
                &request_id,
                &plan.sql,
                &error,
            );
        }
    };
    let stats = match plan.projection.parse_result(&rows.completed) {
        Ok(stats) => stats
            .into_iter()
            .map(|(label, value)| (label, value.map_or(Json::Null, json_string)))
            .collect(),
        Err(error) => {
            return with_terminal_receipt(
                fail(&error),
                "dataset.profile",
                &conn,
                &request_id,
                &plan.sql,
                &error,
            );
        }
    };
    let (receipt_hash, warnings) = record_receipt(
        "dataset.profile",
        &conn,
        &request_id,
        &plan.sql,
        &rows,
        "dataset_profiled",
        serde_json::json!({ "dataset_id": plan.dataset_id, "profiled_columns": plan.profiled_columns }),
    );
    let mut data = catalog_surface::profile_plan_json(&plan, true);
    data.push(("stats", json_object_owned(stats)));
    let mut envelope = base_envelope(
        true,
        "success",
        "dataset.profile",
        "fsnow.dataset.profile.v1",
        request_id,
        json_object(data),
    );
    stamp_live(&mut envelope, &plan.profile, &rows, receipt_hash.clone());
    envelope.warnings = warnings;
    envelope.safe_next_commands = vec![
        format!("franken-snowflake dataset inspect {dataset_id} --json"),
        receipt_show_command(receipt_hash.as_deref()),
    ];
    crate::Outcome {
        status: CoreExitCode::Success,
        body: Body::Envelope { envelope, format },
    }
}

// ---------------------------------------------------------------------------
// export run (local CSV/JSONL from a live result)
// ---------------------------------------------------------------------------

/// `export run --profile P --sql <select> --format csv|jsonl --out <path>`: run
/// the read live and write a content-addressed local artifact through the export
/// crate's streaming writers; record the export against the query receipt.
pub fn export_run_outcome(
    format: OutputFormat,
    request_id: String,
    spec: ExportPlanSpec,
    out: Option<String>,
    sandbox_out: bool,
) -> crate::Outcome {
    if spec.dataset.is_some() && (spec.sql.is_some() || spec.query_id.is_some()) {
        return failure_outcome(
            format,
            "export.run",
            "fsnow.export.run.v1",
            request_id,
            spec.profile.clone().unwrap_or_default(),
            &SnowflakeError::new(
                SnowflakeErrorCode::UsageError,
                "Choose exactly one source: --dataset, --sql, or --query-id.",
            ),
        );
    }
    let planned = match &spec.dataset {
        Some(dataset) => match crate::dataset_mode::plan_dataset_export(
            format,
            &request_id,
            dataset,
            spec.max_rows.as_deref(),
        ) {
            Ok(planned) => Some(planned),
            Err(outcome) => return outcome,
        },
        None => None,
    };
    let profile = planned.as_ref().map_or_else(
        || spec.profile.clone().unwrap_or_default(),
        |planned| planned.profile.clone(),
    );
    let fail = |error: &SnowflakeError| {
        let mut outcome = failure_outcome(
            format,
            "export.run",
            "fsnow.export.run.v1",
            request_id.clone(),
            profile.clone(),
            error,
        );
        if let Body::Envelope { envelope, .. } = &mut outcome.body
            && let Json::Object(data) = &mut envelope.data
        {
            data.push(("artifact_published".to_owned(), Json::Bool(false)));
        }
        outcome
    };
    let usage = |message: &str| SnowflakeError::new(SnowflakeErrorCode::UsageError, message);
    if profile.is_empty() {
        return fail(&usage(
            "Missing --profile for `export run`. Pass --profile <profile> or set FRANKEN_SNOWFLAKE_DEFAULT_PROFILE.",
        ));
    }
    let Some(out_path) = out else {
        return fail(&usage("Missing --out <path> for `export run`."));
    };
    // Validate the destination before running anything (no warehouse cost for
    // a refused path). Sandbox mode confines it under <data_dir>/exports.
    let sandbox_root = if sandbox_out {
        match local_store::data_dir() {
            Some(dir) => Some(dir.join("exports")),
            None => {
                return fail(&usage(
                    "export run --sandbox-out needs a data directory; set FRANKEN_SNOWFLAKE_DATA_DIR",
                ));
            }
        }
    } else {
        None
    };
    let target =
        match crate::export_path::resolve_out(&out_path, sandbox_root.as_deref(), spec.overwrite) {
            Ok(target) => target,
            Err(message) => return fail(&usage(&format!("export run refused: {message}"))),
        };
    let sql = match (&planned, spec.sql.clone(), spec.query_id.clone()) {
        (Some(planned), None, None) => planned.plan.sql.clone(),
        (None, Some(sql), None) => sql,
        (None, None, Some(query_id)) => match (CopySource::ResultScan { query_id }).to_sql() {
            Ok(sql) => sql,
            Err(error) => return fail(&usage(&format!("export run refused: {error}"))),
        },
        (None, None, None) => {
            return fail(&usage(
                "Provide --dataset <id>, --sql <select>, or --query-id <id>.",
            ));
        }
        _ => {
            return fail(&usage(
                "Choose exactly one source: --dataset, --sql, or --query-id.",
            ));
        }
    };
    if !crate::is_select_like(&sql) || crate::has_multiple_statements(&sql) {
        return fail(&SnowflakeError::new(
            SnowflakeErrorCode::MutationRefused,
            "export run only exports a single read statement (SELECT/WITH/SHOW/DESCRIBE/EXPLAIN)",
        ));
    }
    let export_format = match spec
        .format
        .as_deref()
        .map(str::to_ascii_lowercase)
        .as_deref()
    {
        None | Some("csv") => "csv",
        Some("jsonl") | Some("json") => "jsonl",
        Some("parquet") => "parquet",
        Some("frame") => "frame",
        Some(other) => {
            return fail(&usage(&format!(
                "Unknown --format `{other}`; use csv, jsonl, parquet, or frame."
            )));
        }
    };
    if export_format == "frame" && !cfg!(feature = "frankenpandas") {
        return fail(&SnowflakeError::new(
            SnowflakeErrorCode::UsageError,
            "format `frame` requires rebuild with --features frankenpandas",
        ));
    }
    let text_compression = if matches!(export_format, "csv" | "jsonl" | "frame") {
        match spec
            .compression
            .as_deref()
            .map(str::to_ascii_lowercase)
            .as_deref()
        {
            None | Some("none") | Some("uncompressed") => TextCompression::None,
            Some("gzip") if export_format != "frame" => TextCompression::Gzip,
            Some(other) => {
                let supported = if export_format == "frame" {
                    "none"
                } else {
                    "none (default) or gzip"
                };
                return fail(&usage(&format!(
                    "Unknown --compression `{other}` for {export_format}; use {supported}."
                )));
            }
        }
    } else {
        TextCompression::None
    };
    // Refuse unsupported encodings before resolving credentials or submitting SQL.
    let parquet_options = if export_format == "parquet" {
        let compression = match spec
            .compression
            .as_deref()
            .map(str::to_ascii_lowercase)
            .as_deref()
        {
            None | Some("snappy") => franken_snowflake_export::ParquetCompression::Snappy,
            Some("gzip") => franken_snowflake_export::ParquetCompression::Gzip,
            Some("none") | Some("uncompressed") => {
                franken_snowflake_export::ParquetCompression::Uncompressed
            }
            Some(other) => {
                return fail(&usage(&format!(
                    "Unknown --compression `{other}`; for parquet use snappy (default), gzip, or none."
                )));
            }
        };
        Some(franken_snowflake_export::ParquetWriterOptions {
            compression,
            ..Default::default()
        })
    } else {
        None
    };
    let compression_label = match parquet_options.as_ref().map(|options| options.compression) {
        Some(franken_snowflake_export::ParquetCompression::Snappy) => "snappy",
        Some(franken_snowflake_export::ParquetCompression::Gzip) => "gzip",
        Some(franken_snowflake_export::ParquetCompression::Uncompressed) => "none",
        None => text_compression.as_str(),
    };
    let overrides = planned
        .as_ref()
        .map_or_else(SessionOverrides::default, |planned| {
            planned.settings.session.clone()
        });
    let mut conn = match LiveConn::resolve(&profile, &overrides) {
        Ok(conn) => conn
            .tagged("export.run", &request_id)
            .with_progress(spec.progress),
        Err(error) => return fail(&error),
    };
    if let Some(planned) = &planned {
        conn.query_tag = (!planned.plan.guardrails.query_tag.is_empty())
            .then(|| planned.plan.guardrails.query_tag.clone());
    }
    if let Some(planned) = &planned
        && let Err(error) =
            conn.require_catalog_target(&planned.dataset.manifest.provenance.profile_fingerprint)
    {
        return fail(&error);
    }
    let max_rows = match planned.as_ref().and_then(|planned| planned.export_max_rows) {
        Some(max_rows) => max_rows,
        None => match export_max_rows(spec.max_rows.as_deref(), &profile) {
            Ok(max_rows) => max_rows,
            Err(error) => return fail(&error),
        },
    };
    let mut request_options = planned
        .as_ref()
        .map_or_else(QueryRequestOptions::default, |planned| {
            QueryRequestOptions::for_dataset(&planned.plan)
        });
    if request_options.result_byte_cap.is_none() {
        request_options.result_byte_cap = Some(
            match crate::query_options::result_byte_cap(&profile, true) {
                Ok(cap) => cap,
                Err(error) => return fail(&error),
            },
        );
    }
    // A completed download still needs serialization, disk sync, and atomic
    // publication. Keep cancellation active through those local side effects.
    let _in_flight = InFlight::enter();
    let created_at_ms = local_store::now_unix_ms();
    let target_label = redact(&out_path).into_owned();
    let text_format = match export_format {
        "csv" => Some(TextFormat::Csv),
        "jsonl" => Some(TextFormat::Jsonl),
        _ => None,
    };
    // Once the request has entered the driver, a local encoder, row bound
    // or publication error still needs the statement's exact identity.
    let terminal = |error: &SnowflakeError| {
        let dataset = planned
            .as_ref()
            .map(crate::dataset_mode::submission_summary);
        with_terminal_receipt_context(
            fail(error),
            "export.run",
            &conn,
            &request_id,
            &sql,
            error,
            dataset.as_ref(),
        )
    };
    let streamed = text_format.is_some() || parquet_options.is_some();
    let (rows, receipt, log_line) = if let Some(text_format) = text_format {
        // CSV/JSONL stream to the file as each fetch window completes
        // (reality-check bead E5): peak memory is one window, not the result.
        let file = match crate::export_path::open_artifact(&target) {
            Ok(file) => file,
            Err(message) => {
                return fail(&SnowflakeError::new(
                    SnowflakeErrorCode::Internal,
                    format!("could not open {target_label}: {message}"),
                ));
            }
        };
        match stream_text_export(
            &conn,
            ExportQuery::Sql {
                sql: &sql,
                options: request_options,
            },
            file,
            TextExportOptions {
                format: text_format,
                compression: text_compression,
            },
            max_rows,
            &target_label,
            created_at_ms,
        ) {
            Ok(done) => done,
            Err(error) => {
                return terminal(&error);
            }
        }
    } else if let Some(options) = parquet_options {
        let file = match crate::export_path::open_artifact(&target) {
            Ok(file) => file,
            Err(message) => {
                return fail(&SnowflakeError::new(
                    SnowflakeErrorCode::Internal,
                    format!("could not open {target_label}: {message}"),
                ));
            }
        };
        match parquet_export::stream_parquet_export(
            &conn,
            ExportQuery::Sql {
                sql: &sql,
                options: request_options,
            },
            file,
            options,
            max_rows,
            &target_label,
            created_at_ms,
        ) {
            Ok(done) => done,
            Err(error) => {
                return terminal(&error);
            }
        }
    } else {
        // Frame materialization needs the complete result. Stop the fetch just
        // past --max-rows so an oversized result is refused.
        request_options.row_cap = Some(max_rows.saturating_add(1));
        let rows = match execute(&conn, &sql, request_options) {
            Ok(rows) => rows,
            Err(error) => {
                return terminal(&error);
            }
        };
        if rows.rows.len() > max_rows
            || rows.total_rows > i64::try_from(max_rows).unwrap_or(i64::MAX)
        {
            return terminal(&max_rows_error(max_rows));
        }
        if rows.completed.is_partial()
            || usize::try_from(rows.total_rows).ok() != Some(rows.rows.len())
        {
            return terminal(&SnowflakeError::new(
                SnowflakeErrorCode::UpstreamError,
                "frame export requires a complete result with the declared row count",
            ));
        }
        #[cfg(feature = "frankenpandas")]
        let has_complete_raw_partitions = !rows.completed.raw_partitions.is_empty()
            && rows.completed.raw_partitions.len()
                == usize::try_from(rows.completed.fetched_partitions).unwrap_or(0);
        let artifact: franken_snowflake_export::ExportResult<
            franken_snowflake_export::LocalExportArtifact,
        > = match export_format {
            "frame" => {
                #[cfg(feature = "frankenpandas")]
                {
                    let frame_cols: Vec<franken_snowflake_frame::SnowflakeColumn> = rows
                        .columns
                        .iter()
                        .map(|column| {
                            let mut col = franken_snowflake_frame::SnowflakeColumn::new(
                                column.name.clone(),
                                column.type_name.clone(),
                            )
                            .nullable(column.nullable);
                            col.precision = column.precision.and_then(|p| i32::try_from(p).ok());
                            col.scale = column.scale.and_then(|s| i32::try_from(s).ok());
                            col
                        })
                        .collect();
                    let materialized = if has_complete_raw_partitions {
                        franken_snowflake_frame::materialize_raw_partitions(
                            &frame_cols,
                            rows.completed
                                .raw_partitions
                                .iter()
                                .enumerate()
                                .map(|(idx, bytes)| {
                                    (u32::try_from(idx).unwrap_or(u32::MAX), bytes.as_slice())
                                }),
                        )
                    } else {
                        let frame_partitions = vec![franken_snowflake_frame::ResultPartition::new(
                            0,
                            rows.rows.clone(),
                        )];
                        franken_snowflake_frame::materialize_partitions(
                            &frame_cols,
                            frame_partitions,
                        )
                    };
                    match materialized {
                        Ok(frame) if frame.row_count != rows.rows.len() => {
                            return terminal(&SnowflakeError::new(
                                SnowflakeErrorCode::UpstreamError,
                                "materialized frame row count disagrees with the complete result",
                            ));
                        }
                        Ok(frame) => frame_artifact(&frame, &target_label, created_at_ms),
                        Err(err) => Err(franken_snowflake_export::ExportError::Json {
                            message: err.to_string(),
                        }),
                    }
                }
                #[cfg(not(feature = "frankenpandas"))]
                {
                    unreachable!("guarded above");
                }
            }
            other => Err(franken_snowflake_export::ExportError::Json {
                message: format!("format `{other}` is written by the streaming path"),
            }),
        };
        let artifact = match artifact {
            Ok(artifact) => artifact,
            Err(error) => {
                return terminal(&SnowflakeError::new(
                    SnowflakeErrorCode::UsageError,
                    format!("local export failed: {error}"),
                ));
            }
        };
        if let Err(error) = export_fetch::write_artifact(&target, &artifact.bytes, &target_label) {
            return terminal(&error);
        }
        (rows, artifact.receipt, artifact.log_line)
    };
    let (receipt_hash, mut warnings) = record_receipt(
        "export.run",
        &conn,
        &request_id,
        &sql,
        &rows,
        "export_written",
        serde_json::json!({
            "artifact_published": true,
            "format": export_format,
            "compression": compression_label,
            "export_id": receipt.export_id,
            "content_hash": receipt.content_address.digest_hex,
            "byte_len": receipt.content_address.byte_len,
            "streamed": streamed,
            "dataset_id": planned.as_ref().map(|planned| &planned.dataset.manifest.id),
            "dataset_plan_id": planned.as_ref().map(|planned| &planned.plan.plan_id),
        }),
    );
    if let (Some(receipt_id), Ok(store)) = (receipt_hash.as_ref(), local_store::open_store()) {
        let record = ExportRecord {
            export_id: receipt.export_id.clone(),
            receipt_id: receipt_id.clone(),
            export_kind: if export_format == "csv" && text_compression == TextCompression::Gzip {
                ExportKind::LocalCsvGzip
            } else if export_format == "jsonl" && text_compression == TextCompression::Gzip {
                ExportKind::LocalJsonlGzip
            } else if export_format == "csv" {
                ExportKind::LocalCsv
            } else if export_format == "parquet" {
                ExportKind::LocalParquet
            } else if export_format == "frame" {
                ExportKind::LocalFrame
            } else {
                ExportKind::LocalJsonl
            },
            target_uri_redacted: target_label.clone(),
            content_address: CacheAddress {
                algorithm: receipt.content_address.algorithm.clone(),
                digest_hex: receipt.content_address.digest_hex.clone(),
                byte_len: receipt.content_address.byte_len,
            },
            row_count: receipt.row_count,
            created_at_ms,
        };
        if let Err(error) = store.cache.append_export(record) {
            warnings.push(json_string(format!("export record not persisted: {error}")));
        }
    }
    let mut envelope = base_envelope(
        true,
        "success",
        "export.run",
        "fsnow.export.run.v1",
        request_id,
        json_object(vec![
            ("profile_id", json_string(profile.clone())),
            ("format", json_string(export_format)),
            ("compression", json_string(compression_label)),
            ("out", json_string(target_label)),
            (
                "resolved_path",
                json_string(redact(&target.path.to_string_lossy()).into_owned()),
            ),
            ("overwrote", Json::Bool(target.overwrite)),
            (
                "bytes_written",
                Json::Number(i64::try_from(receipt.content_address.byte_len).unwrap_or(i64::MAX)),
            ),
            ("row_count", Json::Number(rows.total_rows)),
            ("streamed", Json::Bool(streamed)),
            ("artifact_published", Json::Bool(true)),
            (
                "max_rows",
                Json::Number(i64::try_from(max_rows).unwrap_or(i64::MAX)),
            ),
            ("export_receipt", Json::from_value(&receipt)),
            (
                "export_log_line",
                json_string(log_line.trim_end().to_string()),
            ),
        ]),
    );
    stamp_live(&mut envelope, &profile, &rows, receipt_hash.clone());
    if let Some(planned) = &planned {
        if let Json::Object(data) = &mut envelope.data {
            data.push((
                "dataset_id".to_owned(),
                json_string(planned.dataset.manifest.id.clone()),
            ));
            data.push((
                "dataset_plan_id".to_owned(),
                json_string(planned.plan.plan_id.clone()),
            ));
            data.push((
                "dataset_limit".to_owned(),
                Json::from_value(
                    &spec
                        .dataset
                        .as_ref()
                        .and_then(|dataset| dataset.limit.as_deref())
                        .and_then(|limit| limit.parse::<u64>().ok()),
                ),
            ));
        }
        warnings.extend(
            planned
                .plan
                .warnings
                .iter()
                .map(|warning| json_string(format!("{}: {}", warning.code, warning.message))),
        );
    }
    envelope.warnings = warnings;
    envelope.safe_next_commands = vec![receipt_show_command(receipt_hash.as_deref())];
    crate::Outcome {
        status: CoreExitCode::Success,
        body: Body::Envelope { envelope, format },
    }
}

#[cfg(feature = "frankenpandas")]
fn frame_artifact(
    frame: &franken_snowflake_frame::FrankenPandasFrame,
    target_label: &str,
    created_at_ms: u64,
) -> franken_snowflake_export::ExportResult<franken_snowflake_export::LocalExportArtifact> {
    use franken_snowflake_export::{
        ContentAddress, ExportFormat, ExportLogEvent, ExportReceiptKind, LocalExportArtifact,
    };

    // Preserve column order and logical types without hashing any data buffers
    // or per-row sidecars into the schema identity.
    let schema: Vec<_> = frame
        .columns
        .iter()
        .map(|column| &column.metadata)
        .collect();
    let schema_hash = ContentAddress::blake3(&serde_json::to_vec(&schema)?).digest_hex;
    let bytes = serde_json::to_vec_pretty(frame)?;
    let receipt = ExportReceipt::new(
        ExportReceiptKind::LocalFrame,
        Some(ExportFormat::Frame),
        redact(target_label).into_owned(),
        ContentAddress::blake3(&bytes),
        Some(frame.row_count as u64),
        Some(schema_hash),
        None,
        created_at_ms,
        Vec::new(),
    );
    let log_line = ExportLogEvent::from_receipt(&receipt)?.to_json_line()?;
    Ok(LocalExportArtifact {
        bytes,
        receipt,
        log_line,
    })
}

fn max_rows_error(max_rows: usize) -> SnowflakeError {
    SnowflakeError::new(
        SnowflakeErrorCode::RowCapExceeded,
        format!(
            "the result has more than {max_rows} rows (--max-rows); raise --max-rows, or unload it in Snowflake with `export plan` (COPY INTO a stage)"
        ),
    )
}

/// `text index` (bead acl8): run one read statement and index the text of the
/// named columns with Frankensearch (hash + lexical), each document tied to
/// the statement's receipt, cell by cell. Bounded by `--max-rows` like `export
/// run`.
#[cfg(feature = "frankensearch")]
pub fn text_index_outcome(
    format: OutputFormat,
    request_id: String,
    spec: crate::text_surface::TextIndexSpec,
) -> crate::Outcome {
    use crate::text_surface::{
        TEXT_INDEX_ENGINE, TEXT_INDEX_SCHEMA, TextIndexManifest, build_index, manifest_json,
        validate_index_name,
    };
    use franken_snowflake_core::guardrails::RightsClass;
    use franken_snowflake_core::ids::{QueryId, ReceiptHash};
    use franken_snowflake_text_indexing::{TextSourceRef, chunks_from_rows};

    const COMMAND: &str = "text.index";
    const CONTRACT: &str = "fsnow.text.index.v1";
    let profile = spec.profile.clone().unwrap_or_default();
    let fail = |error: &SnowflakeError| {
        failure_outcome(
            format,
            COMMAND,
            CONTRACT,
            request_id.clone(),
            profile.clone(),
            error,
        )
    };
    let usage = |message: String| SnowflakeError::new(SnowflakeErrorCode::UsageError, message);
    if profile.is_empty() {
        return fail(&usage(
            "Missing --profile for `text index`. Pass --profile <profile> or set FRANKEN_SNOWFLAKE_DEFAULT_PROFILE.".to_owned(),
        ));
    }
    let Some(name) = spec.name.clone() else {
        return fail(&usage(
            "Missing --name <index> for `text index`.".to_owned(),
        ));
    };
    if let Err(message) = validate_index_name(&name) {
        return fail(&usage(message));
    }
    if spec.columns.is_empty() {
        return fail(&usage(
            "Name the text to index with --column <COL> (repeat it for several columns)."
                .to_owned(),
        ));
    }
    let Some(sql) = spec.sql.clone() else {
        return fail(&usage(
            "Missing --sql <select> for `text index`.".to_owned(),
        ));
    };
    if !crate::is_select_like(&sql) || crate::has_multiple_statements(&sql) {
        return fail(&SnowflakeError::new(
            SnowflakeErrorCode::MutationRefused,
            "text index only indexes a single read statement (SELECT/WITH/SHOW/DESCRIBE/EXPLAIN)",
        ));
    }
    let conn = match LiveConn::resolve(&profile, &SessionOverrides::default()) {
        Ok(conn) => conn.tagged(COMMAND, &request_id),
        Err(error) => return fail(&error),
    };
    let max_rows = match export_max_rows(spec.max_rows.as_deref(), &profile) {
        Ok(max_rows) => max_rows,
        Err(error) => return fail(&error),
    };
    let request_options = QueryRequestOptions {
        row_cap: Some(max_rows.saturating_add(1)),
        ..QueryRequestOptions::default()
    };
    let rows = match execute(&conn, &sql, request_options) {
        Ok(rows) => rows,
        Err(error) => {
            return with_terminal_receipt(fail(&error), COMMAND, &conn, &request_id, &sql, &error);
        }
    };
    if rows.rows.len() > max_rows {
        return fail(&max_rows_error(max_rows));
    }
    let find = |wanted: &str| {
        rows.columns
            .iter()
            .position(|column| column.name.eq_ignore_ascii_case(wanted))
    };
    let mut unknown = Vec::new();
    let mut text_columns: Vec<(usize, String)> = Vec::new();
    for wanted in &spec.columns {
        match find(wanted) {
            Some(index) if !text_columns.iter().any(|(seen, _)| *seen == index) => {
                text_columns.push((index, rows.columns[index].name.clone()));
            }
            Some(_) => {}
            None => unknown.push(wanted.clone()),
        }
    }
    let id_column = match spec.id_column.as_deref() {
        None => None,
        Some(wanted) => match find(wanted) {
            Some(index) => Some(index),
            None => {
                unknown.push(wanted.to_owned());
                None
            }
        },
    };
    let (receipt_hash, mut warnings) = record_receipt(
        COMMAND,
        &conn,
        &request_id,
        &sql,
        &rows,
        if unknown.is_empty() {
            "text_indexed"
        } else {
            "text_index_refused"
        },
        serde_json::json!({ "index": name, "columns": spec.columns }),
    );
    if !unknown.is_empty() {
        let available: Vec<&str> = rows
            .columns
            .iter()
            .map(|column| column.name.as_str())
            .collect();
        let mut outcome = fail(&usage(format!(
            "the result has no column {}; it has {}",
            unknown
                .iter()
                .map(|name| format!("`{name}`"))
                .collect::<Vec<_>>()
                .join(", "),
            available.join(", ")
        )));
        if let (crate::Body::Envelope { envelope, .. }, Some(hash)) =
            (&mut outcome.body, receipt_hash.as_deref())
        {
            // The rows are in Snowflake's result cache: re-read, don't re-run.
            envelope.safe_next_commands = vec![format!(
                "franken-snowflake receipt refetch {hash} --profile {profile} --json"
            )];
            envelope.receipt_hash = Some(hash.to_owned());
        }
        return outcome;
    }
    let Some(receipt) = receipt_hash.clone() else {
        return fail(&SnowflakeError::new(
            SnowflakeErrorCode::CacheError,
            "the receipt was not recorded, and every indexed document must name one",
        ));
    };
    let source = TextSourceRef::QueryResult {
        receipt_hash: ReceiptHash::new(receipt.clone()),
        statement_handle: Some(StatementHandle::new(rows.statement_handle.clone())),
        query_id: Some(QueryId::new(rows.statement_handle.clone())),
        dataset_id: None,
        object_ref_redacted: None,
    };
    // Query text carries no rights label of its own: fail closed.
    let chunks = chunks_from_rows(
        &source,
        &text_columns,
        id_column,
        &rows.rows,
        RightsClass::Restricted,
    );
    let manifest = TextIndexManifest {
        schema: TEXT_INDEX_SCHEMA.to_owned(),
        name: name.clone(),
        version: String::new(),
        profile_id: profile.clone(),
        receipt_hash: receipt.clone(),
        statement_handle: rows.statement_handle.clone(),
        sql_preview_redacted: crate::compact_sql(&redact(&sql)),
        columns: text_columns.iter().map(|(_, name)| name.clone()).collect(),
        id_column: id_column.map(|index| rows.columns[index].name.clone()),
        rows: rows.rows.len() as u64,
        documents: 0,
        created_at_ms: local_store::now_unix_ms(),
        engine: TEXT_INDEX_ENGINE.to_owned(),
    };
    let built = match build_index(manifest.clone(), &chunks) {
        Ok(built) => built,
        Err(message) => {
            return fail(&SnowflakeError::new(
                SnowflakeErrorCode::CacheError,
                format!("text index `{name}` was not written: {message}"),
            ));
        }
    };
    if chunks.is_empty() {
        warnings.push(json_string(format!(
            "no cell of {} held text; the index is empty",
            manifest.columns.join(", ")
        )));
    }
    let published = TextIndexManifest {
        version: built.version.clone(),
        documents: chunks.len() as u64,
        ..manifest
    };
    let mut envelope = base_envelope(
        true,
        "success",
        COMMAND,
        CONTRACT,
        request_id,
        json_object(vec![
            ("index", json_string(name.clone())),
            ("replaced_version", option_json(built.replaced_version)),
            (
                "directory",
                json_string(redact(&built.directory.to_string_lossy()).into_owned()),
            ),
            ("source", manifest_json(&published)),
        ]),
    );
    stamp_live(&mut envelope, &profile, &rows, receipt_hash.clone());
    envelope.warnings = warnings;
    envelope.safe_next_commands = vec![
        format!("franken-snowflake text search {name} \"<words>\" --json"),
        receipt_show_command(receipt_hash.as_deref()),
    ];
    crate::Outcome {
        status: CoreExitCode::Success,
        body: Body::Envelope { envelope, format },
    }
}

/// Writes a streaming CSV/JSONL export as rows arrive; refuses once the
/// export would pass `--max-rows` (the driver then cancels the statement).
#[derive(Clone, Copy)]
struct TextExportOptions {
    format: TextFormat,
    compression: TextCompression,
}

struct ExportSink {
    passive: bool,
    wire_preserving: bool,
    options: TextExportOptions,
    file: Option<crate::export_path::ArtifactFile>,
    writer: Option<StreamingTextExport<crate::export_path::ArtifactFile>>,
    max_rows: usize,
}

impl ExportSink {
    fn ensure_writer(
        &mut self,
        result_set: &ResultSet,
    ) -> Result<&mut StreamingTextExport<crate::export_path::ArtifactFile>, SnowflakeError> {
        validate_export_result(result_set, self.passive)?;
        let total_rows = u64::try_from(result_set.result_set_meta_data.num_rows).map_err(|_| {
            SnowflakeError::new(
                SnowflakeErrorCode::UpstreamError,
                "the export result reported a negative row count",
            )
        })?;
        if total_rows > u64::try_from(self.max_rows).unwrap_or(u64::MAX) {
            return Err(max_rows_error(self.max_rows));
        }
        let export_error = |error: franken_snowflake_export::ExportError| {
            SnowflakeError::new(
                SnowflakeErrorCode::UsageError,
                format!("local export failed: {error}"),
            )
        };
        if self.writer.is_none() {
            let columns = result_set
                .result_set_meta_data
                .row_type
                .iter()
                .map(|column| export_column(column, self.wire_preserving))
                .collect();
            let Some(file) = self.file.take() else {
                return Err(SnowflakeError::new(
                    SnowflakeErrorCode::Internal,
                    "the export file is already in use",
                ));
            };
            self.writer = Some(
                StreamingTextExport::with_compression(
                    self.options.format,
                    columns,
                    file,
                    self.options.compression,
                )
                .map_err(export_error)?,
            );
        }
        self.writer.as_mut().ok_or_else(|| {
            SnowflakeError::new(SnowflakeErrorCode::Internal, "the export writer is missing")
        })
    }
}

impl RowSink for ExportSink {
    fn prefers_raw_partitions(&self) -> bool {
        true
    }

    fn accept(
        &mut self,
        result_set: &ResultSet,
        rows: Vec<Vec<Option<String>>>,
    ) -> Result<(), SnowflakeError> {
        let max_rows = self.max_rows;
        let writer = self.ensure_writer(result_set)?;
        let written = usize::try_from(writer.rows_written()).unwrap_or(usize::MAX);
        if written.saturating_add(rows.len()) > max_rows {
            return Err(max_rows_error(max_rows));
        }
        writer.write_rows(&rows).map_err(|error| {
            SnowflakeError::new(
                SnowflakeErrorCode::UsageError,
                format!("local export failed: {error}"),
            )
        })
    }

    fn accept_raw_partitions(
        &mut self,
        result_set: &ResultSet,
        raw_partitions: &[Vec<u8>],
        row_count: usize,
    ) -> Option<Result<(), SnowflakeError>> {
        let max_rows = self.max_rows;
        let writer = match self.ensure_writer(result_set) {
            Ok(writer) => writer,
            Err(error) => return Some(Err(error)),
        };
        let written = usize::try_from(writer.rows_written()).unwrap_or(usize::MAX);
        if written.saturating_add(row_count) > max_rows {
            return Some(Err(max_rows_error(max_rows)));
        }
        let before = writer.rows_written();
        for partition_bytes in raw_partitions {
            if let Err(error) = writer.write_raw_partition(partition_bytes) {
                return Some(Err(SnowflakeError::new(
                    SnowflakeErrorCode::UsageError,
                    format!("local export failed: {error}"),
                )));
            }
        }
        if writer.rows_written().checked_sub(before)
            != Some(u64::try_from(row_count).unwrap_or(u64::MAX))
        {
            return Some(Err(SnowflakeError::new(
                SnowflakeErrorCode::UpstreamError,
                "the export partition row count disagrees with the delivered result",
            )));
        }
        Some(Ok(()))
    }
}

/// [`execute`], handing rows to `sink` as each fetch window completes; the
/// returned rows carry the metadata only. The sink is owned so it can ride
/// into the runtime and come back.
fn execute_streaming<S: RowSink + 'static>(
    conn: &LiveConn,
    sql: &str,
    options: QueryRequestOptions,
    sink: S,
) -> Result<(LiveRows, S), SnowflakeError> {
    let result_byte_cap = options.result_byte_cap.unwrap_or(conn.result_byte_cap);
    let fixed_request_id = options.sql_api_request_id.clone();
    let request = build_request(conn, sql, options);
    let identity = request_identity(conn, &request);
    let query_tag = request
        .parameters
        .as_ref()
        .and_then(|parameters| parameters.get("QUERY_TAG"))
        .cloned();
    let sql_api_request_id = fixed_request_id.unwrap_or_else(unique_request_id);
    LAST_RUN.with(RefCell::take);
    #[cfg(test)]
    if let Some(script) = &conn.script {
        let mut sink = sink;
        let plan = PollPlan::with_max_polls(conn.max_polls)
            .with_result_byte_cap(Some(result_byte_cap))
            .with_execution_timeout(conn.execution_timeout())
            .with_cost_quota(statement_cost_quota(conn, &identity, query_tag.as_deref())?);
        let outcome = script.execute(request, plan, &sql_api_request_id);
        LAST_RUN.with(|slot| {
            let mut facts = slot.borrow_mut();
            facts.request_identity = Some(identity.clone());
            facts.query_tag = query_tag.clone();
        });
        let (mut done, stats, id) = outcome?;
        let raw_partitions = std::mem::take(&mut done.raw_partitions);
        let rows = std::mem::take(&mut done.rows);
        let delivered = if !raw_partitions.is_empty() {
            sink.accept_raw_partitions(&done.result_set, &raw_partitions, rows.len())
        } else {
            None
        };
        delivered.unwrap_or_else(|| sink.accept(&done.result_set, rows))?;
        let mut live = into_rows(done, stats, id);
        live.query_tag = query_tag;
        live.request_identity = Some(identity);
        return Ok((live, sink));
    }
    let params = SubmitQueryParams {
        request_id: Some(sql_api_request_id.clone()),
        retry: true,
        asynchronous: false,
        nullable: None,
    };
    let poll_plan = PollPlan::with_max_polls(conn.max_polls)
        .with_partition_concurrency(conn.partition_concurrency)
        .with_result_byte_cap(Some(result_byte_cap))
        .with_execution_timeout(conn.execution_timeout())
        .with_cost_quota(statement_cost_quota(conn, &identity, query_tag.as_deref())?);
    let progress = conn.progress;
    let observer_request_id = sql_api_request_id.clone();
    let observer_identity = identity.clone();
    let observer_query_tag = query_tag.clone();
    let (outcome, stats, sink, facts) =
        with_runtime(conn, Some(result_byte_cap), move |cx, client, auth| {
            Box::pin(async move {
                let transport_cx = franken_snowflake_core::capabilities::narrow_to_transport(cx);
                let mut sink = sink;
                let mut observer = RunObserver::for_request(progress, observer_request_id)
                    .with_request_identity(observer_identity, observer_query_tag);
                let hooks = StatementHooks {
                    sink: Some(&mut sink),
                    observer: Some(&mut observer),
                };
                let (outcome, stats) = run_read_statement_with_transport_cx(
                    &transport_cx,
                    client,
                    auth,
                    request,
                    params,
                    poll_plan,
                    hooks,
                )
                .await;
                Ok((outcome, stats, sink, observer.facts))
            })
        })?;
    LAST_RUN.with(|slot| {
        *slot.borrow_mut() = RunFacts { stats, ..facts };
    });
    let done = outcome_into_result(outcome, "the statement", true)?;
    let mut live = into_rows(done, stats, sql_api_request_id);
    live.query_tag = query_tag;
    live.request_identity = Some(identity);
    Ok((live, sink))
}

/// Stream a CSV/JSONL export into `file` and commit it; the receipt's content
/// address covers exactly the bytes written.
fn stream_text_export(
    conn: &LiveConn,
    query: ExportQuery<'_>,
    file: crate::export_path::ArtifactFile,
    options: TextExportOptions,
    max_rows: usize,
    target_label: &str,
    created_at_ms: u64,
) -> Result<(LiveRows, ExportReceipt, String), SnowflakeError> {
    let passive = query.is_passive();
    let wire_preserving = query.wire_preserving();
    let deadline = query.publication_deadline();
    let sink = ExportSink {
        passive,
        wire_preserving,
        options,
        file: Some(file),
        writer: None,
        max_rows,
    };
    let (rows, sink) = execute_export_streaming(conn, query, sink)?;
    let Some(writer) = sink.writer else {
        return Err(SnowflakeError::new(
            SnowflakeErrorCode::Internal,
            "the statement completed without result metadata",
        ));
    };
    if rows.completed.is_partial()
        || u64::try_from(rows.total_rows).ok() != Some(writer.rows_written())
    {
        return Err(SnowflakeError::new(
            SnowflakeErrorCode::UpstreamError,
            "the text export did not receive the complete result; no artifact was published",
        ));
    }
    export_fetch::publication_checkpoint(deadline)?;
    let (file, receipt, log_line) = writer
        .finish(target_label.to_owned(), created_at_ms)
        .map_err(|error| {
            SnowflakeError::new(
                SnowflakeErrorCode::UsageError,
                format!("local export failed: {error}"),
            )
        })?;
    export_fetch::commit_artifact(file, deadline, target_label)?;
    Ok((rows, receipt, log_line))
}

// ---------------------------------------------------------------------------
// profile doctor --online
// ---------------------------------------------------------------------------

/// Attempt a real credential/connectivity probe for `profile doctor --online`:
/// run a minimal `SELECT CURRENT_VERSION()` and report whether it succeeded,
/// without ever reading or emitting a secret value. A missing credential handle
/// collapses to a typed error (exit 3), never a silent "healthy".
pub fn profile_doctor_online_outcome(
    format: OutputFormat,
    request_id: String,
    profile: String,
) -> crate::Outcome {
    const PROBE_SQL: &str = "SELECT CURRENT_VERSION() AS SNOWFLAKE_VERSION";
    let conn = match LiveConn::resolve(&profile, &SessionOverrides::default()) {
        Ok(conn) => conn.tagged("profile.doctor", &request_id),
        Err(error) => {
            return failure_outcome(
                format,
                "profile.doctor",
                "fsnow.profile.doctor.v1",
                request_id,
                profile,
                &error,
            );
        }
    };
    match execute(&conn, PROBE_SQL, QueryRequestOptions::default()) {
        Ok(rows) => {
            let version = rows
                .rows
                .first()
                .and_then(|row| row.first())
                .and_then(Clone::clone);
            let (receipt_hash, mut warnings) = record_receipt(
                "profile.doctor",
                &conn,
                &request_id,
                PROBE_SQL,
                &rows,
                "profile_probed",
                serde_json::json!({ "snowflake_version": version }),
            );
            let (credential, mut lifetime_warnings) = online_credential_lifetime(&conn);
            warnings.append(&mut lifetime_warnings);
            let prefix = crate::profile_env_prefix(&profile);
            let flag = |key: &str| {
                env_value(&format!("{prefix}_{key}"))
                    .is_some_and(|value| value.eq_ignore_ascii_case("true"))
            };
            let (role_privileges, mut role_warnings, refusal) = role_verdict(
                &role_write_check(&conn),
                !flag("WRITE_ENABLED"),
                flag("READ_ONLY_EXPECTED"),
            );
            if let Some(error) = refusal {
                return failure_outcome(
                    format,
                    "profile.doctor",
                    "fsnow.profile.doctor.v1",
                    request_id,
                    profile,
                    &error,
                );
            }
            warnings.append(&mut role_warnings);
            probe_success(
                format,
                request_id,
                profile,
                version,
                &rows,
                receipt_hash,
                warnings,
                credential,
                role_privileges,
            )
        }
        Err(error) => with_terminal_receipt(
            failure_outcome(
                format,
                "profile.doctor",
                "fsnow.profile.doctor.v1",
                request_id.clone(),
                profile,
                &error,
            ),
            "profile.doctor",
            &conn,
            &request_id,
            PROBE_SQL,
            &error,
        ),
    }
}

/// The credential's remaining lifetime as far as it can be known online
/// (reality-check bead C5): the resolved credential's own lifetime (a JWT
/// OAuth bearer's `exp`, the key-pair validity cap) and, for the PAT lane, the
/// user's tokens from `SHOW USER PROGRAMMATIC ACCESS TOKENS`
/// (docs.snowflake.com/en/sql-reference/sql/show-user-programmatic-access-tokens,
/// consulted 2026-09-24; the secret is never returned, so the one this profile
/// uses cannot be singled out and the soonest active expiry is reported).
fn online_credential_lifetime(conn: &LiveConn) -> (Json, Vec<Json>) {
    let now = now_unix_seconds();
    let mut fields = Vec::new();
    let mut warnings = Vec::new();
    if let Ok(mechanism) =
        conn.auth_profile
            .resolve(&ProcessSecretResolver, &conn.account, &conn.user)
    {
        let (lifetime, mut found) = lifetime_findings(&mechanism.lifetime(), now);
        fields.push(("credential", lifetime));
        warnings.append(&mut found);
    }
    if matches!(conn.auth_profile, AuthProfile::Pat { .. }) {
        match execute(
            conn,
            "SHOW USER PROGRAMMATIC ACCESS TOKENS",
            QueryRequestOptions::default(),
        ) {
            Ok(rows) => {
                let (tokens, mut found) = pat_token_findings(&rows, now);
                fields.push(("programmatic_access_tokens", tokens));
                warnings.append(&mut found);
            }
            Err(error) => fields.push((
                "programmatic_access_tokens",
                json_string(format!(
                    "not listed ({}): the role may not run SHOW USER PROGRAMMATIC ACCESS TOKENS",
                    error.stable_code()
                )),
            )),
        }
    }
    (json_object(fields), warnings)
}

/// How many roles the grant walk visits before it reports `partial`.
const ROLE_WALK_LIMIT: usize = 8;

/// What `SHOW GRANTS TO ROLE` says the profile's role (and the roles granted to
/// it) may do.
#[derive(Debug, Default)]
struct RoleCheck {
    role: Option<String>,
    /// Write-capable grants, e.g. `INSERT on TABLE DB.S.T (via LOADER)`.
    write_grants: Vec<String>,
    roles_checked: Vec<String>,
    /// The walk stopped at [`ROLE_WALK_LIMIT`] with roles left unvisited.
    partial: bool,
    /// Why the check could not run (the role may not see its own grants).
    error: Option<String>,
}

/// Privileges that let a role change data or objects.
fn is_write_capable_privilege(privilege: &str) -> bool {
    let privilege = privilege.trim().to_ascii_uppercase();
    matches!(
        privilege.as_str(),
        "INSERT"
            | "UPDATE"
            | "DELETE"
            | "TRUNCATE"
            | "OWNERSHIP"
            | "ALL"
            | "ALL PRIVILEGES"
            | "EXECUTE TASK"
    ) || privilege.starts_with("CREATE ")
        || privilege.starts_with("APPLY ")
}

/// A role name as a quoted identifier (SHOW takes no bind variables).
fn quoted_identifier(name: &str) -> String {
    format!("\"{}\"", name.replace('"', "\"\""))
}

/// Walk `SHOW GRANTS TO ROLE` from `CURRENT_ROLE()` through the roles granted
/// to it (reality-check bead oj0.25; the enforceable read-only guard is
/// Snowflake's RBAC, not the client-side SQL classifier). Columns per
/// docs.snowflake.com/en/sql-reference/sql/show-grants (consulted 2026-09-24):
/// privilege, granted_on, name.
fn role_write_check(conn: &LiveConn) -> RoleCheck {
    let mut check = RoleCheck::default();
    let current = match execute(
        conn,
        "SELECT CURRENT_ROLE()",
        QueryRequestOptions::default(),
    ) {
        Ok(rows) => rows
            .rows
            .first()
            .and_then(|row| row.first())
            .cloned()
            .flatten(),
        Err(error) => {
            check.error = Some(format!("CURRENT_ROLE() failed ({})", error.stable_code()));
            return check;
        }
    };
    let Some(current) = current else {
        check.error = Some("the session has no current role".to_owned());
        return check;
    };
    check.role = Some(current.clone());
    let mut pending = vec![current];
    while let Some(role) = pending.pop() {
        if check.roles_checked.contains(&role) {
            continue;
        }
        if check.roles_checked.len() >= ROLE_WALK_LIMIT {
            check.partial = true;
            break;
        }
        let sql = format!("SHOW GRANTS TO ROLE {}", quoted_identifier(&role));
        let rows = match execute(conn, &sql, QueryRequestOptions::default()) {
            Ok(rows) => rows,
            Err(error) => {
                check.error = Some(format!(
                    "SHOW GRANTS TO ROLE {role} failed ({})",
                    error.stable_code()
                ));
                return check;
            }
        };
        let column = |name: &str| {
            rows.columns
                .iter()
                .position(|column| column.name.eq_ignore_ascii_case(name))
        };
        let (Some(privilege_at), Some(granted_on_at), Some(name_at)) =
            (column("privilege"), column("granted_on"), column("name"))
        else {
            check.error = Some("unrecognized SHOW GRANTS columns".to_owned());
            return check;
        };
        let via = if check.roles_checked.is_empty() {
            String::new()
        } else {
            format!(" (via {role})")
        };
        for row in &rows.rows {
            let cell = |at: usize| row.get(at).cloned().flatten().unwrap_or_default();
            let (privilege, granted_on, name) =
                (cell(privilege_at), cell(granted_on_at), cell(name_at));
            if granted_on.eq_ignore_ascii_case("ROLE") && privilege.eq_ignore_ascii_case("USAGE") {
                pending.push(name);
            } else if is_write_capable_privilege(&privilege) {
                check
                    .write_grants
                    .push(format!("{privilege} on {granted_on} {name}{via}"));
            }
        }
        check.roles_checked.push(role);
    }
    check
}

/// The doctor's reading of a [`RoleCheck`]: the `role_privileges` field, the
/// warnings, and a refusal when the profile expects a read-only role
/// (`<PREFIX>_READ_ONLY_EXPECTED=true`) but the role can write or the check
/// could not prove otherwise.
fn role_verdict(
    check: &RoleCheck,
    read_profile: bool,
    read_only_expected: bool,
) -> (Json, Vec<Json>, Option<SnowflakeError>) {
    let write_capable = if check.write_grants.is_empty() {
        if check.error.is_some() || check.partial {
            Json::Null
        } else {
            Json::Bool(false)
        }
    } else {
        Json::Bool(true)
    };
    let data = json_object(vec![
        ("role", option_json(check.role.clone())),
        ("write_capable", write_capable),
        (
            "write_grants",
            json_array(
                check
                    .write_grants
                    .iter()
                    .take(10)
                    .map(|grant| json_string(grant.clone()))
                    .collect(),
            ),
        ),
        (
            "roles_checked",
            json_array(
                check
                    .roles_checked
                    .iter()
                    .map(|role| json_string(role.clone()))
                    .collect(),
            ),
        ),
        ("partial", Json::Bool(check.partial)),
        ("note", option_json(check.error.clone())),
    ]);
    let role = check.role.clone().unwrap_or_else(|| "?".to_owned());
    let mut warnings = Vec::new();
    let mut problem = None;
    if !check.write_grants.is_empty() && (read_profile || read_only_expected) {
        let shown: Vec<&str> = check
            .write_grants
            .iter()
            .take(3)
            .map(String::as_str)
            .collect();
        problem = Some(format!(
            "this read profile's role `{role}` can mutate data ({}{}); give read profiles a read-only role",
            shown.join(", "),
            if check.write_grants.len() > 3 {
                ", ..."
            } else {
                ""
            }
        ));
    } else if read_only_expected && (check.error.is_some() || check.partial) {
        problem = Some(format!(
            "READ_ONLY_EXPECTED is set but the grants of role `{role}` could not be fully checked ({})",
            check
                .error
                .clone()
                .unwrap_or_else(|| format!("more than {ROLE_WALK_LIMIT} roles"))
        ));
    }
    let refusal = match problem {
        Some(message) if read_only_expected => Some(SnowflakeError::new(
            SnowflakeErrorCode::ProfileInvalid,
            message,
        )),
        Some(message) => {
            warnings.push(json_string(message));
            None
        }
        None => None,
    };
    (data, warnings, refusal)
}

/// Remaining lifetime of a resolved credential, with a warning when it is
/// short: OAuth under 10 minutes, a PAT within 2 days, or a key-pair JWT
/// validity above Snowflake's cap.
fn lifetime_findings(lifetime: &CredentialLifetime, now: i64) -> (Json, Vec<Json>) {
    let remaining = lifetime.seconds_until_expiry(now);
    let mut warnings = Vec::new();
    match (lifetime.lane, remaining) {
        (AuthLane::OAuthBearer, Some(seconds)) if seconds <= 600 => {
            warnings.push(json_string(format!(
                "the OAuth access token expires in {} minute(s); this connector cannot refresh it",
                (seconds.max(0) + 59) / 60
            )));
        }
        _ => {
            if let Some(warning) = lifetime.doctor_warning_at(now) {
                warnings.push(json_string(warning.message));
            }
        }
    }
    let data = json_object(vec![
        ("lane", json_string(lifetime.lane.to_string())),
        (
            "expires_in_seconds",
            remaining.map_or(Json::Null, Json::Number),
        ),
    ]);
    (data, warnings)
}

/// Active tokens and the soonest expiry from `SHOW USER PROGRAMMATIC ACCESS
/// TOKENS`; a warning when an active token expires within 7 days. `expires_at`
/// is a jsonv2 timestamp (fractional epoch seconds).
fn pat_token_findings(rows: &LiveRows, now: i64) -> (Json, Vec<Json>) {
    let column = |name: &str| {
        rows.columns
            .iter()
            .position(|column| column.name.eq_ignore_ascii_case(name))
    };
    let (Some(name_at), Some(expires_at), Some(status_at)) =
        (column("name"), column("expires_at"), column("status"))
    else {
        return (
            json_string("unrecognized SHOW USER PROGRAMMATIC ACCESS TOKENS columns"),
            Vec::new(),
        );
    };
    let cell = |row: &Vec<Option<String>>, at: usize| row.get(at).cloned().flatten();
    let mut active: Vec<(String, i64)> = rows
        .rows
        .iter()
        .filter(|row| {
            cell(row, status_at).is_some_and(|status| status.eq_ignore_ascii_case("ACTIVE"))
        })
        .filter_map(|row| {
            let seconds = cell(row, expires_at)?.trim().parse::<f64>().ok()?;
            Some((
                cell(row, name_at).unwrap_or_default(),
                seconds.floor() as i64,
            ))
        })
        .collect();
    active.sort_by_key(|(_, expires)| *expires);
    let mut warnings = Vec::new();
    if let Some((name, expires)) = active.first()
        && expires - now <= 7 * 24 * 60 * 60
    {
        warnings.push(json_string(format!(
            "programmatic access token `{name}` expires in {} day(s); rotate the profile's PAT if it is this one",
            ((expires - now).max(0) + 86_399) / 86_400
        )));
    }
    let data = json_object(vec![
        (
            "active",
            Json::Number(i64::try_from(active.len()).unwrap_or(i64::MAX)),
        ),
        (
            "soonest_expiry_unix_seconds",
            active
                .first()
                .map_or(Json::Null, |(_, expires)| Json::Number(*expires)),
        ),
    ]);
    (data, warnings)
}

#[allow(clippy::too_many_arguments)]
fn probe_success(
    format: OutputFormat,
    request_id: String,
    profile: String,
    version: Option<String>,
    rows: &LiveRows,
    receipt_hash: Option<String>,
    warnings: Vec<Json>,
    credential_lifetime: Json,
    role_privileges: Json,
) -> crate::Outcome {
    let data = json_object(vec![
        ("profile_id", json_string(profile.clone())),
        ("live_probe_requested", Json::Bool(true)),
        ("live_probe_attempted", Json::Bool(true)),
        ("live_probe_ok", Json::Bool(true)),
        // The probe authenticates, so the credential was read (never emitted).
        ("secret_values_read", Json::Bool(true)),
        ("credential_lifetime", credential_lifetime),
        ("role_privileges", role_privileges),
        (
            "snowflake_version",
            match version {
                Some(value) => json_string(value),
                None => Json::Null,
            },
        ),
        (
            "redaction_policy",
            json_string("env var names only; token/private-key values are never emitted"),
        ),
    ]);
    let mut envelope = base_envelope(
        true,
        "success",
        "profile.doctor",
        "fsnow.profile.doctor.v1",
        request_id,
        data,
    );
    stamp_live(&mut envelope, &profile, rows, receipt_hash);
    envelope.warnings = warnings;
    envelope.safe_next_commands = vec![
        format!(
            "franken-snowflake catalog scan {profile} --database <db> --schema <schema> --json"
        ),
        format!("franken-snowflake query run --profile {profile} --sql <sql> --json"),
    ];
    crate::Outcome {
        status: CoreExitCode::Success,
        body: Body::Envelope { envelope, format },
    }
}

// ---------------------------------------------------------------------------
// Shared: connection resolution, execution, receipts, envelopes
// ---------------------------------------------------------------------------

/// Resolve only the settings an operation can use. Recovering an existing
/// statement must remain possible when unrelated execution settings are invalid.
#[derive(Clone, Copy)]
enum LiveOperation {
    Execute,
    CatalogMetadata,
    QueryHandle,
    ExportHandle { result_byte_cap: u64 },
    CancelHandle,
}

/// A profile's resolved live connection inputs (no secret values; the PAT/key is
/// referenced only through a `SecretSource` resolved at request time).
struct LiveConn {
    profile: String,
    account: String,
    user: String,
    warehouse: String,
    database: Option<String>,
    schema: Option<String>,
    role: Option<String>,
    statement_timeout_seconds: u32,
    endpoint: SnowflakeEndpoint,
    /// `<PREFIX>_CA_BUNDLE`: verify the server against this PEM bundle instead
    /// of the OS trust store (a TLS-intercepting proxy's CA).
    tls_roots: TlsRootPolicy,
    auth_profile: AuthProfile,
    max_polls: u32,
    /// Aggregate result transfer bound (<PREFIX>_MAX_RESULT_BYTES).
    result_byte_cap: u64,
    /// Partition fetch window (`<PREFIX>_PARTITION_CONCURRENCY`, default 4).
    partition_concurrency: usize,
    /// `<PREFIX>_QUERY_TAG`: generated per invocation (unset), fixed, or off.
    query_tag_policy: QueryTagPolicy,
    /// The QUERY_TAG every statement of this invocation carries unless the
    /// request sets its own (`--query-tag`, the dataset planner); set by
    /// [`LiveConn::tagged`].
    query_tag: Option<String>,
    /// `--progress`: NDJSON progress events on stderr (reality-check bead E5).
    progress: bool,
    /// `<PREFIX>_MAX_CREDITS`: the advisory credit cap per request, in
    /// millionths of a credit (reality-check bead E3).
    max_microcredits: Option<u64>,
    /// `<PREFIX>_WAREHOUSE_CREDITS_PER_HOUR`: the warehouse's rate when the
    /// profile states it (else `SHOW WAREHOUSES` supplies it), in millionths.
    microcredits_per_hour: Option<u64>,
    /// The resolved credit cap, looked up once per invocation.
    cost_quota: std::cell::OnceCell<Result<Option<CostQuota>, SnowflakeError>>,
    /// Test-only: answers every `execute_request` from a script instead of the
    /// SQL API (see `test_support`). Always `None` in production builds.
    #[cfg(test)]
    script: Option<test_support::Script>,
}

impl LiveConn {
    /// Bind catalog metadata to its configured source and authority. Credential
    /// rotation, warehouse selection and row/time budgets do not change that
    /// identity. Database/schema are carried by each fully qualified dataset.
    /// An array makes the hash independent of serde_json's map feature flags.
    /// No raw account/user/role values or credential material are persisted.
    fn catalog_profile_fingerprint(&self) -> String {
        let canonical = serde_json::json!([
            "fsnow.catalog_target.v1",
            self.account,
            self.user,
            self.role,
        ]);
        format!(
            "catalog-target-v1:{}",
            local_store::blake3_hex(&canonical.to_string())
        )
    }

    /// A profile label is mutable configuration, not proof that the current
    /// connection addresses the source whose columns and axes were discovered.
    /// Refuse before any query or advisory warehouse probe when that binding
    /// changed or when an older snapshot never recorded it.
    fn require_catalog_target(&self, expected: &str) -> Result<(), SnowflakeError> {
        if expected == self.catalog_profile_fingerprint() {
            return Ok(());
        }
        let reason = if expected.starts_with("catalog-target-v1:") {
            "the profile's account, user or role differs from the cached catalog source"
        } else {
            "the cached catalog predates source binding and cannot identify its account, user and role"
        };
        let mut error = SnowflakeError::new(
            SnowflakeErrorCode::MetadataError,
            format!(
                "{reason}; remove conflicting session overrides or configure the intended profile settings and rescan before executing a catalog-derived query"
            ),
        );
        let mut command = format!(
            "franken-snowflake catalog scan {} --database {}",
            crate::shell_argument(&self.profile),
            crate::shell_argument(self.database.as_deref().unwrap_or("<db>")),
        );
        if let Some(schema) = &self.schema {
            command.push_str(&format!(" --schema {}", crate::shell_argument(schema)));
        }
        command.push_str(" --json");
        error.safe_next_commands = vec![command.clone()];
        error.repair_commands = vec![command];
        Err(error)
    }

    /// The settings used by this connection, without any credential material.
    /// Confirmation verification uses this same instance before submission.
    fn confirmation_target(&self) -> local_store::WriteConfirmationTarget {
        local_store::WriteConfirmationTarget {
            account: Some(self.account.clone()),
            user: Some(self.user.clone()),
            warehouse: Some(self.warehouse.clone()),
            database: self.database.clone(),
            schema: self.schema.clone(),
            role: self.role.clone(),
        }
    }

    /// The client-side execution bound: the statement timeout plus a margin
    /// (`0`, Snowflake's "no limit", sets none).
    fn execution_timeout(&self) -> Option<Duration> {
        self.execution_timeout_for(1)
    }

    /// The credit cap for this invocation's requests: `None` unless the profile
    /// sets `MAX_CREDITS`. The warehouse's rate is the profile's
    /// `WAREHOUSE_CREDITS_PER_HOUR` or, once per invocation, `SHOW WAREHOUSES`
    /// (which also says whether the warehouse is suspended, i.e. whether the
    /// run pays the resume minimum). A stated rate assumes a running warehouse.
    fn cost_quota(&self) -> Result<Option<CostQuota>, SnowflakeError> {
        self.cost_quota
            .get_or_init(|| {
                let Some(max_microcredits) = self.max_microcredits else {
                    return Ok(None);
                };
                let (microcredits_per_hour, resumes_warehouse) = match self.microcredits_per_hour {
                    Some(rate) => (rate, false),
                    None => warehouse_rate(self)?,
                };
                Ok(Some(CostQuota {
                    microcredits_per_hour,
                    max_microcredits,
                    resumes_warehouse,
                }))
            })
            .clone()
    }

    /// The bound for a request running `statements` statements one after
    /// another (a multi-statement batch's parent spans all of them): the
    /// statement timeout for each, plus one margin.
    fn execution_timeout_for(&self, statements: usize) -> Option<Duration> {
        (self.statement_timeout_seconds > 0).then(|| {
            let statements = u32::try_from(statements.max(1)).unwrap_or(u32::MAX);
            Duration::from_secs(u64::from(self.statement_timeout_seconds))
                .saturating_mul(statements)
                + CLIENT_DEADLINE_MARGIN
        })
    }

    fn resolve(profile: &str, overrides: &SessionOverrides) -> Result<Self, SnowflakeError> {
        Self::resolve_inner(profile, overrides, LiveOperation::Execute)
    }

    /// SHOW metadata submits an owned statement with role/tag/timeout policy,
    /// but needs neither a running warehouse nor a warehouse credit-rate probe.
    fn resolve_for_catalog(profile: &str) -> Result<Self, SnowflakeError> {
        Self::resolve_inner(
            profile,
            &SessionOverrides::default(),
            LiveOperation::CatalogMetadata,
        )
    }

    /// An existing statement's GET endpoint needs credentials, not a new
    /// warehouse/session. It cannot alter the original execution settings.
    fn resolve_for_handle(profile: &str) -> Result<Self, SnowflakeError> {
        Self::resolve_inner(
            profile,
            &SessionOverrides::default(),
            LiveOperation::QueryHandle,
        )
    }

    /// Export has already selected its own byte ceiling, which can override an
    /// invalid interactive query cap. It still uses the retrieval poll/window
    /// settings and the same authenticated transport as other handle GETs.
    fn resolve_for_export_handle(
        profile: &str,
        result_byte_cap: u64,
    ) -> Result<Self, SnowflakeError> {
        Self::resolve_inner(
            profile,
            &SessionOverrides::default(),
            LiveOperation::ExportHandle { result_byte_cap },
        )
    }

    /// Cancellation only needs authority and transport configuration. A broken
    /// query tag, credit budget or retrieval limit must never prevent its POST.
    fn resolve_for_cancel(profile: &str) -> Result<Self, SnowflakeError> {
        Self::resolve_inner(
            profile,
            &SessionOverrides::default(),
            LiveOperation::CancelHandle,
        )
    }

    fn resolve_inner(
        profile: &str,
        overrides: &SessionOverrides,
        operation: LiveOperation,
    ) -> Result<Self, SnowflakeError> {
        #[cfg(test)]
        if let Some(conn) = test_support::scripted_conn(profile, overrides) {
            return Ok(conn);
        }
        if !crate::is_valid_profile_id(profile) {
            return Err(SnowflakeError::new(
                SnowflakeErrorCode::ProfileInvalid,
                "profile id must be 1-128 ASCII letters, digits, dot, dash, or underscore",
            ));
        }
        let prefix = crate::profile_env_prefix(profile);
        let executes_statement = matches!(
            operation,
            LiveOperation::Execute | LiveOperation::CatalogMetadata
        );
        let uses_warehouse = matches!(operation, LiveOperation::Execute);
        let retrieves_results = !matches!(operation, LiveOperation::CancelHandle);

        let account = env_value(&name(&prefix, "ACCOUNT"));
        let user = env_value(&name(&prefix, "USER"));
        let auth_lane = env_value(&name(&prefix, "AUTH")).map(|value| value.to_ascii_lowercase());
        let warehouse = if uses_warehouse {
            overrides
                .warehouse
                .clone()
                .or_else(|| env_value(&name(&prefix, "WAREHOUSE")))
        } else {
            None
        };

        let mut missing = Vec::new();
        if account.is_none() {
            missing.push(name(&prefix, "ACCOUNT"));
        }
        if user.is_none() {
            missing.push(name(&prefix, "USER"));
        }
        if auth_lane.is_none() {
            missing.push(name(&prefix, "AUTH"));
        }
        if uses_warehouse && warehouse.is_none() {
            missing.push(name(&prefix, "WAREHOUSE"));
        }

        let lane = auth_lane.clone().unwrap_or_default();
        // Resolve the direct WIF protocol and exactly one source before opening
        // a socket or reading credentials. Legacy exchange settings are refused.
        let wif_config = if crate::wif_profile::is_wif_lane(&lane) {
            Some(crate::wif_profile::from_env(&prefix)?)
        } else {
            None
        };
        let secret_env = wif_config
            .as_ref()
            .map(|config| config.source_handle.clone())
            .or(crate::bearer_profile::from_env(&prefix, &lane)?
                .map(|handle| name(&prefix, handle.key)))
            .or_else(|| {
                matches!(lane.as_str(), "key_pair_jwt" | "jwt")
                    .then(|| name(&prefix, "PRIVATE_KEY_PEM"))
            });
        if let Some(secret_env) = &secret_env
            && env_value(secret_env).is_none()
        {
            missing.push(secret_env.clone());
        }
        if !missing.is_empty() {
            return Err(SnowflakeError::new(
                SnowflakeErrorCode::CredentialMissing,
                format!(
                    "missing required env handles for profile credentials: {}",
                    missing.join(", ")
                ),
            ));
        }
        if secret_env.is_none() {
            return Err(SnowflakeError::new(
                SnowflakeErrorCode::ProfileInvalid,
                format!(
                    "auth lane must be one of pat, oauth_bearer, key_pair_jwt, or workload_identity (got {lane})"
                ),
            ));
        }

        let account = account.unwrap_or_default();
        let endpoint = live_endpoint(&account).map_err(|error| {
            SnowflakeError::new(SnowflakeErrorCode::ProfileInvalid, error.message)
        })?;
        let tls_roots = env_value(&name(&prefix, "CA_BUNDLE"))
            .map_or(TlsRootPolicy::NativeRoots, |path| {
                TlsRootPolicy::ExplicitPemBundle(PathBuf::from(path))
            });
        let auth_profile = build_auth_profile(&prefix, &lane)?;
        let statement_timeout_seconds = if executes_statement {
            resolve_statement_timeout(
                overrides.statement_timeout,
                env_value(&name(&prefix, "STATEMENT_TIMEOUT_SECONDS")).as_deref(),
            )
        } else {
            crate::query_options::DEFAULT_STATEMENT_TIMEOUT_SECONDS
        };
        let result_byte_cap = match operation {
            LiveOperation::Execute | LiveOperation::QueryHandle => {
                crate::query_options::result_byte_cap(profile, false)?
            }
            LiveOperation::CatalogMetadata => 8 * 1024 * 1024,
            LiveOperation::ExportHandle { result_byte_cap } => result_byte_cap,
            LiveOperation::CancelHandle => {
                franken_snowflake_core::guardrails::DEFAULT_MAX_RESULT_BYTES
            }
        };

        Ok(Self {
            profile: profile.to_owned(),
            account,
            user: user.unwrap_or_default(),
            warehouse: warehouse.unwrap_or_default(),
            database: if uses_warehouse {
                overrides
                    .database
                    .clone()
                    .or_else(|| env_value(&name(&prefix, "DATABASE")))
            } else {
                None
            },
            schema: if uses_warehouse {
                overrides
                    .schema
                    .clone()
                    .or_else(|| env_value(&name(&prefix, "SCHEMA")))
            } else {
                None
            },
            // Role is sent for owned statements and remains part of the
            // authority fingerprint for passive observation receipts.
            role: overrides
                .role
                .clone()
                .or_else(|| env_value(&name(&prefix, "ROLE"))),
            statement_timeout_seconds,
            endpoint,
            tls_roots,
            auth_profile,
            max_polls: if retrieves_results {
                env_u32(&name(&prefix, "MAX_POLLS")).unwrap_or(DEFAULT_MAX_POLLS)
            } else {
                DEFAULT_MAX_POLLS
            },
            result_byte_cap,
            partition_concurrency: if retrieves_results {
                env_u32(&name(&prefix, "PARTITION_CONCURRENCY"))
                    .and_then(|value| usize::try_from(value).ok())
                    .unwrap_or(DEFAULT_PARTITION_CONCURRENCY)
                    .clamp(1, MAX_PARTITION_CONCURRENCY)
            } else {
                DEFAULT_PARTITION_CONCURRENCY
            },
            query_tag_policy: if executes_statement {
                query_tag_policy(env_value(&name(&prefix, "QUERY_TAG")).as_deref())?
            } else {
                QueryTagPolicy::Off
            },
            query_tag: None,
            progress: false,
            max_microcredits: if uses_warehouse {
                env_microcredits(&name(&prefix, "MAX_CREDITS"))?
            } else {
                None
            },
            microcredits_per_hour: if uses_warehouse {
                env_microcredits(&name(&prefix, "WAREHOUSE_CREDITS_PER_HOUR"))?
            } else {
                None
            },
            cost_quota: std::cell::OnceCell::new(),
            #[cfg(test)]
            script: None,
        })
    }

    /// Report progress on stderr as NDJSON (`--progress`).
    fn with_progress(mut self, progress: bool) -> Self {
        self.progress = progress;
        self
    }

    /// Bind the invocation's default QUERY_TAG (reality-check bead L5), so
    /// Snowflake's query history ties each statement back to its envelope:
    /// `fsnow:<command_id>:<request_id>` unless the profile fixes or disables it.
    fn tagged(mut self, command_id: &str, request_id: &str) -> Self {
        self.query_tag = self.query_tag_policy.for_request(command_id, request_id);
        self
    }

    /// An explicit tag (`--query-tag`, the dataset planner's) replaces the
    /// default, so a failure receipt records the tag the statement ran with.
    fn with_statement_tag(mut self, tag: Option<&str>) -> Self {
        if let Some(tag) = tag {
            self.query_tag = Some(tag.to_owned());
        }
        self
    }
}

/// The resolved auth mechanism as the driver's [`AuthProvider`]: every request
/// re-derives its bearer (re-signing key-pair JWTs or reloading workload
/// attestations near expiry) and a `401` requests one bounded credential refresh.
struct MechanismAuth {
    mechanism: AuthMechanism,
}

impl AuthProvider for MechanismAuth {
    fn descriptor(&mut self) -> Result<AuthorizationDescriptor, SnowflakeError> {
        authorization_descriptor(&mut self.mechanism)
    }

    fn on_unauthorized(&mut self) -> Result<bool, SnowflakeError> {
        match self.mechanism.on_unauthorized_mid_poll(now_unix_seconds()) {
            ReauthDecision::ResignJwt { .. } | ReauthDecision::BearerRotated => Ok(true),
            ReauthDecision::ReauthRequired { .. } | ReauthDecision::NotRequired => Ok(false),
        }
    }
}

/// Run `body` inside a fresh Asupersync runtime with the resolved client + auth.
fn with_runtime<T, F>(
    conn: &LiveConn,
    result_byte_cap: Option<u64>,
    body: F,
) -> Result<T, SnowflakeError>
where
    F: for<'a> FnOnce(
        &'a Cx,
        &'a SnowflakeHttpClient,
        &'a mut MechanismAuth,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<T, SnowflakeError>> + 'a>,
    >,
{
    let runtime = RuntimeBuilder::current_thread().build().map_err(|error| {
        SnowflakeError::new(
            SnowflakeErrorCode::Internal,
            format!("failed to start the async runtime: {error}"),
        )
    })?;
    runtime.block_on(async move {
        let cx = Cx::current().ok_or_else(|| {
            SnowflakeError::new(
                SnowflakeErrorCode::Internal,
                "async runtime did not install an ambient context",
            )
        })?;
        let mut config = TransportConfig::new(conn.endpoint.clone());
        config.tls_roots = conn.tls_roots.clone();
        if let Some(cap) = result_byte_cap {
            config.limits.max_partition_uncompressed_bytes =
                config.limits.max_partition_uncompressed_bytes.min(cap);
        }
        let client = SnowflakeHttpClient::for_runtime(config).map_err(|error| {
            SnowflakeError::new(
                SnowflakeErrorCode::ProfileInvalid,
                format!("the profile's CA bundle was refused: {}", error.message),
            )
        })?;
        let client = match transcript_recorder(conn) {
            Some(recorder) => client.capturing(recorder),
            None => client,
        };
        let mechanism = conn
            .auth_profile
            .resolve(&ProcessSecretResolver, &conn.account, &conn.user)
            .map_err(authentication_error)?;
        let mut auth = MechanismAuth { mechanism };
        // Resolve once up front so a missing/invalid credential fails before
        // any request is built, with the same typed error as before.
        auth.descriptor()?;
        let _in_flight = InFlight::enter();
        cancel_on_signal(&cx, body(&cx, &client, &mut auth)).await
    })
}

/// The SQL API endpoint for a profile's account. Production builds accept only
/// a Snowflake host. A `testkit-endpoint` build (never a release) also accepts
/// a loopback `https://127.0.0.1:<port>`, and only when the run opts in with
/// `FRANKEN_SNOWFLAKE_TESTKIT_ENDPOINT=1`, so the socket e2e reaches its mock
/// while every other test keeps the production refusal.
fn live_endpoint(account: &str) -> Result<SnowflakeEndpoint, TransportError> {
    #[cfg(feature = "testkit-endpoint")]
    if SnowflakeEndpoint::parse(endpoint_url(account)).is_err()
        && env_value("FRANKEN_SNOWFLAKE_TESTKIT_ENDPOINT").as_deref() == Some("1")
        && let Ok(loopback) = SnowflakeEndpoint::parse_testkit_loopback(account)
    {
        return Ok(loopback);
    }
    SnowflakeEndpoint::parse(endpoint_url(account))
}

// ---------------------------------------------------------------------------
// Signals (reality-check bead E1)
// ---------------------------------------------------------------------------

/// How often an in-flight statement checks for a pending signal.
const SIGNAL_CHECK_INTERVAL: Duration = Duration::from_millis(100);

/// Process-wide signal state, installed on first use through signal-hook's
/// flag API (Asupersync's dispatcher is not used: it would keep SIGINT/SIGTERM
/// away from the default action for the rest of the process, so a long-lived
/// `mcp serve` could not be stopped with Ctrl-C).
///
/// - No statement in flight (`idle`): SIGINT/SIGTERM keep their default
///   action; the process ends as it always did.
/// - A statement in flight: the first signal only sets its pending flag, which
///   [`cancel_on_signal`] turns into a cancellation of the statement's `Cx`
///   (`User` for SIGINT, `Shutdown` for SIGTERM), so the driver fires the
///   SQL API remote cancel and the envelope says `cancelled`.
/// - A second signal while the first is pending exits at once (130 / 143).
struct SignalFlags {
    idle: Arc<AtomicBool>,
    interrupt: Arc<AtomicBool>,
    terminate: Arc<AtomicBool>,
    /// Statements in flight (`mcp serve --http` can run several at once).
    // Serialize the count transition with its signal disposition. Signal
    // handlers only access the atomic flags and never acquire this mutex.
    in_flight: Mutex<usize>,
}

static SIGNAL_FLAGS: OnceLock<Option<SignalFlags>> = OnceLock::new();

fn signal_flags() -> Option<&'static SignalFlags> {
    SIGNAL_FLAGS
        .get_or_init(|| {
            use signal_hook::consts::{SIGINT, SIGTERM};
            use signal_hook::flag;
            let flags = SignalFlags {
                idle: Arc::new(AtomicBool::new(true)),
                interrupt: Arc::new(AtomicBool::new(false)),
                terminate: Arc::new(AtomicBool::new(false)),
                in_flight: Mutex::new(0),
            };
            // Registration order matters: signal-hook runs the actions in order.
            for (signal, pending, status) in [
                (SIGINT, &flags.interrupt, 130),
                (SIGTERM, &flags.terminate, 143),
            ] {
                flag::register_conditional_default(signal, Arc::clone(&flags.idle)).ok()?;
                flag::register_conditional_shutdown(signal, status, Arc::clone(pending)).ok()?;
                flag::register(signal, Arc::clone(pending)).ok()?;
            }
            Some(flags)
        })
        .as_ref()
}

/// The exit status of a run that a signal cancelled: 130 after SIGINT, 143
/// after SIGTERM (the shell convention, so a script's `set -e` or loop stops
/// as it would for any interrupted command). `None` when no signal arrived;
/// never installs the handlers itself.
pub(crate) fn signal_exit_status() -> Option<u8> {
    let flags = SIGNAL_FLAGS.get().and_then(Option::as_ref)?;
    signal_status(
        flags.interrupt.load(Ordering::SeqCst),
        flags.terminate.load(Ordering::SeqCst),
    )
}

fn signal_status(interrupt: bool, terminate: bool) -> Option<u8> {
    if interrupt {
        Some(130)
    } else if terminate {
        Some(143)
    } else {
        None
    }
}

/// Marks a statement in flight for the signal handlers; restores the default
/// action when dropped (a panic unwinding through the runtime included).
struct InFlight<'a>(&'a SignalFlags);

impl InFlight<'static> {
    fn enter() -> Option<Self> {
        signal_flags().map(Self::register)
    }
}

impl<'a> InFlight<'a> {
    fn register(flags: &'a SignalFlags) -> Self {
        let mut count = flags.in_flight.lock().unwrap_or_else(|e| e.into_inner());
        if *count == 0 {
            // First statement in flight: forget signals from an idle period.
            flags.interrupt.store(false, Ordering::SeqCst);
            flags.terminate.store(false, Ordering::SeqCst);
            flags.idle.store(false, Ordering::SeqCst);
        }
        *count += 1;
        Self(flags)
    }
}

impl Drop for InFlight<'_> {
    fn drop(&mut self) {
        let mut count = self.0.in_flight.lock().unwrap_or_else(|e| e.into_inner());
        *count -= 1;
        if *count == 0 {
            self.0.idle.store(true, Ordering::SeqCst);
        }
    }
}

/// Reports whether the MCP request a statement serves was cancelled.
pub(crate) type CancelProbe = Arc<dyn Fn() -> bool + Send + Sync>;

thread_local! {
    /// The cancel probe of the MCP request or TUI query this thread is
    /// serving, if any.
    static EXTERNAL_CANCEL: RefCell<Option<CancelProbe>> = const { RefCell::new(None) };
}

/// Receives every driver event of the statements this thread runs (the TUI's
/// progress pane).
pub(crate) type ProgressSink = Arc<dyn Fn(&DriverEvent) + Send + Sync>;

thread_local! {
    /// The progress sink of the TUI query this thread is running, if any.
    static PROGRESS_SINK: RefCell<Option<ProgressSink>> = const { RefCell::new(None) };
}

/// Run `work` with `sink` receiving this thread's driver events.
#[cfg_attr(not(feature = "tui"), allow(dead_code))]
pub(crate) fn with_progress_sink<T>(sink: ProgressSink, work: impl FnOnce() -> T) -> T {
    struct Reset(Option<ProgressSink>);
    impl Drop for Reset {
        fn drop(&mut self) {
            let previous = self.0.take();
            PROGRESS_SINK.with(|slot| *slot.borrow_mut() = previous);
        }
    }
    let _reset = Reset(PROGRESS_SINK.with(|slot| slot.borrow_mut().replace(sink)));
    work()
}

/// Run `work` with `cancel` as this thread's external cancel probe.
#[cfg_attr(not(any(feature = "mcp", feature = "tui")), allow(dead_code))]
pub(crate) fn with_external_cancel<T>(cancel: CancelProbe, work: impl FnOnce() -> T) -> T {
    struct Reset(Option<CancelProbe>);
    impl Drop for Reset {
        fn drop(&mut self) {
            let previous = self.0.take();
            EXTERNAL_CANCEL.with(|slot| *slot.borrow_mut() = previous);
        }
    }
    let _reset = Reset(EXTERNAL_CANCEL.with(|slot| slot.borrow_mut().replace(cancel)));
    work()
}

/// Drive `work` to completion; a pending SIGINT/SIGTERM, or the external
/// cancel probe of an MCP request, cancels `cx` once.
async fn cancel_on_signal<T>(cx: &Cx, work: impl std::future::Future<Output = T>) -> T {
    static NEVER: AtomicBool = AtomicBool::new(false);
    let external = EXTERNAL_CANCEL.with(|slot| slot.borrow().clone());
    match signal_flags() {
        Some(flags) => {
            cancel_on_flags(cx, work, &flags.interrupt, &flags.terminate, external).await
        }
        None if external.is_some() => cancel_on_flags(cx, work, &NEVER, &NEVER, external).await,
        None => work.await,
    }
}

/// The signal-independent core of [`cancel_on_signal`] (unit-testable).
/// Check cancellation before every work poll, including the first: a ready
/// submission or result must not overtake an already-cancelled caller. Once
/// cancelled, keep driving the work so its remote cleanup can finish.
async fn cancel_on_flags<T>(
    cx: &Cx,
    work: impl std::future::Future<Output = T>,
    interrupt: &AtomicBool,
    terminate: &AtomicBool,
    external: Option<CancelProbe>,
) -> T {
    use std::task::Poll;
    let mut work = std::pin::pin!(work);
    let mut raised = false;
    loop {
        let tick = asupersync::time::sleep(cx.now_for_observability(), SIGNAL_CHECK_INTERVAL);
        let mut tick = std::pin::pin!(tick);
        let finished = std::future::poll_fn(|task| {
            if !raised {
                if interrupt.load(Ordering::SeqCst) {
                    cx.cancel_with(CancelKind::User, Some("interrupted (SIGINT)"));
                    signal_notice("SIGINT");
                    raised = true;
                } else if terminate.load(Ordering::SeqCst) {
                    cx.cancel_with(CancelKind::Shutdown, Some("terminated (SIGTERM)"));
                    signal_notice("SIGTERM");
                    raised = true;
                } else if external.as_ref().is_some_and(|cancelled| cancelled()) {
                    cx.cancel_with(
                        CancelKind::User,
                        Some("the request was cancelled (MCP cancellation or TUI Esc)"),
                    );
                    raised = true;
                }
            }
            if let Poll::Ready(value) = work.as_mut().poll(task) {
                return Poll::Ready(Some(value));
            }
            // Sleep is itself a cancellation point. Polling it after a cancel
            // would repeatedly finish the timer and spin here while cleanup
            // needs the runtime to drive I/O. Let the work's own wakeups resume
            // it instead, including when its Cx was cancelled elsewhere.
            if raised || cx.is_cancel_requested() {
                return Poll::Pending;
            }
            if tick.as_mut().poll(task).is_ready() {
                return Poll::Ready(None);
            }
            Poll::Pending
        })
        .await;
        if let Some(value) = finished {
            return value;
        }
    }
}

/// The first signal stops the local request and waits for its cleanup policy.
/// Owned statements may require remote cancellation; passive observations do
/// not. A second signal exits at once. Stdout keeps the envelope.
fn signal_notice(signal: &str) {
    use std::io::Write as _;
    let _ = writeln!(
        std::io::stderr().lock(),
        "{signal}: stopping the request and awaiting required cleanup (an in-flight write may wait for Snowflake's answer); send it again to exit at once"
    );
}

/// The driver can cancel a batch child while the execution receipt still
/// identifies the parent. Preserve both identities.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
struct RemoteCancelEvidence {
    statement_handle: String,
    acknowledged: bool,
    detail: String,
}

/// What one statement run learned beyond its outcome. An unanswered submit can
/// have been accepted without returning a handle, so retain its request ID and
/// distinguish unknown acceptance from a run that never entered the driver.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct RunFacts {
    sql_api_request_id: Option<String>,
    request_identity: Option<RequestIdentity>,
    /// The prepared request's tag, including CLI or dataset overrides.
    query_tag: Option<String>,
    statement_handle: Option<String>,
    remote_cancel: Option<RemoteCancelEvidence>,
    stats: DriverStats,
}

thread_local! {
    /// The facts of the last statement run on this thread, for the terminal
    /// receipt of a run that ended without rows.
    static LAST_RUN: RefCell<RunFacts> = RefCell::new(RunFacts::default());
}

/// Watches every live statement: records its [`RunFacts`] and, with
/// `--progress`, prints one JSON object per driver event on stderr (stdout
/// keeps the single envelope), with the milliseconds since the statement
/// started.
struct RunObserver {
    started: Instant,
    progress: bool,
    facts: RunFacts,
    sink: Option<ProgressSink>,
}

impl RunObserver {
    fn new(progress: bool) -> Self {
        Self {
            started: Instant::now(),
            progress,
            facts: RunFacts::default(),
            sink: PROGRESS_SINK.with(|slot| slot.borrow().clone()),
        }
    }

    fn for_request(progress: bool, sql_api_request_id: String) -> Self {
        Self {
            started: Instant::now(),
            progress,
            facts: RunFacts {
                sql_api_request_id: Some(sql_api_request_id),
                ..RunFacts::default()
            },
            sink: PROGRESS_SINK.with(|slot| slot.borrow().clone()),
        }
    }
}

impl RunObserver {
    fn with_request_identity(
        mut self,
        identity: RequestIdentity,
        query_tag: Option<String>,
    ) -> Self {
        self.facts.request_identity = Some(identity);
        self.facts.query_tag = query_tag;
        self
    }
}

impl DriverObserver for RunObserver {
    fn event(&mut self, event: DriverEvent) {
        match &event {
            DriverEvent::Submitted {
                statement_handle: Some(handle),
                ..
            }
            | DriverEvent::Attached {
                statement_handle: handle,
            } => {
                self.facts.statement_handle = Some(handle.clone());
            }
            DriverEvent::RemoteCancel {
                statement_handle,
                acknowledged,
                detail,
            } => {
                self.facts
                    .statement_handle
                    .get_or_insert_with(|| statement_handle.clone());
                self.facts.remote_cancel = Some(RemoteCancelEvidence {
                    statement_handle: statement_handle.clone(),
                    acknowledged: *acknowledged,
                    detail: detail.clone(),
                });
            }
            _ => {}
        }
        if let Some(sink) = &self.sink {
            sink(&event);
        }
        if self.progress {
            use std::io::Write as _;
            let elapsed_ms = u64::try_from(self.started.elapsed().as_millis()).unwrap_or(u64::MAX);
            let line = progress_line(&event, elapsed_ms);
            let _ = writeln!(std::io::stderr().lock(), "{line}");
        }
    }
}

fn progress_line(event: &DriverEvent, elapsed_ms: u64) -> String {
    let value = match event {
        DriverEvent::Attached { statement_handle } => serde_json::json!({
            "event": "attached", "statement_handle": statement_handle,
            "passive": true, "elapsed_ms": elapsed_ms,
        }),
        DriverEvent::Submitted {
            statement_handle,
            running,
        } => serde_json::json!({
            "event": "submitted", "statement_handle": statement_handle,
            "running": running, "elapsed_ms": elapsed_ms,
        }),
        DriverEvent::Polled { polls } => {
            serde_json::json!({ "event": "polled", "polls": polls, "elapsed_ms": elapsed_ms })
        }
        DriverEvent::PartitionFetched { index, rows, bytes } => serde_json::json!({
            "event": "partition_fetched", "index": index, "rows": rows,
            "bytes": bytes, "elapsed_ms": elapsed_ms,
        }),
        DriverEvent::Completed { rows, partitions } => serde_json::json!({
            "event": "completed", "rows": rows, "partitions": partitions,
            "elapsed_ms": elapsed_ms,
        }),
        DriverEvent::RemoteCancel {
            statement_handle,
            acknowledged,
            detail,
        } => serde_json::json!({
            "event": "remote_cancel", "statement_handle": statement_handle,
            "acknowledged": acknowledged, "detail": detail, "elapsed_ms": elapsed_ms,
        }),
    };
    value.to_string()
}

struct ExecutedRequest {
    completed: CompletedStatement,
    stats: DriverStats,
    request_id: String,
    identity: RequestIdentity,
}

fn into_request_rows(execution: ExecutedRequest) -> LiveRows {
    let mut rows = into_rows(execution.completed, execution.stats, execution.request_id);
    rows.request_identity = Some(execution.identity);
    rows
}

/// Submit one prepared request and retain its exact identity beside the result.
fn execute_request(
    conn: &LiveConn,
    request: SubmitStatementRequest,
    row_cap: Option<usize>,
    fixed_request_id: Option<String>,
) -> Result<ExecutedRequest, SnowflakeError> {
    execute_request_with_byte_cap(
        conn,
        request,
        row_cap,
        conn.result_byte_cap,
        fixed_request_id,
    )
}

fn execute_request_with_byte_cap(
    conn: &LiveConn,
    request: SubmitStatementRequest,
    row_cap: Option<usize>,
    result_byte_cap: u64,
    fixed_request_id: Option<String>,
) -> Result<ExecutedRequest, SnowflakeError> {
    let identity = request_identity(conn, &request);
    let cost_quota = statement_cost_quota(conn, &identity, prepared_query_tag(&request))?;
    drive_request(
        conn,
        request,
        row_cap,
        result_byte_cap,
        fixed_request_id,
        cost_quota,
    )
}

/// Resolving a credit cap can itself execute `SHOW WAREHOUSES`. Its handle and
/// request ID belong to that probe, not to the user's subsequent statement.
/// Clear those facts even when the probe fails, retaining only the caller's
/// prepared identity. Its values/bindings remain distinguishable without
/// claiming that the caller's statement reached the submission driver.
fn statement_cost_quota(
    conn: &LiveConn,
    identity: &RequestIdentity,
    query_tag: Option<&str>,
) -> Result<Option<CostQuota>, SnowflakeError> {
    let quota = conn.cost_quota();
    retain_prepared_identity(identity, query_tag);
    quota
}

/// Install the exact request identity before runtime, TLS and credential
/// preflight. Only an entered driver may add a SQL API request ID or handle;
/// failed preparation must not look like an uncertain remote submission.
fn retain_prepared_identity(identity: &RequestIdentity, query_tag: Option<&str>) {
    LAST_RUN.with(|slot| {
        *slot.borrow_mut() = RunFacts {
            request_identity: Some(identity.clone()),
            query_tag: query_tag.map(str::to_owned),
            ..RunFacts::default()
        };
    });
}

/// [`execute_request`] with an explicit credit cap (the rate lookup's own
/// `SHOW WAREHOUSES` runs without one).
fn drive_request(
    conn: &LiveConn,
    request: SubmitStatementRequest,
    row_cap: Option<usize>,
    result_byte_cap: u64,
    fixed_request_id: Option<String>,
    cost_quota: Option<CostQuota>,
) -> Result<ExecutedRequest, SnowflakeError> {
    let identity = request_identity(conn, &request);
    let query_tag = prepared_query_tag(&request).map(str::to_owned);
    let sql_api_request_id = fixed_request_id.unwrap_or_else(unique_request_id);
    retain_prepared_identity(&identity, query_tag.as_deref());
    let poll_plan = PollPlan::with_max_polls(conn.max_polls)
        .with_partition_concurrency(conn.partition_concurrency)
        .with_row_cap(row_cap)
        .with_result_byte_cap(Some(result_byte_cap))
        .with_execution_timeout(conn.execution_timeout())
        .with_cost_quota(cost_quota);
    #[cfg(test)]
    if let Some(script) = &conn.script {
        let outcome = script.execute(request, poll_plan, &sql_api_request_id);
        LAST_RUN.with(|slot| {
            let mut facts = slot.borrow_mut();
            facts.request_identity = Some(identity.clone());
            facts.query_tag = query_tag.clone();
        });
        return outcome.map(|(completed, stats, request_id)| ExecutedRequest {
            completed,
            stats,
            request_id,
            identity,
        });
    }
    let params = SubmitQueryParams {
        request_id: Some(sql_api_request_id.clone()),
        retry: true,
        asynchronous: false,
        nullable: None,
    };
    let progress = conn.progress;
    let observer_request_id = sql_api_request_id.clone();
    let observer_identity = identity.clone();
    let (outcome, stats, facts) =
        with_runtime(conn, Some(result_byte_cap), move |cx, client, auth| {
            Box::pin(async move {
                let transport_cx = franken_snowflake_core::capabilities::narrow_to_transport(cx);
                let mut observer = RunObserver::for_request(progress, observer_request_id)
                    .with_request_identity(observer_identity, query_tag);
                let hooks = StatementHooks {
                    sink: None,
                    observer: Some(&mut observer),
                };
                let (outcome, stats) = run_read_statement_with_transport_cx(
                    &transport_cx,
                    client,
                    auth,
                    request,
                    params,
                    poll_plan,
                    hooks,
                )
                .await;
                Ok((outcome, stats, observer.facts))
            })
        })?;
    LAST_RUN.with(|slot| {
        *slot.borrow_mut() = RunFacts { stats, ..facts };
    });
    outcome_into_result(outcome, "the statement", true).map(|completed| ExecutedRequest {
        completed,
        stats,
        request_id: sql_api_request_id,
        identity,
    })
}

/// Carry the driver's four-valued outcome onto the CLI error channel without
/// flattening it (reality-check bead C6): a cancellation keeps its kind, so
/// the envelope reads `cancelled`/`timeout` and the exit code follows the
/// core cancel policy, and a panic keeps its redacted payload summary.
fn outcome_into_result<T>(
    outcome: Outcome<T, SnowflakeError>,
    what: &str,
    submitted_statement: bool,
) -> Result<T, SnowflakeError> {
    match outcome {
        Outcome::Ok(value) => Ok(value),
        Outcome::Err(error) => Err(error),
        Outcome::Cancelled(reason) => {
            let remote = if !submitted_statement {
                ""
            } else if attempts_remote_cancel(cancel_policy(reason.kind)) {
                "; local cancellation does not confirm remote termination"
            } else {
                "; no remote cancel (the statement drains quietly)"
            };
            Err(SnowflakeError::cancelled(
                reason.kind,
                format!(
                    "{what} was cancelled before completion (cancel kind {:?}){remote}",
                    reason.kind
                ),
            ))
        }
        Outcome::Panicked(payload) => Err(SnowflakeError::new(
            SnowflakeErrorCode::Internal,
            format!("{what} panicked: {}", redact(payload.message())),
        )),
    }
}

/// Build the request for `sql` from the resolved connection, run it, assemble rows.
fn execute(
    conn: &LiveConn,
    sql: &str,
    options: QueryRequestOptions,
) -> Result<LiveRows, SnowflakeError> {
    let row_cap = options.row_cap;
    let result_byte_cap = options.result_byte_cap.unwrap_or(conn.result_byte_cap);
    let fixed_request_id = options.sql_api_request_id.clone();
    let request = build_request(conn, sql, options);
    let query_tag = request
        .parameters
        .as_ref()
        .and_then(|parameters| parameters.get("QUERY_TAG"))
        .cloned();
    let mut rows = into_request_rows(execute_request_with_byte_cap(
        conn,
        request,
        row_cap,
        result_byte_cap,
        fixed_request_id,
    )?);
    rows.query_tag = query_tag;
    Ok(rows)
}

/// Execute an authorized write statement under [`franken_snowflake_core::capabilities::WriteCx`]
/// minted from `grant.enter_write_cx(cx)`.
fn execute_authorized_write(
    conn: &LiveConn,
    grant: &franken_snowflake_core::write_intent::WriteAuthorization,
    sql: &str,
    options: QueryRequestOptions,
) -> Result<LiveRows, SnowflakeError> {
    let row_cap = options.row_cap;
    let result_byte_cap = options.result_byte_cap.unwrap_or(conn.result_byte_cap);
    let fixed_request_id = options.sql_api_request_id.clone();
    let request = build_request(conn, sql, options);
    let identity = request_identity(conn, &request);
    let query_tag = request
        .parameters
        .as_ref()
        .and_then(|parameters| parameters.get("QUERY_TAG"))
        .cloned();
    let cost_quota = statement_cost_quota(conn, &identity, query_tag.as_deref())?;
    let sql_api_request_id = fixed_request_id.unwrap_or_else(unique_request_id);
    let poll_plan = PollPlan::with_max_polls(conn.max_polls)
        .with_partition_concurrency(conn.partition_concurrency)
        .with_row_cap(row_cap)
        .with_result_byte_cap(Some(result_byte_cap))
        .with_execution_timeout(conn.execution_timeout())
        .with_cost_quota(cost_quota);
    #[cfg(test)]
    if let Some(script) = &conn.script {
        let outcome = script.execute(request, poll_plan, &sql_api_request_id);
        LAST_RUN.with(|slot| {
            let mut facts = slot.borrow_mut();
            facts.request_identity = Some(identity.clone());
            facts.query_tag = query_tag.clone();
        });
        let (done, stats, id) = outcome?;
        let mut rows = into_rows(done, stats, id);
        rows.query_tag = query_tag;
        rows.request_identity = Some(identity);
        return Ok(rows);
    }
    let params = SubmitQueryParams {
        request_id: Some(sql_api_request_id.clone()),
        retry: true,
        asynchronous: false,
        nullable: None,
    };
    let progress = conn.progress;
    let grant_clone = grant.clone();
    let observer_request_id = sql_api_request_id.clone();
    let observer_identity = identity.clone();
    let observer_query_tag = query_tag.clone();
    let (outcome, stats, facts) =
        with_runtime(conn, Some(result_byte_cap), move |cx, client, auth| {
            Box::pin(async move {
                let write_cx = grant_clone.enter_write_cx(cx);
                let mut observer = RunObserver::for_request(progress, observer_request_id)
                    .with_request_identity(observer_identity, observer_query_tag);
                let hooks = StatementHooks {
                    sink: None,
                    observer: Some(&mut observer),
                };
                let (outcome, stats) = run_write_statement_with_write_cx(
                    &write_cx,
                    &grant_clone,
                    client,
                    auth,
                    request,
                    params,
                    poll_plan,
                    hooks,
                )
                .await;
                Ok((outcome, stats, observer.facts))
            })
        })?;
    LAST_RUN.with(|slot| {
        *slot.borrow_mut() = RunFacts { stats, ..facts };
    });
    let done = outcome_into_result(outcome, "the statement", true)?;
    let mut rows = into_rows(done, stats, sql_api_request_id);
    rows.query_tag = query_tag;
    rows.request_identity = Some(identity);
    Ok(rows)
}

/// Stamp session context from the connection onto a prepared request (used for
/// the catalog crate's discovery statements, which carry only SQL + bindings).
fn apply_session(conn: &LiveConn, request: &mut SubmitStatementRequest) {
    request.timeout = Some(conn.statement_timeout_seconds);
    request.warehouse = Some(WarehouseName::new(conn.warehouse.clone()));
    if request.database.is_none() {
        request.database = conn.database.clone().map(DatabaseName::new);
    }
    if request.schema.is_none() {
        request.schema = conn.schema.clone().map(SchemaName::new);
    }
    request.role = conn.role.clone().map(RoleName::new);
    let mut parameters = deterministic_session_parameters();
    if let Some(tag) = &conn.query_tag {
        parameters.insert("QUERY_TAG".to_owned(), tag.clone());
    }
    if let Some(existing) = request.parameters.take() {
        parameters.extend(existing);
    }
    // Server-side backstop for the client's one-statement guard: with an
    // explicit count of 1, Snowflake rejects a request whose statement count
    // differs instead of running it, whatever the account/user default is (the
    // documented request default is 1, but a MULTI_STATEMENT_COUNT parameter can
    // be set at account level). Inserted last so nothing can override it.
    parameters.insert("MULTI_STATEMENT_COUNT".to_owned(), "1".to_owned());
    request.parameters = Some(parameters);
}

/// Write the receipt/audit trail for a completed execution. Returns the receipt
/// hash and any warnings (a store failure is a warning, never a fake hash).
fn record_receipt(
    command_id: &str,
    conn: &LiveConn,
    trace_id: &str,
    sql: &str,
    rows: &LiveRows,
    event_kind: &str,
    extra: serde_json::Value,
) -> (Option<String>, Vec<Json>) {
    record_receipt_with_result(
        command_id, conn, trace_id, sql, rows, event_kind, extra, None,
    )
}

#[allow(clippy::too_many_arguments)]
fn record_receipt_with_result(
    command_id: &str,
    conn: &LiveConn,
    trace_id: &str,
    sql: &str,
    rows: &LiveRows,
    event_kind: &str,
    extra: serde_json::Value,
    result_completeness: Option<ResultCompleteness>,
) -> (Option<String>, Vec<Json>) {
    record_receipt_with_catalog_coverage(
        command_id,
        conn,
        trace_id,
        sql,
        rows,
        event_kind,
        extra,
        result_completeness,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
fn record_receipt_with_catalog_coverage(
    command_id: &str,
    conn: &LiveConn,
    trace_id: &str,
    sql: &str,
    rows: &LiveRows,
    event_kind: &str,
    extra: serde_json::Value,
    result_completeness: Option<ResultCompleteness>,
    catalog_incomplete: Option<bool>,
) -> (Option<String>, Vec<Json>) {
    let store: Store = match local_store::open_store() {
        Ok(store) => store,
        Err(error) => {
            return (
                None,
                vec![json_string(format!(
                    "receipt not recorded: {}",
                    error.message()
                ))],
            );
        }
    };
    let preview = crate::compact_sql(&redact(sql));
    let columns = rows.column_pairs();
    let mut extra = extra;
    if let Some(fields) = extra.as_object_mut() {
        fields.insert(
            "result_bytes".to_owned(),
            serde_json::json!(rows.stats.result_bytes),
        );
        fields.insert(
            "result_byte_cap".to_owned(),
            serde_json::json!(rows.stats.result_byte_cap),
        );
    }
    let facts = ExecutionFacts {
        command_id,
        profile: &conn.profile,
        trace_id,
        sql_preview_redacted: &preview,
        request_identity: rows.request_identity.as_ref(),
        statement_handle: Some(&rows.statement_handle),
        sql_api_request_id: Some(&rows.sql_api_request_id),
        query_tag: rows.query_tag.as_deref(),
        row_count: u64::try_from(rows.total_rows).unwrap_or(0),
        partitions: &rows.partitions,
        columns: &columns,
        warehouse: (!conn.warehouse.is_empty()).then_some(conn.warehouse.as_str()),
        database: conn.database.as_deref(),
        schema: conn.schema.as_deref(),
        role: conn.role.as_deref(),
        statement_timeout_seconds: conn.statement_timeout_seconds,
        polls: u64::from(rows.stats.polls),
        event_kind,
        extra,
        result_completeness,
        terminal_failure: None,
    };
    let recorded = match catalog_incomplete {
        Some(incomplete) => local_store::record_catalog_scan(&store, &facts, incomplete),
        None => local_store::record_execution(&store, &facts),
    };
    match recorded {
        Ok(hash) => (Some(hash), Vec::new()),
        Err(error) => (
            None,
            vec![json_string(format!("receipt not recorded: {error}"))],
        ),
    }
}

/// A live statement ended without rows (failed, cancelled, or timed out):
/// record a receipt that says how, and point the failure envelope at it, so
/// `receipt show` can explain the attempt later (reality-check bead C6).
fn with_terminal_receipt(
    outcome: crate::Outcome,
    command_id: &str,
    conn: &LiveConn,
    trace_id: &str,
    sql: &str,
    error: &SnowflakeError,
) -> crate::Outcome {
    with_terminal_receipt_context(outcome, command_id, conn, trace_id, sql, error, None)
}

/// Keep safe semantic dataset context beside the exact prepared-request
/// identity even if acceptance is uncertain or execution ends without rows.
/// Callers must omit SQL and binding values from this summary.
fn with_terminal_receipt_context(
    outcome: crate::Outcome,
    command_id: &str,
    conn: &LiveConn,
    trace_id: &str,
    sql: &str,
    error: &SnowflakeError,
    dataset: Option<&serde_json::Value>,
) -> crate::Outcome {
    with_terminal_receipt_details(
        outcome, command_id, conn, trace_id, sql, error, dataset, None,
    )
}

/// Recovery is another attempt at the same submitted request. Keep the source
/// receipt in the durable failure evidence as well as in the returned envelope.
#[allow(clippy::too_many_arguments)]
fn with_terminal_receipt_details(
    outcome: crate::Outcome,
    command_id: &str,
    conn: &LiveConn,
    trace_id: &str,
    sql: &str,
    error: &SnowflakeError,
    dataset: Option<&serde_json::Value>,
    source_receipt_id: Option<&str>,
) -> crate::Outcome {
    with_terminal_receipt_full_details(
        outcome,
        command_id,
        conn,
        trace_id,
        sql,
        error,
        dataset,
        source_receipt_id,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
fn with_terminal_receipt_full_details(
    mut outcome: crate::Outcome,
    command_id: &str,
    conn: &LiveConn,
    trace_id: &str,
    sql: &str,
    error: &SnowflakeError,
    dataset: Option<&serde_json::Value>,
    source_receipt_id: Option<&str>,
    export_copy: Option<&serde_json::Value>,
) -> crate::Outcome {
    let outcome_kind = match error.cancel_kind.map(cancel_outcome_kind) {
        Some(OutcomeKind::Timeout) => "timeout",
        Some(_) => "cancelled",
        None if error.code == SnowflakeErrorCode::StatementTimeout => "timeout",
        None => "error",
    };
    let cancel_kind = error.cancel_kind.map(|kind| format!("{kind:?}"));
    let message = redact(&error.message);
    let preview = crate::compact_sql(&redact(sql));
    let mut run = LAST_RUN.with(RefCell::take);
    let submission = terminal_submission(&mut run, error);
    let provider = error
        .provider_failure
        .as_deref()
        .filter(|_| run.sql_api_request_id.is_some());
    let mut extra = submission.clone();
    if provider.is_none()
        && let Some(prerequisite) = &error.provider_failure
    {
        extra["prerequisite_failure"] = serde_json::json!(prerequisite);
    }
    if let (Some(dataset), Some(fields)) = (dataset, extra.as_object_mut()) {
        fields.insert("dataset".to_owned(), dataset.clone());
    }
    if let Some(source) = source_receipt_id {
        extra["source_receipt_id"] = serde_json::json!(source);
    }
    if let Some(source) = export_copy {
        extra["export_copy"] = source.clone();
    }
    let facts = ExecutionFacts {
        command_id,
        profile: &conn.profile,
        trace_id,
        sql_preview_redacted: &preview,
        request_identity: run.request_identity.as_ref(),
        statement_handle: run.statement_handle.as_deref(),
        sql_api_request_id: run.sql_api_request_id.as_deref(),
        query_tag: run.query_tag.as_deref(),
        row_count: 0,
        partitions: &[],
        columns: &[],
        warehouse: (!conn.warehouse.is_empty()).then_some(conn.warehouse.as_str()),
        database: conn.database.as_deref(),
        schema: conn.schema.as_deref(),
        role: conn.role.as_deref(),
        statement_timeout_seconds: conn.statement_timeout_seconds,
        polls: u64::from(run.stats.polls),
        event_kind: "statement_terminal",
        extra,
        result_completeness: None,
        terminal_failure: Some(local_store::TerminalFailure {
            outcome_kind,
            provider,
            error_code: error.stable_code(),
            message: &message,
            cancel_kind: cancel_kind.as_deref(),
        }),
    };
    let recorded = local_store::open_store()
        .map_err(|error| error.message())
        .and_then(|store| {
            local_store::record_execution(&store, &facts).map_err(|error| error.to_string())
        });
    if let crate::Body::Envelope { envelope, .. } = &mut outcome.body {
        if let Json::Object(data) = &mut envelope.data {
            data.push(("submission".to_owned(), Json::from_value(&submission)));
            if let Some(source) = source_receipt_id {
                data.push(("source_receipt_id".to_owned(), json_string(source)));
            }
            if let Some(dataset) = dataset {
                data.push(("dataset".to_owned(), Json::from_value(dataset)));
            }
        }
        if run.statement_handle.is_none()
            && run.sql_api_request_id.is_some()
            && !matches!(
                error.code,
                SnowflakeErrorCode::StatementTimeout
                    | SnowflakeErrorCode::StatementFailed
                    | SnowflakeErrorCode::MutationRefused
            )
        {
            envelope.warnings.push(json_string(
                "Snowflake acceptance could not be confirmed. If the request reached Snowflake, the statement may still be running; reconcile the recorded SQL API request ID before retrying.",
            ));
        }
        if run.statement_handle.is_some() {
            envelope.statement_handle.clone_from(&run.statement_handle);
            envelope.query_id.clone_from(&run.statement_handle);
        }
        match recorded {
            Ok(hash) => {
                envelope
                    .safe_next_commands
                    .insert(0, receipt_show_command(Some(&hash)));
                if let Some(command) = recover_query::terminal_recovery_hint(
                    command_id,
                    conn,
                    sql,
                    &run,
                    &submission,
                    dataset,
                    &hash,
                ) {
                    envelope.safe_next_commands.insert(1, command);
                }
                envelope.receipt_hash = Some(hash);
            }
            Err(message) => envelope
                .warnings
                .push(json_string(format!("receipt not recorded: {message}"))),
        }
    }
    outcome
}

/// Apply a terminal provider response only once this request entered the driver.
fn terminal_submission(run: &mut RunFacts, error: &SnowflakeError) -> serde_json::Value {
    let Some(provider) = error
        .provider_failure
        .as_ref()
        .filter(|_| run.sql_api_request_id.is_some())
    else {
        return terminal_run_json(run);
    };
    if run.statement_handle.is_none() {
        run.statement_handle.clone_from(&provider.statement_handle);
    }
    let mut evidence = terminal_run_json(run);
    if run.statement_handle.is_none() {
        // A terminal response establishes delivery even when Snowflake did
        // not assign a handle to a rejected request.
        evidence["submission_status"] = serde_json::json!("terminal_response");
        evidence["accepted_by_snowflake"] = serde_json::Value::Null;
    }
    evidence
}

/// A missing handle is not evidence that Snowflake rejected a submission. The
/// request may have been accepted before the connection or handle recovery
/// failed. `null` preserves that uncertainty; `false` is reserved for failures
/// before the statement driver started. The request ID lets operators reconcile
/// an uncertain attempt without accidentally issuing a second statement.
fn terminal_run_json(run: &RunFacts) -> serde_json::Value {
    let (accepted, status) = if run.statement_handle.is_some() {
        (Some(true), "accepted")
    } else if run.sql_api_request_id.is_some() {
        (None, "unconfirmed")
    } else {
        (Some(false), "not_started")
    };
    let mut extra = serde_json::json!({
        "accepted_by_snowflake": accepted,
        "submission_status": status,
        "result_bytes": run.stats.result_bytes,
        "result_byte_cap": run.stats.result_byte_cap,
        "sql_api_request_id": run.sql_api_request_id,
    });
    if let Some(cancel) = &run.remote_cancel {
        extra["remote_cancel"] = serde_json::json!(cancel);
    }
    extra
}

/// Stamp the live provenance fields shared by every successful live envelope.
fn stamp_live(
    envelope: &mut crate::Envelope,
    profile: &str,
    rows: &LiveRows,
    receipt_hash: Option<String>,
) {
    envelope.data_source = "live";
    envelope.profile_id = Some(profile.to_owned());
    envelope.statement_handle = Some(rows.statement_handle.clone());
    envelope.query_id = Some(rows.statement_handle.clone());
    envelope.receipt_hash = receipt_hash;
    envelope.budget_consumed = budget_consumed(rows.stats.polls, &rows.stats, rows.total_rows);
}

/// `budget_consumed` for a live run: what was measured (polls, execution
/// time, rows) beside the bounds each statement ran under: the poll quota, the
/// client-side execution deadline (absent when none was set) and, with a credit
/// cap, the warehouse rate, the cap and the estimate, in millionths of a credit.
fn budget_consumed(polls: u32, bounds: &DriverStats, rows: i64) -> Json {
    let millis =
        |duration: Duration| Json::Number(i64::try_from(duration.as_millis()).unwrap_or(i64::MAX));
    let micro = |value: u64| Json::Number(i64::try_from(value).unwrap_or(i64::MAX));
    let mut fields = vec![
        ("polls", Json::Number(i64::from(polls))),
        ("poll_quota", Json::Number(i64::from(bounds.poll_quota))),
        ("result_bytes", micro(bounds.result_bytes)),
        (
            "result_byte_cap",
            bounds.result_byte_cap.map_or(Json::Null, micro),
        ),
        (
            "result_byte_unit",
            json_string("decompressed_sql_api_response_bytes"),
        ),
    ];
    if let Some(timeout) = bounds.execution_timeout {
        fields.push(("execution_timeout_ms", millis(timeout)));
    }
    if let Some(execution) = bounds.execution {
        fields.push(("execution_ms", millis(execution)));
    }
    if let Some(quota) = bounds.cost_quota {
        fields.push(("microcredits_per_hour", micro(quota.microcredits_per_hour)));
        fields.push(("max_microcredits", micro(quota.max_microcredits)));
        fields.push((
            "estimated_microcredits",
            micro(quota.estimate(bounds.execution.unwrap_or_default())),
        ));
    }
    fields.push(("rows", Json::Number(rows)));
    json_object(fields)
}

/// `<PREFIX>_MAX_CREDITS` / `<PREFIX>_WAREHOUSE_CREDITS_PER_HOUR`: a positive
/// decimal number of credits with at most six decimals, in millionths.
fn env_microcredits(key: &str) -> Result<Option<u64>, SnowflakeError> {
    let Some(value) = env_value(key) else {
        return Ok(None);
    };
    parse_microcredits(&value).map(Some).ok_or_else(|| {
        SnowflakeError::new(
            SnowflakeErrorCode::ProfileInvalid,
            format!("{key} must be a positive number of credits with at most six decimals"),
        )
    })
}

/// A positive decimal (`0.05`, `1`, `.25`) in millionths, exactly.
fn parse_microcredits(text: &str) -> Option<u64> {
    let (whole, fraction) = text.split_once('.').unwrap_or((text, ""));
    let digits = |part: &str| part.bytes().all(|byte| byte.is_ascii_digit());
    if (whole.is_empty() && fraction.is_empty())
        || !digits(whole)
        || !digits(fraction)
        || fraction.len() > 6
    {
        return None;
    }
    let whole: u64 = if whole.is_empty() {
        0
    } else {
        whole.parse().ok()?
    };
    let fraction: u64 = format!("{fraction:0<6}").parse().ok()?;
    let micro = whole.checked_mul(1_000_000)?.checked_add(fraction)?;
    (micro > 0).then_some(micro)
}

/// Where the rates of warehouses without a published per-size rate live
/// (Gen2 standard and Snowpark-optimized; consulted 2026-09-25).
const CREDIT_TABLE_URL: &str = "https://www.snowflake.com/legal-files/CreditConsumptionTable.pdf";

/// The warehouse's rate (millionths of a credit per hour) and whether it is
/// suspended, from `SHOW WAREHOUSES`. Only Gen1 standard warehouses have a
/// published per-size rate; any other warehouse is refused with the profile
/// variable that states the rate.
fn warehouse_rate(conn: &LiveConn) -> Result<(u64, bool), SnowflakeError> {
    // SQL API session fields are the exact SHOW names. LIKE is only a
    // case-insensitive prefilter where '%' and '_' can match other names.
    // Consulted 2026-12-13 UTC:
    // https://docs.snowflake.com/en/developer-guide/sql-api/submitting-requests
    // https://docs.snowflake.com/en/sql-reference/sql/show-warehouses
    // https://docs.snowflake.com/en/sql-reference/data-types-text
    let wanted = conn.warehouse.as_str();
    let pattern = wanted.replace('\\', "\\\\").replace('\'', "''");
    let sql = format!("SHOW WAREHOUSES LIKE '{pattern}'");
    let request = build_request(conn, &sql, QueryRequestOptions::default());
    let listed = into_request_rows(drive_request(
        conn,
        request,
        None,
        conn.result_byte_cap,
        None,
        None,
    )?);
    let column = |name: &str| {
        listed
            .columns
            .iter()
            .position(|column| column.name.eq_ignore_ascii_case(name))
    };
    let (name_at, state_at, type_at, size_at, generation_at) = (
        column("name"),
        column("state"),
        column("type"),
        column("size"),
        column("generation"),
    );
    let cell = |row: &Vec<Option<String>>, at: Option<usize>| {
        at.and_then(|at| row.get(at)).and_then(|cell| cell.clone())
    };
    let mut matches = listed.rows.iter().filter(|row| {
        name_at
            .and_then(|index| row.get(index))
            .and_then(Option::as_deref)
            == Some(wanted)
    });
    let row = matches.next().ok_or_else(|| {
        SnowflakeError::new(
            SnowflakeErrorCode::ProfileInvalid,
            "MAX_CREDITS requires an exact warehouse name. Check the configured name and case against SHOW WAREHOUSES for this role.",
        )
    })?;
    if matches.next().is_some() {
        return Err(SnowflakeError::new(
            SnowflakeErrorCode::ProfileInvalid,
            "MAX_CREDITS cannot choose a rate from duplicate warehouse names in SHOW WAREHOUSES",
        ));
    }
    warehouse_row_rate(
        cell(row, type_at).as_deref(),
        cell(row, size_at).as_deref(),
        cell(row, generation_at).as_deref(),
        cell(row, state_at).as_deref(),
    )
    .map_err(|what| {
        let prefix = crate::profile_env_prefix(&conn.profile);
        SnowflakeError::new(
            SnowflakeErrorCode::ProfileInvalid,
            format!(
                "the credit rate of {what} is not published in Snowflake's docs; set {} to its credits per hour ({CREDIT_TABLE_URL})",
                name(&prefix, "WAREHOUSE_CREDITS_PER_HOUR")
            ),
        )
    })
}

/// A `SHOW WAREHOUSES` row's rate and whether the warehouse is suspended, or
/// what makes its rate unknown.
fn warehouse_row_rate(
    kind: Option<&str>,
    size: Option<&str>,
    generation: Option<&str>,
    state: Option<&str>,
) -> Result<(u64, bool), String> {
    let kind = kind.unwrap_or("STANDARD");
    if !kind.eq_ignore_ascii_case("STANDARD") {
        return Err(format!("a {kind} warehouse"));
    }
    if let Some(generation) = generation.filter(|generation| generation.trim() != "1") {
        return Err(format!("a generation {generation} standard warehouse"));
    }
    let size = size.unwrap_or("(no size)");
    let rate =
        gen1_microcredits_per_hour(size).ok_or_else(|| format!("a warehouse of size {size}"))?;
    Ok((
        rate,
        state.is_some_and(|state| state.eq_ignore_ascii_case("SUSPENDED")),
    ))
}

/// The Gen1 standard warehouse rate for a `SHOW WAREHOUSES` size, in millionths
/// of a credit per hour
/// (<https://docs.snowflake.com/en/user-guide/warehouses-overview>, consulted
/// 2026-09-25: X-Small 1 credit per hour, doubling per size to 6X-Large 512).
fn gen1_microcredits_per_hour(size: &str) -> Option<u64> {
    let key: String = size
        .chars()
        .filter(char::is_ascii_alphanumeric)
        .map(|character| character.to_ascii_lowercase())
        .collect();
    let credits: u64 = match key.as_str() {
        "xsmall" => 1,
        "small" => 2,
        "medium" => 4,
        "large" => 8,
        "xlarge" => 16,
        "2xlarge" | "x2large" | "xxlarge" => 32,
        "3xlarge" | "x3large" | "xxxlarge" => 64,
        "4xlarge" | "x4large" => 128,
        "5xlarge" | "x5large" => 256,
        "6xlarge" | "x6large" => 512,
        _ => return None,
    };
    Some(credits * 1_000_000)
}

/// The copy-pasteable `receipt show` command for a given receipt hash.
fn receipt_show_command(receipt_hash: Option<&str>) -> String {
    match receipt_hash {
        Some(hash) => format!("franken-snowflake receipt show {hash} --json"),
        None => "franken-snowflake receipt show <receipt-hash> --json".to_string(),
    }
}

/// With `FRANKEN_SNOWFLAKE_CAPTURE_DIR` set, a recorder that writes each
/// exchange as a redacted transcript (bead oj0.21), refusing any transcript
/// that still holds one of this profile's secret values.
fn transcript_recorder(conn: &LiveConn) -> Option<Arc<TranscriptRecorder>> {
    let dir = env_value(CAPTURE_DIR_ENV)?;
    let prefix = crate::profile_env_prefix(&conn.profile);
    let mut secrets: Vec<String> = [
        "PAT",
        "OAUTH_BEARER",
        "PRIVATE_KEY_PASSPHRASE",
        "WIF_TOKEN",
        "OIDC_TOKEN",
    ]
    .iter()
    .filter_map(|key| env_value(&name(&prefix, key)))
    .collect();
    if let Some(pem) = env_value(&name(&prefix, "PRIVATE_KEY_PEM")) {
        secrets.extend(
            pem.lines()
                .filter(|line| !line.contains("-----"))
                .map(str::to_owned),
        );
    }
    // Deployment names stay out of transcripts that may become public fixtures.
    let mut identifiers = vec![
        (conn.user.clone(), "<user>"),
        (conn.warehouse.clone(), "<warehouse>"),
    ];
    identifiers.extend(conn.database.clone().map(|name| (name, "<database>")));
    identifiers.extend(
        conn.schema
            .clone()
            .filter(|name| !name.eq_ignore_ascii_case("PUBLIC"))
            .map(|name| (name, "<schema>")),
    );
    identifiers.extend(conn.role.clone().map(|name| (name, "<role>")));
    match TranscriptRecorder::new(&dir, conn.endpoint.host()) {
        Ok(recorder) => Some(Arc::new(
            recorder.with_secrets(secrets).with_identifiers(identifiers),
        )),
        Err(error) => {
            eprintln!("{CAPTURE_DIR_ENV}: capture is off, `{dir}` could not be created: {error}");
            None
        }
    }
}

fn build_auth_profile(prefix: &str, lane: &str) -> Result<AuthProfile, SnowflakeError> {
    let credential =
        |detail: String| SnowflakeError::new(SnowflakeErrorCode::CredentialMissing, detail);
    if let Some(handle) = crate::bearer_profile::from_env(prefix, lane)? {
        let key = name(prefix, handle.key);
        let source = if handle.is_file {
            let path = env_value(&key)
                .ok_or_else(|| credential(format!("{key} must name a bearer token file")))?;
            SecretSource::token_file(path)
        } else {
            SecretSource::env_var(key)
        }
        .map_err(|error| credential(error.to_string()))?;
        return Ok(if matches!(lane, "pat" | "programmatic_access_token") {
            AuthProfile::pat(source)
        } else {
            AuthProfile::oauth_bearer(source)
        });
    }
    match lane {
        "key_pair_jwt" | "jwt" => Ok(AuthProfile::key_pair_jwt(
            SecretSource::env_var(name(prefix, "PRIVATE_KEY_PEM"))
                .map_err(|error| credential(error.to_string()))?,
            env_value(&name(prefix, "PRIVATE_KEY_PASSPHRASE"))
                .map(|_| SecretSource::env_var(name(prefix, "PRIVATE_KEY_PASSPHRASE")))
                .transpose()
                .map_err(|error| credential(error.to_string()))?,
            env_u64(&name(prefix, "JWT_VALIDITY_SECONDS")).unwrap_or(3600),
        )),
        "workload_identity" | "workload_identity_federation" | "oidc" => {
            let config = crate::wif_profile::from_env(prefix)?;
            let provider = WifProvider::parse(&config.provider).map_err(|error| {
                SnowflakeError::new(SnowflakeErrorCode::ProfileInvalid, error.to_string())
            })?;
            let source = match config.source_file {
                Some(path) => OidcTokenSource::file(path),
                None => OidcTokenSource::env_var(config.source_handle),
            };
            Ok(AuthProfile::documented_workload_identity(
                provider,
                source,
                Some(config.refresh_before_expiry_seconds),
            ))
        }
        other => Err(SnowflakeError::new(
            SnowflakeErrorCode::ProfileInvalid,
            format!(
                "auth lane must be one of pat, oauth_bearer, key_pair_jwt, or workload_identity (got {other})"
            ),
        )),
    }
}

/// Fingerprint exact SQL, values and resolved execution context before they
/// leave the process. Canonical JSON preserves boundaries and literal bytes;
/// only the digest and binding types enter durable state. QUERY_TAG is trace
/// metadata, so a new invocation of the same query keeps the same identity.
fn request_identity(conn: &LiveConn, request: &SubmitStatementRequest) -> RequestIdentity {
    request_identity_for(&conn.profile, &conn.account, &conn.user, request)
}

/// The same exact identity is available to recovery preflight before resolving
/// credential handles, opening TLS files, or constructing an authenticator.
fn request_identity_for(
    profile: &str,
    account: &str,
    user: &str,
    request: &SubmitStatementRequest,
) -> RequestIdentity {
    let parameters: BTreeMap<_, _> = request
        .parameters
        .iter()
        .flat_map(|parameters| parameters.iter())
        .filter(|(name, _)| !name.eq_ignore_ascii_case("QUERY_TAG"))
        .collect();
    let bindings: BTreeMap<_, _> = request
        .bindings
        .iter()
        .flat_map(|bindings| bindings.iter())
        .collect();
    let binding_shapes: BTreeMap<_, _> = bindings
        .iter()
        .map(|(position, binding)| {
            (
                *position,
                serde_json::json!({"type": binding.value_type, "value_redacted": true}),
            )
        })
        .collect();
    let canonical = serde_json::json!({
        "schema_version": "fsnow.submitted_request.v1",
        "profile": profile,
        "account": account,
        "user": user,
        "statement": request.statement,
        "bindings": bindings,
        "database": request.database,
        "schema": request.schema,
        "warehouse": request.warehouse,
        "role": request.role,
        "timeout": request.timeout,
        "parameters": parameters,
    });
    RequestIdentity {
        sql_hash: local_store::blake3_hex(&request.statement),
        request_fingerprint: local_store::blake3_hex(&canonical.to_string()),
        bindings_shape_json: serde_json::json!(binding_shapes).to_string(),
        observation_context: Some(observation_source::capture_context(
            profile, account, user, request,
        )),
    }
}

fn prepared_query_tag(request: &SubmitStatementRequest) -> Option<&str> {
    request
        .parameters
        .as_ref()
        .and_then(|parameters| parameters.get("QUERY_TAG"))
        .map(String::as_str)
}

fn set_statement_count(request: &mut SubmitStatementRequest, count: usize) {
    request
        .parameters
        .get_or_insert_with(BTreeMap::new)
        .insert("MULTI_STATEMENT_COUNT".to_owned(), count.to_string());
}

fn build_request(
    conn: &LiveConn,
    sql: &str,
    options: QueryRequestOptions,
) -> SubmitStatementRequest {
    let mut request = SubmitStatementRequest::new(sql);
    apply_session(conn, &mut request);
    apply_query_request_options(&mut request, options);
    request
}

fn apply_query_request_options(request: &mut SubmitStatementRequest, options: QueryRequestOptions) {
    request.bindings = options.bindings;
    if let Some(query_tag) = options.query_tag {
        request
            .parameters
            .get_or_insert_with(BTreeMap::new)
            .insert("QUERY_TAG".to_owned(), query_tag);
    }
}

fn query_request_options(
    sql: &str,
    bindings_env: Option<&str>,
    bindings_json: Option<&str>,
    query_tag: Option<&str>,
) -> Result<QueryRequestOptions, SnowflakeError> {
    let bindings = crate::query_options::resolve_statement_bindings(
        sql,
        bindings_env,
        bindings_json,
        &|name| std::env::var(name).ok(),
    )?
    .map(|bindings| {
        bindings
            .into_iter()
            .map(|(position, binding)| (position, Binding::new(binding.value_type, binding.value)))
            .collect()
    });
    let query_tag = query_tag.map(validate_query_tag).transpose()?;
    Ok(QueryRequestOptions {
        row_cap: None,
        result_byte_cap: None,
        bindings,
        query_tag,
        sql_api_request_id: None,
    })
}

#[cfg(test)]
fn validate_bindings(bindings: &BTreeMap<String, Binding>) -> Result<(), SnowflakeError> {
    crate::query_options::validate_bindings(
        &bindings
            .iter()
            .map(|(position, binding)| {
                (
                    position.clone(),
                    crate::query_options::QueryBinding {
                        value_type: binding.value_type.clone(),
                        value: binding.value.clone(),
                    },
                )
            })
            .collect(),
    )
}

fn authentication_error(error: franken_snowflake_auth::AuthError) -> SnowflakeError {
    let code = match error.stable_code() {
        "FSNOW-2004" => SnowflakeErrorCode::CredentialExpired,
        "FSNOW-2002" => SnowflakeErrorCode::ProfileInvalid,
        _ => SnowflakeErrorCode::CredentialMissing,
    };
    SnowflakeError::new(code, error.to_string())
}

fn authorization_descriptor(
    mechanism: &mut impl SnowflakeAuth,
) -> Result<AuthorizationDescriptor, SnowflakeError> {
    let headers = mechanism
        .headers_at(now_unix_seconds())
        .map_err(authentication_error)?;
    let bearer = headers
        .authorization_value()
        .strip_prefix("Bearer ")
        .ok_or_else(|| {
            SnowflakeError::new(
                SnowflakeErrorCode::Internal,
                "authorization header did not contain a bearer token",
            )
        })?;
    let token_type = match headers.token_type_value() {
        PROGRAMMATIC_ACCESS_TOKEN_TYPE => SnowflakeAuthTokenType::ProgrammaticAccessToken,
        KEYPAIR_JWT_TOKEN_TYPE => SnowflakeAuthTokenType::KeypairJwt,
        OAUTH_TOKEN_TYPE => SnowflakeAuthTokenType::OAuth,
        WORKLOAD_IDENTITY_FEDERATION_TOKEN_TYPE => {
            SnowflakeAuthTokenType::WorkloadIdentityFederation
        }
        other => {
            return Err(SnowflakeError::new(
                SnowflakeErrorCode::Internal,
                format!("unsupported auth token type: {other}"),
            ));
        }
    };
    Ok(AuthorizationDescriptor::bearer(
        token_type,
        bearer,
        mechanism
            .credential_handle()
            .unwrap_or("cred_resolved_without_handle"),
    ))
}

impl LiveRows {
    /// A lightweight `CompletedStatement` view for the catalog crate's row
    /// normalizer (which reads `rows` and `result_set.result_set_meta_data`).
    fn completed_view(&self) -> CompletedStatement {
        self.completed.clone()
    }
}

fn into_rows(done: CompletedStatement, stats: DriverStats, sql_api_request_id: String) -> LiveRows {
    let columns = done
        .result_set
        .result_set_meta_data
        .row_type
        .iter()
        .map(|column| LiveColumn {
            name: column.name.clone(),
            type_name: column.column_type.clone(),
            nullable: column.nullable,
            precision: column.precision.and_then(|p| u32::try_from(p).ok()),
            scale: column.scale.and_then(|s| u32::try_from(s).ok()),
        })
        .collect();
    let total_rows = done.result_set.total_rows();
    let partition_count = done.result_set.partition_count();
    let partitions = done
        .result_set
        .result_set_meta_data
        .partition_info
        .iter()
        .enumerate()
        .map(|(index, info)| {
            (
                u32::try_from(index).unwrap_or(u32::MAX),
                u64::try_from(info.row_count).unwrap_or(0),
                info.compressed_size.and_then(|v| u64::try_from(v).ok()),
                info.uncompressed_size.and_then(|v| u64::try_from(v).ok()),
            )
        })
        .collect();
    let statement_handle = done.statement_handle.as_str().to_string();
    LiveRows {
        statement_handle,
        sql_api_request_id,
        columns,
        total_rows,
        partition_count,
        fetched_partitions: done.fetched_partitions,
        partitions,
        stats,
        rows: done.rows.clone(),
        completed: done,
        query_tag: None,
        request_identity: None,
    }
}

/// How result cells are rendered (reality-check bead C1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RowEncoding {
    /// `typed.v1`: one JSON representation per column, chosen from its rowType.
    Typed,
    /// `typed.v1` for an existing handle: original temporal and binary output
    /// formats are unknown, so those columns retain their wire strings.
    Observed,
    /// `jsonv2.wire`: the SQL API strings as received (`--raw-cells`).
    Wire,
}

impl RowEncoding {
    fn from_raw_cells(raw_cells: bool) -> Self {
        if raw_cells { Self::Wire } else { Self::Typed }
    }

    fn for_observation(raw_cells: bool) -> Self {
        if raw_cells {
            Self::Wire
        } else {
            Self::Observed
        }
    }

    fn token(self) -> &'static str {
        match self {
            Self::Typed | Self::Observed => TYPED_ROW_ENCODING,
            Self::Wire => WIRE_ROW_ENCODING,
        }
    }
}

/// An envelope's `columns` and `rows`, plus a warning per column that could not
/// be typed.
struct ProjectedRows {
    columns: Json,
    rows: Json,
    warnings: Vec<Json>,
}

/// Render the first `returned` rows. In `typed.v1` every column gets one
/// representation from its rowType (`columns[].json_repr`); a column holding a
/// cell that does not match its wire convention keeps the wire strings for all
/// of its cells (`json_repr: "wire"`) and is named in a warning. Cell values
/// never appear in a warning.
fn project_rows(rows: &LiveRows, returned: usize, encoding: RowEncoding) -> ProjectedRows {
    let shown = rows.rows.get(..returned).unwrap_or(rows.rows.as_slice());
    let mut cells: Vec<Vec<Json>> = shown
        .iter()
        .map(|_| Vec::with_capacity(rows.columns.len()))
        .collect();
    let mut columns = Vec::with_capacity(rows.columns.len());
    let mut warnings = Vec::new();
    for (index, column) in rows.columns.iter().enumerate() {
        let codec = ColumnCodec::new(
            &column.type_name,
            column.precision.map(i64::from),
            column.scale.map(i64::from),
        );
        let wire = |row: &Vec<Option<String>>| row.get(index).cloned().flatten();
        let typed = match encoding {
            RowEncoding::Wire => None,
            // SQL API output parameters may replace the normal epoch/hex
            // encodings. A numeric-looking custom date or BASE64 value can
            // decode successfully under the wrong convention. Choose from
            // the codec's representation so type aliases follow this rule.
            // https://docs.snowflake.com/en/developer-guide/sql-api/handling-responses
            RowEncoding::Observed
                if matches!(
                    codec.json_repr(),
                    JsonRepr::Date
                        | JsonRepr::Time
                        | JsonRepr::TimestampNtz
                        | JsonRepr::TimestampUtc
                        | JsonRepr::TimestampOffset
                        | JsonRepr::Hex
                ) =>
            {
                warnings.push(json_string(format!(
                    "column `{}` ({}): the original statement's output format is unknown; the column keeps the jsonv2 wire strings",
                    column.name, column.type_name
                )));
                None
            }
            RowEncoding::Typed | RowEncoding::Observed => match shown
                .iter()
                .map(|row| codec.decode(wire(row).as_deref()).map(Json::from_serde))
                .collect::<Result<Vec<_>, _>>()
            {
                Ok(typed) => Some(typed),
                Err(error) => {
                    warnings.push(json_string(format!(
                        "column `{}` ({}): a cell {error}; the column keeps the jsonv2 wire strings",
                        column.name, column.type_name
                    )));
                    None
                }
            },
        };
        let json_repr = if typed.is_some() {
            codec.json_repr()
        } else {
            JsonRepr::Wire
        };
        let values = typed.unwrap_or_else(|| {
            shown
                .iter()
                .map(|row| wire(row).map_or(Json::Null, json_string))
                .collect()
        });
        for (row_cells, value) in cells.iter_mut().zip(values) {
            row_cells.push(value);
        }
        columns.push(json_object(vec![
            ("name", json_string(column.name.clone())),
            ("type", json_string(column.type_name.clone())),
            ("nullable", Json::Bool(column.nullable)),
            (
                "precision",
                column
                    .precision
                    .map_or(Json::Null, |precision| Json::Number(i64::from(precision))),
            ),
            (
                "scale",
                column
                    .scale
                    .map_or(Json::Null, |scale| Json::Number(i64::from(scale))),
            ),
            ("json_repr", json_string(json_repr.as_str())),
        ]));
    }
    ProjectedRows {
        columns: json_array(columns),
        rows: json_array(cells.into_iter().map(json_array).collect()),
        warnings,
    }
}

/// Existing-handle retrieval cannot recover the original submission ID.
fn known_request_id(request_id: &str) -> Json {
    if request_id.is_empty() {
        Json::Null
    } else {
        json_string(request_id)
    }
}

/// Build a `data_source = "live"` success envelope carrying assembled rows. The
/// rows are projected positionally (matching the `columns` order, the jsonv2
/// shape) and capped at `emit_cap` with an explicit `truncated` flag.
#[allow(clippy::too_many_arguments)]
fn rows_success(
    format: OutputFormat,
    request_id: String,
    profile: String,
    command_id: &'static str,
    output_contract_id: &'static str,
    mut leading: Vec<(&'static str, Json)>,
    rows: &LiveRows,
    emit_cap: usize,
    encoding: RowEncoding,
    receipt_hash: Option<String>,
    mut warnings: Vec<Json>,
    safe_next_commands: Vec<String>,
) -> crate::Outcome {
    let returned = rows.rows.len().min(emit_cap);
    let completeness = rows.completeness(emit_cap);
    let truncated = completeness.truncated;
    let projected = project_rows(rows, returned, encoding);
    warnings.extend(projected.warnings);
    leading.extend(vec![
        ("row_encoding", json_string(encoding.token())),
        ("columns", projected.columns),
        ("rows", projected.rows),
        ("row_count", Json::Number(rows.total_rows)),
        ("returned_rows", Json::Number(returned as i64)),
        ("partition_count", Json::Number(rows.partition_count as i64)),
        (
            "partitions_fetched",
            Json::Number(i64::from(rows.fetched_partitions)),
        ),
        ("row_emit_cap", Json::Number(emit_cap as i64)),
        ("truncated", Json::Bool(truncated)),
        (
            "sql_api_request_id",
            known_request_id(&rows.sql_api_request_id),
        ),
    ]);

    let mut envelope = base_envelope(
        true,
        completeness.outcome_kind(),
        command_id,
        output_contract_id,
        request_id,
        json_object(leading),
    );
    stamp_live(&mut envelope, &profile, rows, receipt_hash);
    envelope.safe_next_commands = safe_next_commands;
    if truncated {
        warnings.push(json_string(format!(
            "returned {returned} of {} server-result rows (raise --limit up to {MAX_ROW_EMIT_CAP}, or use a Snowflake-side LIMIT / COPY INTO)",
            rows.total_rows
        )));
    }
    if usize::try_from(rows.fetched_partitions).unwrap_or(usize::MAX) < rows.partition_count {
        warnings.push(json_string(format!(
            "partition fetch stopped after {} of {} partitions once the row emit cap \
             ({emit_cap}) was reached; row_count is the server-side total and rows are a prefix",
            rows.fetched_partitions, rows.partition_count
        )));
    }
    envelope.warnings = warnings;

    crate::Outcome {
        status: CoreExitCode::Success,
        body: Body::Envelope { envelope, format },
    }
}

fn failure_outcome(
    format: OutputFormat,
    command_id: &'static str,
    output_contract_id: &'static str,
    request_id: String,
    profile: String,
    error: &SnowflakeError,
) -> crate::Outcome {
    let outcome_kind = match error.cancel_kind.map(cancel_outcome_kind) {
        Some(OutcomeKind::Timeout) => "timeout",
        Some(_) => "cancelled",
        None => outcome_kind_for(error.code),
    };
    let mut evidence = vec![json_string("live SQL API transport")];
    if let Some(kind) = error.cancel_kind {
        evidence.push(json_string(format!("cancel_kind={kind:?}")));
    }
    let mut envelope = base_envelope(
        false,
        outcome_kind,
        command_id,
        output_contract_id,
        request_id,
        json_object(
            error
                .provider_failure
                .as_ref()
                .map(|failure| vec![("provider_failure", Json::from_value(failure))])
                .unwrap_or_default(),
        ),
    );
    envelope.profile_id = Some(profile);
    envelope.error = Some(error_info(error.code, error.message.clone(), evidence));
    envelope.safe_next_commands = error.safe_next_commands.clone();
    envelope.repair_commands = error.repair_commands.clone();
    crate::Outcome {
        status: error.exit_code(),
        body: Body::Envelope { envelope, format },
    }
}

/// Map a connector error code to the envelope's `outcome_kind` string.
fn outcome_kind_for(code: SnowflakeErrorCode) -> &'static str {
    match code {
        SnowflakeErrorCode::StatementTimeout => "timeout",
        SnowflakeErrorCode::MutationRefused
        | SnowflakeErrorCode::MultiStatementRefused
        | SnowflakeErrorCode::RequireLiveRefused
        | SnowflakeErrorCode::RowCapExceeded
        | SnowflakeErrorCode::SafetyLimitExceeded
        | SnowflakeErrorCode::WarehouseRefused
        | SnowflakeErrorCode::WriteDisabled
        | SnowflakeErrorCode::WriteConfirmationRequired
        | SnowflakeErrorCode::WriteDdlRefused => "refusal",
        _ => "error",
    }
}

/// Deterministic session parameters (UTC, hex binary, result cache disabled).
///
/// DATE/TIME/TIMESTAMP output formats are deliberately **not** set: the SQL
/// API ignores account- and user-level settings for them, and a format set in
/// the request replaces the documented encoding (epoch days, epoch seconds,
/// `"<seconds> <offset+1440>"`) that `typed.v1`, frames and Parquet export
/// decode ("Handling responses", consulted 2026-09-27:
/// <https://docs.snowflake.com/en/developer-guide/sql-api/handling-responses>).
fn deterministic_session_parameters() -> BTreeMap<String, String> {
    BTreeMap::from([
        ("TIMEZONE".to_string(), "UTC".to_string()),
        ("BINARY_OUTPUT_FORMAT".to_string(), "HEX".to_string()),
        ("USE_CACHED_RESULT".to_string(), "FALSE".to_string()),
    ])
}

fn name(prefix: &str, key: &str) -> String {
    format!("{prefix}_{key}")
}

fn env_value(key: &str) -> Option<String> {
    crate::normalized_env_setting(std::env::var(key).ok())
}

fn env_u32(key: &str) -> Option<u32> {
    env_value(key).and_then(|value| value.parse().ok())
}

fn env_u64(key: &str) -> Option<u64> {
    env_value(key).and_then(|value| value.parse().ok())
}

/// The SQL API base URL for an account handle (shared with offline
/// `profile validate` through `franken_snowflake_core::endpoint`).
fn endpoint_url(account: &str) -> String {
    franken_snowflake_core::endpoint::endpoint_url(account)
}

fn now_unix_seconds() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|duration| i64::try_from(duration.as_secs()).ok())
        .unwrap_or(0)
}

/// A per-invocation UUID-shaped `requestId`. A fixed id with `retry=true` is the
/// SQL API idempotency contract, so a stable id would return the cached original
/// statement on a re-run; a unique nonce keeps each CLI run independent.
fn unique_request_id() -> String {
    static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
    let seq = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_nanos() as u64)
        .unwrap_or(0);
    format!(
        "{:08x}-0000-4000-8000-{:012x}",
        (nanos & 0xffff_ffff) as u32,
        ((nanos >> 16) ^ seq) & 0xffff_ffff_ffff
    )
}

/// A scripted stand-in for the SQL API at the `execute_request` seam.
///
/// The public outcome functions resolve a `LiveConn` for the installed profile
/// without any env handles, and every statement they submit is answered from
/// the script in order, so the whole live outcome layer (request shaping,
/// session overrides, receipts, audit, store persistence, envelope shape) runs
/// offline. This is **not** transport-level proof: nothing below
/// `execute_request` (http client, driver, auth) runs here; those have their
/// own scripted-transport tests in the sqlapi driver.
#[cfg(test)]
mod test_support {
    use super::*;
    use franken_snowflake_sqlapi::lifecycle::{Progress, StatementMachine};
    use franken_snowflake_sqlapi::status::ResponseClass;
    use std::cell::RefCell;
    use std::collections::VecDeque;
    use std::rc::Rc;

    struct ScriptState {
        responses: VecDeque<Result<CompletedStatement, SnowflakeError>>,
        submission_responses:
            VecDeque<Result<franken_snowflake_sqlapi::driver::StatementSubmission, SnowflakeError>>,
        submitted: Vec<SubmitStatementRequest>,
        observed: Vec<(String, PollPlan)>,
        submission_params: Vec<SubmitQueryParams>,
        row_caps: Vec<Option<usize>>,
        /// The SQL API `requestId` each statement was submitted with.
        request_ids: Vec<String>,
    }

    /// Shared handle to the script: the test keeps one to inspect what was
    /// submitted; the resolved `LiveConn` keeps one to answer statements.
    #[derive(Clone)]
    pub(super) struct Script(Rc<RefCell<ScriptState>>);

    impl Script {
        pub(super) fn set_submissions(
            &self,
            responses: Vec<
                Result<franken_snowflake_sqlapi::driver::StatementSubmission, SnowflakeError>,
            >,
        ) {
            self.0.borrow_mut().submission_responses = responses.into();
        }

        /// The submit-only seam records the request without pretending that
        /// polls or result downloads happened before its accepted response.
        pub(super) fn submit(
            &self,
            request: SubmitStatementRequest,
            params: SubmitQueryParams,
            poll_plan: PollPlan,
        ) -> Result<
            (
                franken_snowflake_sqlapi::driver::StatementSubmission,
                DriverStats,
            ),
            SnowflakeError,
        > {
            let mut state = self.0.borrow_mut();
            state.submitted.push(request);
            state.row_caps.push(poll_plan.row_cap);
            state
                .request_ids
                .push(params.request_id.clone().unwrap_or_default());
            LAST_RUN.with(|slot| {
                *slot.borrow_mut() = RunFacts {
                    sql_api_request_id: params.request_id.clone(),
                    stats: DriverStats {
                        result_byte_cap: poll_plan.result_byte_cap,
                        ..DriverStats::default()
                    },
                    ..RunFacts::default()
                };
            });
            state.submission_params.push(params);
            let response = state.submission_responses.pop_front().unwrap_or_else(|| {
                Err(SnowflakeError::new(
                    SnowflakeErrorCode::Internal,
                    "scripted transport has no response left for this submission",
                ))
            })?;
            LAST_RUN.with(|slot| {
                slot.borrow_mut().statement_handle =
                    Some(response.statement_handle().as_str().to_owned());
            });
            Ok((
                response,
                DriverStats {
                    execution_timeout: poll_plan.execution_timeout,
                    result_byte_cap: poll_plan.result_byte_cap,
                    execution: Some(Duration::from_millis(7)),
                    ..DriverStats::default()
                },
            ))
        }

        pub(super) fn submission_params(&self) -> Vec<SubmitQueryParams> {
            self.0.borrow().submission_params.clone()
        }

        /// Stands in for the driver: answers the next scripted response and,
        /// like the driver, reports the plan's bounds in the stats.
        pub(super) fn execute(
            &self,
            request: SubmitStatementRequest,
            poll_plan: PollPlan,
            sql_api_request_id: &str,
        ) -> Result<(CompletedStatement, DriverStats, String), SnowflakeError> {
            LAST_RUN.with(|slot| {
                *slot.borrow_mut() = RunFacts {
                    sql_api_request_id: Some(sql_api_request_id.to_owned()),
                    ..RunFacts::default()
                };
            });
            let mut state = self.0.borrow_mut();
            state.submitted.push(request);
            state.row_caps.push(poll_plan.row_cap);
            state.request_ids.push(sql_api_request_id.to_owned());
            match state.responses.pop_front() {
                Some(Ok(done)) => {
                    // A completed response gives the observer an accepted
                    // handle even if local artifact publication later fails.
                    LAST_RUN.with(|slot| {
                        slot.borrow_mut().statement_handle =
                            Some(done.statement_handle.as_str().to_owned());
                    });
                    Ok((
                        done,
                        DriverStats {
                            polls: 1,
                            partitions_fetched: 0,
                            poll_quota: poll_plan.max_polls,
                            execution_timeout: poll_plan.execution_timeout,
                            cost_quota: poll_plan.cost_quota,
                            execution: None,
                            result_bytes: 0,
                            result_byte_cap: poll_plan.result_byte_cap,
                        },
                        sql_api_request_id.to_owned(),
                    ))
                }
                Some(Err(error)) => Err(error),
                None => Err(SnowflakeError::new(
                    SnowflakeErrorCode::Internal,
                    "scripted transport has no response left for this statement",
                )),
            }
        }

        /// Passive test seam: record a lookup without creating SQL or a
        /// request ID. The real transport/driver owns GET and cancel proofs.
        pub(super) fn observe(
            &self,
            handle: &str,
            poll_plan: PollPlan,
        ) -> (Result<CompletedStatement, SnowflakeError>, DriverStats) {
            let mut state = self.0.borrow_mut();
            state.observed.push((handle.to_owned(), poll_plan));
            let result = state.responses.pop_front().unwrap_or_else(|| {
                Err(SnowflakeError::new(
                    SnowflakeErrorCode::Internal,
                    "scripted transport has no response left for this observation",
                ))
            });
            (
                result,
                DriverStats {
                    polls: 1,
                    poll_quota: poll_plan.max_polls,
                    result_byte_cap: poll_plan.result_byte_cap,
                    execution_timeout: poll_plan.execution_timeout,
                    cost_quota: poll_plan.cost_quota,
                    ..DriverStats::default()
                },
            )
        }

        pub(super) fn observations(&self) -> Vec<(String, PollPlan)> {
            self.0.borrow().observed.clone()
        }

        pub(super) fn submitted(&self) -> Vec<SubmitStatementRequest> {
            self.0.borrow().submitted.clone()
        }

        pub(super) fn remaining(&self) -> usize {
            let state = self.0.borrow();
            state.responses.len() + state.submission_responses.len()
        }

        /// The fetch row cap each submitted statement was driven with.
        pub(super) fn row_caps(&self) -> Vec<Option<usize>> {
            self.0.borrow().row_caps.clone()
        }

        /// The SQL API `requestId` each submitted statement carried.
        pub(super) fn request_ids(&self) -> Vec<String> {
            self.0.borrow().request_ids.clone()
        }
    }

    struct ScriptedProfile {
        profile: String,
        account: String,
        user: String,
        role: Option<String>,
        database: Option<String>,
        schema: Option<String>,
        script: Script,
    }

    thread_local! {
        static SCRIPTED: RefCell<Option<ScriptedProfile>> = const { RefCell::new(None) };
    }

    /// Install a scripted profile for this test thread: `LiveConn::resolve`
    /// for `profile` succeeds without env handles and each submitted statement
    /// is answered from `responses` in order.
    pub(super) fn install(
        profile: &str,
        database: Option<&str>,
        schema: Option<&str>,
        responses: Vec<Result<CompletedStatement, SnowflakeError>>,
    ) -> Script {
        let script = Script(Rc::new(RefCell::new(ScriptState {
            responses: responses.into(),
            submission_responses: VecDeque::new(),
            submitted: Vec::new(),
            observed: Vec::new(),
            submission_params: Vec::new(),
            row_caps: Vec::new(),
            request_ids: Vec::new(),
        })));
        SCRIPTED.with(|slot| {
            *slot.borrow_mut() = Some(ScriptedProfile {
                profile: profile.to_owned(),
                account: "xy12345.us-east-1".to_owned(),
                user: "SVC_TEST".to_owned(),
                role: None,
                database: database.map(str::to_owned),
                schema: schema.map(str::to_owned),
                script: script.clone(),
            });
        });
        script
    }

    pub(super) fn set_catalog_target(account: &str, user: &str, role: Option<&str>) {
        SCRIPTED.with(|slot| {
            if let Some(scripted) = slot.borrow_mut().as_mut() {
                scripted.account = account.to_owned();
                scripted.user = user.to_owned();
                scripted.role = role.map(str::to_owned);
            }
        });
    }

    pub(super) fn scripted_conn(profile: &str, overrides: &SessionOverrides) -> Option<LiveConn> {
        SCRIPTED.with(|slot| {
            let slot = slot.borrow();
            let scripted = slot.as_ref().filter(|entry| entry.profile == profile)?;
            let account = &scripted.account;
            Some(LiveConn {
                profile: profile.to_owned(),
                account: account.to_owned(),
                user: scripted.user.clone(),
                warehouse: overrides
                    .warehouse
                    .clone()
                    .unwrap_or_else(|| "WH_TEST".to_owned()),
                database: overrides
                    .database
                    .clone()
                    .or_else(|| scripted.database.clone()),
                schema: overrides.schema.clone().or_else(|| scripted.schema.clone()),
                role: overrides.role.clone().or_else(|| scripted.role.clone()),
                statement_timeout_seconds: overrides
                    .statement_timeout
                    .unwrap_or(DEFAULT_STATEMENT_TIMEOUT_SECONDS),
                endpoint: SnowflakeEndpoint::parse(endpoint_url(account)).ok()?,
                tls_roots: TlsRootPolicy::NativeRoots,
                auth_profile: build_auth_profile("FSNOW_SCRIPTED", "pat").ok()?,
                max_polls: 10,
                result_byte_cap: franken_snowflake_core::guardrails::DEFAULT_MAX_RESULT_BYTES,
                partition_concurrency: DEFAULT_PARTITION_CONCURRENCY,
                query_tag_policy: QueryTagPolicy::Generated,
                query_tag: None,
                progress: false,
                max_microcredits: None,
                microcredits_per_hour: None,
                cost_quota: std::cell::OnceCell::new(),
                script: Some(scripted.script.clone()),
            })
        })
    }

    /// Build a completed single-partition statement the way the driver would:
    /// a `200` body with typed column metadata, fed through the lifecycle machine.
    pub(super) fn completed(
        handle: &str,
        columns: &[(&str, &str)],
        rows: &[Vec<Option<&str>>],
    ) -> CompletedStatement {
        let row_type: Vec<serde_json::Value> = columns
            .iter()
            .map(|(name, ty)| serde_json::json!({ "name": name, "type": ty, "nullable": true }))
            .collect();
        let body = serde_json::json!({
            "resultSetMetaData": {
                "numRows": rows.len() as i64,
                "format": "jsonv2",
                "rowType": row_type,
                "partitionInfo": [{ "rowCount": rows.len() as i64, "uncompressedSize": 1 }]
            },
            "data": rows,
            "code": "090001",
            "statementHandle": handle,
            "statementStatusUrl": format!("/api/v2/statements/{handle}"),
            "sqlState": "00000",
            "message": "Statement executed successfully.",
            "requestId": "11111111-1111-1111-1111-111111111111",
            "createdOn": 1_700_000_000_000_i64
        });
        let bytes = serde_json::to_vec(&body).unwrap_or_default();
        let mut machine = StatementMachine::new(PollPlan::default());
        if let Ok(Progress::Complete(done)) = machine.on_submit(ResponseClass::Completed, &bytes) {
            return done;
        }
        let result_set =
            serde_json::from_slice::<franken_snowflake_sqlapi::response::ResultSet>(&bytes)
                .unwrap_or_else(|_| franken_snowflake_sqlapi::response::ResultSet {
                    result_set_meta_data: franken_snowflake_sqlapi::response::ResultSetMetaData {
                        num_rows: rows.len() as i64,
                        format: "jsonv2".to_owned(),
                        row_type: Vec::new(),
                        partition_info: Vec::new(),
                    },
                    data: Vec::new(),
                    code: "090001".to_owned(),
                    statement_handle: StatementHandle::new(handle),
                    statement_status_url: None,
                    statement_handles: None,
                    sql_state: None,
                    message: None,
                    request_id: None,
                    created_on: None,
                    stats: None,
                });
        let string_rows = rows
            .iter()
            .map(|r| r.iter().map(|c| c.map(str::to_owned)).collect())
            .collect();
        CompletedStatement {
            statement_handle: StatementHandle::new(handle),
            result_set,
            rows: string_rows,
            raw_partitions: Vec::new(),
            total_partitions: 1,
            fetched_partitions: 1,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn query_options_reach_the_sql_api_request() {
        let bindings = BTreeMap::from([
            ("1".to_owned(), Binding::new("TEXT", "provider-derived")),
            ("2".to_owned(), Binding::new("FIXED", "42")),
        ]);
        let mut request = SubmitStatementRequest::new("SELECT ? WHERE ? = 42");
        request.parameters = Some(deterministic_session_parameters());

        apply_query_request_options(
            &mut request,
            QueryRequestOptions {
                row_cap: None,
                result_byte_cap: None,
                bindings: Some(bindings.clone()),
                query_tag: Some("acme.trace.123".to_owned()),
                sql_api_request_id: None,
            },
        );

        assert_eq!(request.bindings, Some(bindings));
        assert_eq!(
            request
                .parameters
                .as_ref()
                .and_then(|parameters| parameters.get("QUERY_TAG"))
                .map(String::as_str),
            Some("acme.trace.123")
        );
    }

    #[test]
    fn positional_binding_validation_rejects_gaps_and_unsafe_types() {
        let gap = BTreeMap::from([
            ("1".to_owned(), Binding::new("TEXT", "one")),
            ("3".to_owned(), Binding::new("TEXT", "three")),
        ]);
        assert!(validate_bindings(&gap).is_err());

        let unsafe_type = BTreeMap::from([(
            "1".to_owned(),
            Binding::new("TEXT; DROP TABLE", "must-not-run"),
        )]);
        assert!(validate_bindings(&unsafe_type).is_err());
    }

    /// Bindings follow the SQL API's documented rules, so a value Snowflake
    /// would refuse (100037) is refused locally with the fix named.
    #[test]
    fn bindings_are_checked_against_the_sql_api_binding_rules() {
        let one = |binding_type: &str, value: &str| {
            validate_bindings(&BTreeMap::from([(
                "1".to_owned(),
                Binding::new(binding_type, value),
            )]))
        };
        for (binding_type, value) in [
            ("TEXT", "2024-01-01"),
            ("FIXED", "-42"),
            ("REAL", "1.5"),
            ("DECFLOAT", "1.23e-40"),
            ("BOOLEAN", "TRUE"),
            ("DATE", "1704067200000"),
            ("TIME", "45000000000000"),
            ("TIMESTAMP_NTZ", "1704067200000000000"),
            ("TIMESTAMP_TZ", "1616173619000000000 960"),
            ("BINARY", "DEADBEEF"),
        ] {
            assert!(one(binding_type, value).is_ok(), "{binding_type} {value}");
        }
        for (binding_type, value, hint) in [
            ("DATE", "2024-01-01", "as TEXT"),
            ("TIMESTAMP_NTZ", "2024-01-01T00:00:00", "as TEXT"),
            ("TIMESTAMP_TZ", "1616173619000000000", "offset"),
            ("FIXED", "1.5", "REAL or TEXT"),
            ("BOOLEAN", "yes", "true, false"),
            ("BINARY", "zz", "hex"),
            ("VARIANT", "{}", "not a SQL API binding type"),
        ] {
            let error = one(binding_type, value).expect_err(binding_type);
            assert!(
                error.message.contains(hint),
                "{binding_type}: {}",
                error.message
            );
        }
    }

    #[test]
    fn query_tag_and_binding_env_names_are_bounded() {
        assert!(validate_query_tag("acme.trace.123").is_ok());
        assert!(validate_query_tag("acme\ntrace").is_err());
        assert!(is_safe_env_name("ACME_TYPED_BINDINGS_JSON"));
        assert!(!is_safe_env_name("ACME-TYPED-BINDINGS"));
    }

    #[test]
    fn run_flags_are_validated_not_ignored() -> Result<(), String> {
        assert_eq!(parse_limit(None).ok(), Some(ROW_EMIT_CAP));
        assert_eq!(parse_limit(Some("5")).ok(), Some(5));
        assert!(parse_limit(Some("0")).is_err());
        assert!(parse_limit(Some("abc")).is_err());
        assert!(parse_limit(Some("1000000")).is_err());

        let bad_role = QueryRunOptions {
            role: Some("READ ONLY; DROP".to_owned()),
            ..QueryRunOptions::default()
        };
        assert!(session_overrides(&bad_role, None, None).is_err());
        let bad_timeout = QueryRunOptions {
            statement_timeout: Some("0".to_owned()),
            ..QueryRunOptions::default()
        };
        assert!(session_overrides(&bad_timeout, None, None).is_err());
        let good = QueryRunOptions {
            role: Some("ANALYST".to_owned()),
            warehouse: Some("COMPUTE_WH".to_owned()),
            statement_timeout: Some("30".to_owned()),
            ..QueryRunOptions::default()
        };
        let overrides = session_overrides(&good, Some("DB"), None).map_err(|e| e.to_string())?;
        assert_eq!(overrides.role.as_deref(), Some("ANALYST"));
        assert_eq!(overrides.statement_timeout, Some(30));
        assert_eq!(overrides.database.as_deref(), Some("DB"));
        Ok(())
    }

    #[test]
    fn status_labels_cover_every_class() {
        assert_eq!(status_class_label(StatusClass::Completed), "completed");
        assert_eq!(status_class_label(StatusClass::Unexpected), "unexpected");
    }

    // -----------------------------------------------------------------------
    // Scripted live outcome lane: the public outcome functions run end to end
    // against a scripted `execute_request`, with real store side effects.
    // -----------------------------------------------------------------------

    use super::test_support::{completed, install};

    fn envelope(outcome: crate::Outcome) -> serde_json::Value {
        match outcome.body {
            crate::Body::Envelope { envelope, .. } => {
                serde_json::from_str(&crate::render_json(&crate::envelope_json(&envelope)))
                    .unwrap_or_default()
            }
            crate::Body::Raw { data } => serde_json::from_str(&data).unwrap_or(serde_json::json!({
                "raw": data,
            })),
        }
    }

    fn request_json(request: &SubmitStatementRequest) -> serde_json::Value {
        serde_json::to_value(request).unwrap_or_default()
    }

    const EVENT_COLUMNS: &[(&str, &str)] = &[
        ("EVENT_DATE", "DATE"),
        ("ENTITY_ID", "TEXT"),
        ("VALUE", "FIXED"),
    ];

    fn information_schema_script() -> Vec<Result<CompletedStatement, SnowflakeError>> {
        information_schema_script_with_scope("ANALYTICS", "PUBLIC")
    }

    fn information_schema_script_with_scope(
        database: &str,
        schema: &str,
    ) -> Vec<Result<CompletedStatement, SnowflakeError>> {
        let mut script = vec![
            Ok(completed(
                "01b2c3d4-0000-0000-0000-00000000cc01",
                &[
                    ("TABLE_CATALOG", "TEXT"),
                    ("TABLE_SCHEMA", "TEXT"),
                    ("TABLE_NAME", "TEXT"),
                    ("TABLE_TYPE", "TEXT"),
                    ("COMMENT", "TEXT"),
                    ("ROW_COUNT", "FIXED"),
                    ("BYTES", "FIXED"),
                ],
                &[vec![
                    Some(database),
                    Some(schema),
                    Some("EVENTS"),
                    Some("BASE TABLE"),
                    None,
                    Some("1200"),
                    Some("65536"),
                ]],
            )),
            Ok(completed(
                "01b2c3d4-0000-0000-0000-00000000cc02",
                &[
                    ("TABLE_CATALOG", "TEXT"),
                    ("TABLE_SCHEMA", "TEXT"),
                    ("TABLE_NAME", "TEXT"),
                    ("COLUMN_NAME", "TEXT"),
                    ("ORDINAL_POSITION", "FIXED"),
                    ("DATA_TYPE", "TEXT"),
                    ("NUMERIC_PRECISION", "FIXED"),
                    ("NUMERIC_SCALE", "FIXED"),
                    ("CHARACTER_MAXIMUM_LENGTH", "FIXED"),
                    ("IS_NULLABLE", "TEXT"),
                    ("COMMENT", "TEXT"),
                ],
                &[
                    vec![
                        Some(database),
                        Some(schema),
                        Some("EVENTS"),
                        Some("EVENT_DATE"),
                        Some("1"),
                        Some("DATE"),
                        None,
                        None,
                        None,
                        Some("NO"),
                        None,
                    ],
                    vec![
                        Some(database),
                        Some(schema),
                        Some("EVENTS"),
                        Some("ENTITY_ID"),
                        Some("2"),
                        Some("TEXT"),
                        None,
                        None,
                        Some("16"),
                        Some("NO"),
                        None,
                    ],
                    vec![
                        Some(database),
                        Some(schema),
                        Some("EVENTS"),
                        Some("VALUE"),
                        Some("3"),
                        Some("NUMBER"),
                        Some("38"),
                        Some("2"),
                        None,
                        Some("YES"),
                        None,
                    ],
                ],
            )),
        ];
        script.extend(relation_script(database, schema));
        script
    }

    /// The relation pass for a schema holding one base table: SHOW PRIMARY
    /// KEYS (EVENTS keyed on ENTITY_ID, EVENT_DATE), then empty imported-key, constraint,
    /// stage and file-format listings. No view or external table, and tags
    /// are opt-in, so nothing else is submitted.
    fn relation_script(
        database: &str,
        schema: &str,
    ) -> Vec<Result<CompletedStatement, SnowflakeError>> {
        let pk = |column, sequence| {
            vec![
                Some("2026-09-01"),
                Some(database),
                Some(schema),
                Some("EVENTS"),
                Some(column),
                Some(sequence),
                None,
                Some("PK_EVENTS"),
            ]
        };
        let empty = |handle: &str, columns: &[(&str, &str)]| Ok(completed(handle, columns, &[]));
        vec![
            Ok(completed(
                "01b2c3d4-0000-0000-0000-00000000cc03",
                &[
                    ("created_on", "TEXT"),
                    ("database_name", "TEXT"),
                    ("schema_name", "TEXT"),
                    ("table_name", "TEXT"),
                    ("column_name", "TEXT"),
                    ("key_sequence", "FIXED"),
                    ("comment", "TEXT"),
                    ("constraint_name", "TEXT"),
                ],
                &[pk("EVENT_DATE", "2"), pk("ENTITY_ID", "1")],
            )),
            empty(
                "01b2c3d4-0000-0000-0000-00000000cc08",
                &[
                    ("pk_database_name", "TEXT"),
                    ("pk_schema_name", "TEXT"),
                    ("pk_table_name", "TEXT"),
                    ("pk_column_name", "TEXT"),
                    ("fk_database_name", "TEXT"),
                    ("fk_schema_name", "TEXT"),
                    ("fk_table_name", "TEXT"),
                    ("fk_column_name", "TEXT"),
                    ("key_sequence", "FIXED"),
                    ("fk_name", "TEXT"),
                    ("pk_name", "TEXT"),
                ],
            ),
            empty(
                "01b2c3d4-0000-0000-0000-00000000cc04",
                &[
                    ("CONSTRAINT_CATALOG", "TEXT"),
                    ("CONSTRAINT_SCHEMA", "TEXT"),
                    ("CONSTRAINT_NAME", "TEXT"),
                    ("TABLE_CATALOG", "TEXT"),
                    ("TABLE_SCHEMA", "TEXT"),
                    ("TABLE_NAME", "TEXT"),
                    ("CONSTRAINT_TYPE", "TEXT"),
                ],
            ),
            empty(
                "01b2c3d4-0000-0000-0000-00000000cc05",
                &[
                    ("CONSTRAINT_CATALOG", "TEXT"),
                    ("CONSTRAINT_SCHEMA", "TEXT"),
                    ("CONSTRAINT_NAME", "TEXT"),
                    ("UNIQUE_CONSTRAINT_CATALOG", "TEXT"),
                    ("UNIQUE_CONSTRAINT_SCHEMA", "TEXT"),
                    ("UNIQUE_CONSTRAINT_NAME", "TEXT"),
                ],
            ),
            empty(
                "01b2c3d4-0000-0000-0000-00000000cc06",
                &[
                    ("STAGE_CATALOG", "TEXT"),
                    ("STAGE_SCHEMA", "TEXT"),
                    ("STAGE_NAME", "TEXT"),
                    ("STAGE_URL", "TEXT"),
                    ("STAGE_REGION", "TEXT"),
                    ("STAGE_TYPE", "TEXT"),
                    ("COMMENT", "TEXT"),
                ],
            ),
            empty(
                "01b2c3d4-0000-0000-0000-00000000cc07",
                &[
                    ("FILE_FORMAT_CATALOG", "TEXT"),
                    ("FILE_FORMAT_SCHEMA", "TEXT"),
                    ("FILE_FORMAT_NAME", "TEXT"),
                    ("FILE_FORMAT_TYPE", "TEXT"),
                    ("COMMENT", "TEXT"),
                ],
            ),
        ]
    }

    fn stage_description(rows: &[(&str, &str, &str)]) -> CompletedStatement {
        let rows: Vec<_> = rows
            .iter()
            .map(|(parent, property, value)| vec![Some(*parent), Some(*property), Some(*value)])
            .collect();
        completed(
            "01b2c3d4-0000-0000-0000-00000000cf01",
            &[
                ("parent_property", "TEXT"),
                ("property", "TEXT"),
                ("property_value", "TEXT"),
            ],
            &rows,
        )
    }

    fn stage_scan_script(
        stages: &[&str],
        descriptions: Vec<Result<CompletedStatement, SnowflakeError>>,
    ) -> Vec<Result<CompletedStatement, SnowflakeError>> {
        let mut script = information_schema_script();
        let rows: Vec<_> = stages
            .iter()
            .map(|name| {
                vec![
                    Some("ANALYTICS"),
                    Some("PUBLIC"),
                    Some(*name),
                    None,
                    None,
                    Some("INTERNAL NAMED"),
                    None,
                ]
            })
            .collect();
        script[6] = Ok(completed(
            "01b2c3d4-0000-0000-0000-00000000cf02",
            &[
                ("STAGE_CATALOG", "TEXT"),
                ("STAGE_SCHEMA", "TEXT"),
                ("STAGE_NAME", "TEXT"),
                ("STAGE_URL", "TEXT"),
                ("STAGE_REGION", "TEXT"),
                ("STAGE_TYPE", "TEXT"),
                ("COMMENT", "TEXT"),
            ],
            &rows,
        ));
        script[7] = Ok(completed(
            "01b2c3d4-0000-0000-0000-00000000cf03",
            &[
                ("FILE_FORMAT_CATALOG", "TEXT"),
                ("FILE_FORMAT_SCHEMA", "TEXT"),
                ("FILE_FORMAT_NAME", "TEXT"),
                ("FILE_FORMAT_TYPE", "TEXT"),
                ("COMMENT", "TEXT"),
            ],
            &[vec![
                Some("ANALYTICS"),
                Some("PUBLIC"),
                Some(r#"Quoted"Format"#),
                Some("CSV"),
                None,
            ]],
        ));
        script.extend(descriptions);
        script
    }

    fn stored_stage_scan(profile: &str) -> (CatalogSnapshot, String) {
        let store = local_store::open_store().unwrap();
        let record = store
            .cache
            .latest_catalog_snapshot(profile, Some("ANALYTICS"), Some("PUBLIC"))
            .unwrap()
            .unwrap();
        let canonical = record.payload.canonical;
        let snapshot = serde_json::from_str(&canonical).unwrap();
        (snapshot, canonical)
    }

    #[test]
    fn unscripted_profiles_still_require_env_handles() {
        // The seam is opt-in per profile: a profile nobody scripted resolves
        // through the real env path and fails typed, never silently succeeds.
        install("demo", None, None, Vec::new());
        let env = envelope(run_query_outcome(
            OutputFormat::Json,
            "req-unscripted".to_owned(),
            "someone_else".to_owned(),
            "select 1",
            &crate::QueryRunOptions::default(),
        ));
        assert_eq!(env["ok"], false, "{env}");
        assert!(
            env["error"]["message"]
                .as_str()
                .unwrap_or("")
                .contains("missing required env handles"),
            "{env}"
        );
    }

    #[test]
    fn submitted_request_identity_preserves_exact_sql_bindings_and_context() {
        install("identity-unit", Some("DB"), Some("PUBLIC"), Vec::new());
        let mut conn = test_support::scripted_conn("identity-unit", &SessionOverrides::default())
            .expect("scripted profile");
        let mut request = build_request(
            &conn,
            "SELECT ?, 'a  b'",
            QueryRequestOptions {
                bindings: Some(BTreeMap::from([(
                    "1".to_owned(),
                    Binding::new("TEXT", "private tenant alpha"),
                )])),
                ..QueryRequestOptions::default()
            },
        );
        let original = request_identity(&conn, &request);
        let mut different_sql = request.clone();
        different_sql.statement = "SELECT ?, 'a b'".to_owned();
        assert_eq!(
            crate::compact_sql(&request.statement),
            crate::compact_sql(&different_sql.statement),
            "the old display-preview identity collapsed these distinct literals"
        );
        let different_sql = request_identity(&conn, &different_sql);
        assert_ne!(original.sql_hash, different_sql.sql_hash);
        assert_ne!(
            original.request_fingerprint,
            different_sql.request_fingerprint
        );

        let mut different_binding = request.clone();
        different_binding.bindings = Some(BTreeMap::from([(
            "1".to_owned(),
            Binding::new("TEXT", "private tenant beta"),
        )]));
        assert_ne!(
            original.request_fingerprint,
            request_identity(&conn, &different_binding).request_fingerprint
        );
        let mut different_role = request.clone();
        different_role.role = Some(RoleName::new("OTHER_ROLE"));
        assert_ne!(
            original.request_fingerprint,
            request_identity(&conn, &different_role).request_fingerprint
        );
        conn.user = "OTHER_SERVICE_USER".to_owned();
        assert_ne!(
            original.request_fingerprint,
            request_identity(&conn, &request).request_fingerprint
        );
        conn.user = "SVC_TEST".to_owned();
        conn.account = "another-account".to_owned();
        assert_ne!(
            original.request_fingerprint,
            request_identity(&conn, &request).request_fingerprint
        );
        conn.account = "xy12345.us-east-1".to_owned();

        request
            .parameters
            .get_or_insert_with(BTreeMap::new)
            .insert("QUERY_TAG".to_owned(), "fsnow:new-invocation".to_owned());
        assert_eq!(original, request_identity(&conn, &request));
        let shapes: serde_json::Value =
            serde_json::from_str(&original.bindings_shape_json).expect("binding shapes");
        assert_eq!(
            shapes,
            serde_json::json!({"1": {"type": "TEXT", "value_redacted": true}})
        );
        let retained = format!("{original:?}");
        for value in ["private tenant alpha", "SVC_TEST", "xy12345", "SELECT"] {
            assert!(
                !retained.contains(value),
                "request identity retained raw input"
            );
        }
    }

    #[test]
    fn bound_query_receipts_distinguish_requests_and_preserve_failed_identity() -> Result<(), String>
    {
        let mut responses: Vec<_> = (0..4)
            .map(|index| {
                Ok(completed(
                    &format!("identity-{index}"),
                    &[("VALUE", "TEXT")],
                    &[],
                ))
            })
            .collect();
        responses.push(Err(SnowflakeError::new(
            SnowflakeErrorCode::StatementFailed,
            "scripted query failure",
        )));
        install("identity-receipts", Some("DB"), Some("PUBLIC"), responses);
        let cases = [
            ("private tenant alpha", "ANALYST"),
            ("private tenant alpha", "ANALYST"),
            ("private tenant beta", "ANALYST"),
            ("private tenant alpha", "OTHER_ROLE"),
            ("private tenant alpha", "ANALYST"),
        ];
        let mut identities = Vec::new();
        for (index, (value, role)) in cases.into_iter().enumerate() {
            let options = QueryRunOptions {
                role: Some(role.to_owned()),
                bindings_json: Some(
                    serde_json::json!({
                        "1": {"type": "TEXT", "value": value}
                    })
                    .to_string(),
                ),
                ..QueryRunOptions::default()
            };
            let env = envelope(run_query_outcome(
                OutputFormat::Json,
                format!("identity-request-{index}"),
                "identity-receipts".to_owned(),
                "SELECT ? AS VALUE",
                &options,
            ));
            assert_eq!(env["ok"], index != 4, "{env}");
            let hash = env["receipt_hash"].as_str().ok_or("receipt missing")?;
            let store = local_store::open_store().map_err(|error| error.message())?;
            let receipt = store
                .cache
                .query_receipt(hash)
                .map_err(|error| error.to_string())?
                .ok_or("stored receipt missing")?;
            let body: serde_json::Value = serde_json::from_str(&receipt.receipt.canonical)
                .map_err(|error| error.to_string())?;
            assert_eq!(body["identity_basis"], "submitted_request.v1");
            assert_eq!(body["request_fingerprint"], receipt.plan_id);
            assert_eq!(
                body["normalized_sql_hash"],
                local_store::blake3_hex("SELECT ? AS VALUE")
            );
            let plan = store
                .cache
                .query_plan(&receipt.plan_id)
                .map_err(|error| error.to_string())?
                .ok_or("stored plan missing")?;
            let shapes: serde_json::Value = serde_json::from_str(&plan.bindings_shape_json)
                .map_err(|error| error.to_string())?;
            assert_eq!(
                shapes,
                serde_json::json!({"1": {"type": "TEXT", "value_redacted": true}})
            );
            for private in ["private tenant alpha", "private tenant beta"] {
                assert!(!receipt.receipt.canonical.contains(private));
                assert!(!format!("{plan:?}").contains(private));
            }
            identities.push(receipt.plan_id);
        }
        assert_eq!(
            identities[0], identities[1],
            "invocation tags and request IDs are not query identity"
        );
        assert_ne!(
            identities[0], identities[2],
            "bindings change query identity"
        );
        assert_ne!(identities[0], identities[3], "roles change query identity");
        assert_eq!(
            identities[0], identities[4],
            "a failed submission retains the same prepared identity"
        );
        Ok(())
    }

    #[test]
    fn wide_numeric_bindings_reach_the_request_without_binary_float_conversion() {
        let profile = "wide-numeric-bindings";
        let bindings = serde_json::json!({
            "1": {"type": "DECFLOAT", "value": "1.2345678901234567890123456789012345678e1000"},
            "2": {"type": "DECFLOAT", "value": "-1e-1000"},
            "3": {"type": "REAL", "value": "NaN"},
            "4": {"type": "REAL", "value": "inf"},
            "5": {"type": "REAL", "value": "-inf"},
        });
        let script = install(
            profile,
            None,
            None,
            vec![Ok(completed("numeric-bindings", &[("VALUE", "TEXT")], &[]))],
        );
        let options = QueryRunOptions {
            bindings_json: Some(bindings.to_string()),
            ..QueryRunOptions::default()
        };
        let outcome = envelope(run_query_outcome(
            OutputFormat::Json,
            "wide-numeric-request".to_owned(),
            profile.to_owned(),
            "SELECT ?, ?, ?, ?, ?",
            &options,
        ));
        assert_eq!(outcome["ok"], true, "{outcome}");
        let submitted = script.submitted();
        assert_eq!(submitted.len(), 1);
        assert_eq!(request_json(&submitted[0])["bindings"], bindings);
        assert!(!outcome.to_string().contains("e1000"));
        assert!(!outcome.to_string().contains("e-1000"));
    }

    #[test]
    fn decfloat_special_values_are_refused_before_submission() {
        let profile = "invalid-decfloat-bindings";
        let script = install(profile, None, None, Vec::new());
        for value in ["NaN", "inf", "-inf"] {
            let options = QueryRunOptions {
                bindings_json: Some(
                    serde_json::json!({"1": {"type": "DECFLOAT", "value": value}}).to_string(),
                ),
                ..QueryRunOptions::default()
            };
            let outcome = envelope(run_query_outcome(
                OutputFormat::Json,
                "invalid-decfloat-request".to_owned(),
                profile.to_owned(),
                "SELECT ?",
                &options,
            ));
            assert_eq!(outcome["ok"], false, "{outcome}");
            assert_eq!(outcome["error"]["code"], "FSNOW-1002");
        }
        assert!(script.submitted().is_empty());
    }

    /// These failures happen before the observer exists, through the real
    /// runtime setup and credit preflight rather than the scripted driver.
    #[test]
    fn prepared_identity_survives_preflight_failures_in_every_execution_lane() {
        struct UnusedSink;
        impl RowSink for UnusedSink {
            fn accept(
                &mut self,
                _result_set: &ResultSet,
                _rows: Vec<Vec<Option<String>>>,
            ) -> Result<(), SnowflakeError> {
                panic!("preflight failure must never deliver rows");
            }
        }

        for preflight in ["tls", "credit"] {
            let profile = format!("identity-preflight-{preflight}");
            install(&profile, Some("DB"), Some("PUBLIC"), Vec::new());
            let mut conn =
                test_support::scripted_conn(&profile, &SessionOverrides::default()).unwrap();
            // Exercise production setup, not Script::execute (which creates
            // its observer facts without passing through runtime preflight).
            conn.script = None;
            conn.tls_roots = TlsRootPolicy::TestOnlyInsecureDisabledByDefault;
            conn.query_tag = Some("profile-policy-tag".to_owned());
            let expected_code = if preflight == "credit" {
                conn.cost_quota
                    .set(Err(SnowflakeError::new(
                        SnowflakeErrorCode::StatementFailed,
                        "warehouse rate probe failed",
                    )))
                    .unwrap();
                SnowflakeErrorCode::StatementFailed
            } else {
                SnowflakeErrorCode::ProfileInvalid
            };
            let mut read_identities = Vec::new();
            for (index, (lane, sql, value)) in [
                ("read", "SELECT ?, 'a  b'", Some("private tenant alpha")),
                ("read", "SELECT ?, 'a  b'", Some("private tenant beta")),
                ("read", "SELECT ?, 'a b'", Some("private tenant alpha")),
                ("stream", "SELECT ?", Some("private tenant alpha")),
                ("write", "insert into t values (1)", None),
                ("batch", "SELECT 1; SELECT 2", None),
            ]
            .into_iter()
            .enumerate()
            {
                let options = || QueryRequestOptions {
                    bindings: value.map(|value| {
                        BTreeMap::from([("1".to_owned(), Binding::new("TEXT", value))])
                    }),
                    query_tag: Some(format!("prepared-override-{lane}")),
                    ..QueryRequestOptions::default()
                };
                let mut request = build_request(&conn, sql, options());
                if lane == "batch" {
                    request
                        .parameters
                        .as_mut()
                        .unwrap()
                        .insert("MULTI_STATEMENT_COUNT".to_owned(), "2".to_owned());
                }
                let expected_identity = request_identity(&conn, &request);
                let result = match lane {
                    "read" => execute_request(&conn, request, None, None).map(|_| ()),
                    "stream" => execute_streaming(&conn, sql, options(), UnusedSink).map(|_| ()),
                    "write" => execute_authorized_write(
                        &conn,
                        &crate::tests::authorized_insert().unwrap(),
                        sql,
                        options(),
                    )
                    .map(|_| ()),
                    "batch" => execute_batch(&conn, sql, 2, options()).map(|_| ()),
                    _ => unreachable!(),
                };
                let error = result.expect_err("preflight must refuse before submission");
                assert_eq!(error.code, expected_code, "{preflight}/{lane}");
                let command_id = if lane == "write" {
                    "query.write"
                } else {
                    "query.run"
                };
                let trace = format!("preflight-{preflight}-{index}");
                let env = envelope(with_terminal_receipt(
                    failure_outcome(
                        OutputFormat::Json,
                        command_id,
                        "fsnow.query.run.v2",
                        trace.clone(),
                        profile.clone(),
                        &error,
                    ),
                    command_id,
                    &conn,
                    &trace,
                    sql,
                    &error,
                ));
                assert_eq!(env["data"]["submission"]["accepted_by_snowflake"], false);
                assert_eq!(
                    env["data"]["submission"]["submission_status"],
                    "not_started"
                );
                assert!(env["data"]["submission"]["sql_api_request_id"].is_null());
                assert!(!env["warnings"].to_string().contains("may still be running"));
                let hash = env["receipt_hash"].as_str().expect("terminal receipt");
                let store = local_store::open_store().unwrap();
                let record = store.cache.query_receipt(hash).unwrap().unwrap();
                let receipt: serde_json::Value =
                    serde_json::from_str(&record.receipt.canonical).unwrap();
                assert_eq!(receipt["identity_basis"], "prepared_request.v1");
                assert_eq!(
                    receipt["request_fingerprint"],
                    expected_identity.request_fingerprint
                );
                assert_eq!(receipt["normalized_sql_hash"], expected_identity.sql_hash);
                assert_eq!(
                    receipt["session"]["query_tag"],
                    format!("prepared-override-{lane}")
                );
                assert!(record.statement_handle.is_none());
                assert!(record.request_id.is_none());
                let plan = store.cache.query_plan(&record.plan_id).unwrap().unwrap();
                assert_eq!(
                    plan.bindings_shape_json,
                    expected_identity.bindings_shape_json
                );
                assert!(!record.receipt.canonical.contains("private tenant"));
                assert!(!format!("{plan:?}").contains("private tenant"));
                if lane == "read" {
                    read_identities.push(record.plan_id);
                }
            }
            assert_ne!(
                read_identities[0], read_identities[1],
                "binding values matter"
            );
            assert_ne!(
                read_identities[0], read_identities[2],
                "SQL literal bytes matter"
            );
        }
    }

    #[test]
    fn scripted_query_run_shapes_the_request_and_records_a_readable_receipt() {
        let script = install(
            "demo",
            Some("ANALYTICS"),
            Some("PUBLIC"),
            vec![Ok(completed(
                "01b2c3d4-0000-0000-0000-00000000aa01",
                EVENT_COLUMNS,
                &[
                    vec![Some("18262"), Some("ENTITY123"), Some("1.50")],
                    vec![Some("18263"), Some("ENTITY124"), None],
                    vec![Some("18264"), Some("ENTITY125"), Some("2.25")],
                ],
            ))],
        );
        let options = crate::QueryRunOptions {
            limit: Some("2".to_owned()),
            role: Some("ANALYST".to_owned()),
            warehouse: Some("WH_OVERRIDE".to_owned()),
            statement_timeout: Some("120".to_owned()),
            query_tag: Some("fsnow.test.1".to_owned()),
            ..Default::default()
        };
        let env = envelope(run_query_outcome(
            OutputFormat::Json,
            "req-query-1".to_owned(),
            "demo".to_owned(),
            "select event_date, entity_id, value from events",
            &options,
        ));
        assert_eq!(env["ok"], true, "{env}");
        assert_eq!(env["data_source"], "live");
        assert_eq!(env["data"]["row_count"], 3);
        assert_eq!(env["data"]["returned_rows"], 2);
        assert_eq!(env["data"]["rows"].as_array().map(Vec::len), Some(2));
        assert_eq!(env["data"]["truncated"], true);
        assert_eq!(env["outcome_kind"], "partial_success", "{env}");
        assert_eq!(env["budget_consumed"]["polls"], 1);
        // Beside the measured polls, the bounds the statement ran under: the
        // profile's poll quota and this run's --statement-timeout 120 + 5 s.
        assert_eq!(env["budget_consumed"]["poll_quota"], 10);
        assert_eq!(env["budget_consumed"]["execution_timeout_ms"], 125_000);
        assert!(env["budget_consumed"].get("deadline_ms").is_none(), "{env}");
        let hash = env["receipt_hash"].as_str().unwrap_or("").to_owned();
        assert_eq!(hash.len(), 64, "{hash}");

        // The one submitted request carries every honored flag.
        let submitted = script.submitted();
        assert_eq!(submitted.len(), 1);
        let request = request_json(&submitted[0]);
        assert_eq!(request["role"], "ANALYST", "{request}");
        assert_eq!(request["warehouse"], "WH_OVERRIDE", "{request}");
        assert_eq!(request["timeout"], 120, "{request}");
        assert_eq!(request["database"], "ANALYTICS", "{request}");
        assert_eq!(
            request["parameters"]["QUERY_TAG"], "fsnow.test.1",
            "{request}"
        );
        assert_eq!(
            request["parameters"]["MULTI_STATEMENT_COUNT"], "1",
            "every live submit pins the one-statement backstop: {request}"
        );
        assert_eq!(script.remaining(), 0);
        assert_eq!(
            script.row_caps(),
            vec![Some(2)],
            "the emit cap is passed down so unneeded partitions are not fetched"
        );
        assert_eq!(env["data"]["partitions_fetched"], 1, "{env}");

        // The receipt is readable back from the store by its hash.
        let shown = envelope(catalog_surface::receipt_show_outcome(
            OutputFormat::Json,
            "req-receipt-1".to_owned(),
            crate::ReceiptSelector::Hash(hash),
        ));
        assert_eq!(shown["ok"], true, "{shown}");
        assert_eq!(shown["data_source"], "cache");
        assert!(
            shown
                .to_string()
                .contains("01b2c3d4-0000-0000-0000-00000000aa01"),
            "{shown}"
        );
    }

    /// Model the real driver stop after inline partition zero, before the
    /// next partition is downloaded. The emitted prefix exactly fills its cap.
    fn capped_prefix(handle: &str) -> Result<CompletedStatement, String> {
        use franken_snowflake_sqlapi::lifecycle::{Progress, StatementMachine};
        use franken_snowflake_sqlapi::status::ResponseClass;

        let body = serde_json::json!({
            "resultSetMetaData": {
                "numRows": 4,
                "format": "jsonv2",
                "rowType": [{ "name": "ID", "type": "FIXED", "nullable": false }],
                "partitionInfo": [
                    { "rowCount": 2, "uncompressedSize": 1 },
                    { "rowCount": 2, "uncompressedSize": 1 }
                ]
            },
            "data": [["1"], ["2"]],
            "code": "090001",
            "statementHandle": handle,
            "statementStatusUrl": format!("/api/v2/statements/{handle}"),
            "sqlState": "00000",
            "message": "Statement executed successfully."
        });
        let mut machine = StatementMachine::new(PollPlan::default().with_row_cap(Some(2)));
        let bytes = serde_json::to_vec(&body).map_err(|error| error.to_string())?;
        let progress = machine
            .on_submit(ResponseClass::Completed, &bytes)
            .map_err(|error| error.message)?;
        assert!(matches!(
            progress,
            Progress::FetchPartition { partition: 1, .. }
        ));
        machine.complete_early().map_err(|error| error.message)
    }

    fn assert_result_receipt(
        env: &serde_json::Value,
        outcome_kind: &str,
        returned_rows: u64,
        partitions_fetched: u64,
        partition_count: u64,
    ) -> Result<QueryReceiptRecord, String> {
        let hash = env["receipt_hash"].as_str().ok_or("missing receipt")?;
        // Reopen the store: this also checks FileCache's replay and candidate
        // lookup, rather than only an in-memory receipt object.
        let store = local_store::open_store().map_err(|error| error.message())?;
        let record = store
            .cache
            .query_receipt(hash)
            .map_err(|error| error.to_string())?
            .ok_or("recorded receipt missing")?;
        assert_eq!(record.receipt_state, "completed");
        assert_eq!(
            record.outcome_kind,
            if outcome_kind == "success" {
                "ok"
            } else {
                outcome_kind
            }
        );
        assert!(record.is_successful_result_scan_candidate());
        let receipt: serde_json::Value =
            serde_json::from_str(&record.receipt.canonical).map_err(|error| error.to_string())?;
        assert_eq!(receipt["outcome_kind"], outcome_kind, "{receipt}");
        let completeness = &receipt["result_completeness"];
        assert_eq!(completeness["returned_rows"], returned_rows, "{receipt}");
        assert_eq!(
            completeness["partitions_fetched"], partitions_fetched,
            "{receipt}"
        );
        assert_eq!(
            completeness["partition_count"], partition_count,
            "{receipt}"
        );
        assert_eq!(
            completeness["truncated"],
            outcome_kind == "partial_success",
            "{receipt}"
        );
        let events = store
            .cache
            .audit_events()
            .map_err(|error| error.to_string())?;
        let event = events
            .iter()
            .find(|event| event.receipt_id.as_deref() == Some(hash))
            .ok_or("receipt audit event missing")?;
        let audit: serde_json::Value =
            serde_json::from_str(&event.event_json).map_err(|error| error.to_string())?;
        assert_eq!(audit["outcome_kind"], outcome_kind, "{audit}");
        assert_eq!(&audit["result_completeness"], completeness, "{audit}");
        Ok(record)
    }

    #[test]
    fn exact_cap_prefix_reports_partial_and_can_be_refetched_to_completion() -> Result<(), String> {
        let script = install(
            "completeness",
            None,
            None,
            vec![
                Ok(capped_prefix("01b2c3d4-0000-0000-0000-00000000bb01")?),
                Ok(capped_prefix("01b2c3d4-0000-0000-0000-00000000bb02")?),
                Ok(completed(
                    "01b2c3d4-0000-0000-0000-00000000bb03",
                    &[("ID", "FIXED")],
                    &[
                        vec![Some("1")],
                        vec![Some("2")],
                        vec![Some("3")],
                        vec![Some("4")],
                    ],
                )),
            ],
        );
        let options = crate::QueryRunOptions {
            limit: Some("2".to_owned()),
            ..Default::default()
        };
        let outcome = run_query_outcome(
            OutputFormat::Json,
            "req-prefix".to_owned(),
            "completeness".to_owned(),
            "select id from completeness_test",
            &options,
        );
        assert_eq!(outcome.status, CoreExitCode::Success);
        let env = envelope(outcome);
        assert_eq!(env["ok"], true, "{env}");
        assert_eq!(env["outcome_kind"], "partial_success", "{env}");
        assert_eq!(env["data"]["row_count"], 4, "{env}");
        assert_eq!(env["data"]["returned_rows"], 2, "{env}");
        assert_eq!(env["data"]["truncated"], true, "{env}");
        let record = assert_result_receipt(&env, "partial_success", 2, 1, 2)?;
        let store = local_store::open_store().map_err(|error| error.message())?;
        let latest = store
            .cache
            .latest_successful_receipt(&record.plan_id)
            .map_err(|error| error.to_string())?
            .ok_or("partial receipt not reusable by plan")?;
        assert_eq!(latest.receipt_id, record.receipt_id);

        let outcome = run_receipt_refetch_outcome(
            OutputFormat::Json,
            "req-prefix-refetch".to_owned(),
            record.receipt_id,
            None,
            Some("2"),
            false,
        );
        assert_eq!(outcome.status, CoreExitCode::Success);
        let refetched = envelope(outcome);
        assert_eq!(refetched["outcome_kind"], "partial_success", "{refetched}");
        assert_eq!(refetched["data"]["truncated"], true, "{refetched}");
        let record = assert_result_receipt(&refetched, "partial_success", 2, 1, 2)?;
        let outcome = run_receipt_refetch_outcome(
            OutputFormat::Json,
            "req-full-refetch".to_owned(),
            record.receipt_id,
            None,
            Some("4"),
            false,
        );
        assert_eq!(outcome.status, CoreExitCode::Success);
        let full = envelope(outcome);
        assert_eq!(full["outcome_kind"], "success", "{full}");
        assert_eq!(full["data"]["truncated"], false, "{full}");
        assert_result_receipt(&full, "success", 4, 1, 1)?;
        assert_eq!(script.row_caps(), vec![Some(2), Some(2), Some(4)]);
        assert_eq!(script.remaining(), 0);
        let submitted = script.submitted();
        assert!(
            submitted[1]
                .statement
                .contains("RESULT_SCAN('01b2c3d4-0000-0000-0000-00000000bb01')")
        );
        assert!(
            submitted[2]
                .statement
                .contains("RESULT_SCAN('01b2c3d4-0000-0000-0000-00000000bb02')")
        );
        Ok(())
    }

    #[test]
    fn finite_sql_limit_and_empty_results_are_complete_at_the_emit_cap() -> Result<(), String> {
        let cases = [
            (
                "req-finite",
                "select id from completeness_test limit 2",
                vec![vec![Some("1")], vec![Some("2")]],
            ),
            (
                "req-empty",
                "select id from completeness_test where false",
                Vec::new(),
            ),
        ];
        for (request_id, sql, rows) in cases {
            let script = install(
                "complete",
                None,
                None,
                vec![Ok(completed(
                    "01b2c3d4-0000-0000-0000-00000000bb04",
                    &[("ID", "FIXED")],
                    &rows,
                ))],
            );
            let options = crate::QueryRunOptions {
                limit: Some("2".to_owned()),
                ..Default::default()
            };
            let outcome = run_query_outcome(
                OutputFormat::Json,
                request_id.to_owned(),
                "complete".to_owned(),
                sql,
                &options,
            );
            assert_eq!(outcome.status, CoreExitCode::Success);
            let env = envelope(outcome);
            assert_eq!(env["outcome_kind"], "success", "{env}");
            assert_eq!(env["data"]["truncated"], false, "{env}");
            assert_eq!(env["data"]["row_count"], rows.len(), "{env}");
            assert_result_receipt(&env, "success", rows.len() as u64, 1, 1)?;
            assert_eq!(script.remaining(), 0);
        }
        Ok(())
    }

    #[test]
    fn mixed_batch_preserves_each_result_completeness_and_partial_receipt() -> Result<(), String> {
        let results = vec![
            into_rows(
                capped_prefix("01b2c3d4-0000-0000-0000-00000000bb05")?,
                DriverStats::default(),
                "req-batch-prefix".to_owned(),
            ),
            into_rows(
                completed(
                    "01b2c3d4-0000-0000-0000-00000000bb06",
                    &[("ID", "FIXED")],
                    &[vec![Some("7")]],
                ),
                DriverStats::default(),
                "req-batch-prefix".to_owned(),
            ),
        ];
        let mut parent = into_rows(
            completed(
                "01b2c3d4-0000-0000-0000-00000000bb07",
                &[("STATUS", "TEXT")],
                &[vec![Some("complete")]],
            ),
            DriverStats::default(),
            "req-batch-prefix".to_owned(),
        );
        parent.total_rows = 5;
        let _script = install("batch-completeness", None, None, Vec::new());
        let conn = LiveConn::resolve("batch-completeness", &SessionOverrides::default())
            .map_err(|error| error.to_string())?;
        let (receipt_hash, warnings) = record_receipt_with_result(
            "query.run",
            &conn,
            "req-batch-prefix",
            "select id from first_result; select 7",
            &parent,
            "statement_executed",
            serde_json::json!({}),
            Some(batch_completeness(&results, 2)),
        );
        assert!(warnings.is_empty(), "{warnings:?}");
        let outcome = batch_success(
            OutputFormat::Json,
            "req-batch-prefix".to_owned(),
            "batch-completeness".to_owned(),
            "query.run",
            "fsnow.query.run.v2",
            &parent,
            &results,
            Some(&["select id from first_result", "select 7"]),
            2,
            RowEncoding::Typed,
            receipt_hash,
            warnings,
            Vec::new(),
        );
        assert_eq!(outcome.status, CoreExitCode::Success);
        let env = envelope(outcome);
        assert_eq!(env["outcome_kind"], "partial_success", "{env}");
        assert_eq!(env["data"]["truncated"], true, "{env}");
        assert_eq!(
            env["data"]["statements"][0]["outcome_kind"], "partial_success",
            "{env}"
        );
        assert_eq!(env["data"]["statements"][0]["truncated"], true, "{env}");
        assert_eq!(env["data"]["statements"][0]["returned_rows"], 2, "{env}");
        assert_eq!(
            env["data"]["statements"][1]["outcome_kind"], "success",
            "{env}"
        );
        assert_eq!(env["data"]["statements"][1]["truncated"], false, "{env}");
        assert!(env["warnings"].to_string().contains("statement 1"), "{env}");
        assert_result_receipt(&env, "partial_success", 3, 2, 3)?;
        Ok(())
    }

    #[test]
    fn scripted_query_failure_is_a_typed_error_envelope_with_a_failed_receipt() {
        let script = install(
            "demo",
            None,
            None,
            vec![Err(SnowflakeError::new(
                SnowflakeErrorCode::StatementFailed,
                "SQL compilation error: Object 'NOPE' does not exist",
            ))],
        );
        let env = envelope(run_query_outcome(
            OutputFormat::Json,
            "req-query-2".to_owned(),
            "demo".to_owned(),
            "select * from nope",
            &crate::QueryRunOptions::default(),
        ));
        assert_eq!(env["ok"], false, "{env}");
        assert!(
            env["error"]["code"]
                .as_str()
                .unwrap_or("")
                .starts_with("FSNOW-"),
            "{env}"
        );
        assert!(
            env["error"]["message"]
                .as_str()
                .unwrap_or("")
                .contains("compilation error"),
            "{env}"
        );
        // The attempt still leaves a receipt that says it failed (reality-check
        // bead C6); before, a failed statement left no trace in the store.
        let hash = env["receipt_hash"].as_str().unwrap_or_default().to_owned();
        assert_eq!(hash.len(), 64, "{env}");
        let shown = envelope(crate::execute(
            ["receipt", "show", hash.as_str(), "--json"]
                .map(str::to_owned)
                .to_vec(),
        ));
        assert_eq!(shown["data"]["receipt_state"], "failed", "{shown}");
        assert_eq!(
            shown["data"]["receipt"]["error"]["code"], "FSNOW-4002",
            "{shown}"
        );
        let request_ids = script.request_ids();
        assert_eq!(
            shown["data"]["receipt"]["sql_api_request_id"].as_str(),
            request_ids.first().map(String::as_str),
            "{shown}"
        );
        assert_eq!(
            env["data"]["submission"]["submission_status"],
            "unconfirmed"
        );
        assert!(env["data"]["submission"]["accepted_by_snowflake"].is_null());
        assert!(
            !env["warnings"].to_string().contains("may still be running"),
            "a definitive server failure must not imply the query remains live: {env}"
        );
    }

    fn assert_catalog_receipt_outcome(
        env: &serde_json::Value,
        expected_outcome: &str,
        tables_rows: u64,
    ) {
        let hash = env["receipt_hash"].as_str().expect("catalog receipt hash");
        let store = local_store::open_store().expect("reopen catalog store");
        let record = store
            .cache
            .query_receipt(hash)
            .unwrap()
            .expect("stored receipt");
        assert_eq!(record.receipt_state, "completed");
        assert_eq!(
            record.outcome_kind,
            if expected_outcome == "success" {
                "ok"
            } else {
                expected_outcome
            }
        );
        let receipt: serde_json::Value = serde_json::from_str(&record.receipt.canonical).unwrap();
        assert_eq!(receipt["outcome_kind"], expected_outcome, "{receipt}");
        assert_eq!(receipt["row_count"], tables_rows, "{receipt}");
        assert_eq!(
            receipt["extra"]["catalog_outcome_kind"], expected_outcome,
            "{receipt}"
        );
        assert!(
            receipt.get("result_completeness").is_none(),
            "catalog gaps must not pretend to truncate statement rows: {receipt}"
        );
        let events = store.cache.audit_events().unwrap();
        let event = events
            .iter()
            .find(|event| event.receipt_id.as_deref() == Some(hash))
            .expect("catalog audit event");
        let audit: serde_json::Value = serde_json::from_str(&event.event_json).unwrap();
        assert_eq!(audit["outcome_kind"], expected_outcome, "{audit}");
    }

    #[test]
    fn empty_catalog_scan_is_success_with_complete_base_coverage() {
        let responses = information_schema_script()
            .into_iter()
            .map(|response| {
                response.map(|mut statement| {
                    statement.rows.clear();
                    statement.raw_partitions.clear();
                    statement.result_set.data.clear();
                    statement.result_set.result_set_meta_data.num_rows = 0;
                    for partition in &mut statement.result_set.result_set_meta_data.partition_info {
                        partition.row_count = 0;
                    }
                    statement
                })
            })
            .collect();
        let script = install("empty_catalog", None, None, responses);
        let outcome = run_catalog_scan_outcome(
            OutputFormat::Json,
            "empty-catalog-scan".to_owned(),
            "empty_catalog".to_owned(),
            "ANALYTICS".to_owned(),
            "PUBLIC".to_owned(),
            false,
            RelationOptions::default(),
        );
        assert_eq!(outcome.status, CoreExitCode::Success);
        let env = envelope(outcome);
        assert_eq!(env["ok"], true, "{env}");
        assert_eq!(env["outcome_kind"], "success", "{env}");
        assert_eq!(env["data"]["dataset_count"], 0, "{env}");
        assert_eq!(env["data"]["column_count"], 0, "{env}");
        assert_eq!(env["data"]["datasets"], serde_json::json!([]), "{env}");
        assert_eq!(env["data"]["discovery_scope"]["tables_complete"], true);
        assert_eq!(env["data"]["discovery_scope"]["columns_complete"], true);
        assert_eq!(env["data"]["store"]["persisted"], true, "{env}");
        assert_catalog_receipt_outcome(&env, "success", 0);
        let (snapshot, _) = stored_stage_scan("empty_catalog");
        assert!(
            snapshot
                .gaps
                .iter()
                .all(|gap| gap.kind == DiscoveryGapKind::Skipped)
        );
        assert_eq!(script.submitted().len(), 8);
        assert_eq!(script.remaining(), 0);
    }

    #[test]
    fn catalog_scan_without_columns_preserves_inventory_and_refuses_dataset_queries() {
        let profile = "columns_disappeared";
        let mut responses = information_schema_script();
        // TABLES observed EVENTS; the table disappeared before COLUMNS and the
        // later key discovery. Every individual response is otherwise complete.
        for index in [1, 2] {
            let statement = responses[index].as_mut().expect("fixture response");
            statement.rows.clear();
            statement.raw_partitions.clear();
            statement.result_set.data.clear();
            statement.result_set.result_set_meta_data.num_rows = 0;
            for partition in &mut statement.result_set.result_set_meta_data.partition_info {
                partition.row_count = 0;
            }
        }
        let script = install(profile, None, None, responses);
        let outcome = run_catalog_scan_outcome(
            OutputFormat::Json,
            "columns-disappeared-scan".to_owned(),
            profile.to_owned(),
            "ANALYTICS".to_owned(),
            "PUBLIC".to_owned(),
            false,
            RelationOptions::default(),
        );
        assert_eq!(outcome.status, CoreExitCode::Findings);
        let env = envelope(outcome);
        assert_eq!(env["outcome_kind"], "partial_success", "{env}");
        assert_eq!(env["data"]["dataset_count"], 1, "{env}");
        assert_eq!(env["data"]["column_count"], 0, "{env}");
        assert_eq!(env["data"]["discovery_scope"]["tables_complete"], true);
        assert_eq!(env["data"]["discovery_scope"]["columns_complete"], false);
        assert_catalog_receipt_outcome(&env, "partial_success", 1);
        let (snapshot, _) = stored_stage_scan(profile);
        assert_eq!(snapshot.datasets.len(), 1);
        assert!(snapshot.gaps.iter().any(|gap| {
            gap.source == "columns"
                && gap.kind == DiscoveryGapKind::Unresolved
                && gap.detail.contains("tables without column evidence")
        }));
        assert_eq!(script.remaining(), 0);
        let spec = crate::dataset_mode::DatasetQuerySpec {
            dataset_id: snapshot.datasets[0].id.clone(),
            ..Default::default()
        };
        let query_script = install(profile, None, None, Vec::new());
        for outcome in [
            crate::dataset_mode::dataset_plan_outcome(
                OutputFormat::Json,
                "columns-disappeared-plan".to_owned(),
                spec.clone(),
                &QueryRunOptions::default(),
            ),
            run_dataset_query_outcome(
                OutputFormat::Json,
                "columns-disappeared-query".to_owned(),
                spec,
                &QueryRunOptions::default(),
            ),
        ] {
            let refused = envelope(outcome);
            assert_eq!(refused["ok"], false, "{refused}");
            assert!(
                refused["error"]["message"]
                    .as_str()
                    .is_some_and(|message| message.contains("incomplete column listing"))
            );
        }
        assert!(query_script.submitted().is_empty());
    }

    #[test]
    fn incomplete_base_catalog_scans_report_and_persist_typed_findings() {
        for (profile, index, source, incomplete_header) in [
            ("tables_malformed", 0, "tables", true),
            ("columns_malformed", 1, "columns", true),
            ("tables_truncated", 0, "tables", false),
            ("columns_truncated", 1, "columns", false),
        ] {
            let mut responses = information_schema_script();
            let statement = responses[index].as_mut().expect("fixture response");
            let expected_kind = if incomplete_header {
                statement.result_set.result_set_meta_data.row_type[0].name = "OTHER".to_owned();
                DiscoveryGapKind::Unresolved
            } else {
                statement.total_partitions += 1;
                DiscoveryGapKind::Truncated
            };
            let script = install(profile, None, None, responses);
            let outcome = run_catalog_scan_outcome(
                OutputFormat::Json,
                format!("{profile}-scan"),
                profile.to_owned(),
                "ANALYTICS".to_owned(),
                "PUBLIC".to_owned(),
                false,
                RelationOptions::default(),
            );
            assert_eq!(outcome.status, CoreExitCode::Findings, "{profile}");
            let env = envelope(outcome);
            assert_eq!(env["ok"], true, "{env}");
            assert_eq!(env["outcome_kind"], "partial_success", "{env}");
            assert_eq!(env["data"]["store"]["persisted"], true, "{env}");
            assert_catalog_receipt_outcome(&env, "partial_success", 1);
            let field = format!("{source}_complete");
            assert_eq!(env["data"]["discovery_scope"][&field], false, "{env}");
            let gaps = env["data"]["relations"]["gaps"]
                .as_array()
                .expect("typed gaps");
            assert!(
                gaps.iter().any(|gap| {
                    gap["source"] == source
                        && gap["kind"] == serde_json::to_value(expected_kind).unwrap()
                }),
                "{env}"
            );
            assert!(
                env["warnings"].to_string().contains(&format!("`{source}`")),
                "{env}"
            );
            let repair = env["repair_commands"][0].as_str().expect("rescan command");
            assert!(
                repair.contains(&format!("catalog scan {profile} ")),
                "{repair}"
            );
            assert!(
                repair.contains("--database ANALYTICS --schema PUBLIC"),
                "{repair}"
            );
            assert_eq!(env["safe_next_commands"][0], repair, "{env}");

            let (snapshot, _) = stored_stage_scan(profile);
            assert!(
                snapshot
                    .gaps
                    .iter()
                    .any(|gap| { gap.source == source && gap.kind == expected_kind })
            );
            // Receipt evidence describes the whole scan without changing the
            // TABLES statement's own row counts or submitted-request identity.
            let hash = env["receipt_hash"].as_str().expect("scan receipt");
            let shown = envelope(crate::execute(
                ["receipt", "show", hash, "--json"]
                    .map(str::to_owned)
                    .to_vec(),
            ));
            let extra = &shown["data"]["receipt"]["extra"];
            assert_eq!(extra["catalog_outcome_kind"], "partial_success", "{shown}");
            assert_eq!(extra["catalog_discovery_scope"][&field], false, "{shown}");
            assert_eq!(
                extra["catalog_gaps"], env["data"]["relations"]["gaps"],
                "{shown}"
            );
            assert_eq!(script.remaining(), 0);

            if source == "columns" {
                let dataset_id = env["data"]["datasets"][0]["dataset_id"]
                    .as_str()
                    .expect("table remains inspectable");
                let query_script = install(profile, None, None, Vec::new());
                let query = envelope(run_dataset_query_outcome(
                    OutputFormat::Json,
                    format!("{profile}-query"),
                    crate::dataset_mode::DatasetQuerySpec {
                        dataset_id: dataset_id.to_owned(),
                        ..Default::default()
                    },
                    &QueryRunOptions::default(),
                ));
                assert_eq!(query["ok"], false, "{query}");
                assert!(
                    query["error"]["message"]
                        .to_string()
                        .contains("incomplete column listing"),
                    "{query}"
                );
                assert!(query_script.submitted().is_empty());
            }
        }
    }

    #[test]
    fn bounded_stage_discovery_returns_findings_and_a_bounded_recovery_command() {
        let script = install(
            "stage_bounded",
            None,
            None,
            stage_scan_script(
                &["A", "B"],
                vec![Ok(stage_description(&[(
                    "STAGE_FILE_FORMAT",
                    "TYPE",
                    "CSV",
                )]))],
            ),
        );
        let outcome = run_catalog_scan_outcome(
            OutputFormat::Json,
            "stage-bounded-scan".to_owned(),
            "stage_bounded".to_owned(),
            "ANALYTICS".to_owned(),
            "PUBLIC".to_owned(),
            false,
            RelationOptions {
                view_reference_limit: 3,
                stage_format_limit: 1,
                ..RelationOptions::default()
            },
        );
        assert_eq!(outcome.status, CoreExitCode::Findings);
        let env = envelope(outcome);
        assert_eq!(env["outcome_kind"], "partial_success", "{env}");
        assert_eq!(env["data"]["store"]["persisted"], true, "{env}");
        assert_eq!(
            env["repair_commands"][0],
            "franken-snowflake catalog scan stage_bounded --database ANALYTICS --schema PUBLIC --max-view-refs 3 --max-stage-refs 2 --json",
            "{env}"
        );
        let (snapshot, _) = stored_stage_scan("stage_bounded");
        assert_catalog_receipt_outcome(&env, "partial_success", 1);
        assert_eq!(snapshot.stage_formats_checked.len(), 1);
        assert!(snapshot.gaps.iter().any(|gap| {
            gap.source == STAGE_FORMAT_SOURCE && gap.kind == DiscoveryGapKind::Truncated
        }));
        assert_eq!(script.submitted().len(), 9);
        assert_eq!(script.remaining(), 0);
    }

    #[test]
    fn catalog_scan_hints_and_graph_refresh_preserve_exact_scope() {
        for (case, database, schema, scope_flags, database_flag) in [
            (
                "plain",
                "ANALYTICS",
                "PUBLIC",
                "--database ANALYTICS --schema PUBLIC",
                "--database ANALYTICS",
            ),
            (
                "quoted",
                "O'Brien \"DB\"",
                "Mixed Schema",
                "--database 'O'\\''Brien \"DB\"' --schema 'Mixed Schema'",
                "--database 'O'\\''Brien \"DB\"'",
            ),
            (
                "flags",
                "--json",
                "--toon",
                "--database=--json --schema=--toon",
                "--database=--json",
            ),
        ] {
            let profile = format!("catalog_exact_scope_{case}");
            let mut responses = information_schema_script_with_scope(database, schema);
            responses[3] = Err(SnowflakeError::new(
                SnowflakeErrorCode::StatementFailed,
                "constraint metadata is unavailable",
            ));
            install(&profile, None, None, responses);
            let scanned = envelope(run_catalog_scan_outcome(
                OutputFormat::Json,
                format!("{profile}-scan"),
                profile.clone(),
                database.to_owned(),
                schema.to_owned(),
                false,
                RelationOptions::default(),
            ));
            assert_eq!(scanned["ok"], true, "{scanned}");
            assert_eq!(scanned["outcome_kind"], "partial_success", "{scanned}");
            assert!(
                scanned["repair_commands"][0]
                    .as_str()
                    .is_some_and(|command| command.starts_with(&format!(
                        "franken-snowflake catalog scan {profile} {scope_flags} --max-view-refs "
                    ))),
                "{scanned}"
            );
            let expected_graph =
                format!("franken-snowflake catalog graph {profile} {database_flag} --mermaid");
            assert!(
                scanned["safe_next_commands"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|command| command.as_str() == Some(expected_graph.as_str())),
                "{scanned}"
            );

            let script = install(
                &profile,
                None,
                None,
                information_schema_script_with_scope(database, schema),
            );
            let graph = envelope(run_catalog_graph_outcome(
                OutputFormat::Json,
                format!("{profile}-refresh"),
                profile,
                Some(database.to_owned()),
                Some(schema.to_owned()),
                GraphOutput::Json,
                true,
            ));
            assert_eq!(graph["ok"], true, "{graph}");
            assert_eq!(script.submitted().len(), 8, "refresh must rescan");
            for request in &script.submitted()[..2] {
                let request = request_json(request);
                assert_eq!(request["database"], database, "{request}");
                assert_eq!(request["schema"], schema, "{request}");
                assert_eq!(request["bindings"]["1"]["value"], database, "{request}");
                assert_eq!(request["bindings"]["2"]["value"], schema, "{request}");
            }
            assert_eq!(script.remaining(), 0);
        }
    }

    #[test]
    fn scripted_catalog_scan_persists_a_snapshot_the_offline_surfaces_read_back() {
        let script = install("scan_demo", None, None, information_schema_script());
        let env = envelope(run_catalog_scan_outcome(
            OutputFormat::Json,
            "req-scan-1".to_owned(),
            "scan_demo".to_owned(),
            "ANALYTICS".to_owned(),
            "PUBLIC".to_owned(),
            false,
            RelationOptions::default(),
        ));
        assert_eq!(env["ok"], true, "{env}");
        assert_eq!(env["outcome_kind"], "success", "{env}");
        assert_eq!(env["data_source"], "live");
        let datasets = env["data"]["datasets"]
            .as_array()
            .cloned()
            .unwrap_or_default();
        assert_eq!(datasets.len(), 1, "{env}");
        let dataset_id = datasets
            .first()
            .and_then(|d| d["dataset_id"].as_str())
            .unwrap_or("")
            .to_owned();
        assert!(
            dataset_id.starts_with("analytics_public_events_b3_"),
            "{dataset_id}"
        );
        assert_eq!(datasets[0]["approx_row_count"], 1200, "{env}");
        assert_eq!(env["receipt_hash"].as_str().map(str::len), Some(64));
        assert_eq!(env["data"]["drift"]["summary"]["datasets_added"], 1);
        assert_eq!(
            env["data"]["drift"]["summary"]["has_breaking_changes"],
            false
        );
        let safe_cmds = env["safe_next_commands"]
            .as_array()
            .cloned()
            .unwrap_or_default();
        assert!(
            safe_cmds
                .iter()
                .any(|c| c.as_str().unwrap_or("").contains(&dataset_id)),
            "safe_next_commands should name the dataset: {safe_cmds:?}"
        );

        // The relation pass: the primary key in key order, and the opt-in
        // tag source reported as skipped rather than silently empty.
        assert_eq!(
            datasets[0]["primary_key"],
            serde_json::json!(["ENTITY_ID", "EVENT_DATE"]),
            "{env}"
        );
        let relations = &env["data"]["relations"];
        assert_eq!(relations["discovered"], true, "{env}");
        assert_eq!(relations["primary_key_count"], 1, "{env}");
        assert!(
            relations["gaps"].to_string().contains("tag_references"),
            "{env}"
        );

        // Discovery statements are bound, never interpolated, carry the
        // session context, and always fetch every partition; SHOW takes no
        // binds, so its scope is quoted.
        let submitted = script.submitted();
        assert_eq!(submitted.len(), 8);
        assert_eq!(script.row_caps(), vec![None; 8]);
        let show = request_json(&submitted[2]);
        assert_eq!(
            show["statement"], r#"SHOW PRIMARY KEYS IN SCHEMA "ANALYTICS"."PUBLIC""#,
            "{show}"
        );
        for request in &submitted[..2] {
            let json = request_json(request);
            let statement = json["statement"].as_str().unwrap_or("");
            assert!(statement.contains("TABLE_CATALOG = ?"), "{statement}");
            assert!(statement.contains("TABLE_SCHEMA = ?"), "{statement}");
            assert!(
                !statement.contains("ANALYTICS"),
                "scope must be bound: {statement}"
            );
            assert_eq!(json["timeout"], 60, "{json}");
            assert_eq!(json["warehouse"], "WH_TEST", "{json}");
            assert_eq!(json["bindings"]["1"]["value"], "ANALYTICS", "{json}");
            assert_eq!(json["bindings"]["2"]["value"], "PUBLIC", "{json}");
        }

        // Offline surfaces read the persisted snapshot back.
        let inspect = envelope(catalog_surface::dataset_inspect_outcome(
            OutputFormat::Json,
            "req-inspect-1".to_owned(),
            dataset_id.clone(),
        ));
        assert_eq!(inspect["ok"], true, "{inspect}");
        assert_eq!(inspect["data_source"], "cache");
        assert!(
            inspect.to_string().contains("ENTITY_ID"),
            "column catalog missing: {inspect}"
        );
        assert_eq!(
            inspect["data"]["relations"]["primary_key"],
            serde_json::json!(["ENTITY_ID", "EVENT_DATE"]),
            "{inspect}"
        );
        let graph = envelope(run_catalog_graph_outcome(
            OutputFormat::Json,
            "req-graph-1".to_owned(),
            "scan_demo".to_owned(),
            Some("ANALYTICS".to_owned()),
            Some("PUBLIC".to_owned()),
            GraphOutput::Json,
            false,
        ));
        assert_eq!(graph["ok"], true, "{graph}");
        assert_eq!(graph["data_source"], "cache");
        assert!(graph.to_string().contains("EVENTS"), "{graph}");

        // Dataset mode plans against the snapshot and runs through the same seam.
        let run_script = install(
            "scan_demo",
            None,
            None,
            vec![Ok(completed(
                "01b2c3d4-0000-0000-0000-00000000dd01",
                &[("EVENT_DATE", "DATE"), ("VALUE", "FIXED")],
                &[vec![Some("19724"), Some("2.50")]],
            ))],
        );
        let spec = crate::dataset_mode::DatasetQuerySpec {
            dataset_id: dataset_id.clone(),
            profile: Some("scan_demo".to_owned()),
            entity: Some("ENTITY123".to_owned()),
            from: Some("2024-01-01".to_owned()),
            to: Some("2024-12-31".to_owned()),
            select: vec!["EVENT_DATE".to_owned(), "VALUE".to_owned()],
            limit: Some("10".to_owned()),
            ..Default::default()
        };
        let run = envelope(run_dataset_query_outcome(
            OutputFormat::Json,
            "req-dsrun-1".to_owned(),
            spec,
            &crate::QueryRunOptions::default(),
        ));
        assert_eq!(run["ok"], true, "{run}");
        assert_eq!(run["data_source"], "live");
        assert_eq!(run["data"]["row_count"], 1, "{run}");
        assert_eq!(run["data"]["row_emit_cap"], 10);
        assert_eq!(run_script.row_caps(), vec![Some(10)]);
        let submitted = run_script.submitted();
        assert_eq!(submitted.len(), 1);
        let json = request_json(&submitted[0]);
        let statement = json["statement"].as_str().unwrap_or("");
        assert!(statement.contains("ENTITY_ID"), "{statement}");
        assert!(
            !statement.contains("ENTITY123"),
            "entity must be bound: {statement}"
        );
        assert!(
            json["bindings"].as_object().is_some_and(|b| b.len() >= 3),
            "{json}"
        );
        assert_eq!(json["database"], "ANALYTICS", "{json}");
        assert_eq!(json["schema"], "PUBLIC", "{json}");

        // `dataset profile --execute` maps the returned stats by column name.
        let profile_script = install(
            "scan_demo",
            None,
            None,
            vec![Ok(completed(
                "01b2c3d4-0000-0000-0000-00000000ee01",
                &[
                    ("ROW_COUNT", "FIXED"),
                    ("EVENT_DATE__APPROX_DISTINCT", "FIXED"),
                    ("EVENT_DATE__NULL_COUNT", "FIXED"),
                    ("EVENT_DATE__MIN", "DATE"),
                    ("EVENT_DATE__MAX", "DATE"),
                ],
                &[vec![
                    Some("1200"),
                    Some("365"),
                    Some("0"),
                    Some("19000"),
                    Some("19724"),
                ]],
            ))],
        );
        let profile = envelope(dataset_profile_execute_outcome(
            OutputFormat::Json,
            "req-profile-1".to_owned(),
            dataset_id,
            &["EVENT_DATE".to_owned()],
        ));
        assert_eq!(profile["ok"], true, "{profile}");
        assert_eq!(
            profile["data"]["stats"]["EVENT_DATE__MAX"], "19724",
            "{profile}"
        );
        assert_eq!(profile_script.submitted().len(), 1);
        assert_eq!(profile["data"]["stats"]["ROW_COUNT"], "1200");
        assert_eq!(
            profile["data"]["stats"]
                .as_object()
                .map(|stats| stats.len()),
            Some(5)
        );
        assert_eq!(profile_script.row_caps(), vec![None]);
        let submitted = profile_script.submitted();
        assert!(!submitted[0].statement.contains("ENTITY_ID"));
        assert!(!submitted[0].statement.contains("VALUE"));
    }

    fn complete_event_profile() -> CompletedStatement {
        completed(
            "01b2c3d4-0000-0000-0000-00000000ef01",
            &[
                ("ROW_COUNT", "FIXED"),
                ("EVENT_DATE__approx_distinct", "FIXED"),
                ("EVENT_DATE__null_count", "FIXED"),
                ("EVENT_DATE__min", "DATE"),
                ("EVENT_DATE__max", "DATE"),
                ("ENTITY_ID__approx_distinct", "FIXED"),
                ("ENTITY_ID__null_count", "FIXED"),
                ("ENTITY_ID__min", "TEXT"),
                ("ENTITY_ID__max", "TEXT"),
                ("VALUE__approx_distinct", "FIXED"),
                ("VALUE__null_count", "FIXED"),
                ("VALUE__min", "FIXED"),
                ("VALUE__max", "FIXED"),
            ],
            &[vec![
                Some("1200"),
                Some("365"),
                Some("0"),
                Some("19000"),
                Some("19724"),
                Some("1198"),
                Some("0"),
                Some("ENTITY001"),
                Some("ENTITY999"),
                Some("42"),
                Some("10"),
                Some("1.25"),
                Some("12345678901234567890.12"),
            ]],
        )
    }

    #[test]
    fn dataset_profile_empty_table_returns_all_requested_statistics() -> Result<(), String> {
        let profile = "dataset_profile_empty";
        install(profile, None, None, information_schema_script());
        let scan = envelope(run_catalog_scan_outcome(
            OutputFormat::Json,
            "profile-empty-scan".to_owned(),
            profile.to_owned(),
            "ANALYTICS".to_owned(),
            "PUBLIC".to_owned(),
            false,
            RelationOptions::default(),
        ));
        let dataset_id = scan["data"]["datasets"][0]["dataset_id"]
            .as_str()
            .ok_or("scanned dataset")?
            .to_owned();
        let mut result = complete_event_profile();
        for (column, value) in result
            .result_set
            .result_set_meta_data
            .row_type
            .iter()
            .zip(&mut result.rows[0])
        {
            *value = if column.name.ends_with("__min") || column.name.ends_with("__max") {
                None
            } else {
                Some("0".to_owned())
            };
        }
        let script = install(profile, None, None, vec![Ok(result)]);
        let response = envelope(dataset_profile_execute_outcome(
            OutputFormat::Json,
            "profile-empty-execute".to_owned(),
            dataset_id,
            &[],
        ));
        assert_eq!(response["ok"], true, "{response}");
        assert_eq!(response["data"]["stats"]["ROW_COUNT"], "0");
        assert_eq!(response["data"]["stats"]["VALUE__null_count"], "0");
        assert!(response["data"]["stats"]["VALUE__max"].is_null());
        assert_eq!(
            response["data"]["stats"]
                .as_object()
                .map(|stats| stats.len()),
            Some(13)
        );
        assert_eq!(script.submitted().len(), 1);
        assert_eq!(script.row_caps(), vec![None]);
        let hash = response["receipt_hash"].as_str().ok_or("profile receipt")?;
        let store = local_store::open_store().map_err(|error| error.message())?;
        let receipt = store
            .cache
            .query_receipt(hash)
            .map_err(|error| error.to_string())?
            .ok_or("stored profile receipt")?;
        assert_eq!(receipt.outcome_kind, "ok");
        Ok(())
    }

    #[test]
    fn dataset_profile_rejects_incomplete_statistics_and_records_failure() -> Result<(), String> {
        let profile = "dataset_profile_invalid";
        install(profile, None, None, information_schema_script());
        let scan = envelope(run_catalog_scan_outcome(
            OutputFormat::Json,
            "profile-invalid-scan".to_owned(),
            profile.to_owned(),
            "ANALYTICS".to_owned(),
            "PUBLIC".to_owned(),
            false,
            RelationOptions::default(),
        ));
        let dataset_id = scan["data"]["datasets"][0]["dataset_id"]
            .as_str()
            .ok_or("scanned dataset")?
            .to_owned();
        type StatementMutator = fn(&mut CompletedStatement);
        let malformed: [(&str, StatementMutator); 6] = [
            ("empty", |result| result.rows.clear()),
            ("missing-metrics", |result| {
                result.result_set.result_set_meta_data.row_type.truncate(2);
                result.rows[0].truncate(2);
            }),
            ("extra-row", |result| {
                result.rows.push(result.rows[0].clone());
                result.result_set.result_set_meta_data.num_rows = 2;
            }),
            ("partial", |result| result.total_partitions = 2),
            ("duplicate-label", |result| {
                result.result_set.result_set_meta_data.row_type[1].name = "ROW_COUNT".to_owned();
            }),
            ("invalid-count", |result| {
                result.rows[0][0] = Some("private-profile-value".to_owned());
            }),
        ];
        for (case, mutate) in malformed {
            let mut result = complete_event_profile();
            mutate(&mut result);
            let script = install(profile, None, None, vec![Ok(result)]);
            let outcome = dataset_profile_execute_outcome(
                OutputFormat::Json,
                format!("profile-invalid-{case}"),
                dataset_id.clone(),
                &[],
            );
            assert_ne!(outcome.status, CoreExitCode::Success, "{case}");
            let response = envelope(outcome);
            assert_eq!(response["ok"], false, "{case}: {response}");
            assert_eq!(
                response["error"]["code"], "FSNOW-7002",
                "{case}: {response}"
            );
            assert_eq!(response["outcome_kind"], "error", "{case}: {response}");
            assert_eq!(
                response["statement_handle"],
                "01b2c3d4-0000-0000-0000-00000000ef01"
            );
            assert!(
                response["data"].get("stats").is_none(),
                "{case}: {response}"
            );
            assert!(
                !response.to_string().contains("private-profile-value"),
                "{case}"
            );
            assert_eq!(script.submitted().len(), 1, "{case}");
            assert_eq!(script.remaining(), 0, "{case}");
            let hash = response["receipt_hash"].as_str().ok_or("failure receipt")?;
            let store = local_store::open_store().map_err(|error| error.message())?;
            let receipt = store
                .cache
                .query_receipt(hash)
                .map_err(|error| error.to_string())?
                .ok_or("stored failure receipt")?;
            assert_eq!(receipt.outcome_kind, "error", "{case}");
            assert!(
                !receipt.receipt.canonical.contains("private-profile-value"),
                "{case}"
            );
            let stored: serde_json::Value = serde_json::from_str(&receipt.receipt.canonical)
                .map_err(|error| error.to_string())?;
            assert_eq!(stored["error"]["code"], "FSNOW-7002", "{case}: {stored}");
        }

        // Preserve an actual statement failure instead of reclassifying it as
        // an invalid profile result; it also receives a failure receipt.
        let script = install(
            profile,
            None,
            None,
            vec![Err(SnowflakeError::new(
                SnowflakeErrorCode::StatementFailed,
                "profiling statement was rejected",
            ))],
        );
        let response = envelope(dataset_profile_execute_outcome(
            OutputFormat::Json,
            "profile-upstream-failure".to_owned(),
            dataset_id,
            &[],
        ));
        assert_eq!(response["error"]["code"], "FSNOW-4002", "{response}");
        assert!(response["data"].get("stats").is_none());
        assert_eq!(response["receipt_hash"].as_str().map(str::len), Some(64));
        assert_eq!(script.submitted().len(), 1);
        Ok(())
    }

    #[test]
    fn dataset_run_applies_one_limit_to_sql_partitions_and_receipt() -> Result<(), String> {
        let profile = "dataset_run_cap";
        install(profile, None, None, information_schema_script());
        let scan = envelope(run_catalog_scan_outcome(
            OutputFormat::Json,
            "dataset-cap-scan".to_owned(),
            profile.to_owned(),
            "ANALYTICS".to_owned(),
            "PUBLIC".to_owned(),
            false,
            RelationOptions::default(),
        ));
        let dataset_id = scan["data"]["datasets"][0]["dataset_id"]
            .as_str()
            .ok_or("missing scanned dataset")?;
        let script = install(
            profile,
            None,
            None,
            vec![Ok(capped_prefix("01b2c3d4-0000-0000-0000-00000000ab20")?)],
        );
        let run = |limit: &str, option_limit: &str| {
            envelope(run_dataset_query_outcome(
                OutputFormat::Json,
                "dataset-cap-run".to_owned(),
                crate::dataset_mode::DatasetQuerySpec {
                    dataset_id: dataset_id.to_owned(),
                    select: vec!["VALUE".to_owned()],
                    limit: Some(limit.to_owned()),
                    ..Default::default()
                },
                &QueryRunOptions {
                    limit: Some(option_limit.to_owned()),
                    ..Default::default()
                },
            ))
        };
        // A conflicting embedded option or oversized semantic limit must
        // never start a query and then fail while formatting its results.
        for (limit, option_limit) in [("2", "1"), ("2", "0"), ("10001", "10001")] {
            let refused = run(limit, option_limit);
            assert_eq!(refused["ok"], false, "{refused}");
            assert!(script.submitted().is_empty());
        }

        // Even if a response advertises more than the bound SQL LIMIT,
        // enforce that bound locally and preserve the partial-result evidence.
        let result = run("2", "2");
        assert_eq!(script.row_caps(), vec![Some(2)]);
        let request = request_json(&script.submitted()[0]);
        assert_eq!(request["bindings"]["1"]["value"], "2");
        assert_eq!(result["data"]["guardrails"]["result_row_cap"], 2);
        assert_eq!(result["data"]["row_emit_cap"], 2);
        assert_eq!(result["outcome_kind"], "partial_success");
        assert_result_receipt(&result, "partial_success", 2, 1, 2)?;
        Ok(())
    }

    #[test]
    fn failed_dataset_run_keeps_plan_identity_without_filter_values() -> Result<(), String> {
        let profile = "failed_dataset_read";
        install(profile, None, None, information_schema_script());
        let scan = envelope(run_catalog_scan_outcome(
            OutputFormat::Json,
            "failed-read-scan".to_owned(),
            profile.to_owned(),
            "ANALYTICS".to_owned(),
            "PUBLIC".to_owned(),
            false,
            RelationOptions::default(),
        ));
        let id = scan["data"]["datasets"][0]["dataset_id"]
            .as_str()
            .ok_or("missing dataset")?;
        let spec = crate::dataset_mode::DatasetQuerySpec {
            dataset_id: id.to_owned(),
            entity: Some("PRIVATE_FILTER_VALUE".to_owned()),
            ..Default::default()
        };
        let options = QueryRunOptions::default();
        let plan = envelope(crate::dataset_mode::dataset_plan_outcome(
            OutputFormat::Json,
            "failed-read-plan".to_owned(),
            spec.clone(),
            &options,
        ));
        assert_eq!(plan["ok"], true, "{plan}");
        install(
            profile,
            None,
            None,
            vec![Err(SnowflakeError::new(
                SnowflakeErrorCode::StatementFailed,
                "statement failed",
            ))],
        );
        let failure = envelope(run_dataset_query_outcome(
            OutputFormat::Json,
            "failed-read-run".to_owned(),
            spec,
            &options,
        ));
        assert_eq!(failure["ok"], false, "{failure}");
        let context = &failure["data"]["dataset"];
        assert_eq!(context["dataset_id"], id);
        assert_eq!(context["plan_id"], plan["data"]["plan_id"]);
        assert_eq!(
            context["guardrails"]["result_byte_cap_scope"],
            "statement_result"
        );
        let hash = failure["receipt_hash"].as_str().ok_or("missing receipt")?;
        let store = local_store::open_store().map_err(|error| error.message())?;
        let receipt = store
            .cache
            .query_receipt(hash)
            .map_err(|error| error.to_string())?
            .ok_or("missing stored receipt")?;
        let body: serde_json::Value =
            serde_json::from_str(&receipt.receipt.canonical).map_err(|error| error.to_string())?;
        assert_eq!(&body["extra"]["dataset"], context);
        assert!(!receipt.receipt.canonical.contains("PRIVATE_FILTER_VALUE"));
        assert!(!failure.to_string().contains("PRIVATE_FILTER_VALUE"));
        Ok(())
    }

    #[test]
    fn dataset_preflight_settings_match_the_captured_submission() {
        let profile = "dataset_plan_run_settings";
        install(profile, None, None, information_schema_script());
        let scan = envelope(run_catalog_scan_outcome(
            OutputFormat::Json,
            "dataset-settings-scan".to_owned(),
            profile.to_owned(),
            "ANALYTICS".to_owned(),
            "PUBLIC".to_owned(),
            false,
            RelationOptions::default(),
        ));
        let dataset_id = scan["data"]["datasets"][0]["dataset_id"]
            .as_str()
            .expect("scanned dataset")
            .to_owned();
        for explicit_tag in [None, Some("dataset workload")] {
            let spec = crate::dataset_mode::DatasetQuerySpec {
                dataset_id: dataset_id.clone(),
                select: vec!["ENTITY_ID".to_owned()],
                limit: Some("5".to_owned()),
                ..Default::default()
            };
            let options = QueryRunOptions {
                warehouse: Some("EXECUTION_WH".to_owned()),
                statement_timeout: Some("5".to_owned()),
                query_tag: explicit_tag.map(str::to_owned),
                limit: Some("5".to_owned()),
                ..Default::default()
            };
            let planned = envelope(crate::dataset_mode::dataset_plan_outcome(
                OutputFormat::Json,
                "preflight-correlation".to_owned(),
                spec.clone(),
                &options,
            ));
            assert_eq!(planned["ok"], true, "{planned}");
            let script = install(
                profile,
                None,
                None,
                vec![Ok(completed(
                    "01b2c3d4-0000-0000-0000-00000000ab05",
                    &[("ENTITY_ID", "TEXT")],
                    &[vec![Some("ENTITY123")]],
                ))],
            );
            let executed = envelope(run_dataset_query_outcome(
                OutputFormat::Json,
                "execution-correlation".to_owned(),
                spec,
                &options,
            ));
            assert_eq!(executed["ok"], true, "{executed}");
            assert_eq!(executed["data"]["plan_id"], planned["data"]["plan_id"]);
            let submitted = script.submitted();
            assert_eq!(submitted.len(), 1);
            let request = request_json(&submitted[0]);
            assert_eq!(request["statement"], planned["data"]["sql"]);
            assert_eq!(request["bindings"], planned["data"]["bindings"]);
            for field in ["warehouse", "database", "schema"] {
                assert_eq!(request[field], planned["data"]["session"][field]);
            }
            assert_eq!(request["timeout"], 5);
            assert_eq!(
                request["timeout"],
                planned["data"]["guardrails"]["statement_timeout_seconds"]
            );
            assert_eq!(
                request["timeout"],
                executed["data"]["guardrails"]["statement_timeout_seconds"]
            );
            assert_eq!(
                request["parameters"]["QUERY_TAG"],
                explicit_tag.unwrap_or("fsnow:query.run:execution-correlation")
            );
            assert_ne!(
                request["parameters"]["QUERY_TAG"],
                "fsnow:query.run:preflight-correlation"
            );
        }
    }

    #[test]
    fn dataset_async_submit_preserves_plan_bindings_guardrails_and_receipt_identity() {
        let profile = "dataset_async_submit";
        install(profile, None, None, information_schema_script());
        let scan = envelope(run_catalog_scan_outcome(
            OutputFormat::Json,
            "dataset-submit-scan".to_owned(),
            profile.to_owned(),
            "ANALYTICS".to_owned(),
            "PUBLIC".to_owned(),
            false,
            RelationOptions::default(),
        ));
        assert_eq!(scan["ok"], true, "{scan}");
        let dataset_id = scan["data"]["datasets"][0]["dataset_id"]
            .as_str()
            .expect("scanned dataset")
            .to_owned();
        for explicit_tag in [None, Some("dataset background read")] {
            let spec = crate::dataset_mode::DatasetQuerySpec {
                dataset_id: dataset_id.clone(),
                entity: Some("PRIVATE_ENTITY".to_owned()),
                from: Some("2025-01-01".to_owned()),
                to: Some("2025-02-01".to_owned()),
                select: vec!["ENTITY_ID".to_owned(), "VALUE".to_owned()],
                limit: Some("5".to_owned()),
                ..Default::default()
            };
            let options = QueryRunOptions {
                warehouse: Some("BACKGROUND_WH".to_owned()),
                statement_timeout: Some("17".to_owned()),
                query_tag: explicit_tag.map(str::to_owned),
                limit: Some("5".to_owned()),
                require_live: true,
                ..Default::default()
            };
            let planned = envelope(crate::dataset_mode::dataset_plan_outcome(
                OutputFormat::Json,
                "dataset-submit-preflight".to_owned(),
                spec.clone(),
                &options,
            ));
            assert_eq!(planned["ok"], true, "{planned}");
            let script = install(profile, None, None, Vec::new());
            script.set_submissions(vec![Ok(
                franken_snowflake_sqlapi::driver::StatementSubmission::Running(
                    StatementHandle::new("dataset-submit-handle"),
                ),
            )]);
            // No explicit profile: the dataset's recorded source is authoritative.
            let submitted = envelope(crate::query_submit::outcome(
                OutputFormat::Json,
                "dataset-submit-execution".to_owned(),
                None,
                None,
                options,
                Some(spec),
            ));
            assert_eq!(submitted["ok"], true, "{submitted}");
            assert_eq!(submitted["command_id"], "query.submit");
            assert_eq!(submitted["profile_id"], profile);
            assert_eq!(submitted["data"]["mode"], "dataset");
            assert_eq!(submitted["data"]["dataset_id"], dataset_id);
            assert_eq!(submitted["data"]["plan_id"], planned["data"]["plan_id"]);
            assert_eq!(submitted["data"]["result_row_cap"], 5);
            assert_eq!(submitted["data"]["statement_status"], "running");
            assert_eq!(submitted["data"]["execution_handed_off"], true);
            assert_eq!(submitted["data"]["rows_included"], false);
            assert_eq!(submitted["budget_consumed"]["polls"], 0);
            assert_eq!(submitted["budget_consumed"]["partitions_fetched"], 0);
            assert!(!submitted.to_string().contains("PRIVATE_ENTITY"));

            let requests = script.submitted();
            assert_eq!(requests.len(), 1);
            let request = request_json(&requests[0]);
            assert_eq!(request["statement"], planned["data"]["sql"]);
            assert_eq!(request["bindings"], planned["data"]["bindings"]);
            assert!(
                !request["statement"]
                    .as_str()
                    .unwrap()
                    .contains("PRIVATE_ENTITY")
            );
            for key in ["warehouse", "database", "schema"] {
                assert_eq!(request[key], planned["data"]["session"][key]);
            }
            assert_eq!(request["timeout"], 17);
            assert_eq!(
                request["parameters"]["QUERY_TAG"],
                explicit_tag.unwrap_or("fsnow:query.submit:dataset-submit-execution")
            );
            assert_eq!(request["parameters"]["MULTI_STATEMENT_COUNT"], "1");
            let params = script.submission_params();
            assert_eq!(params.len(), 1);
            assert!(params[0].asynchronous);
            assert!(params[0].retry);
            assert_eq!(
                params[0].request_id.as_deref(),
                submitted["data"]["sql_api_request_id"].as_str()
            );
            assert!(script.observations().is_empty());
            assert_eq!(script.remaining(), 0);

            let receipt_hash = submitted["receipt_hash"].as_str().expect("receipt");
            let store = local_store::open_store().expect("open submission store");
            let record = store.cache.query_receipt(receipt_hash).unwrap().unwrap();
            assert_eq!(record.receipt_state, "running");
            assert_eq!(record.row_count, None);
            assert!(!record.is_successful_result_scan_candidate());
            let receipt: serde_json::Value =
                serde_json::from_str(&record.receipt.canonical).unwrap();
            assert_eq!(receipt["identity_basis"], "submitted_request.v1");
            assert_eq!(receipt["extra"]["dataset_id"], dataset_id);
            assert_eq!(receipt["extra"]["plan_id"], planned["data"]["plan_id"]);
            assert_eq!(receipt["extra"]["result_row_cap"], 5);
            assert_eq!(receipt["session"]["warehouse"], "BACKGROUND_WH");
            assert_eq!(
                receipt["session"]["query_tag"],
                request["parameters"]["QUERY_TAG"]
            );
            assert!(!record.receipt.canonical.contains("PRIVATE_ENTITY"));
            assert!(
                store
                    .cache
                    .partitions_for_receipt(receipt_hash)
                    .unwrap()
                    .is_empty()
            );
        }
    }

    #[test]
    fn dataset_async_submit_refuses_changed_authority_without_submitting() {
        let profile = "dataset_async_authority";
        install(profile, None, None, information_schema_script());
        let scan = envelope(run_catalog_scan_outcome(
            OutputFormat::Json,
            "dataset-async-authority-scan".to_owned(),
            profile.to_owned(),
            "ANALYTICS".to_owned(),
            "PUBLIC".to_owned(),
            false,
            RelationOptions::default(),
        ));
        let dataset_id = scan["data"]["datasets"][0]["dataset_id"]
            .as_str()
            .expect("scanned dataset")
            .to_owned();
        for (account, user, role) in [
            ("another-account", "SVC_TEST", None),
            ("xy12345.us-east-1", "OTHER_USER", None),
            ("xy12345.us-east-1", "SVC_TEST", Some("OTHER_ROLE")),
        ] {
            let script = install(profile, None, None, Vec::new());
            test_support::set_catalog_target(account, user, role);
            let submitted = envelope(crate::query_submit::outcome(
                OutputFormat::Json,
                "dataset-async-refused".to_owned(),
                None,
                None,
                QueryRunOptions::default(),
                Some(crate::dataset_mode::DatasetQuerySpec {
                    dataset_id: dataset_id.clone(),
                    ..Default::default()
                }),
            ));
            assert_eq!(submitted["error"]["code"], "FSNOW-7002", "{submitted}");
            assert!(submitted["statement_handle"].is_null());
            assert!(script.submitted().is_empty(), "no query or warehouse probe");
            assert!(script.observations().is_empty());
        }
    }

    #[test]
    fn catalog_source_binding_refuses_repointed_profiles_before_submission() {
        let profile = "catalog_source_binding";
        install(profile, None, None, information_schema_script());
        let scan = envelope(run_catalog_scan_outcome(
            OutputFormat::Json,
            "bound-source-scan".to_owned(),
            profile.to_owned(),
            "ANALYTICS".to_owned(),
            "PUBLIC".to_owned(),
            false,
            RelationOptions::default(),
        ));
        assert_eq!(scan["ok"], true, "{scan}");
        let dataset_id = scan["data"]["datasets"][0]["dataset_id"]
            .as_str()
            .unwrap_or_default()
            .to_owned();
        let (snapshot, canonical) = stored_stage_scan(profile);
        assert!(
            snapshot
                .provenance
                .profile_fingerprint
                .starts_with("catalog-target-v1:")
        );
        assert!(!canonical.contains("xy12345.us-east-1"));
        assert!(!canonical.contains("SVC_TEST"));

        for (account, user, role) in [
            ("another-account", "SVC_TEST", None),
            ("xy12345.us-east-1", "OTHER_USER", None),
            ("xy12345.us-east-1", "SVC_TEST", Some("OTHER_ROLE")),
        ] {
            let script = install(profile, None, None, Vec::new());
            test_support::set_catalog_target(account, user, role);
            let spec = crate::dataset_mode::DatasetQuerySpec {
                dataset_id: dataset_id.clone(),
                limit: Some("5".to_owned()),
                ..Default::default()
            };
            let query = envelope(run_dataset_query_outcome(
                OutputFormat::Json,
                "bound-source-query".to_owned(),
                spec,
                &QueryRunOptions::default(),
            ));
            assert_eq!(query["ok"], false, "{query}");
            assert_eq!(query["error"]["code"], "FSNOW-7002", "{query}");
            assert!(query["repair_commands"][0].as_str().is_some_and(|command| {
                command.contains("catalog scan") && command.contains("ANALYTICS")
            }));
            let stats = envelope(dataset_profile_execute_outcome(
                OutputFormat::Json,
                "bound-source-stats".to_owned(),
                dataset_id.clone(),
                &[],
            ));
            assert_eq!(stats["error"]["code"], "FSNOW-7002", "{stats}");
            assert!(
                script.submitted().is_empty(),
                "no query or warehouse probe may run"
            );
        }

        // An explicit role override changes the submitting authority too.
        let script = install(profile, None, None, Vec::new());
        let query = envelope(run_dataset_query_outcome(
            OutputFormat::Json,
            "bound-source-role-override".to_owned(),
            crate::dataset_mode::DatasetQuerySpec {
                dataset_id,
                ..Default::default()
            },
            &QueryRunOptions {
                role: Some("ANALYST".to_owned()),
                ..Default::default()
            },
        ));
        assert_eq!(query["error"]["code"], "FSNOW-7002", "{query}");
        assert!(script.submitted().is_empty());
    }

    #[test]
    fn catalog_source_binding_accepts_a_matching_role_override() {
        let profile = "catalog_source_role";
        install(profile, None, None, information_schema_script());
        let before = test_support::scripted_conn(profile, &SessionOverrides::default())
            .expect("scripted profile")
            .catalog_profile_fingerprint();
        test_support::set_catalog_target("xy12345.us-east-1", "SVC_TEST", Some("ANALYST"));
        let rescan = envelope(run_catalog_scan_outcome(
            OutputFormat::Json,
            "source-after-role-change".to_owned(),
            profile.to_owned(),
            "ANALYTICS".to_owned(),
            "PUBLIC".to_owned(),
            false,
            RelationOptions::default(),
        ));
        assert_eq!(rescan["ok"], true, "{rescan}");
        let (after, _) = stored_stage_scan(profile);
        assert_ne!(before, after.provenance.profile_fingerprint);
        let dataset_id = rescan["data"]["datasets"][0]["dataset_id"]
            .as_str()
            .expect("rescanned dataset id");
        let script = install(
            profile,
            None,
            None,
            vec![Ok(completed(
                "01b2c3d4-0000-0000-0000-00000000ab01",
                &[("ENTITY_ID", "TEXT")],
                &[vec![Some("ENTITY123")]],
            ))],
        );
        test_support::set_catalog_target("xy12345.us-east-1", "SVC_TEST", Some("ANALYST"));
        let query = envelope(run_dataset_query_outcome(
            OutputFormat::Json,
            "matching-role-override".to_owned(),
            crate::dataset_mode::DatasetQuerySpec {
                dataset_id: dataset_id.to_owned(),
                select: vec!["ENTITY_ID".to_owned()],
                ..Default::default()
            },
            &QueryRunOptions {
                role: Some("ANALYST".to_owned()),
                ..Default::default()
            },
        ));
        assert_eq!(query["ok"], true, "{query}");
        let submitted = script.submitted();
        assert_eq!(submitted.len(), 1);
        assert_eq!(request_json(&submitted[0])["role"], "ANALYST");
    }

    #[test]
    fn catalog_source_binding_allows_rotation_and_operational_overrides() -> Result<(), String> {
        let script = install("catalog_identity", None, None, Vec::new());
        let mut conn = LiveConn::resolve("catalog_identity", &SessionOverrides::default())
            .map_err(|error| error.to_string())?;
        let expected = conn.catalog_profile_fingerprint();
        conn.warehouse = "OTHER_WH".to_owned();
        conn.database = Some("OTHER_DEFAULT_DB".to_owned());
        conn.schema = Some("OTHER_DEFAULT_SCHEMA".to_owned());
        conn.statement_timeout_seconds = 30;
        conn.max_polls = 2;
        conn.auth_profile = build_auth_profile("ROTATED_CREDENTIAL_HANDLE", "oauth_bearer")
            .map_err(|error| error.to_string())?;
        conn.require_catalog_target(&expected)
            .map_err(|error| error.to_string())?;
        assert_eq!(conn.catalog_profile_fingerprint(), expected);
        assert!(script.submitted().is_empty());

        // Embedded TUI queries use the same connection guard. Old snapshots
        // remain browsable, but cannot silently authorize a live submission.
        let query = envelope(run_query_outcome(
            OutputFormat::Json,
            "legacy-catalog-query".to_owned(),
            "catalog_identity".to_owned(),
            "SELECT 1",
            &QueryRunOptions {
                catalog_profile_fingerprint: Some("profile:legacy".to_owned()),
                ..Default::default()
            },
        ));
        assert_eq!(query["error"]["code"], "FSNOW-7002", "{query}");
        assert!(
            query["error"]["message"]
                .as_str()
                .is_some_and(|message| { message.contains("predates source binding") })
        );
        assert!(script.submitted().is_empty());
        Ok(())
    }

    #[test]
    fn catalog_scan_persists_ordered_foreign_key_columns_for_offline_inspection() {
        let mut responses = information_schema_script();
        let row = |from, to, position| {
            vec![
                Some("Reference.Db"),
                Some("Quoted Schema"),
                Some("Parent.Table"),
                Some(to),
                Some("ANALYTICS"),
                Some("PUBLIC"),
                Some("EVENTS"),
                Some(from),
                Some(position),
                Some("FK_EVENTS_PARENT"),
                Some("PK_PARENT"),
            ]
        };
        responses[3] = Ok(completed(
            "01b2c3d4-0000-0000-0000-00000000cc09",
            &[
                ("pk_database_name", "TEXT"),
                ("pk_schema_name", "TEXT"),
                ("pk_table_name", "TEXT"),
                ("pk_column_name", "TEXT"),
                ("fk_database_name", "TEXT"),
                ("fk_schema_name", "TEXT"),
                ("fk_table_name", "TEXT"),
                ("fk_column_name", "TEXT"),
                ("key_sequence", "FIXED"),
                ("fk_name", "TEXT"),
                ("pk_name", "TEXT"),
            ],
            &[
                row("EVENT_DATE", "As Of", "2"),
                row("ENTITY_ID", "Entity Id", "1"),
            ],
        ));
        let script = install("foreign_key_columns", None, None, responses);
        let scan = envelope(run_catalog_scan_outcome(
            OutputFormat::Json,
            "foreign-key-scan".to_owned(),
            "foreign_key_columns".to_owned(),
            "ANALYTICS".to_owned(),
            "PUBLIC".to_owned(),
            false,
            RelationOptions::default(),
        ));
        assert_eq!(scan["outcome_kind"], "success", "{scan}");
        assert_eq!(
            scan["data"]["relations"]["foreign_key_column_mapping_count"],
            1
        );
        assert_eq!(
            scan["data"]["relations"]["foreign_key_inventory_complete"],
            true
        );
        let dataset = scan["data"]["datasets"][0]["dataset_id"]
            .as_str()
            .expect("dataset id");
        let inspect = envelope(catalog_surface::dataset_inspect_outcome(
            OutputFormat::Json,
            "foreign-key-inspect".to_owned(),
            dataset.to_owned(),
        ));
        assert_eq!(inspect["ok"], true, "{inspect}");
        let key = &inspect["data"]["relations"]["foreign_keys"][0];
        assert_eq!(
            key["to"],
            serde_json::json!({
                "database": "Reference.Db", "schema": "Quoted Schema", "name": "Parent.Table"
            })
        );
        assert_eq!(
            key["columns"],
            serde_json::json!([
                {"from_column": "ENTITY_ID", "to_column": "Entity Id"},
                {"from_column": "EVENT_DATE", "to_column": "As Of"}
            ])
        );
        assert_eq!(key["constraint"], "FK_EVENTS_PARENT");
        assert_eq!(key["referenced_constraint"], "PK_PARENT");
        assert_eq!(script.submitted().len(), 8, "inspection must stay offline");
        assert_eq!(script.remaining(), 0);
        assert_eq!(
            request_json(&script.submitted()[3])["statement"],
            r#"SHOW IMPORTED KEYS IN SCHEMA "ANALYTICS"."PUBLIC""#
        );
    }

    #[test]
    fn catalog_scan_persists_stage_file_formats_for_cached_graphs() {
        use franken_snowflake_catalog::model::{CatalogRelation, ObjectRef};

        let description = stage_description(&[
            (
                "STAGE_FILE_FORMAT",
                "FORMAT_NAME",
                r#""ANALYTICS"."PUBLIC"."Quoted""Format""#,
            ),
            (
                "STAGE_CREDENTIALS",
                "AWS_SECRET_KEY",
                "discard-this-fixture-credential",
            ),
        ]);
        let script = install(
            "stage_named",
            None,
            None,
            stage_scan_script(&["RAW"], vec![Ok(description)]),
        );
        let env = envelope(run_catalog_scan_outcome(
            OutputFormat::Json,
            "stage-named-scan".to_owned(),
            "stage_named".to_owned(),
            "ANALYTICS".to_owned(),
            "PUBLIC".to_owned(),
            false,
            RelationOptions::default(),
        ));
        assert_eq!(env["outcome_kind"], "success", "{env}");
        assert_eq!(env["data"]["relations"]["uses_file_format"], 1, "{env}");
        assert_eq!(env["data"]["store"]["persisted"], true, "{env}");
        assert_eq!(env["budget_consumed"]["polls"], 9, "{env}");
        let submitted = script.submitted();
        assert_eq!(submitted.len(), 9);
        assert_eq!(script.row_caps(), vec![None; 9]);
        let descriptor = request_json(&submitted[8]);
        assert_eq!(
            descriptor["statement"],
            r#"DESCRIBE STAGE "ANALYTICS"."PUBLIC"."RAW""#
        );
        assert_eq!(descriptor["database"], "ANALYTICS");
        assert_eq!(descriptor["schema"], "PUBLIC");
        assert_eq!(descriptor["warehouse"], "WH_TEST");
        assert_eq!(descriptor["timeout"], 60);

        let (snapshot, canonical) = stored_stage_scan("stage_named");
        let stage = ObjectRef::new("ANALYTICS", "PUBLIC", "RAW");
        assert_eq!(snapshot.stage_formats_checked, vec![stage.clone()]);
        assert!(
            snapshot
                .relations
                .contains(&CatalogRelation::StageUsesFileFormat {
                    stage,
                    file_format: ObjectRef::new("ANALYTICS", "PUBLIC", r#"Quoted"Format"#),
                })
        );
        assert!(
            !canonical.contains("discard-this-fixture-credential"),
            "{canonical}"
        );
        assert!(!canonical.contains("AWS_SECRET_KEY"), "{canonical}");

        let graph = envelope(run_catalog_graph_outcome(
            OutputFormat::Json,
            "stage-named-graph".to_owned(),
            "stage_named".to_owned(),
            Some("ANALYTICS".to_owned()),
            Some("PUBLIC".to_owned()),
            GraphOutput::Json,
            false,
        ));
        assert_eq!(graph["ok"], true, "{graph}");
        assert_eq!(graph["data_source"], "cache", "{graph}");
        assert!(
            graph["data"]["edges"]
                .as_array()
                .unwrap()
                .iter()
                .any(|edge| edge["kind"] == "uses_file_format"),
            "{graph}"
        );
        assert!(
            graph["data"]["nodes"]
                .as_array()
                .unwrap()
                .iter()
                .any(|node| node["qualified_name"] == r#"ANALYTICS.PUBLIC.Quoted"Format"#),
            "{graph}"
        );
        assert_eq!(
            script.submitted().len(),
            9,
            "the graph reads the stored scan"
        );
    }

    #[test]
    fn inline_stage_format_records_checked_absence_of_a_named_edge() {
        use franken_snowflake_catalog::model::{CatalogRelation, ObjectRef};

        let script = install(
            "stage_inline",
            None,
            None,
            stage_scan_script(
                &["RAW"],
                vec![Ok(stage_description(&[(
                    "STAGE_FILE_FORMAT",
                    "TYPE",
                    "CSV",
                )]))],
            ),
        );
        let env = envelope(run_catalog_scan_outcome(
            OutputFormat::Json,
            "stage-inline-scan".to_owned(),
            "stage_inline".to_owned(),
            "ANALYTICS".to_owned(),
            "PUBLIC".to_owned(),
            false,
            RelationOptions::default(),
        ));
        assert_eq!(env["outcome_kind"], "success", "{env}");
        assert_eq!(env["data"]["relations"]["uses_file_format"], 0, "{env}");
        let (snapshot, _) = stored_stage_scan("stage_inline");
        assert_eq!(
            snapshot.stage_formats_checked,
            vec![ObjectRef::new("ANALYTICS", "PUBLIC", "RAW")]
        );
        assert!(
            !snapshot.relations.iter().any(|relation| {
                matches!(relation, CatalogRelation::StageUsesFileFormat { .. })
            })
        );
        assert_eq!(script.submitted().len(), 9);
    }

    #[test]
    fn zero_stage_reference_limit_skips_descriptions_without_claiming_coverage() {
        let script = install(
            "stage_skipped",
            None,
            None,
            stage_scan_script(&["RAW"], Vec::new()),
        );
        let env = envelope(run_catalog_scan_outcome(
            OutputFormat::Json,
            "stage-skipped-scan".to_owned(),
            "stage_skipped".to_owned(),
            "ANALYTICS".to_owned(),
            "PUBLIC".to_owned(),
            false,
            RelationOptions {
                stage_format_limit: 0,
                ..RelationOptions::default()
            },
        ));
        assert_eq!(env["outcome_kind"], "success", "{env}");
        assert_eq!(script.submitted().len(), 8);
        assert_eq!(script.remaining(), 0);
        let (snapshot, _) = stored_stage_scan("stage_skipped");
        assert!(snapshot.stage_formats_checked.is_empty());
        assert!(snapshot.gaps.iter().any(|gap| {
            gap.source == STAGE_FORMAT_SOURCE && gap.kind == DiscoveryGapKind::Skipped
        }));
    }

    #[test]
    fn refused_stage_description_keeps_the_base_catalog_as_partial_success() {
        let script = install(
            "stage_refused",
            None,
            None,
            stage_scan_script(
                &["RAW"],
                vec![Err(SnowflakeError::new(
                    SnowflakeErrorCode::StatementFailed,
                    "Insufficient privileges to describe stage RAW",
                ))],
            ),
        );
        let outcome = run_catalog_scan_outcome(
            OutputFormat::Json,
            "stage-refused-scan".to_owned(),
            "stage_refused".to_owned(),
            "ANALYTICS".to_owned(),
            "PUBLIC".to_owned(),
            false,
            RelationOptions::default(),
        );
        assert_eq!(outcome.status, CoreExitCode::Findings);
        let env = envelope(outcome);
        assert_eq!(env["outcome_kind"], "partial_success", "{env}");
        assert_eq!(env["data"]["dataset_count"], 1, "{env}");
        assert_eq!(env["data"]["store"]["persisted"], true, "{env}");
        assert!(
            env["warnings"]
                .to_string()
                .contains(STAGE_FORMAT_DOCUMENTATION),
            "{env}"
        );
        let (snapshot, _) = stored_stage_scan("stage_refused");
        assert_eq!(snapshot.datasets.len(), 1);
        assert!(snapshot.stage_formats_checked.is_empty());
        assert!(snapshot.gaps.iter().any(|gap| {
            gap.source == STAGE_FORMAT_SOURCE && gap.kind == DiscoveryGapKind::Failed
        }));
        assert_eq!(script.submitted().len(), 9);
    }

    #[test]
    fn malformed_or_truncated_stage_descriptions_cannot_create_edges_or_checked_proof() {
        use franken_snowflake_catalog::model::CatalogRelation;

        for (profile, truncated, expected_gap) in [
            ("stage_malformed", false, DiscoveryGapKind::Unresolved),
            ("stage_truncated", true, DiscoveryGapKind::Truncated),
        ] {
            let mut description = stage_description(&[(
                "STAGE_FILE_FORMAT",
                "FORMAT_NAME",
                r#""ANALYTICS"."PUBLIC"."Quoted""Format""#,
            )]);
            if truncated {
                description.total_partitions += 1;
            } else {
                description.result_set.result_set_meta_data.row_type[0].name = "OTHER".to_owned();
            }
            let script = install(
                profile,
                None,
                None,
                stage_scan_script(&["RAW"], vec![Ok(description)]),
            );
            let outcome = run_catalog_scan_outcome(
                OutputFormat::Json,
                format!("{profile}-scan"),
                profile.to_owned(),
                "ANALYTICS".to_owned(),
                "PUBLIC".to_owned(),
                false,
                RelationOptions::default(),
            );
            assert_eq!(outcome.status, CoreExitCode::Findings);
            let env = envelope(outcome);
            assert_eq!(env["ok"], true, "{env}");
            assert_eq!(env["outcome_kind"], "partial_success", "{env}");
            assert_eq!(env["data"]["store"]["persisted"], true, "{env}");
            let (snapshot, _) = stored_stage_scan(profile);
            assert!(snapshot.stage_formats_checked.is_empty());
            assert!(!snapshot.relations.iter().any(|relation| {
                matches!(relation, CatalogRelation::StageUsesFileFormat { .. })
            }));
            assert!(
                snapshot
                    .gaps
                    .iter()
                    .any(|gap| { gap.source == STAGE_FORMAT_SOURCE && gap.kind == expected_gap })
            );
            assert_eq!(script.submitted().len(), 9);
        }
    }

    #[test]
    fn cancelled_stage_description_stops_before_the_next_stage_request() {
        let script = install(
            "stage_cancelled",
            None,
            None,
            stage_scan_script(
                &["A", "B"],
                vec![
                    Err(SnowflakeError::cancelled(
                        CancelKind::User,
                        "cancel stage scan",
                    )),
                    Ok(stage_description(&[("STAGE_FILE_FORMAT", "TYPE", "CSV")])),
                ],
            ),
        );
        let env = envelope(run_catalog_scan_outcome(
            OutputFormat::Json,
            "stage-cancelled-scan".to_owned(),
            "stage_cancelled".to_owned(),
            "ANALYTICS".to_owned(),
            "PUBLIC".to_owned(),
            false,
            RelationOptions::default(),
        ));
        assert_eq!(env["ok"], false, "{env}");
        assert_eq!(env["outcome_kind"], "cancelled", "{env}");
        let submitted = script.submitted();
        assert_eq!(submitted.len(), 9);
        assert_eq!(
            script.remaining(),
            1,
            "the second descriptor was never submitted"
        );
        assert_eq!(
            request_json(&submitted[8])["statement"],
            r#"DESCRIBE STAGE "ANALYTICS"."PUBLIC"."A""#
        );
    }

    #[test]
    fn live_graph_cache_combines_scopes_without_another_submission() {
        for schema in ["FIRST", "SECOND"] {
            let script = install(
                "graph_scopes",
                None,
                None,
                information_schema_script_with_scope("GRAPH_DB", schema),
            );
            let scanned = envelope(run_catalog_scan_outcome(
                OutputFormat::Json,
                format!("req-graph-scan-{schema}"),
                "graph_scopes".to_owned(),
                "GRAPH_DB".to_owned(),
                schema.to_owned(),
                false,
                RelationOptions::default(),
            ));
            assert_eq!(scanned["ok"], true, "{scanned}");
            assert_eq!(script.remaining(), 0);
        }
        let script = install("graph_scopes", None, None, Vec::new());
        for schema in [None, Some("FIRST")] {
            let graph = envelope(run_catalog_graph_outcome(
                OutputFormat::Json,
                "req-graph-current".to_owned(),
                "graph_scopes".to_owned(),
                Some("GRAPH_DB".to_owned()),
                schema.map(str::to_owned),
                GraphOutput::Json,
                false,
            ));
            assert_eq!(graph["ok"], true, "{graph}");
            assert_eq!(graph["data_source"], "cache", "{graph}");
            let nodes = graph["data"]["nodes"].to_string();
            assert!(nodes.contains("GRAPH_DB.FIRST.EVENTS"), "{graph}");
            assert_eq!(
                nodes.contains("GRAPH_DB.SECOND.EVENTS"),
                schema.is_none(),
                "{graph}"
            );
            assert!(
                graph["data"]["snapshot"]["snapshot_id"]
                    .as_str()
                    .is_some_and(|id| id.starts_with("inventory-")),
                "{graph}"
            );
        }
        assert!(script.submitted().is_empty());
    }

    #[test]
    fn scripted_catalog_scan_detects_drift_across_successive_scans() {
        // First scan: initial scan for this profile, 1 dataset added
        let _s1 = install(
            "drift_profile",
            None,
            None,
            information_schema_script_with_scope("DRIFT_DB", "DRIFT_SCHEMA"),
        );
        let env1 = envelope(run_catalog_scan_outcome(
            OutputFormat::Json,
            "req-scan-drift-1".to_owned(),
            "drift_profile".to_owned(),
            "DRIFT_DB".to_owned(),
            "DRIFT_SCHEMA".to_owned(),
            false,
            RelationOptions::default(),
        ));
        assert_eq!(env1["ok"], true);
        assert_eq!(env1["data"]["drift"]["summary"]["datasets_added"], 1);
        assert_eq!(
            env1["data"]["drift"]["base_snapshot_id"],
            serde_json::Value::Null
        );

        // Second scan: identical catalog
        let _s2 = install(
            "drift_profile",
            None,
            None,
            information_schema_script_with_scope("DRIFT_DB", "DRIFT_SCHEMA"),
        );
        let env2 = envelope(run_catalog_scan_outcome(
            OutputFormat::Json,
            "req-scan-drift-2".to_owned(),
            "drift_profile".to_owned(),
            "DRIFT_DB".to_owned(),
            "DRIFT_SCHEMA".to_owned(),
            false,
            RelationOptions::default(),
        ));
        assert_eq!(env2["ok"], true);
        assert_eq!(env2["data"]["drift"]["summary"]["is_identical"], true);
        assert_eq!(
            env2["data"]["drift"]["base_snapshot_id"],
            env1["data"]["store"]["snapshot_id"]
        );
    }

    #[test]
    fn a_refused_relation_source_is_partial_success_and_the_snapshot_is_kept() {
        let mut script = information_schema_script_with_scope("GAP_DB", "GAP_SCHEMA");
        // TABLES, COLUMNS, both SHOW key listings, then TABLE_CONSTRAINTS refused.
        script[4] = Err(SnowflakeError::new(
            SnowflakeErrorCode::StatementFailed,
            "SQL access control error: Insufficient privileges to operate on schema 'GAP_SCHEMA'",
        ));
        install("gap_profile", None, None, script);
        let outcome = run_catalog_scan_outcome(
            OutputFormat::Json,
            "req-scan-gap".to_owned(),
            "gap_profile".to_owned(),
            "GAP_DB".to_owned(),
            "GAP_SCHEMA".to_owned(),
            false,
            RelationOptions::default(),
        );
        assert_eq!(outcome.status, CoreExitCode::Findings);
        let env = envelope(outcome);
        assert_eq!(env["ok"], true, "{env}");
        assert_eq!(env["outcome_kind"], "partial_success", "{env}");
        assert_eq!(env["data"]["store"]["persisted"], true, "{env}");
        assert_eq!(env["data"]["datasets"][0]["column_count"], 3, "{env}");
        let warnings = env["warnings"].to_string();
        assert!(
            warnings.contains("`table_constraints` was refused")
                && warnings.contains("Insufficient privileges")
                && warnings.contains("info-schema/table_constraints"),
            "{env}"
        );
        assert!(
            env["data"]["relations"]["gaps"]
                .to_string()
                .contains(r#""kind":"failed""#),
            "{env}"
        );
    }

    /// Reality-check bead oj0.35: a manifest overlay reassigns roles and limits
    /// at read time (inspect and dataset planning), and a field naming a
    /// column the dataset lacks is refused with suggestions, never ignored.
    #[test]
    fn a_manifest_overlay_reassigns_roles_at_read_time() {
        let column = |name, ordinal, kind| {
            vec![
                Some("OVL_DB"),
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
        let mut script = vec![
            Ok(completed(
                "01b2c3d4-0000-0000-0000-00000000cd01",
                &[
                    ("TABLE_CATALOG", "TEXT"),
                    ("TABLE_SCHEMA", "TEXT"),
                    ("TABLE_NAME", "TEXT"),
                    ("TABLE_TYPE", "TEXT"),
                    ("COMMENT", "TEXT"),
                ],
                &[vec![
                    Some("OVL_DB"),
                    Some("PUBLIC"),
                    Some("EVENTS"),
                    Some("BASE TABLE"),
                    None,
                ]],
            )),
            Ok(completed(
                "01b2c3d4-0000-0000-0000-00000000cd02",
                &[
                    ("TABLE_CATALOG", "TEXT"),
                    ("TABLE_SCHEMA", "TEXT"),
                    ("TABLE_NAME", "TEXT"),
                    ("COLUMN_NAME", "TEXT"),
                    ("ORDINAL_POSITION", "FIXED"),
                    ("DATA_TYPE", "TEXT"),
                    ("NUMERIC_PRECISION", "FIXED"),
                    ("NUMERIC_SCALE", "FIXED"),
                    ("CHARACTER_MAXIMUM_LENGTH", "FIXED"),
                    ("IS_NULLABLE", "TEXT"),
                    ("COMMENT", "TEXT"),
                ],
                &[
                    column("EVENT_DATE", "1", "DATE"),
                    column("LOADED_AT", "2", "TIMESTAMP_NTZ"),
                    column("ACCOUNT_REF", "3", "TEXT"),
                    column("VALUE", "4", "NUMBER"),
                ],
            )),
        ];
        script.extend(relation_script("OVL_DB", "PUBLIC"));
        install("overlay_profile", None, None, script);
        let scan = envelope(run_catalog_scan_outcome(
            OutputFormat::Json,
            "req-scan-overlay".to_owned(),
            "overlay_profile".to_owned(),
            "OVL_DB".to_owned(),
            "PUBLIC".to_owned(),
            false,
            RelationOptions::default(),
        ));
        let dataset_id = scan["data"]["datasets"][0]["dataset_id"]
            .as_str()
            .unwrap_or_default()
            .to_owned();
        assert!(!dataset_id.is_empty(), "{scan}");
        let plan = || {
            envelope(crate::dataset_mode::dataset_plan_outcome(
                OutputFormat::Json,
                "req-plan-overlay".to_owned(),
                crate::dataset_mode::DatasetQuerySpec {
                    dataset_id: dataset_id.clone(),
                    from: Some("2024-01-01".to_owned()),
                    to: Some("2024-02-01".to_owned()),
                    ..Default::default()
                },
                &QueryRunOptions::default(),
            ))
        };
        // Discovery inferred two time_index columns (EVENT_DATE and LOADED_AT),
        // so the axis shortcut is refused as ambiguous until the overlay picks one.
        let before = plan();
        assert_eq!(before["ok"], false, "{before}");
        assert_eq!(before["error"]["code"], "FSNOW-1002", "{before}");
        assert_eq!(
            before["data"]["refusals"][0]["code"], "FSNOW_AXIS_AMBIGUOUS",
            "{before}"
        );
        assert_eq!(
            before["did_you_mean"],
            serde_json::json!(["EVENT_DATE", "LOADED_AT"]),
            "{before}"
        );

        let overlay_path = local_store::data_dir()
            .unwrap_or_else(std::env::temp_dir)
            .join(format!("overlay-{:?}.toml", std::thread::current().id()));
        let use_overlay = |text: &str| {
            std::fs::create_dir_all(overlay_path.parent().unwrap_or(&overlay_path)).ok();
            std::fs::write(&overlay_path, text).expect("write overlay");
            catalog_surface::TEST_MANIFEST_OVERLAY
                .with(|slot| *slot.borrow_mut() = Some(overlay_path.clone()));
        };
        use_overlay(
            "[[datasets]]\ndatabase = \"ovl_db\"\nschema = \"public\"\nobject = \"events\"\ndefault_limit = 7\n\n[[datasets.fields]]\ncolumn = \"loaded_at\"\nrole = \"time_index\"\n\n[[datasets.fields]]\ncolumn = \"ACCOUNT_REF\"\nrole = \"entity_key\"\n",
        );
        let after = plan();
        let sql = after["data"]["sql"].as_str().unwrap_or_default().to_owned();
        assert!(
            sql.contains(r#""LOADED_AT" >= ?"#) && !sql.contains(r#""EVENT_DATE" >= ?"#),
            "the overlay's time index wins: {after}"
        );
        assert!(
            after["data"]["bindings"]
                .to_string()
                .contains(r#""value":"7""#),
            "the overlay's default limit binds the LIMIT: {after}"
        );
        let inspect = envelope(catalog_surface::dataset_inspect_outcome(
            OutputFormat::Json,
            "req-inspect-overlay".to_owned(),
            dataset_id.clone(),
        ));
        assert_eq!(inspect["ok"], true, "{inspect}");
        assert!(inspect["data"]["overlay"].as_str().is_some(), "{inspect}");
        let fields = inspect["data"]["manifest"]["fields"]
            .as_array()
            .expect("manifest fields array");
        assert!(
            fields.iter().any(|field| {
                field["column"] == "ACCOUNT_REF"
                    && field["role"] == "entity_key"
                    && field["role_confidence"] == "overlay"
            }),
            "{fields:?}"
        );

        // An interactive manifest default can exceed the raw-query default.
        // All rows within the planned bound must reach the caller and receipt.
        use_overlay(&format!(
            "[[datasets]]\nid = \"{dataset_id}\"\ndefault_limit = 1500\n"
        ));
        let script = install(
            "overlay_profile",
            None,
            None,
            vec![Ok(completed(
                "01b2c3d4-0000-0000-0000-00000000cd03",
                &[("ACCOUNT_REF", "TEXT")],
                &vec![vec![Some("customer")]; 1_500],
            ))],
        );
        let run = envelope(run_dataset_query_outcome(
            OutputFormat::Json,
            "overlay-default-limit".to_owned(),
            crate::dataset_mode::DatasetQuerySpec {
                dataset_id: dataset_id.clone(),
                select: vec!["ACCOUNT_REF".to_owned()],
                ..Default::default()
            },
            &QueryRunOptions::default(),
        ));
        assert_eq!(run["data"]["bindings"]["1"]["value"], "1500");
        assert_eq!(script.row_caps(), vec![Some(1_500)]);
        assert_eq!(run["data"]["row_emit_cap"], 1_500);
        assert_eq!(run["data"]["rows"].as_array().map(Vec::len), Some(1_500));
        assert_eq!(run["outcome_kind"], "success");
        assert_result_receipt(&run, "success", 1_500, 1, 1).expect("complete dataset receipt");

        // A column the dataset does not have: refused, with a suggestion.
        use_overlay(
            "[[datasets]]\nid = \"DATASET\"\n\n[[datasets.fields]]\ncolumn = \"LOADED\"\nrole = \"time_index\"\n"
                .replace("DATASET", &dataset_id)
                .as_str(),
        );
        let refused = envelope(catalog_surface::dataset_inspect_outcome(
            OutputFormat::Json,
            "req-inspect-overlay-bad".to_owned(),
            dataset_id.clone(),
        ));
        assert_eq!(refused["ok"], false, "{refused}");
        assert_eq!(refused["error"]["code"], "FSNOW-1002", "{refused}");
        assert!(
            refused["did_you_mean"].to_string().contains("LOADED_AT"),
            "{refused}"
        );
        let validated = envelope(catalog_surface::validate_manifest_outcome(
            OutputFormat::Json,
            "req-validate-overlay".to_owned(),
        ));
        assert_eq!(validated["ok"], false, "{validated}");
        catalog_surface::TEST_MANIFEST_OVERLAY.with(|slot| *slot.borrow_mut() = None);
        let _ = std::fs::remove_file(&overlay_path);
    }

    /// Reality-check bead oj0.39: the local-store adapter passes the same
    /// conformance suite as the fixture adapter over artifacts a scripted scan,
    /// query and export persisted; unknown ids are typed errors.
    #[test]
    fn the_local_store_adapter_passes_the_conformance_suite() {
        use franken_snowflake_core::adapter::SnowflakeDataLakeAdapter;
        use franken_snowflake_core::adapter::conformance::{
            ConformanceProbe, check_adapter_conformance,
        };
        use franken_snowflake_core::ids::{DatasetId, ProfileName, ReceiptHash};
        use franken_snowflake_core::outcome::DataSource;

        install(
            "adapter_profile",
            None,
            None,
            information_schema_script_with_scope("ADP_DB", "PUBLIC"),
        );
        let scan = envelope(run_catalog_scan_outcome(
            OutputFormat::Json,
            "req-adapter-scan".to_owned(),
            "adapter_profile".to_owned(),
            "ADP_DB".to_owned(),
            "PUBLIC".to_owned(),
            false,
            RelationOptions::default(),
        ));
        let dataset = scan["data"]["datasets"][0]["dataset_id"]
            .as_str()
            .unwrap_or_default()
            .to_owned();
        install(
            "adapter_profile",
            None,
            None,
            vec![Ok(completed(
                "01b2c3d4-0000-0000-0000-00000000ad01",
                &[("ID", "FIXED"), ("NAME", "TEXT")],
                &[vec![Some("1"), Some("alpha")]],
            ))],
        );
        let query = envelope(run_query_outcome(
            OutputFormat::Json,
            "req-adapter-query".to_owned(),
            "adapter_profile".to_owned(),
            "select id, name from events",
            &crate::QueryRunOptions::default(),
        ));
        let receipt = query["receipt_hash"]
            .as_str()
            .unwrap_or_default()
            .to_owned();
        install(
            "adapter_profile",
            None,
            None,
            vec![Ok(completed(
                "01b2c3d4-0000-0000-0000-00000000ad02",
                &[("ID", "FIXED"), ("NAME", "TEXT")],
                &[vec![Some("1"), Some("alpha")]],
            ))],
        );
        let out = std::env::temp_dir().join(format!(
            "fsnow-adapter-export-{}-{}.csv",
            std::process::id(),
            local_store::now_unix_ms()
        ));
        let export = envelope(export_run_outcome(
            OutputFormat::Json,
            "req-adapter-export".to_owned(),
            ExportPlanSpec {
                profile: Some("adapter_profile".to_owned()),
                sql: Some("select id, name from events".to_owned()),
                format: Some("csv".to_owned()),
                ..Default::default()
            },
            Some(out.display().to_string()),
            false,
        ));
        let _ = std::fs::remove_file(&out);
        let export_id = export["data"]["export_receipt"]["export_id"]
            .as_str()
            .unwrap_or_default()
            .to_owned();
        assert!(
            !dataset.is_empty() && !receipt.is_empty() && !export_id.is_empty(),
            "{scan}\n{query}\n{export}"
        );

        let adapter = crate::adapter::LocalStoreAdapter::open_with_env(Box::new(|name| {
            let value = match name.strip_prefix("FRANKEN_SNOWFLAKE_ADAPTER_PROFILE_")? {
                "ACCOUNT" => "xy12345.us-east-1",
                "USER" => "SVC_ADAPTER",
                "AUTH" => "pat",
                "WAREHOUSE" => "WH_ADAPTER",
                "PAT" => "set-but-never-read-by-diagnostics",
                _ => return None,
            };
            Some(value.to_owned())
        }))
        .expect("open the local store");
        let probe = ConformanceProbe {
            profile: ProfileName::new("adapter_profile"),
            dataset: DatasetId::new(dataset.clone()),
            receipt: ReceiptHash::new(receipt),
            export_id: Some(export_id),
            frame_id: None,
            expected_data_source: DataSource::Live,
        };
        assert_eq!(
            check_adapter_conformance(&adapter, &probe),
            Vec::<String>::new()
        );
        // The dataset contract carries the discovered fields and the
        // snapshot's live provenance.
        let manifest = adapter
            .dataset_manifest(&DatasetId::new(dataset))
            .expect("the scanned dataset");
        assert_eq!(manifest.data.fields.len(), 3);
        assert_eq!(manifest.data.provenance.data_source, DataSource::Live);
        // A profile without handles is not found; one without a lane is invalid.
        let missing = crate::adapter::LocalStoreAdapter::open_with_env(Box::new(|_| None))
            .expect("open the local store");
        assert_eq!(
            missing
                .profile_diagnostics(&ProfileName::new("adapter_profile"))
                .map(|_| ())
                .map_err(|error| error.code),
            Err(SnowflakeErrorCode::ProfileNotFound)
        );
    }

    #[test]
    fn a_transport_error_in_the_relation_pass_fails_the_scan() {
        let mut script = information_schema_script_with_scope("NET_DB", "NET_SCHEMA");
        script[2] = Err(SnowflakeError::new(
            SnowflakeErrorCode::NetworkError,
            "connection reset",
        ));
        install("net_profile", None, None, script);
        let outcome = run_catalog_scan_outcome(
            OutputFormat::Json,
            "req-scan-net".to_owned(),
            "net_profile".to_owned(),
            "NET_DB".to_owned(),
            "NET_SCHEMA".to_owned(),
            false,
            RelationOptions::default(),
        );
        assert_ne!(outcome.status, CoreExitCode::Success);
        assert_ne!(outcome.status, CoreExitCode::Findings);
        let env = envelope(outcome);
        assert_eq!(env["ok"], false, "{env}");
    }

    #[test]
    fn scripted_export_run_writes_a_local_csv() -> Result<(), String> {
        install(
            "demo",
            None,
            None,
            vec![Ok(completed(
                "01b2c3d4-0000-0000-0000-00000000ff01",
                &[("ID", "FIXED"), ("NAME", "TEXT")],
                &[vec![Some("1"), Some("alpha")], vec![Some("2"), None]],
            ))],
        );
        let out = std::env::temp_dir().join(format!(
            "fsnow-scripted-export-{}-{}.csv",
            std::process::id(),
            local_store::now_unix_ms()
        ));
        let spec = || ExportPlanSpec {
            profile: Some("demo".to_owned()),
            sql: Some("select id, name from events".to_owned()),
            format: Some("csv".to_owned()),
            ..Default::default()
        };
        let env = envelope(export_run_outcome(
            OutputFormat::Json,
            "req-export-1".to_owned(),
            spec(),
            Some(out.display().to_string()),
            false,
        ));
        assert_eq!(env["ok"], true, "{env}");
        assert_eq!(env["data"]["overwrote"], false, "{env}");
        // A second run to the same path is refused before any statement runs
        // (reality-check bead B2): no silent overwrite.
        let again = envelope(export_run_outcome(
            OutputFormat::Json,
            "req-export-2".to_owned(),
            spec(),
            Some(out.display().to_string()),
            false,
        ));
        assert_eq!(again["ok"], false, "{again}");
        assert!(again.to_string().contains("--overwrite"), "{again}");
        assert_eq!(env["data_source"], "live");
        let written = std::fs::read_to_string(&out).map_err(|e| e.to_string())?;
        let _ = std::fs::remove_file(&out);
        assert!(written.starts_with("ID,NAME"), "{written}");
        assert!(written.contains("1,alpha"), "{written}");
        assert_eq!(written.lines().count(), 3, "{written}");
        assert_eq!(
            env["receipt_hash"].as_str().map(str::len),
            Some(64),
            "{env}"
        );
        Ok(())
    }

    #[test]
    fn scripted_gzip_text_exports_publish_verified_bytes_and_refuse_unsupported_codecs()
    -> Result<(), String> {
        for format in ["csv", "jsonl"] {
            let script = install(
                "gzip_demo",
                None,
                None,
                vec![Ok(completed(
                    "01b2c3d4-0000-0000-0000-00000000ff04",
                    &[("DATE", "DATE"), ("NAME", "TEXT")],
                    &[vec![Some("18262"), Some("alpha")], vec![None, Some("")]],
                ))],
            );
            let out = std::env::temp_dir().join(format!(
                "fsnow-scripted-gzip-{}-{}.{format}.gz",
                std::process::id(),
                local_store::now_unix_ms()
            ));
            let spec = |compression: &str| ExportPlanSpec {
                profile: Some("gzip_demo".to_owned()),
                sql: Some("select event_date, name from events".to_owned()),
                format: Some(format.to_owned()),
                compression: Some(compression.to_owned()),
                ..Default::default()
            };
            let refused = envelope(export_run_outcome(
                OutputFormat::Json,
                "req-export-codec-refused".to_owned(),
                spec("snappy"),
                Some(out.display().to_string()),
                false,
            ));
            assert_eq!(refused["ok"], false, "{refused}");
            assert!(refused.to_string().contains("--compression"));
            assert!(
                script.submitted().is_empty(),
                "invalid codecs must cost no query"
            );
            assert!(!out.exists());
            let env = envelope(export_run_outcome(
                OutputFormat::Json,
                "req-export-gzip".to_owned(),
                spec("gzip"),
                Some(out.display().to_string()),
                false,
            ));
            assert_eq!(env["ok"], true, "{env}");
            assert_eq!(env["data"]["compression"], "gzip");
            assert_eq!(env["data"]["streamed"], true);
            let bytes = std::fs::read(&out).map_err(|e| e.to_string())?;
            let _ = std::fs::remove_file(&out);
            assert_eq!(env["data"]["bytes_written"], bytes.len());
            let receipt: ExportReceipt =
                serde_json::from_value(env["data"]["export_receipt"].clone())
                    .map_err(|e| e.to_string())?;
            receipt
                .content_address
                .verify(&bytes)
                .map_err(|e| e.to_string())?;
            assert_eq!(receipt.content_encoding.as_deref(), Some("gzip"));
            assert_eq!(receipt.row_count, Some(2));
            let decoded =
                franken_snowflake_export::gzip_decompress(&bytes).map_err(|e| e.to_string())?;
            if format == "csv" {
                assert_eq!(decoded, b"DATE,NAME\n2020-01-01,alpha\n,\"\"\n");
            } else {
                assert_eq!(decoded, b"{\"DATE\":\"2020-01-01\",\"NAME\":\"alpha\"}\n{\"DATE\":null,\"NAME\":\"\"}\n");
            }
        }
        Ok(())
    }

    #[test]
    fn gzip_text_export_never_publishes_incomplete_rows_or_replaces_an_existing_artifact()
    -> Result<(), String> {
        let out = std::env::temp_dir().join(format!(
            "fsnow-scripted-incomplete-gzip-{}-{}.csv.gz",
            std::process::id(),
            local_store::now_unix_ms()
        ));
        let incumbent = b"previous complete export";
        std::fs::write(&out, incumbent).map_err(|e| e.to_string())?;
        for (case, total_rows, raw_rows) in [
            ("partial", 2, br#"[["1"]]"#.as_slice()),
            ("raw_count", 1, br#"[["1"],["2"]]"#.as_slice()),
            ("row_limit", 20, br#"[["1"]]"#.as_slice()),
        ] {
            let mut done = completed(
                "01b2c3d4-0000-0000-0000-00000000ff05",
                &[("ID", "FIXED")],
                &[vec![Some("1")]],
            );
            done.result_set.result_set_meta_data.num_rows = total_rows;
            done.raw_partitions = vec![raw_rows.to_vec()];
            install("incomplete_gzip", None, None, vec![Ok(done)]);
            let env = envelope(export_run_outcome(
                OutputFormat::Json,
                format!("req-export-gzip-{case}"),
                ExportPlanSpec {
                    profile: Some("incomplete_gzip".to_owned()),
                    sql: Some("select id from events".to_owned()),
                    format: Some("csv".to_owned()),
                    compression: Some("gzip".to_owned()),
                    max_rows: Some("10".to_owned()),
                    overwrite: true,
                    ..Default::default()
                },
                Some(out.display().to_string()),
                false,
            ));
            assert_eq!(env["ok"], false, "{case}: {env}");
            assert_eq!(
                std::fs::read(&out).map_err(|e| e.to_string())?,
                incumbent,
                "{case}"
            );
        }
        let _ = std::fs::remove_file(out);
        Ok(())
    }

    /// Reality-check bead E5: --max-rows refuses an oversized streaming export
    /// with FSNOW-3004 and leaves no file behind.
    #[cfg(feature = "frankenpandas")]
    #[test]
    fn frame_refusals_after_execution_record_receipts_without_publishing() -> Result<(), String> {
        let handle = "01b2c3d4-0000-0000-0000-00000000ff04";
        let mut inconsistent = completed(handle, &[("ID", "FIXED")], &[vec![Some("1")]]);
        inconsistent.rows.clear();
        let script = install(
            "frame_bounds",
            None,
            None,
            vec![
                Ok(completed(
                    handle,
                    &[("ID", "FIXED")],
                    &[vec![Some("1")], vec![Some("2")]],
                )),
                Ok(capped_prefix(handle)?),
                Ok(inconsistent),
            ],
        );
        for (case, limit) in [("overflow", "1"), ("partial", "4"), ("count", "4")] {
            let out = std::env::temp_dir().join(format!(
                "fsnow-frame-{case}-{}-{}.json",
                std::process::id(),
                local_store::now_unix_ms()
            ));
            let env = envelope(export_run_outcome(
                OutputFormat::Json,
                format!("frame-{case}"),
                ExportPlanSpec {
                    profile: Some("frame_bounds".to_owned()),
                    sql: Some("select id from events".to_owned()),
                    format: Some("frame".to_owned()),
                    max_rows: Some(limit.to_owned()),
                    ..Default::default()
                },
                Some(out.display().to_string()),
                false,
            ));
            assert_eq!(env["ok"], false, "{case}: {env}");
            assert_eq!(env["data"]["artifact_published"], false);
            assert_eq!(env["statement_handle"], handle, "{case}: {env}");
            assert_eq!(env["receipt_hash"].as_str().map(str::len), Some(64));
            assert!(!out.exists());
        }
        assert_eq!(script.submitted().len(), 3);
        Ok(())
    }

    #[test]
    fn scripted_export_run_refuses_past_max_rows_and_leaves_no_file() -> Result<(), String> {
        install(
            "demo",
            None,
            None,
            vec![Ok(completed(
                "01b2c3d4-0000-0000-0000-00000000ff02",
                &[("ID", "FIXED"), ("NAME", "TEXT")],
                &[vec![Some("1"), Some("alpha")], vec![Some("2"), None]],
            ))],
        );
        let out = std::env::temp_dir().join(format!(
            "fsnow-scripted-export-cap-{}-{}.csv",
            std::process::id(),
            local_store::now_unix_ms()
        ));
        let spec = ExportPlanSpec {
            profile: Some("demo".to_owned()),
            sql: Some("select id, name from events".to_owned()),
            format: Some("csv".to_owned()),
            max_rows: Some("1".to_owned()),
            ..Default::default()
        };
        let env = envelope(export_run_outcome(
            OutputFormat::Json,
            "req-export-cap".to_owned(),
            spec,
            Some(out.display().to_string()),
            false,
        ));
        assert_eq!(env["ok"], false, "{env}");
        assert_eq!(env["error"]["code"], "FSNOW-3004", "{env}");
        assert!(!out.exists(), "a refused export leaves no file");
        assert_eq!(
            export_max_rows(Some("0"), "demo").map_err(|e| e.code).err(),
            Some(SnowflakeErrorCode::UsageError)
        );
        assert_eq!(
            export_max_rows(None, "demo").ok(),
            Some(DEFAULT_EXPORT_MAX_ROWS)
        );
        Ok(())
    }

    #[test]
    fn scripted_profile_doctor_online_reports_the_probe_result() {
        install(
            "demo",
            None,
            None,
            vec![Ok(completed(
                "01b2c3d4-0000-0000-0000-00000000ab01",
                &[("SNOWFLAKE_VERSION", "TEXT")],
                &[vec![Some("9.12.0")]],
            ))],
        );
        let env = envelope(profile_doctor_online_outcome(
            OutputFormat::Json,
            "req-doctor-1".to_owned(),
            "demo".to_owned(),
        ));
        assert_eq!(env["ok"], true, "{env}");
        assert_eq!(env["data_source"], "live");
        assert!(env.to_string().contains("9.12.0"), "{env}");
        assert_eq!(
            env["receipt_hash"].as_str().map(str::len),
            Some(64),
            "{env}"
        );
    }

    /// Reality-check bead C6: all four driver outcomes survive to the edge.
    #[test]
    fn outcome_into_result_keeps_cancel_kind_and_panic_summary() {
        use asupersync::{CancelReason, PanicPayload};
        let ok: Outcome<u8, SnowflakeError> = Outcome::ok(7);
        assert_eq!(outcome_into_result(ok, "the statement", true).ok(), Some(7));
        let err: Outcome<u8, SnowflakeError> = Outcome::err(SnowflakeError::new(
            SnowflakeErrorCode::StatementFailed,
            "bad sql",
        ));
        assert_eq!(
            outcome_into_result(err, "the statement", true).map_err(|e| e.code),
            Err(SnowflakeErrorCode::StatementFailed)
        );
        let cancelled: Outcome<u8, SnowflakeError> = Outcome::cancelled(CancelReason::deadline());
        let error = outcome_into_result(cancelled, "the statement", true).err();
        assert_eq!(
            error.as_ref().map(|e| e.code),
            Some(SnowflakeErrorCode::Cancelled)
        );
        assert_eq!(
            error.as_ref().and_then(|e| e.cancel_kind),
            Some(CancelKind::Deadline)
        );
        assert!(
            error
                .as_ref()
                .is_some_and(|e| e.message.contains("does not confirm remote termination")),
            "{error:?}"
        );
        let user_cancelled: Outcome<u8, SnowflakeError> =
            Outcome::cancelled(CancelReason::user("the caller gave up"));
        let user_error = outcome_into_result(user_cancelled, "the statement", true)
            .expect_err("caller cancellation remains a typed cancellation");
        assert_eq!(user_error.code, SnowflakeErrorCode::Cancelled);
        assert_eq!(user_error.cancel_kind, Some(CancelKind::User));
        assert!(
            user_error
                .message
                .contains("does not confirm remote termination")
        );
        let panicked: Outcome<u8, SnowflakeError> =
            Outcome::panicked(PanicPayload::new("index out of bounds"));
        let error = outcome_into_result(panicked, "the statement", true).err();
        assert_eq!(
            error.as_ref().map(|e| e.code),
            Some(SnowflakeErrorCode::Internal)
        );
        assert!(
            error
                .as_ref()
                .is_some_and(|e| e.message.contains("panicked: index out of bounds")),
            "{error:?}"
        );
    }

    #[test]
    fn credit_settings_parse_as_exact_millionths() {
        assert_eq!(parse_microcredits("0.05"), Some(50_000));
        assert_eq!(parse_microcredits("1"), Some(1_000_000));
        assert_eq!(parse_microcredits(".000001"), Some(1));
        assert_eq!(parse_microcredits("2.5"), Some(2_500_000));
        for bad in [
            "0",
            "0.0",
            "-1",
            "1e3",
            "abc",
            "0.0000001",
            "",
            ".",
            "1.2.3",
        ] {
            assert_eq!(parse_microcredits(bad), None, "{bad}");
        }
    }

    #[test]
    fn rate_probe_uses_the_exact_api_name_and_refuses_ambiguous_results() -> Result<(), String> {
        let columns = [("name", "text"), ("state", "text"), ("size", "text")];
        let other = vec![Some("Wh_Test"), Some("STARTED"), Some("X-Small")];
        let exact = vec![Some("WH_TEST"), Some("SUSPENDED"), Some("Large")];
        let listing = |rows: &[Vec<Option<&str>>]| Ok(completed("rate", &columns, rows));
        let script = install(
            "rate",
            None,
            None,
            vec![
                listing(&[other.clone(), exact.clone()]),
                listing(&[other]),
                listing(&[exact.clone(), exact]),
                listing(&[vec![Some(r#"A\'B"#), Some("STARTED"), Some("Small")]]),
            ],
        );
        let mut conn = test_support::scripted_conn("rate", &SessionOverrides::default())
            .ok_or("missing rate fixture")?;
        assert_eq!(warehouse_rate(&conn).ok(), Some((8_000_000, true)));
        for _ in 0..2 {
            assert_eq!(
                warehouse_rate(&conn).err().map(|error| error.code),
                Some(SnowflakeErrorCode::ProfileInvalid)
            );
        }
        conn.warehouse = r#"A\'B"#.to_owned();
        assert_eq!(warehouse_rate(&conn).ok(), Some((2_000_000, false)));
        assert_eq!(
            script.submitted()[3].statement,
            r#"SHOW WAREHOUSES LIKE 'A\\''B'"#
        );
        Ok(())
    }

    #[test]
    fn warehouse_rates_come_from_the_published_gen1_table_only() {
        assert_eq!(
            warehouse_row_rate(
                Some("STANDARD"),
                Some("X-Small"),
                Some("1"),
                Some("STARTED")
            ),
            Ok((1_000_000, false))
        );
        assert_eq!(
            warehouse_row_rate(Some("STANDARD"), Some("6X-Large"), None, Some("SUSPENDED")),
            Ok((512_000_000, true))
        );
        assert_eq!(
            warehouse_row_rate(
                Some("STANDARD"),
                Some("Medium"),
                Some("1"),
                Some("RESIZING")
            ),
            Ok((4_000_000, false))
        );
        assert_eq!(gen1_microcredits_per_hour("X5LARGE"), Some(256_000_000));
        // Negatives: no published rate is refused, never guessed.
        assert!(warehouse_row_rate(Some("STANDARD"), Some("X-Small"), Some("2"), None).is_err());
        assert!(
            warehouse_row_rate(Some("SNOWPARK-OPTIMIZED"), Some("Medium"), None, None).is_err()
        );
        assert!(warehouse_row_rate(Some("STANDARD"), Some("Enormous"), Some("1"), None).is_err());
    }

    /// Reality-check bead C6: a cancelled statement is not an internal error at
    /// the edge. Deadline reads `timeout` (exit 5), cost budget `cancelled`
    /// (exit 2), both FSNOW-5004 with the kind in the evidence.
    #[test]
    fn scripted_cancellations_reach_the_envelope_by_kind() {
        for (kind, outcome_kind, exit) in [
            (CancelKind::Deadline, "timeout", 5),
            (CancelKind::PollQuota, "cancelled", 5),
            (CancelKind::CostBudget, "cancelled", 2),
            // The generic user-cancel policy is success. A signal-caused
            // cancelled envelope separately receives shell status 130/143.
            (CancelKind::User, "cancelled", 0),
        ] {
            install(
                "demo",
                None,
                None,
                vec![Err(SnowflakeError::cancelled(kind, "scripted cancel"))],
            );
            let outcome = run_query_outcome(
                OutputFormat::Json,
                "req-cancel".to_owned(),
                "demo".to_owned(),
                "select 1",
                &crate::QueryRunOptions::default(),
            );
            assert_eq!(outcome.status.code(), exit, "{kind:?}");
            let env = envelope(outcome);
            assert_eq!(env["ok"], false, "{env}");
            assert_eq!(env["outcome_kind"], outcome_kind, "{kind:?}: {env}");
            assert_eq!(env["error"]["code"], "FSNOW-5004", "{env}");
            assert!(
                env.to_string().contains(&format!("cancel_kind={kind:?}")),
                "{env}"
            );
            // The attempt still leaves a receipt that says how it ended.
            let hash = env["receipt_hash"].as_str().unwrap_or_default().to_owned();
            assert_eq!(hash.len(), 64, "{env}");
            let shown = envelope(crate::execute(
                ["receipt", "show", hash.as_str(), "--json"]
                    .map(str::to_owned)
                    .to_vec(),
            ))
            .to_string();
            let state = if outcome_kind == "timeout" {
                "timed_out"
            } else {
                "cancelled"
            };
            assert!(
                shown.contains(&format!("\"receipt_state\":\"{state}\"")),
                "{shown}"
            );
        }
    }

    /// Reality-check bead L5: every live statement carries a QUERY_TAG that
    /// ties it back to the envelope, unless the request brings its own or the
    /// profile turns the default off.
    #[test]
    fn statements_carry_the_invocation_query_tag() {
        assert_eq!(query_tag_policy(None).ok(), Some(QueryTagPolicy::Generated));
        assert_eq!(
            query_tag_policy(Some(" OFF ")).ok(),
            Some(QueryTagPolicy::Off)
        );
        assert_eq!(
            query_tag_policy(Some("team.etl")).ok(),
            Some(QueryTagPolicy::Fixed("team.etl".to_owned()))
        );
        assert!(query_tag_policy(Some("bad\ntag")).is_err());

        let script = install(
            "demo",
            None,
            None,
            vec![Ok(completed(
                "01b2-tag",
                &[("N", "FIXED")],
                &[vec![Some("1")]],
            ))],
        );
        let env = envelope(run_query_outcome(
            OutputFormat::Json,
            "req-tag-1".to_owned(),
            "demo".to_owned(),
            "select 1",
            &crate::QueryRunOptions::default(),
        ));
        assert_eq!(env["ok"], true, "{env}");
        let submitted = request_json(&script.submitted()[0]);
        assert_eq!(
            submitted["parameters"]["QUERY_TAG"], "fsnow:query.run:req-tag-1",
            "{submitted}"
        );
        let hash = env["receipt_hash"].as_str().unwrap_or_default().to_owned();
        let shown = envelope(crate::execute(
            ["receipt", "show", hash.as_str(), "--json"]
                .map(str::to_owned)
                .to_vec(),
        ))
        .to_string();
        assert!(shown.contains("fsnow:query.run:req-tag-1"), "{shown}");
    }

    #[test]
    fn confirmed_write_rechecks_actual_target_before_any_submission() {
        let profile = "confirmed_target";
        let sql = "insert into t values (1)";
        for field in [
            "account",
            "user",
            "warehouse",
            "database",
            "schema",
            "role",
            "database_override",
            "schema_override",
        ] {
            let script = install(
                profile,
                Some("DB"),
                Some("PUBLIC"),
                vec![Ok(completed(
                    "01b2c3d4-0000-0000-0000-00000000aa72",
                    &[("number of rows inserted", "FIXED")],
                    &[vec![Some("1")]],
                ))],
            );
            let mut issued_target = LiveConn::resolve(profile, &SessionOverrides::default())
                .unwrap()
                .confirmation_target();
            match field {
                "account" => issued_target.account = Some("org-previous".to_owned()),
                "user" => issued_target.user = Some("PREVIOUS_USER".to_owned()),
                "warehouse" => issued_target.warehouse = Some("PREVIOUS_WH".to_owned()),
                "database" => issued_target.database = Some("PREVIOUS_DB".to_owned()),
                "schema" => issued_target.schema = Some("PREVIOUS_SCHEMA".to_owned()),
                "role" => issued_target.role = Some("PREVIOUS_ROLE".to_owned()),
                "database_override" | "schema_override" => {}
                _ => unreachable!(),
            }
            let confirm_id = local_store::random_id().unwrap();
            let token = format!("confirm:insert:{confirm_id}");
            let grant = crate::tests::authorized_insert().unwrap();
            let store = local_store::open_store().unwrap();
            crate::record_issued_confirmation(
                &store,
                "target-plan",
                profile,
                sql,
                grant.plan().statement_kind,
                &confirm_id,
                &issued_target,
            )
            .unwrap();
            // The initial check succeeded before the profile or an override
            // changed. The live boundary must independently check its target.
            assert_eq!(
                crate::verify_confirmation(
                    Some(&store),
                    profile,
                    sql,
                    grant.plan().statement_kind,
                    &token,
                    &issued_target,
                ),
                Ok(confirm_id.clone()),
            );
            let write = AuthorizedWrite {
                grant: &grant,
                sql,
                bindings: None,
                statement_kind: "insert",
                safety_class: "dml",
                idempotency_request_id: confirm_id.clone(),
                confirmed_request_id: Some(confirm_id.clone()),
                database: (field == "database_override").then(|| "OTHER_DB".to_owned()),
                schema: (field == "schema_override").then(|| "OTHER_SCHEMA".to_owned()),
            };
            let outcome = envelope(run_write_outcome(
                OutputFormat::Json,
                format!("target-{field}"),
                profile.to_owned(),
                &write,
            ));
            assert_eq!(outcome["ok"], false, "{field}: {outcome}");
            assert_eq!(outcome["error"]["code"], "FSNOW-3008", "{field}: {outcome}");
            assert!(
                script.submitted().is_empty(),
                "{field} must refuse before I/O"
            );
            assert_eq!(script.remaining(), 1);
            assert_eq!(
                local_store::confirmation_consumed_by(&store, &confirm_id),
                None
            );
            assert!(
                !store.cache.audit_events().unwrap().iter().any(|event| {
                    event.event_kind == "write_submitted" && event.event_json.contains(&confirm_id)
                }),
                "{field} must not claim a submission"
            );
        }
    }

    /// Reality-check bead B4: a confirmed write submits its dry run's id as the
    /// SQL API requestId (with retry=true a replay returns the first result
    /// instead of writing twice) and marks the confirmation used once it
    /// completes; a bare write gets a fresh id and consumes nothing.
    #[test]
    fn confirmed_write_submits_its_dry_run_id_and_consumes_it() {
        let rows_inserted = || {
            Ok(completed(
                "01b2c3d4-0000-0000-0000-00000000aa71",
                &[("number of rows inserted", "FIXED")],
                &[vec![Some("1")]],
            ))
        };
        let script = install("demo", None, None, vec![rows_inserted(), rows_inserted()]);
        let confirm_id = local_store::random_id().unwrap();
        let bare_id = local_store::random_id().unwrap();
        let grant = crate::tests::authorized_insert().unwrap();
        let store = local_store::open_store().unwrap();
        let target = LiveConn::resolve("demo", &SessionOverrides::default())
            .unwrap()
            .confirmation_target();
        crate::record_issued_confirmation(
            &store,
            "req-write-dry-run",
            "demo",
            "insert into t values (1)",
            grant.plan().statement_kind,
            &confirm_id,
            &target,
        )
        .unwrap();
        let write = |id: &str, confirmed: bool| AuthorizedWrite {
            grant: &grant,
            sql: "insert into t values (1)",
            bindings: None,
            statement_kind: "insert",
            safety_class: "dml",
            idempotency_request_id: id.to_owned(),
            confirmed_request_id: confirmed.then(|| id.to_owned()),
            database: None,
            schema: None,
        };
        let confirmed = envelope(run_write_outcome(
            OutputFormat::Json,
            "req-write-1".to_owned(),
            "demo".to_owned(),
            &write(&confirm_id, true),
        ));
        assert_eq!(confirmed["ok"], true, "{confirmed}");
        let bare = envelope(run_write_outcome(
            OutputFormat::Json,
            "req-write-2".to_owned(),
            "demo".to_owned(),
            &write(&bare_id, false),
        ));
        assert_eq!(bare["ok"], true, "{bare}");
        let ids = script.request_ids();
        assert_eq!(ids.len(), 2);
        assert_eq!(
            ids[0], confirm_id,
            "the confirmed write reuses its dry run's id"
        );
        assert_eq!(ids[1], bare_id, "a bare write submits its ladder's id");
        assert_ne!(ids[1], confirm_id, "a new write has its own id");
        assert_eq!(bare["data"]["idempotency_request_id"], bare_id);
        assert_eq!(bare["data"]["sql_api_request_id"], bare_id);
        let store = local_store::open_store().unwrap();
        assert_eq!(
            local_store::confirmation_consumed_by(&store, &confirm_id).as_deref(),
            confirmed["receipt_hash"].as_str(),
            "the completed confirmed write is recorded against its receipt"
        );
        assert_eq!(
            local_store::confirmation_consumed_by(&store, &bare_id),
            None
        );
    }

    fn authorized_bound_insert(
        sql: &str,
        bindings: Option<&BTreeMap<String, Binding>>,
        request_id: &str,
    ) -> Result<franken_snowflake_core::write_intent::WriteAuthorization, String> {
        use franken_snowflake_core::ids::RequestId;
        use franken_snowflake_core::write_intent::{
            StatementAllowlistEntry, WriteIntentDecision, WriteIntentMode, WriteIntentPolicy,
            WriteIntentRequest, WriteStatementKind, evaluate_write_intent,
        };

        let mut intent = WriteIntentRequest::new(WriteIntentMode::PrepareExecution, sql)
            .with_bindings(bindings.into_iter().flat_map(|bindings| {
                bindings.iter().map(|(position, binding)| {
                    (
                        position.as_str(),
                        binding.value_type.as_str(),
                        binding.value.as_str(),
                    )
                })
            }));
        intent.allowlist_id = Some("bound_insert".to_owned());
        intent.request_id = Some(RequestId::new(request_id));
        let policy = WriteIntentPolicy {
            enabled: true,
            require_dry_run: false,
            require_exact_confirmation: false,
            require_append_only_audit: false,
            statement_allowlist: vec![StatementAllowlistEntry::new(
                "bound_insert",
                WriteStatementKind::Insert,
            )],
            ..WriteIntentPolicy::default()
        };
        match evaluate_write_intent(&intent, &policy) {
            WriteIntentDecision::ExecutionAuthorized { grant } => Ok(grant),
            other => Err(format!("expected bound write authorization, got {other:?}")),
        }
    }

    #[test]
    fn bound_write_submits_exact_types_and_values_without_persisting_them() -> Result<(), String> {
        let profile = "bound_write_receipts";
        let sql = "INSERT INTO bind_events (tenant, amount, occurred_at) VALUES (?, ?, ?)";
        let private_values = [
            "private bound write tenant alpha",
            "private bound write tenant beta",
        ];
        let script = install(
            profile,
            Some("DB"),
            Some("PUBLIC"),
            (0..private_values.len())
                .map(|index| {
                    Ok(completed(
                        &format!("bound-write-{index}"),
                        &[("number of rows inserted", "FIXED")],
                        &[vec![Some("1")]],
                    ))
                })
                .collect(),
        );
        let mut identities = Vec::new();
        for (index, value) in private_values.into_iter().enumerate() {
            let bindings = BTreeMap::from([
                ("1".to_owned(), Binding::new("TEXT", value)),
                ("2".to_owned(), Binding::new("FIXED", "9007199254740993")),
                (
                    "3".to_owned(),
                    Binding::new("TIMESTAMP_NTZ", "1712345678123456789"),
                ),
            ]);
            let request_id = local_store::random_id()?;
            let grant = authorized_bound_insert(sql, Some(&bindings), &request_id)?;
            let outcome = envelope(run_write_outcome(
                OutputFormat::Json,
                format!("bound-write-request-{index}"),
                profile.to_owned(),
                &AuthorizedWrite {
                    grant: &grant,
                    sql,
                    bindings: Some(bindings.clone()),
                    statement_kind: "insert",
                    safety_class: "dml",
                    idempotency_request_id: request_id.clone(),
                    confirmed_request_id: None,
                    database: None,
                    schema: None,
                },
            ));
            assert_eq!(outcome["ok"], true, "{outcome}");
            assert_eq!(script.request_ids()[index], request_id);
            let submitted = script.submitted();
            assert_eq!(submitted[index].statement, sql);
            assert_eq!(submitted[index].bindings.as_ref(), Some(&bindings));
            let wire = request_json(&submitted[index]);
            assert_eq!(wire["parameters"]["MULTI_STATEMENT_COUNT"], "1");
            assert_eq!(wire["bindings"]["2"]["type"], "FIXED");
            assert_eq!(wire["bindings"]["2"]["value"], "9007199254740993");
            assert_eq!(wire["bindings"]["3"]["value"], "1712345678123456789");

            let hash = outcome["receipt_hash"]
                .as_str()
                .ok_or("bound write receipt missing")?;
            let store = local_store::open_store().map_err(|error| error.message())?;
            let receipt = store
                .cache
                .query_receipt(hash)
                .map_err(|error| error.to_string())?
                .ok_or("bound write stored receipt missing")?;
            let plan = store
                .cache
                .query_plan(&receipt.plan_id)
                .map_err(|error| error.to_string())?
                .ok_or("bound write stored plan missing")?;
            let shapes: serde_json::Value = serde_json::from_str(&plan.bindings_shape_json)
                .map_err(|error| error.to_string())?;
            assert_eq!(
                shapes,
                serde_json::json!({
                    "1": {"type": "TEXT", "value_redacted": true},
                    "2": {"type": "FIXED", "value_redacted": true},
                    "3": {"type": "TIMESTAMP_NTZ", "value_redacted": true}
                })
            );
            let events = store
                .cache
                .audit_events()
                .map_err(|error| error.to_string())?;
            let events: Vec<_> = events
                .iter()
                .filter(|event| event.event_json.contains(profile))
                .collect();
            assert!(
                events
                    .iter()
                    .any(|event| event.event_kind == "write_submitted")
            );
            assert!(
                events
                    .iter()
                    .any(|event| event.event_kind == "write_executed")
            );
            for private in private_values
                .into_iter()
                .chain(["9007199254740993", "1712345678123456789"])
            {
                assert!(!outcome.to_string().contains(private));
                assert!(!receipt.receipt.canonical.contains(private));
                assert!(!format!("{plan:?}").contains(private));
                assert!(
                    events
                        .iter()
                        .all(|event| !event.event_json.contains(private))
                );
            }
            identities.push(receipt.plan_id);
        }
        assert_ne!(
            identities[0], identities[1],
            "bound values distinguish write identities"
        );
        assert_eq!(script.submitted().len(), 2);
        assert_eq!(script.remaining(), 0);
        Ok(())
    }

    #[test]
    fn confirmed_bound_write_rechecks_bindings_and_consumes_only_the_original() -> Result<(), String>
    {
        let profile = "confirmed_bound_write";
        let sql = "INSERT INTO bind_events (tenant, amount) VALUES (?, ?)";
        let original = BTreeMap::from([
            (
                "1".to_owned(),
                Binding::new("TEXT", "confirmed private tenant"),
            ),
            ("2".to_owned(), Binding::new("FIXED", "42")),
        ]);
        let script = install(
            profile,
            Some("DB"),
            Some("PUBLIC"),
            vec![Ok(completed(
                "confirmed-bound-write",
                &[("number of rows inserted", "FIXED")],
                &[vec![Some("1")]],
            ))],
        );
        let confirm_id = local_store::random_id()?;
        let grant = authorized_bound_insert(sql, Some(&original), &confirm_id)?;
        let target = LiveConn::resolve(profile, &SessionOverrides::default())
            .map_err(|error| error.message)?
            .confirmation_target();
        let store = local_store::open_store().map_err(|error| error.message())?;
        let input = crate::WriteInput::with_bindings(
            sql,
            original.iter().map(|(position, binding)| {
                (
                    position.as_str(),
                    binding.value_type.as_str(),
                    binding.value.as_str(),
                )
            }),
        );
        crate::record_issued_confirmation(
            &store,
            "bound-write-plan",
            profile,
            &input,
            grant.plan().statement_kind,
            &confirm_id,
            &target,
        )?;
        let token = format!("confirm:insert:{confirm_id}");
        assert_eq!(
            crate::verify_confirmation(
                Some(&store),
                profile,
                &input,
                grant.plan().statement_kind,
                &token,
                &target,
            ),
            Ok(confirm_id.clone())
        );

        let mut changed_value = original.clone();
        changed_value.insert(
            "1".to_owned(),
            Binding::new("TEXT", "different private tenant"),
        );
        let mut changed_type = original.clone();
        changed_type.insert("2".to_owned(), Binding::new("TEXT", "42"));
        for (case, bindings) in [
            ("changed-value", Some(changed_value)),
            ("changed-type", Some(changed_type)),
            ("removed-bindings", None),
        ] {
            // Re-admitting the modified statement makes its in-memory grant
            // valid. The durable confirmation must still bind the old values.
            let changed_grant = authorized_bound_insert(sql, bindings.as_ref(), &confirm_id)?;
            let outcome = envelope(run_write_outcome(
                OutputFormat::Json,
                format!("bound-write-refused-{case}"),
                profile.to_owned(),
                &AuthorizedWrite {
                    grant: &changed_grant,
                    sql,
                    bindings,
                    statement_kind: "insert",
                    safety_class: "dml",
                    idempotency_request_id: confirm_id.clone(),
                    confirmed_request_id: Some(confirm_id.clone()),
                    database: None,
                    schema: None,
                },
            ));
            assert_eq!(outcome["ok"], false, "{case}: {outcome}");
            assert_eq!(outcome["error"]["code"], "FSNOW-3008", "{case}: {outcome}");
            assert!(
                script.submitted().is_empty(),
                "{case} must refuse before I/O"
            );
            assert_eq!(script.remaining(), 1);
            let store = local_store::open_store().map_err(|error| error.message())?;
            assert_eq!(
                local_store::confirmation_consumed_by(&store, &confirm_id),
                None
            );
            assert!(
                !store
                    .cache
                    .audit_events()
                    .map_err(|error| error.to_string())?
                    .iter()
                    .any(|event| event.event_kind == "write_submitted"
                        && event.event_json.contains(&confirm_id))
            );
        }

        let write = AuthorizedWrite {
            grant: &grant,
            sql,
            bindings: Some(original.clone()),
            statement_kind: "insert",
            safety_class: "dml",
            idempotency_request_id: confirm_id.clone(),
            confirmed_request_id: Some(confirm_id.clone()),
            database: None,
            schema: None,
        };
        let accepted = envelope(run_write_outcome(
            OutputFormat::Json,
            "bound-write-confirmed".to_owned(),
            profile.to_owned(),
            &write,
        ));
        assert_eq!(accepted["ok"], true, "{accepted}");
        assert_eq!(script.request_ids(), vec![confirm_id.clone()]);
        assert_eq!(script.submitted()[0].bindings.as_ref(), Some(&original));
        let hash = accepted["receipt_hash"]
            .as_str()
            .ok_or("confirmed bound receipt missing")?;
        let store = local_store::open_store().map_err(|error| error.message())?;
        assert_eq!(
            local_store::confirmation_consumed_by(&store, &confirm_id).as_deref(),
            Some(hash)
        );

        let replay = envelope(run_write_outcome(
            OutputFormat::Json,
            "bound-write-replayed".to_owned(),
            profile.to_owned(),
            &write,
        ));
        assert_eq!(replay["error"]["code"], "FSNOW-3008", "{replay}");
        assert_eq!(script.submitted().len(), 1);
        assert_eq!(script.remaining(), 0);
        let store = local_store::open_store().map_err(|error| error.message())?;
        let events = store
            .cache
            .audit_events()
            .map_err(|error| error.to_string())?;
        for private in ["confirmed private tenant", "different private tenant"] {
            assert!(!accepted.to_string().contains(private));
            assert!(!replay.to_string().contains(private));
            assert!(
                events
                    .iter()
                    .all(|event| !event.event_json.contains(private))
            );
        }
        Ok(())
    }

    mod cancellation {
        use super::*;
        use std::cell::Cell;
        use std::future::Future;
        use std::pin::Pin;
        use std::task::{Context, Poll, Waker};

        use franken_snowflake_core::cancel::CancelReason;
        use franken_snowflake_core::outcome::SnowflakeOutcome;
        use franken_snowflake_http::{
            CancelHttpResponse, PartitionBody, PartitionHttpRequest, PollHttpRequest,
            PollHttpResponse, SubmitHttpRequest, SubmitHttpResponse, TransportOutcome,
        };
        use franken_snowflake_sqlapi::driver::{
            StatementOutcome, StatementTransport, run_statement,
        };

        /// The real driver runs against this transport, with a single pending
        /// submit poll and a separately acknowledged remote cancel. No sockets
        /// or clock advances are needed to choose the cancellation interleaving.
        #[derive(Default)]
        struct CancellationTransport {
            yield_submit: bool,
            running: bool,
            submits: Cell<usize>,
            cancels: RefCell<Vec<(StatementHandle, CancelKind)>>,
            cleanup_ready: Cell<bool>,
            cleanup_finished: Cell<bool>,
            cleanup_waker: RefCell<Option<Waker>>,
            dropped_handles: Cell<usize>,
            dropped_submits: Cell<usize>,
        }

        impl CancellationTransport {
            fn acknowledge_cancel(&self) {
                self.cleanup_ready.set(true);
                if let Some(waker) = self.cleanup_waker.borrow_mut().take() {
                    waker.wake();
                }
            }
        }

        impl StatementTransport for CancellationTransport {
            async fn submit_statement(
                &self,
                _cx: &Cx,
                _request: SubmitHttpRequest,
            ) -> TransportOutcome<SubmitHttpResponse> {
                self.submits.set(self.submits.get() + 1);
                if self.yield_submit {
                    let mut yielded = false;
                    std::future::poll_fn(|task| {
                        if yielded {
                            Poll::Ready(())
                        } else {
                            yielded = true;
                            task.waker().wake_by_ref();
                            Poll::Pending
                        }
                    })
                    .await;
                }
                let (status, body): (StatusClass, &[u8]) = if self.running {
                    (
                        StatusClass::Running,
                        include_bytes!(
                            "../../franken-snowflake-testkit/fixtures/sqlapi/resp_202_running.json"
                        ),
                    )
                } else {
                    (
                        StatusClass::Completed,
                        include_bytes!(
                            "../../franken-snowflake-testkit/fixtures/sqlapi/resp_200_resultset_single_partition.json"
                        ),
                    )
                };
                TransportOutcome::ok(SubmitHttpResponse {
                    status,
                    body: body.to_vec(),
                })
            }

            async fn poll_statement(
                &self,
                _cx: &Cx,
                _request: PollHttpRequest,
            ) -> TransportOutcome<PollHttpResponse> {
                panic!("a cancelled statement must not issue a status poll")
            }

            async fn fetch_partition(
                &self,
                _cx: &Cx,
                _request: PartitionHttpRequest,
            ) -> TransportOutcome<PartitionBody> {
                panic!("these statements have no later result partitions")
            }

            async fn cancel_after_local_cancel(
                &self,
                _cx: &Cx,
                _auth: AuthorizationDescriptor,
                handle: StatementHandle,
                reason: CancelReason,
            ) -> TransportOutcome<CancelHttpResponse> {
                self.cancels.borrow_mut().push((handle, reason.kind));
                let mut polled = false;
                std::future::poll_fn(|task| {
                    // Fail promptly if the cancellation timer spins instead of
                    // yielding to the runtime while the acknowledgement waits.
                    assert!(
                        !polled || self.cleanup_ready.get(),
                        "remote cleanup was re-polled before its acknowledgement"
                    );
                    polled = true;
                    if self.cleanup_ready.get() {
                        Poll::Ready(())
                    } else {
                        *self.cleanup_waker.borrow_mut() = Some(task.waker().clone());
                        Poll::Pending
                    }
                })
                .await;
                self.cleanup_finished.set(true);
                TransportOutcome::ok(CancelHttpResponse {
                    status: StatusClass::Completed,
                    body: br#"{"code":"000604"}"#.to_vec(),
                })
            }

            async fn cancel_orphaned_statement(
                &self,
                _cx: &Cx,
                _auth: AuthorizationDescriptor,
                _handle: StatementHandle,
            ) -> TransportOutcome<CancelHttpResponse> {
                panic!("cooperative cancellation must finish its own cleanup")
            }

            fn cancel_on_drop(&self, _auth: AuthorizationDescriptor, _handle: StatementHandle) {
                self.dropped_handles.set(self.dropped_handles.get() + 1);
            }

            fn cancel_pending_submit_on_drop(&self, _request: SubmitHttpRequest) {
                self.dropped_submits.set(self.dropped_submits.get() + 1);
            }
        }

        fn statement<'a>(
            cx: &'a Cx,
            transport: &'a CancellationTransport,
            sql: &'a str,
        ) -> impl Future<Output = StatementOutcome> + 'a {
            run_statement(
                cx,
                transport,
                AuthorizationDescriptor::bearer(
                    SnowflakeAuthTokenType::ProgrammaticAccessToken,
                    "cancellation-test-token",
                    "cancellation-test-credential",
                ),
                SubmitStatementRequest::new(sql),
                SubmitQueryParams {
                    request_id: Some("11111111-1111-1111-1111-111111111111".to_owned()),
                    retry: true,
                    ..SubmitQueryParams::default()
                },
                PollPlan::default(),
            )
        }

        fn poll_once<F: Future>(future: Pin<&mut F>) -> Poll<F::Output> {
            future.poll(&mut Context::from_waker(Waker::noop()))
        }

        #[test]
        fn pending_cancellation_prevents_the_first_submit() {
            for (interrupt, terminate, external, expected) in [
                (true, false, false, Some(CancelKind::User)),
                (false, true, false, Some(CancelKind::Shutdown)),
                (false, false, true, Some(CancelKind::User)),
                (true, true, true, Some(CancelKind::User)),
                (false, false, false, None),
            ] {
                let runtime = RuntimeBuilder::current_thread().build().unwrap();
                runtime.block_on(async move {
                    let cx = Cx::current().unwrap();
                    let transport = CancellationTransport::default();
                    let interrupt = AtomicBool::new(interrupt);
                    let terminate = AtomicBool::new(terminate);
                    let external = Arc::new(move || external) as CancelProbe;
                    let mut running = std::pin::pin!(cancel_on_flags(
                        &cx,
                        statement(&cx, &transport, "SELECT 1"),
                        &interrupt,
                        &terminate,
                        Some(external),
                    ));
                    let Poll::Ready(outcome) = poll_once(running.as_mut()) else {
                        panic!("the initial checkpoint or inline result must finish at once")
                    };
                    match expected {
                        Some(kind) => {
                            assert!(
                                matches!(outcome, SnowflakeOutcome::Cancelled(reason) if reason.kind == kind)
                            );
                            assert_eq!(transport.submits.get(), 0);
                        }
                        None => {
                            assert!(matches!(outcome, SnowflakeOutcome::Ok(_)));
                            assert_eq!(transport.submits.get(), 1);
                        }
                    }
                    assert!(transport.cancels.borrow().is_empty());
                    assert_eq!(transport.dropped_handles.get(), 0);
                    assert_eq!(transport.dropped_submits.get(), 0);
                });
            }
        }

        #[test]
        fn cancellation_on_the_next_wake_prevents_ready_rows() {
            // Reads and masked writes both inspect a ready terminal answer,
            // but neither may publish it after the caller has cancelled.
            for sql in ["SELECT 1", "INSERT INTO t VALUES (1)"] {
                let runtime = RuntimeBuilder::current_thread().build().unwrap();
                runtime.block_on(async move {
                    let cx = Cx::current().unwrap();
                    let transport = CancellationTransport {
                        yield_submit: true,
                        ..CancellationTransport::default()
                    };
                    let interrupt = AtomicBool::new(false);
                    let terminate = AtomicBool::new(false);
                    let cancelled = Arc::new(AtomicBool::new(false));
                    let probe = Arc::clone(&cancelled);
                    let external = Arc::new(move || probe.load(Ordering::SeqCst)) as CancelProbe;
                    let mut running = std::pin::pin!(cancel_on_flags(
                        &cx,
                        statement(&cx, &transport, sql),
                        &interrupt,
                        &terminate,
                        Some(external),
                    ));
                    assert!(poll_once(running.as_mut()).is_pending());
                    assert_eq!(transport.submits.get(), 1);
                    cancelled.store(true, Ordering::SeqCst);
                    assert!(
                        matches!(
                            poll_once(running.as_mut()),
                            Poll::Ready(SnowflakeOutcome::Cancelled(reason))
                                if reason.kind == CancelKind::User
                        ),
                        "{sql}"
                    );
                    assert_eq!(transport.submits.get(), 1, "no duplicate execution");
                    assert!(
                        transport.cancels.borrow().is_empty(),
                        "the server already completed the statement"
                    );
                    assert_eq!(transport.dropped_handles.get(), 0);
                    assert_eq!(transport.dropped_submits.get(), 0);
                });
            }
        }

        #[test]
        fn in_flight_cancellation_yields_until_remote_cleanup_finishes() {
            let runtime = RuntimeBuilder::current_thread().build().unwrap();
            runtime.block_on(async move {
                let cx = Cx::current().unwrap();
                let transport = CancellationTransport {
                    yield_submit: true,
                    running: true,
                    ..CancellationTransport::default()
                };
                let interrupt = AtomicBool::new(false);
                let terminate = AtomicBool::new(false);
                let cancelled = Arc::new(AtomicBool::new(false));
                let probes = Arc::new(AtomicUsize::new(0));
                let flag = Arc::clone(&cancelled);
                let count = Arc::clone(&probes);
                let external = Arc::new(move || {
                    count.fetch_add(1, Ordering::SeqCst);
                    flag.load(Ordering::SeqCst)
                }) as CancelProbe;
                let mut running = std::pin::pin!(cancel_on_flags(
                    &cx,
                    statement(&cx, &transport, "SELECT 1"),
                    &interrupt,
                    &terminate,
                    Some(external),
                ));
                assert!(poll_once(running.as_mut()).is_pending());
                assert_eq!(transport.submits.get(), 1);
                cancelled.store(true, Ordering::SeqCst);

                // The ready submit supplies a running handle. Cancellation
                // starts exactly one remote cleanup and yields for its answer.
                assert!(poll_once(running.as_mut()).is_pending());
                assert_eq!(
                    *transport.cancels.borrow(),
                    [(
                        StatementHandle::new("01b2c3d4-0000-0000-0000-000000000002"),
                        CancelKind::User,
                    )]
                );
                assert!(!transport.cleanup_finished.get());
                assert_eq!(probes.load(Ordering::SeqCst), 2);

                // Once raised, the original cancellation remains sticky and
                // cleanup is not interrupted by subsequent probe/flag changes.
                cancelled.store(false, Ordering::SeqCst);
                terminate.store(true, Ordering::SeqCst);
                transport.acknowledge_cancel();
                assert!(matches!(
                    poll_once(running.as_mut()),
                    Poll::Ready(SnowflakeOutcome::Cancelled(reason))
                        if reason.kind == CancelKind::User
                ));
                assert!(transport.cleanup_finished.get());
                assert_eq!(transport.cancels.borrow().len(), 1);
                assert_eq!(transport.submits.get(), 1);
                assert_eq!(probes.load(Ordering::SeqCst), 2);
                assert_eq!(transport.dropped_handles.get(), 0);
                assert_eq!(transport.dropped_submits.get(), 0);
            });
        }
    }

    /// Reality-check bead C5: `profile doctor --online` on the PAT lane lists
    /// the user's tokens and warns about the soonest active expiry.
    #[test]
    fn scripted_doctor_online_reports_pat_expiry() {
        let now = now_unix_seconds();
        let soon = format!("{}.000000000", now + 2 * 86_400);
        let later = format!("{}.000000000", now + 90 * 86_400);
        let expired = format!("{}.000000000", now - 86_400);
        install(
            "demo",
            None,
            None,
            vec![
                Ok(completed(
                    "01b2c3d4-0000-0000-0000-00000000ab21",
                    &[("SNOWFLAKE_VERSION", "TEXT")],
                    &[vec![Some("9.30.0")]],
                )),
                Ok(completed(
                    "01b2c3d4-0000-0000-0000-00000000ab22",
                    &[
                        ("name", "TEXT"),
                        ("expires_at", "TIMESTAMP_LTZ"),
                        ("status", "TEXT"),
                    ],
                    &[
                        vec![Some("ci_token"), Some(later.as_str()), Some("ACTIVE")],
                        vec![Some("laptop_token"), Some(soon.as_str()), Some("ACTIVE")],
                        vec![Some("old_token"), Some(expired.as_str()), Some("EXPIRED")],
                    ],
                )),
            ],
        );
        let env = envelope(profile_doctor_online_outcome(
            OutputFormat::Json,
            "req-doctor-pat".to_owned(),
            "demo".to_owned(),
        ));
        assert_eq!(env["ok"], true, "{env}");
        let tokens = &env["data"]["credential_lifetime"]["programmatic_access_tokens"];
        assert_eq!(tokens["active"], 2, "{env}");
        assert_eq!(
            tokens["soonest_expiry_unix_seconds"],
            now + 2 * 86_400,
            "{env}"
        );
        assert!(
            env["warnings"]
                .to_string()
                .contains("`laptop_token` expires in 2 day(s)"),
            "{env}"
        );
    }

    #[test]
    fn lifetime_findings_warn_by_lane() {
        let lifetime = |lane, expires_at| CredentialLifetime {
            lane,
            issued_at_unix_seconds: None,
            expires_at_unix_seconds: expires_at,
            expected_validity_seconds: None,
            max_validity_seconds: None,
            refresh_before_expiry_seconds: None,
        };
        let (data, warnings) =
            lifetime_findings(&lifetime(AuthLane::OAuthBearer, Some(1_300)), 1_000);
        assert!(crate::render_json(&data).contains(r#""expires_in_seconds":300"#));
        assert_eq!(warnings.len(), 1);
        assert!(crate::render_json(&warnings[0]).contains("expires in 5 minute(s)"));
        let (_, none) = lifetime_findings(&lifetime(AuthLane::OAuthBearer, Some(10_000)), 1_000);
        assert!(none.is_empty(), "an hour left is not a warning: {none:?}");
        let (data, none) = lifetime_findings(&lifetime(AuthLane::OAuthBearer, None), 1_000);
        assert!(none.is_empty());
        assert!(
            crate::render_json(&data).contains(r#""expires_in_seconds":null"#),
            "opaque token: lifetime unknown"
        );
    }

    /// Reality-check bead C1: the documented jsonv2 conventions become typed
    /// cells with one representation per column; `--raw-cells` keeps the wire
    /// strings; a column holding a cell that breaks its convention keeps the
    /// wire strings for every cell, with a warning that never echoes the value.
    #[test]
    fn rows_are_typed_per_column_or_kept_on_the_wire() {
        use franken_snowflake_sqlapi::lifecycle::{Progress, StatementMachine};
        use franken_snowflake_sqlapi::status::ResponseClass;
        let fixture = include_bytes!(
            "../../franken-snowflake-testkit/fixtures/sqlapi/jsonv2_codec_cells.json"
        );
        let mut machine = StatementMachine::new(PollPlan::default());
        let Ok(Progress::Complete(done)) = machine.on_submit(ResponseClass::Completed, fixture)
        else {
            panic!("the codec fixture is a completed statement");
        };
        let mut rows = into_rows(done, DriverStats::default(), "req".to_owned());
        let parse = |json: &Json| -> serde_json::Value {
            serde_json::from_str(&crate::render_json(json)).unwrap_or_default()
        };

        let typed = project_rows(&rows, 1, RowEncoding::Typed);
        assert!(typed.warnings.is_empty(), "{:?}", typed.warnings);
        assert_eq!(
            parse(&typed.rows),
            serde_json::json!([[
                "12345678901234567.89",
                "99999999999999999999",
                1.25,
                "1.2345678901234567890123456789012345678E+39",
                true,
                "2020-01-01",
                "23:01:59.000000000",
                "2021-01-28T22:09:37.123456789",
                "2021-01-28T22:09:37.123456789Z",
                "2021-03-19T18:06:59.000000000+01:00",
                "DEADBEEF",
                {"k": [1, 2]},
                {"nested": {"ok": true}},
                [1, "two", null],
                null
            ]])
        );
        let reprs = |columns: &Json| -> Vec<String> {
            parse(columns)
                .as_array()
                .map(|columns| {
                    columns
                        .iter()
                        .map(|column| column["json_repr"].as_str().unwrap_or("").to_owned())
                        .collect()
                })
                .unwrap_or_default()
        };
        assert_eq!(
            reprs(&typed.columns),
            [
                "decimal_string",
                "decimal_string",
                "float",
                "decimal_string",
                "bool",
                "date",
                "time",
                "timestamp_ntz",
                "timestamp_utc",
                "timestamp_offset",
                "hex",
                "json",
                "json",
                "json",
                "string"
            ]
        );
        assert_eq!(parse(&typed.columns)[0]["scale"], 2);

        let wire = project_rows(&rows, 1, RowEncoding::Wire);
        assert_eq!(parse(&wire.rows)[0][5], "18262");
        assert_eq!(parse(&wire.rows)[0][11], r#"{"k":[1,2]}"#);
        assert!(reprs(&wire.columns).iter().all(|repr| repr == "wire"));

        // One malformed DATE cell: that column falls back, the others stay typed.
        if let Some(cell) = rows.rows.get_mut(0).and_then(|row| row.get_mut(5)) {
            *cell = Some("not-a-day-count".to_owned());
        }
        let degraded = project_rows(&rows, 1, RowEncoding::Typed);
        assert_eq!(reprs(&degraded.columns)[5], "wire");
        assert_eq!(parse(&degraded.rows)[0][5], "not-a-day-count");
        assert_eq!(parse(&degraded.rows)[0][4], true);
        assert_eq!(degraded.warnings.len(), 1);
        let warning = crate::render_json(&degraded.warnings[0]);
        assert!(warning.contains("EVENT_DATE"), "{warning}");
        assert!(!warning.contains("not-a-day-count"), "{warning}");
    }

    #[test]
    fn observed_rows_keep_unknown_output_formats_on_the_wire() {
        let columns = [
            ("DAY", "DATE"),
            ("CLOCK", "TIME"),
            ("LOCAL_TS", "TIMESTAMP_NTZ"),
            ("UTC_TS", "TIMESTAMP_LTZ"),
            ("OFFSET_TS", "TIMESTAMP_TZ"),
            ("DATETIME_ALIAS", "DATETIME"),
            ("BYTES", "BINARY"),
            ("BINARY_ALIAS", "VARBINARY(32)"),
            ("SMALL", "NUMBER(9,0)"),
            ("EXACT", "DECIMAL(38,2)"),
            ("FLOATING", "DOUBLE PRECISION"),
            ("FLAG", "BOOLEAN"),
            ("DOCUMENT", "VARIANT"),
            ("LITERAL_NULL", "VARCHAR"),
            ("PLACE", "GEOGRAPHY"),
        ];
        // These temporal strings also parse as epoch counts; FACE and DEAD
        // are valid both as hex and as BASE64. A successful normal decode is
        // not evidence of the original statement's chosen output format.
        let source = vec![
            Some("20261201"),
            Some("012345"),
            Some("20261201"),
            Some("20261201"),
            Some("20261201 1440"),
            Some("20261201"),
            Some("FACE"),
            Some("DEAD"),
            Some("42"),
            Some("12345678901234567.89"),
            Some("1.25"),
            Some("true"),
            Some(r#"{"k":1}"#),
            Some("null"),
            Some("POINT(1 2)"),
        ];
        let source_rows = vec![source.clone(), vec![None; columns.len()]];
        let mut rows = into_rows(
            completed("observed-formats", &columns, &source_rows),
            DriverStats::default(),
            String::new(),
        );
        rows.columns[8].precision = Some(9);
        rows.columns[8].scale = Some(0);
        rows.columns[9].precision = Some(38);
        rows.columns[9].scale = Some(2);
        let parse = |json: &Json| -> serde_json::Value {
            serde_json::from_str(&crate::render_json(json)).expect("projected JSON")
        };
        for (index, column) in rows.columns.iter().take(8).enumerate() {
            let codec = ColumnCodec::new(&column.type_name, None, None);
            assert!(codec.decode(source[index]).is_ok(), "{}", column.name);
        }

        let observed = project_rows(&rows, 2, RowEncoding::for_observation(false));
        assert_eq!(
            RowEncoding::for_observation(false).token(),
            TYPED_ROW_ENCODING
        );
        let projected = parse(&observed.rows);
        let metadata = parse(&observed.columns);
        for index in 0..8 {
            assert_eq!(projected[0][index], source[index].expect("fixture value"));
            assert_eq!(metadata[index]["json_repr"], "wire");
        }
        assert_eq!(projected[0][8], 42);
        assert_eq!(metadata[8]["json_repr"], "integer");
        assert_eq!(projected[0][9], "12345678901234567.89");
        assert_eq!(metadata[9]["json_repr"], "decimal_string");
        assert_eq!(projected[0][10], 1.25);
        assert_eq!(projected[0][11], true);
        assert_eq!(projected[0][12], serde_json::json!({"k": 1}));
        assert_eq!(projected[0][13], "null", "never guess SQL NULL from text");
        assert_eq!(projected[0][14], "POINT(1 2)");
        assert_eq!(
            projected[1],
            serde_json::json!(vec![None::<String>; columns.len()])
        );
        assert_eq!(
            observed.warnings.len(),
            8,
            "one warning per affected column"
        );
        for (index, warning) in observed.warnings.iter().enumerate() {
            let warning = crate::render_json(warning);
            assert!(warning.contains(columns[index].0), "{warning}");
            assert!(warning.contains("output format is unknown"), "{warning}");
            assert!(
                !warning.contains(source[index].expect("fixture value")),
                "{warning}"
            );
        }

        let wire = project_rows(&rows, 2, RowEncoding::for_observation(true));
        assert_eq!(
            RowEncoding::for_observation(true).token(),
            WIRE_ROW_ENCODING
        );
        assert_eq!(parse(&wire.rows), serde_json::json!(source_rows));
        assert!(wire.warnings.is_empty());
        assert!(
            parse(&wire.columns)
                .as_array()
                .expect("columns")
                .iter()
                .all(|column| column["json_repr"] == "wire")
        );

        // Independent types retain the existing whole-column fallback too.
        rows.rows[1][8] = Some("private-invalid-integer".to_owned());
        let fallback = project_rows(&rows, 2, RowEncoding::Observed);
        assert_eq!(parse(&fallback.rows)[0][8], "42");
        assert_eq!(parse(&fallback.columns)[8]["json_repr"], "wire");
        assert_eq!(parse(&fallback.rows)[0][11], true);
        assert_eq!(fallback.warnings.len(), 9);
        assert!(
            !crate::render_json(fallback.warnings.last().expect("fallback warning"))
                .contains("private-invalid-integer")
        );
    }

    /// Reality-check bead C1: typed rows match the published JSON Schema
    /// (docs/protocol/typed_rows.v1.schema.json) cell by cell, every
    /// representation is exercised, the published example is exactly what the
    /// codec fixture projects to, and the shapes a naive decoder produces fail.
    #[test]
    fn typed_rows_match_the_published_schema_and_example() {
        use franken_snowflake_sqlapi::lifecycle::{Progress, StatementMachine};
        use franken_snowflake_sqlapi::status::ResponseClass;
        use std::collections::BTreeSet;
        let schema: serde_json::Value = serde_json::from_str(include_str!(
            "../../../docs/protocol/typed_rows.v1.schema.json"
        ))
        .expect("the schema is JSON");
        let example: serde_json::Value = serde_json::from_str(include_str!(
            "../../../docs/protocol/typed_rows.v1.example.json"
        ))
        .expect("the example is JSON");
        let project = |body: &[u8]| -> serde_json::Value {
            let mut machine = StatementMachine::new(PollPlan::default());
            let Ok(Progress::Complete(done)) = machine.on_submit(ResponseClass::Completed, body)
            else {
                panic!("a completed statement");
            };
            let rows = into_rows(done, DriverStats::default(), "req".to_owned());
            let projected = project_rows(&rows, rows.rows.len(), RowEncoding::Typed);
            let parse = |json: &Json| -> serde_json::Value {
                serde_json::from_str(&crate::render_json(json)).unwrap_or_default()
            };
            serde_json::json!({
                "row_encoding": RowEncoding::Typed.token(),
                "columns": parse(&projected.columns),
                "rows": parse(&projected.rows),
            })
        };
        let fixture = project(include_bytes!(
            "../../franken-snowflake-testkit/fixtures/sqlapi/jsonv2_codec_cells.json"
        ));
        assert_eq!(fixture, example, "docs/protocol/typed_rows.v1.example.json");
        // The two representations the fixture lacks: a small exact integer
        // and a type without a typed form.
        let extra = project(
            br#"{"code":"090001","statementHandle":"01b2c3d4-0000-0000-0000-00000000c1c1","resultSetMetaData":{"numRows":2,"format":"jsonv2","rowType":[{"name":"ID","type":"FIXED","precision":9,"scale":0,"nullable":false},{"name":"PLACE","type":"GEOGRAPHY","nullable":true}],"partitionInfo":[{"rowCount":2,"uncompressedSize":64}]},"data":[["-42","POINT(1 2)"],["7",null]]}"#,
        );
        let compile = |schema: &serde_json::Value| {
            jsonschema::validator_for(schema).expect("the schema compiles")
        };
        let whole = compile(&schema);
        let violations = |data: &serde_json::Value| -> Vec<String> {
            let mut found: Vec<String> = whole
                .iter_errors(data)
                .map(|error| error.to_string())
                .collect();
            let columns = data["columns"].as_array().cloned().unwrap_or_default();
            for (index, column) in columns.iter().enumerate() {
                let repr = column["json_repr"].as_str().unwrap_or_default();
                let cell = compile(&serde_json::json!({
                    "$schema": schema["$schema"],
                    "$defs": schema["$defs"],
                    "$ref": format!("#/$defs/cell_{repr}"),
                }));
                for row in data["rows"].as_array().into_iter().flatten() {
                    if !cell.is_valid(&row[index]) {
                        found.push(format!("{}: {} is not {repr}", column["name"], row[index]));
                    }
                }
            }
            found
        };
        assert_eq!(violations(&fixture), Vec::<String>::new());
        assert_eq!(violations(&extra), Vec::<String>::new());
        let exercised: BTreeSet<String> = [&fixture, &extra]
            .iter()
            .flat_map(|data| data["columns"].as_array().cloned().unwrap_or_default())
            .filter_map(|column| column["json_repr"].as_str().map(str::to_owned))
            .collect();
        let published: BTreeSet<String> =
            schema["$defs"]["column"]["properties"]["json_repr"]["enum"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|repr| repr.as_str().map(str::to_owned))
                .collect();
        assert_eq!(exercised, published, "every representation is exercised");
        // Shapes a naive decoder produces fail.
        for (column, naive) in [
            // FIXED(38,2) through a float.
            (0, serde_json::json!(12_345_678_901_234_567.89)),
            // BOOLEAN left as text.
            (4, serde_json::json!("true")),
            // DATE as the wire day count.
            (5, serde_json::json!(18_262)),
            // TIME without its nine fractional digits.
            (6, serde_json::json!("23:01:59")),
            // TIMESTAMP_TZ without its offset.
            (9, serde_json::json!("2021-03-19T18:06:59.000000000")),
            // Odd-length hex.
            (10, serde_json::json!("DEADBEE")),
        ] {
            let mut broken = fixture.clone();
            broken["rows"][0][column] = naive.clone();
            assert!(
                !violations(&broken).is_empty(),
                "{naive} passed as column {column}"
            );
        }
    }

    /// Reality-check bead L5: only a completed receipt with a UUID-shaped
    /// query id inside the ~24 h result retention can be refetched.
    #[test]
    fn refetch_needs_a_fresh_completed_receipt_with_a_query_id() {
        let record =
            |outcome: &str, query_id: Option<&str>, created_at_ms: u64| QueryReceiptRecord {
                receipt_id: "r1".to_owned(),
                plan_id: "p".to_owned(),
                profile_id: "demo".to_owned(),
                command_id: "query.run".to_owned(),
                trace_id: "t".to_owned(),
                outcome_kind: outcome.to_owned(),
                receipt_state: "completed".to_owned(),
                statement_handle: query_id.map(str::to_owned),
                snowflake_query_id: query_id.map(str::to_owned),
                request_id: None,
                row_count: Some(1),
                receipt: VerifiedPayload {
                    canonical: "{}".to_owned(),
                    address: CacheAddress::blake3(b"{}"),
                },
                created_at_ms,
            };
        let id = "01b2c3d4-0000-0000-0000-00000000ab21";
        let now = 10 * RESULT_RETENTION_MS;
        assert_eq!(
            refetch_query_id(&record("ok", Some(id), now - 1_000), now).ok(),
            Some(id.to_owned())
        );
        let failed = refetch_query_id(&record("error", Some(id), now), now)
            .err()
            .map(|e| e.code);
        assert_eq!(failed, Some(SnowflakeErrorCode::MetadataError));
        let missing = refetch_query_id(&record("ok", None, now), now)
            .err()
            .map(|e| e.code);
        assert_eq!(missing, Some(SnowflakeErrorCode::MetadataError));
        // Never interpolate anything but a UUID-shaped id into RESULT_SCAN.
        for bad in [
            "x'); drop table t; --",
            "01b2c3d4-0000-0000-0000",
            "01b2c3d4-0000-0000-0000-00000000ab2g",
        ] {
            let refused = refetch_query_id(&record("ok", Some(bad), now), now)
                .err()
                .map(|e| e.code);
            assert_eq!(refused, Some(SnowflakeErrorCode::MetadataError), "{bad}");
        }
        let expired = refetch_query_id(&record("ok", Some(id), now - RESULT_RETENTION_MS - 1), now)
            .err()
            .map(|e| e.code);
        assert_eq!(expired, Some(SnowflakeErrorCode::CacheError));
    }

    /// Reality-check bead oj0.25: the grant walk follows granted roles and
    /// flags write-capable privileges with the role they come from.
    #[test]
    fn role_write_check_walks_granted_roles() {
        let grants = |handle: &str, rows: &[[&str; 3]]| {
            completed(
                handle,
                &[
                    ("privilege", "TEXT"),
                    ("granted_on", "TEXT"),
                    ("name", "TEXT"),
                ],
                &rows
                    .iter()
                    .map(|row| row.iter().map(|cell| Some(*cell)).collect())
                    .collect::<Vec<_>>(),
            )
        };
        let script = install(
            "demo",
            None,
            None,
            vec![
                Ok(completed(
                    "01b2c3d4-0000-0000-0000-00000000ab31",
                    &[("CURRENT_ROLE()", "TEXT")],
                    &[vec![Some("ANALYST")]],
                )),
                Ok(grants(
                    "01b2c3d4-0000-0000-0000-00000000ab32",
                    &[
                        ["USAGE", "WAREHOUSE", "WH"],
                        ["SELECT", "TABLE", "DB.S.T"],
                        ["USAGE", "ROLE", "LOADER"],
                    ],
                )),
                Ok(grants(
                    "01b2c3d4-0000-0000-0000-00000000ab33",
                    &[
                        ["INSERT", "TABLE", "DB.S.T"],
                        ["CREATE TABLE", "SCHEMA", "DB.S"],
                    ],
                )),
            ],
        );
        let conn = LiveConn::resolve("demo", &SessionOverrides::default()).unwrap();
        let check = role_write_check(&conn);
        assert_eq!(check.role.as_deref(), Some("ANALYST"));
        assert_eq!(check.roles_checked, ["ANALYST", "LOADER"]);
        assert_eq!(
            check.write_grants,
            [
                "INSERT on TABLE DB.S.T (via LOADER)",
                "CREATE TABLE on SCHEMA DB.S (via LOADER)"
            ]
        );
        let statements: Vec<String> = script
            .submitted()
            .into_iter()
            .map(|request| request.statement)
            .collect();
        assert_eq!(statements[1], r#"SHOW GRANTS TO ROLE "ANALYST""#);
        assert_eq!(statements[2], r#"SHOW GRANTS TO ROLE "LOADER""#);
    }

    #[test]
    fn role_verdict_warns_refuses_and_passes() {
        let check = |write_grants: &[&str], error: Option<&str>| RoleCheck {
            role: Some("R".to_owned()),
            write_grants: write_grants
                .iter()
                .map(|grant| (*grant).to_owned())
                .collect(),
            roles_checked: vec!["R".to_owned()],
            partial: false,
            error: error.map(str::to_owned),
        };
        // Read-only grants: no warning, no refusal, write_capable false.
        let (data, warnings, refusal) = role_verdict(&check(&[], None), true, true);
        assert!(warnings.is_empty() && refusal.is_none());
        assert!(crate::render_json(&data).contains(r#""write_capable":false"#));
        // A write grant on a read profile warns.
        let (_, warnings, refusal) =
            role_verdict(&check(&["INSERT on TABLE T"], None), true, false);
        assert_eq!(warnings.len(), 1);
        assert!(refusal.is_none());
        assert!(crate::render_json(&warnings[0]).contains("can mutate data (INSERT on TABLE T)"));
        // READ_ONLY_EXPECTED turns it into a profile error (exit 3).
        let (_, _, refusal) = role_verdict(&check(&["INSERT on TABLE T"], None), true, true);
        assert_eq!(
            refusal.map(|error| error.code),
            Some(SnowflakeErrorCode::ProfileInvalid)
        );
        // A write profile is expected to write: no warning.
        let (_, warnings, refusal) =
            role_verdict(&check(&["INSERT on TABLE T"], None), false, false);
        assert!(warnings.is_empty() && refusal.is_none());
        // An unverifiable check fails closed only when read-only is expected.
        let (data, warnings, refusal) =
            role_verdict(&check(&[], Some("SHOW GRANTS failed")), true, false);
        assert!(warnings.is_empty() && refusal.is_none());
        assert!(crate::render_json(&data).contains(r#""write_capable":null"#));
        let (_, _, refusal) = role_verdict(&check(&[], Some("SHOW GRANTS failed")), true, true);
        assert!(refusal.is_some());
        assert!(is_write_capable_privilege("apply masking policy"));
        assert!(!is_write_capable_privilege("SELECT"));
        assert!(!is_write_capable_privilege("USAGE"));
        assert_eq!(quoted_identifier(r#"we"ird"#), r#""we""ird""#);
    }

    #[test]
    fn progress_lines_are_one_json_object_per_event() {
        let line = progress_line(
            &DriverEvent::PartitionFetched {
                index: 2,
                rows: 10,
                bytes: 512,
            },
            7,
        );
        let value: serde_json::Value = serde_json::from_str(&line).unwrap_or_default();
        assert_eq!(value["event"], "partition_fetched");
        assert_eq!(value["index"], 2);
        assert_eq!(value["rows"], 10);
        assert_eq!(value["bytes"], 512);
        assert_eq!(value["elapsed_ms"], 7);
        assert!(!line.contains('\n'));
    }

    #[test]
    fn the_run_observer_keeps_the_handle_and_the_cancel_answer() {
        let mut observer = RunObserver::new(false);
        observer.event(DriverEvent::Submitted {
            statement_handle: Some("01b2-handle".to_owned()),
            running: true,
        });
        observer.event(DriverEvent::Polled { polls: 1 });
        observer.event(DriverEvent::RemoteCancel {
            statement_handle: "01b2-handle".to_owned(),
            acknowledged: true,
            detail: "completed".to_owned(),
        });
        assert_eq!(
            observer.facts,
            RunFacts {
                statement_handle: Some("01b2-handle".to_owned()),
                remote_cancel: Some(RemoteCancelEvidence {
                    statement_handle: "01b2-handle".to_owned(),
                    acknowledged: true,
                    detail: "completed".to_owned(),
                }),
                ..RunFacts::default()
            }
        );
        let extra = terminal_run_json(&observer.facts);
        assert_eq!(extra["accepted_by_snowflake"], true);
        assert_eq!(extra["remote_cancel"]["acknowledged"], true);
        assert_eq!(extra["remote_cancel"]["statement_handle"], "01b2-handle");
        observer.event(DriverEvent::RemoteCancel {
            statement_handle: "child-handle".to_owned(),
            acknowledged: false,
            detail: "unconfirmed".to_owned(),
        });
        assert_eq!(
            observer.facts.statement_handle.as_deref(),
            Some("01b2-handle")
        );
        let child = terminal_run_json(&observer.facts);
        assert_eq!(child["remote_cancel"]["statement_handle"], "child-handle");
        assert_eq!(child["remote_cancel"]["acknowledged"], false);
        // The driver never started: no handle, request ID, or cancel.
        let never = terminal_run_json(&RunFacts::default());
        assert_eq!(never["accepted_by_snowflake"], false);
        assert_eq!(never["submission_status"], "not_started");
        assert!(never.get("remote_cancel").is_none());
        let line = progress_line(
            &DriverEvent::RemoteCancel {
                statement_handle: "h".to_owned(),
                acknowledged: false,
                detail: "unexpected".to_owned(),
            },
            3,
        );
        assert!(line.contains(r#""event":"remote_cancel""#), "{line}");
    }

    #[test]
    fn an_unanswered_submit_preserves_unknown_acceptance_and_its_request_id() {
        let observer = RunObserver::for_request(false, "original-request-id".to_owned());
        let extra = terminal_run_json(&observer.facts);
        assert!(extra["accepted_by_snowflake"].is_null());
        assert_eq!(extra["submission_status"], "unconfirmed");
        assert_eq!(extra["sql_api_request_id"], "original-request-id");
        assert!(extra.get("remote_cancel").is_none());
    }

    #[test]
    fn only_the_entered_submission_can_claim_a_terminal_provider_handle() {
        use franken_snowflake_core::error::{ProviderFailureStatus, ProviderStatementFailure};
        let mut error =
            SnowflakeError::new(SnowflakeErrorCode::StatementFailed, "compilation failed");
        error.provider_failure = Some(Box::new(ProviderStatementFailure {
            status: ProviderFailureStatus::Failed,
            provider_code: Some("001003".into()),
            sql_state: Some("42000".into()),
            statement_handle: Some("validated".into()),
        }));
        let mut run = RunFacts::default();
        assert_eq!(
            terminal_submission(&mut run, &error)["submission_status"],
            "not_started"
        );
        assert!(run.statement_handle.is_none());
        run.sql_api_request_id = Some("submitted-request".into());
        assert_eq!(
            terminal_submission(&mut run, &error)["submission_status"],
            "accepted"
        );
        assert_eq!(run.statement_handle.as_deref(), Some("validated"));
        error.provider_failure.as_mut().unwrap().statement_handle = None;
        run.statement_handle = None;
        assert_eq!(
            terminal_submission(&mut run, &error)["submission_status"],
            "terminal_response"
        );
        let unknown = SnowflakeError::new(SnowflakeErrorCode::StatementFailed, "transport error");
        assert_eq!(
            terminal_submission(&mut run, &unknown)["submission_status"],
            "unconfirmed"
        );
    }

    #[test]
    fn credit_probe_failure_cannot_attribute_its_handle_to_an_unsubmitted_query() {
        install("quota-failure", None, None, Vec::new());
        let conn = test_support::scripted_conn("quota-failure", &SessionOverrides::default())
            .expect("scripted profile");
        assert!(
            conn.cost_quota
                .set(Err(SnowflakeError::new(
                    SnowflakeErrorCode::StatementFailed,
                    "warehouse rate probe failed",
                )))
                .is_ok()
        );
        LAST_RUN.with(|slot| {
            *slot.borrow_mut() = RunFacts {
                sql_api_request_id: Some("probe-request".to_owned()),
                statement_handle: Some("probe-handle".to_owned()),
                remote_cancel: None,
                request_identity: None,
                ..RunFacts::default()
            };
        });
        let request = build_request(&conn, "SELECT 'a  b'", QueryRequestOptions::default());
        let identity = request_identity(&conn, &request);
        assert!(execute_request(&conn, request, None, None).is_err());
        let run = LAST_RUN.with(RefCell::take);
        assert_eq!(
            run,
            RunFacts {
                request_identity: Some(identity),
                ..RunFacts::default()
            }
        );
        assert_eq!(terminal_run_json(&run)["submission_status"], "not_started");
    }

    /// Bead w0i.11: a run on a thread with a progress sink hands every driver
    /// event to it; the sink is gone once the scope ends.
    #[test]
    fn the_run_observer_feeds_the_threads_progress_sink() {
        let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
        let recorded = Arc::clone(&seen);
        with_progress_sink(
            Arc::new(move |event: &DriverEvent| {
                if let Ok(mut events) = recorded.lock() {
                    events.push(progress_line(event, 0));
                }
            }),
            || {
                let mut observer = RunObserver::new(false);
                observer.event(DriverEvent::Submitted {
                    statement_handle: Some("01b2-handle".to_owned()),
                    running: false,
                });
                observer.event(DriverEvent::Completed {
                    rows: 3,
                    partitions: 1,
                });
            },
        );
        let lines = seen.lock().map(|events| events.clone()).unwrap_or_default();
        assert_eq!(lines.len(), 2, "{lines:?}");
        assert!(lines[0].contains("01b2-handle"), "{lines:?}");
        let mut after = RunObserver::new(false);
        after.event(DriverEvent::Polled { polls: 1 });
        assert_eq!(seen.lock().map(|events| events.len()).unwrap_or(0), 2);
    }

    #[test]
    fn overlapping_statements_keep_signals_armed_until_the_last_guard_leaves() {
        let flags = SignalFlags {
            idle: Arc::new(AtomicBool::new(true)),
            interrupt: Arc::new(AtomicBool::new(false)),
            terminate: Arc::new(AtomicBool::new(false)),
            in_flight: Mutex::new(0),
        };
        let first = InFlight::register(&flags);
        flags.interrupt.store(true, Ordering::SeqCst);
        let second = InFlight::register(&flags);
        std::thread::scope(|scope| {
            scope.spawn(move || drop(first));
        });
        assert!(!flags.idle.load(Ordering::SeqCst));
        assert!(flags.interrupt.load(Ordering::SeqCst));
        drop(second);
        assert!(flags.idle.load(Ordering::SeqCst));
        // The previous signal remains available for the CLI exit status.
        assert!(flags.interrupt.load(Ordering::SeqCst));

        // Exercise the competing last-drop/first-entry transitions. Every
        // worker that holds a guard must see the non-idle signal disposition.
        std::thread::scope(|scope| {
            for _ in 0..4 {
                scope.spawn(|| {
                    for _ in 0..2_000 {
                        let _guard = InFlight::register(&flags);
                        assert!(!flags.idle.load(Ordering::SeqCst));
                        assert!(!flags.interrupt.load(Ordering::SeqCst));
                    }
                });
            }
        });
        assert!(flags.idle.load(Ordering::SeqCst));
    }

    #[test]
    fn signal_cancelled_runs_exit_130_or_143() {
        assert_eq!(signal_status(true, false), Some(130));
        assert_eq!(signal_status(false, true), Some(143));
        assert_eq!(
            signal_status(true, true),
            Some(130),
            "SIGINT was the cancel"
        );
        assert_eq!(signal_status(false, false), None);
    }

    #[test]
    fn unique_request_id_produces_distinct_values() {
        let id1 = unique_request_id();
        let id2 = unique_request_id();
        assert_ne!(id1, id2);
        assert_eq!(id1.len(), 36);
        assert_eq!(id2.len(), 36);
    }
}
