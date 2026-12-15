//! Dataset-mode query planner.

use std::collections::{BTreeMap, BTreeSet};

use franken_snowflake_cache::ContentAddress;
use franken_snowflake_core::error::SnowflakeErrorCode;
use franken_snowflake_core::guardrails::{
    DEFAULT_MAX_RESULT_BYTES, DEFAULT_MAX_RESULT_ROWS, QueryPlanGuard, QuerySafetyLimits,
    enforce_query_safety,
};
use franken_snowflake_core::sql_lexer::{self, SqlToken, SqlTokenKind};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::model::{ColumnCatalogEntry, DatasetManifest, DtypeClass, FieldRole};
use crate::operator::OperatorCatalogEntry;
use crate::predicate::{
    CompoundPredicate, LeafPredicate, PredicateAst, PredicateRefusal, resolve_column,
    validate_predicate_with, validate_scalar_operand,
};

#[path = "planner/summary.rs"]
mod summary;
pub use summary::{AggregateOp, DatasetMetric, DatasetSummary};

const PLANNER_LOG_SCHEMA_VERSION: u16 = 1;
const DATASET_STATEMENT_TIMEOUT_SECONDS: u32 = 60;
const MAX_DATASET_STATEMENT_TIMEOUT_SECONDS: u32 = 86_400;

/// Whether a dataset tag is invocation correlation, an explicit setting, or
/// disabled. Only the generated tag's changing value is excluded from plan
/// identity; fixed tags and the off policy remain distinct execution settings.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "mode", content = "value")]
pub enum DatasetQueryTagPolicy {
    /// Use the request's trace/command identifier for correlation.
    #[default]
    Generated,
    /// Submit this exact tag.
    Fixed(String),
    /// Do not set a query tag.
    Off,
}

/// One catalog column in a dataset ORDER BY. Directions and NULL placement are
/// closed enums. The SQL compiler obtains identifiers from catalog resolution.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DatasetSortKey {
    /// Column name as recorded in the dataset's column catalog.
    pub column: String,
    /// Sort direction. Ascending when omitted.
    #[serde(default)]
    pub direction: SortDirection,
    /// Explicit NULL placement, independent of the Snowflake session default.
    #[serde(default)]
    pub nulls: NullPlacement,
}

/// Direction for one dataset sort key.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SortDirection {
    /// Smallest first.
    #[default]
    Asc,
    /// Largest first.
    Desc,
}

/// NULL placement for one dataset sort key.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum NullPlacement {
    /// NULL values precede non-NULL values.
    First,
    /// NULL values follow non-NULL values.
    #[default]
    Last,
}

/// Dataset query mode. The caller supplies catalog artifacts; this planner
/// never discovers metadata or contacts Snowflake.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct DatasetQueryRequest {
    /// Dataset ID.
    pub dataset_id: String,
    /// Projection. Empty means manifest safe default.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub select: Vec<String>,
    /// Sort keys, from highest to lowest priority. Empty preserves unordered reads.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub order_by: Vec<DatasetSortKey>,
    /// Server-side aggregation of filtered rows. Mutually exclusive with select.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub summarize: Option<DatasetSummary>,
    /// Optional entity filter.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entity: Option<String>,
    /// Inclusive start of the time range.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from: Option<String>,
    /// Inclusive end of the time range.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub to: Option<String>,
    /// Optional Snowflake Time Travel timestamp.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub as_of: Option<String>,
    /// Structural predicate AST.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub filter: Option<PredicateAst>,
    /// Explicit row limit. If absent, the manifest default is used and a warning
    /// is emitted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<u64>,
    /// Whether this plan is for an export path.
    pub export_mode: bool,
    /// Explicit confirmation token for large non-export plans.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confirmation_token: Option<String>,
    /// Optional warehouse selected by the resolved profile. The pure catalog
    /// planner accepts `None`; profile validation can require one earlier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub warehouse: Option<String>,
    /// Resolved session role. The caller still verifies that it matches the
    /// authority under which the catalog was discovered before execution.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub role: Option<String>,
    /// Resolved server-side timeout. Absent preserves the 60-second default.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub statement_timeout_seconds: Option<u32>,
    /// Fixed/profile tags are semantic settings; generated trace tags are not.
    #[serde(default)]
    pub query_tag_policy: DatasetQueryTagPolicy,
    /// Secret-free profile fingerprint used in the deterministic plan ID.
    pub profile_fingerprint: String,
    /// CLI/MCP command identifier.
    pub command_id: String,
    /// Trace identifier; also used as the Snowflake `QUERY_TAG` when present.
    pub trace_id: String,
}

/// Raw SQL dry-run request. Raw mode is expert-only and still read-only: the
/// planner accepts a single safe `SELECT`, applies guardrails, and returns a
/// plan without executing it.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct RawSqlPlanRequest {
    /// Caller-authored SQL. Must be one read-only `SELECT`.
    pub sql: String,
    /// Optional explicit row limit to push down if the SQL has none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<u64>,
    /// Whether this plan is for an export path.
    pub export_mode: bool,
    /// Explicit confirmation token for large non-export raw scans.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confirmation_token: Option<String>,
    /// Optional warehouse selected by the resolved profile.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub warehouse: Option<String>,
    /// Secret-free profile fingerprint used in the deterministic plan ID.
    pub profile_fingerprint: String,
    /// CLI/MCP command identifier.
    pub command_id: String,
    /// Trace identifier; also used as the Snowflake `QUERY_TAG` when present.
    pub trace_id: String,
}

/// Planned query mode.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PlanMode {
    /// Dataset manifest mode.
    Dataset,
    /// Raw SQL mode, implemented by the future raw SQL safety checker.
    RawSql,
}

/// A typed positional SQL API binding.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TypedBinding {
    /// Snowflake SQL API binding type.
    #[serde(rename = "type")]
    pub binding_type: String,
    /// Wire value as a string.
    pub value: String,
}

/// Server-enforced guardrails attached to every plan.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlanGuardrails {
    /// `STATEMENT_TIMEOUT_IN_SECONDS` value.
    pub statement_timeout_seconds: u32,
    /// Result row cap.
    pub result_row_cap: u64,
    /// Result byte cap retained locally before export.
    pub result_byte_cap: u64,
    /// Snowflake `QUERY_TAG`; empty means the dataset explicitly disables it.
    pub query_tag: String,
}

/// Advisory planner warning.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlanWarning {
    /// Stable warning code.
    pub code: String,
    /// Redacted message.
    pub message: String,
}

/// Predicate and projection pushdown evidence.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PredicatePushdownPlan {
    /// Number of projection columns pushed into the `SELECT` list.
    pub projected_columns: usize,
    /// Number of role-based axis filters pushed into `WHERE`.
    pub axis_filters: usize,
    /// Number of predicate AST leaves pushed into `WHERE` and `HAVING`.
    pub predicate_filters: usize,
    /// True only when every validated predicate leaf was compiled into SQL.
    pub all_predicates_pushed_down: bool,
}

/// Dataset query plan output.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct QueryPlan {
    /// Deterministic normalized-plan hash.
    pub plan_id: String,
    /// Planning mode.
    pub mode: PlanMode,
    /// SQL text with placeholders only for values.
    pub sql: String,
    /// Positional typed bindings, keyed from 1.
    pub bindings: BTreeMap<String, TypedBinding>,
    /// Server-enforced guardrails.
    pub guardrails: PlanGuardrails,
    /// Predicate/projection pushdown evidence.
    pub pushdown: PredicatePushdownPlan,
    /// Advisory warnings.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<PlanWarning>,
}

/// A validated SELECT to nest inside a server-side COPY INTO operation.
///
/// The source rows stay in Snowflake. The wrapped plan's result row/byte caps
/// bound the COPY response metadata, not the rows unloaded to the stage. This
/// plan grants no write authority; the complete COPY statement and its exact
/// bindings still require the ordinary write-intent admission path.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DatasetCopySourcePlan {
    /// Compiled SELECT, positional bindings, session settings and identity.
    pub plan: QueryPlan,
    /// Explicit SQL LIMIT on unloaded source rows. None exports all matching
    /// source rows, subject to the server-side statement timeout.
    pub source_row_limit: Option<u64>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum DatasetPlanScope {
    /// Interactive queries and local exports return the source rows locally.
    ResultRows,
    /// Server-side COPY returns only unload metadata locally.
    CopySource,
}

/// Planner refusal.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlanRefusal {
    /// Stable refusal code.
    pub code: String,
    /// Redacted message.
    pub message: String,
    /// Suggestions where safe.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub did_you_mean: Vec<String>,
}

/// Structured JSON-line log event emitted by planner callers.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlannerLogLine {
    /// Schema version for planner log lines.
    pub schema_version: u16,
    /// Event name.
    pub event: String,
    /// `ok` or `refusal`.
    pub outcome: String,
    /// Planning mode.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<PlanMode>,
    /// Deterministic plan ID on success.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub plan_id: Option<String>,
    /// Stable refusal or warning code.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
    /// Redacted diagnostic.
    pub message: String,
    /// CLI/MCP command identifier.
    pub command_id: String,
    /// End-to-end trace ID.
    pub trace_id: String,
    /// Redaction markers applied before logging.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub redactions_applied: Vec<String>,
}

/// Build the success log line for a plan.
#[must_use]
pub fn plan_success_log_line(
    plan: &QueryPlan,
    command_id: impl Into<String>,
    trace_id: impl Into<String>,
) -> PlannerLogLine {
    PlannerLogLine {
        schema_version: PLANNER_LOG_SCHEMA_VERSION,
        event: "query_plan".to_owned(),
        outcome: "ok".to_owned(),
        mode: Some(plan.mode),
        plan_id: Some(plan.plan_id.clone()),
        code: None,
        message: "query plan accepted".to_owned(),
        command_id: command_id.into(),
        trace_id: trace_id.into(),
        redactions_applied: Vec::new(),
    }
}

/// Build the refusal log line for a planner refusal.
#[must_use]
pub fn plan_refusal_log_line(
    refusal: &PlanRefusal,
    mode: PlanMode,
    command_id: impl Into<String>,
    trace_id: impl Into<String>,
) -> PlannerLogLine {
    PlannerLogLine {
        schema_version: PLANNER_LOG_SCHEMA_VERSION,
        event: "query_plan".to_owned(),
        outcome: "refusal".to_owned(),
        mode: Some(mode),
        plan_id: None,
        code: Some(refusal.code.clone()),
        message: refusal.message.clone(),
        command_id: command_id.into(),
        trace_id: trace_id.into(),
        redactions_applied: Vec::new(),
    }
}

/// Plan a dataset-mode query under a narrowed [`franken_snowflake_core::capabilities::PlannerCx`].
///
/// The type signature enforces at compile time that planning has no access to
/// `CapIo` or `CapSpawn`.
pub fn plan_dataset_query_with_cx(
    _cx: &franken_snowflake_core::capabilities::PlannerCx,
    manifest: &DatasetManifest,
    columns: &[ColumnCatalogEntry],
    operators: &[OperatorCatalogEntry],
    request: &DatasetQueryRequest,
) -> Result<QueryPlan, Vec<PlanRefusal>> {
    plan_dataset_query(manifest, columns, operators, request)
}

/// Plan a dataset-mode query.
pub fn plan_dataset_query(
    manifest: &DatasetManifest,
    columns: &[ColumnCatalogEntry],
    operators: &[OperatorCatalogEntry],
    request: &DatasetQueryRequest,
) -> Result<QueryPlan, Vec<PlanRefusal>> {
    plan_dataset_query_bounded(
        manifest,
        columns,
        operators,
        request,
        DEFAULT_MAX_RESULT_BYTES,
    )
}

/// Plan with an explicit aggregate result-byte ceiling. The bound participates
/// in plan identity and must also be passed to the statement driver. This lets
/// exports use a larger configured transfer budget than interactive queries.
pub fn plan_dataset_query_with_byte_cap(
    _cx: &franken_snowflake_core::capabilities::PlannerCx,
    manifest: &DatasetManifest,
    columns: &[ColumnCatalogEntry],
    operators: &[OperatorCatalogEntry],
    request: &DatasetQueryRequest,
    result_byte_cap: u64,
) -> Result<QueryPlan, Vec<PlanRefusal>> {
    plan_dataset_query_bounded(manifest, columns, operators, request, result_byte_cap)
}

/// Compile a dataset SELECT for a server-side COPY INTO operation.
///
/// All projection, predicate, summary, ordering and Time Travel validation is
/// shared with dataset queries. Only an explicit request limit adds SQL LIMIT;
/// the manifest's interactive default is never applied to the unloaded data.
/// The byte ceiling and default result-row ceiling instead bound COPY response
/// metadata and participate in the distinct source-plan identity.
pub fn plan_dataset_copy_source_with_byte_cap(
    _cx: &franken_snowflake_core::capabilities::PlannerCx,
    manifest: &DatasetManifest,
    columns: &[ColumnCatalogEntry],
    operators: &[OperatorCatalogEntry],
    request: &DatasetQueryRequest,
    result_byte_cap: u64,
) -> Result<DatasetCopySourcePlan, Vec<PlanRefusal>> {
    let plan = plan_dataset_with_scope(
        manifest,
        columns,
        operators,
        request,
        result_byte_cap,
        DatasetPlanScope::CopySource,
    )?;
    Ok(DatasetCopySourcePlan {
        plan,
        source_row_limit: request.limit,
    })
}

fn plan_dataset_query_bounded(
    manifest: &DatasetManifest,
    columns: &[ColumnCatalogEntry],
    operators: &[OperatorCatalogEntry],
    request: &DatasetQueryRequest,
    result_byte_cap: u64,
) -> Result<QueryPlan, Vec<PlanRefusal>> {
    plan_dataset_with_scope(
        manifest,
        columns,
        operators,
        request,
        result_byte_cap,
        DatasetPlanScope::ResultRows,
    )
}

fn plan_dataset_with_scope(
    manifest: &DatasetManifest,
    columns: &[ColumnCatalogEntry],
    operators: &[OperatorCatalogEntry],
    request: &DatasetQueryRequest,
    result_byte_cap: u64,
    scope: DatasetPlanScope,
) -> Result<QueryPlan, Vec<PlanRefusal>> {
    if result_byte_cap == 0 {
        return Err(vec![PlanRefusal {
            code: "FSNOW_QUERY_GUARDRAIL".to_owned(),
            message: "the result byte cap must be positive".to_owned(),
            did_you_mean: Vec::new(),
        }]);
    }
    let statement_timeout_seconds = request
        .statement_timeout_seconds
        .unwrap_or(DATASET_STATEMENT_TIMEOUT_SECONDS);
    if !(1..=MAX_DATASET_STATEMENT_TIMEOUT_SECONDS).contains(&statement_timeout_seconds) {
        return Err(vec![PlanRefusal {
            code: "FSNOW_QUERY_GUARDRAIL".to_owned(),
            message: "statement timeout must be 1..=86400 seconds".to_owned(),
            did_you_mean: Vec::new(),
        }]);
    }
    if let DatasetQueryTagPolicy::Fixed(value) = &request.query_tag_policy
        && (value.is_empty() || value.len() > 2_000 || value.chars().any(char::is_control))
    {
        return Err(vec![PlanRefusal {
            code: "FSNOW_QUERY_GUARDRAIL".to_owned(),
            message: "query tag must be 1..=2000 bytes without control characters".to_owned(),
            did_you_mean: Vec::new(),
        }]);
    }
    let mut refusals = Vec::new();

    if manifest.id != request.dataset_id {
        return Err(vec![PlanRefusal {
            code: "FSNOW_DATASET_UNKNOWN".to_owned(),
            message: format!("unknown dataset {:?}", request.dataset_id),
            did_you_mean: vec![manifest.id.clone()],
        }]);
    }

    let dataset_columns = sorted_dataset_columns(&manifest.id, columns);
    let summary = match &request.summarize {
        Some(_) if !request.select.is_empty() => {
            return Err(vec![summary::summary_refusal(
                "select and summarize both define the output columns; choose one",
            )]);
        }
        Some(summary) if !dataset_columns.is_empty() => Some(
            summary
                .compile(&dataset_columns)
                .map_err(|error| vec![error])?,
        ),
        _ => None,
    };
    let projection: Vec<String> = if let Some(summary) = &summary {
        summary.projection.clone()
    } else {
        resolve_projection(manifest, &dataset_columns, request, &mut refusals)
            .iter()
            .map(|column| quote_identifier(&column.column))
            .collect()
    };
    if projection.is_empty() && refusals.is_empty() {
        refusals.push(PlanRefusal {
            code: "FSNOW_COLUMN_UNKNOWN".to_owned(),
            message: format!(
                "dataset {:?} has no queryable columns; rescan its catalog before planning a query",
                manifest.id
            ),
            did_you_mean: Vec::new(),
        });
    }
    let mut sort_terms = Vec::new();
    let mut ordered_columns = BTreeSet::new();
    for key in &request.order_by {
        let term = if let Some(summary) = &summary {
            summary
                .outputs
                .iter()
                .position(|output| output.name == key.column)
                .map(|index| (index + 1).to_string())
                .ok_or_else(|| {
                    summary::summary_refusal(format!(
                        "summary order_by requires an exact group column or metric alias: {:?}",
                        key.column
                    ))
                })
        } else {
            find_column_in_refs(&key.column, &dataset_columns)
                .map(|column| quote_identifier(&column.column))
        };
        match term {
            Ok(term) if ordered_columns.insert(term.clone()) => {
                let direction = match key.direction {
                    SortDirection::Asc => "ASC",
                    SortDirection::Desc => "DESC",
                };
                let nulls = match key.nulls {
                    NullPlacement::First => "FIRST",
                    NullPlacement::Last => "LAST",
                };
                sort_terms.push(format!("{term} {direction} NULLS {nulls}"));
            }
            Ok(_) => refusals.push(PlanRefusal {
                code: "FSNOW_ORDER_DUPLICATE".to_owned(),
                message: format!("order_by repeats a column: {:?}", key.column),
                did_you_mean: Vec::new(),
            }),
            Err(refusal) => refusals.push(refusal),
        }
    }
    validate_axes(manifest, &dataset_columns, request, &mut refusals);

    if let Some(predicate) = &request.filter
        && let Err(errors) = validate_predicate_with(predicate, operators, &|name| {
            resolve_column(name, dataset_columns.iter().copied())
                .map(|column| (column.column.as_str(), column.dtype_class))
        })
    {
        refusals.extend(errors.into_iter().map(PlanRefusal::from));
    }
    let having = request
        .summarize
        .as_ref()
        .and_then(|spec| spec.having.as_ref());
    if let (Some(predicate), Some(summary)) = (having, &summary)
        && let Err(errors) = validate_predicate_with(predicate, operators, &|name| {
            summary
                .output(name)
                .map(|output| (output.name.as_str(), output.dtype))
        })
    {
        refusals.extend(errors.into_iter().map(PlanRefusal::from));
    }

    let source_row_limit = match scope {
        DatasetPlanScope::ResultRows => Some(request.limit.unwrap_or(manifest.default_limit)),
        DatasetPlanScope::CopySource => request.limit,
    };
    let result_row_cap = match scope {
        DatasetPlanScope::ResultRows => {
            let effective_limit = request.limit.unwrap_or(manifest.default_limit);
            enforce_interactive_row_policy(
                effective_limit,
                manifest.max_rows_without_export,
                request.export_mode,
                request.confirmation_token.as_deref(),
                &mut refusals,
            );
            effective_limit
        }
        DatasetPlanScope::CopySource => DEFAULT_MAX_RESULT_ROWS,
    };

    if !refusals.is_empty() {
        return Err(refusals);
    }

    let mut bindings = BTreeMap::new();
    let mut next_binding = 1usize;
    let mut sql = String::new();
    sql.push_str("SELECT ");
    sql.push_str(&projection.join(", "));
    sql.push_str(" FROM ");
    sql.push_str(&quote_qualified_object(
        &manifest.database,
        &manifest.schema,
        &manifest.object,
    ));

    if let Some(as_of) = &request.as_of {
        sql.push_str(" AT(TIMESTAMP => ");
        sql.push_str(&time_travel_timestamp_literal(as_of));
        sql.push(')');
    }

    let mut where_clauses = Vec::new();
    let axis_filters = add_axis_filters(
        manifest,
        &dataset_columns,
        request,
        &mut bindings,
        &mut next_binding,
        &mut where_clauses,
    );
    let predicate_filters = request.filter.as_ref().map_or(0, count_predicate_leaves)
        + having.map_or(0, count_predicate_leaves);
    let mut pushed_predicate_filters = 0usize;
    if let Some(predicate) = &request.filter
        && let Some(compiled) = compile_predicate(
            predicate,
            &|name| {
                find_column_in_refs(name, &dataset_columns)
                    .map(|column| (quote_identifier(&column.column), column.dtype_class))
            },
            &mut bindings,
            &mut next_binding,
        )
        .map_err(|refusal| vec![refusal])?
    {
        where_clauses.push(compiled.sql);
        pushed_predicate_filters = compiled.leaf_count;
    }

    if !where_clauses.is_empty() {
        sql.push_str(" WHERE ");
        sql.push_str(&where_clauses.join(" AND "));
    }

    if let Some(summary) = &summary {
        if !summary.groups.is_empty() {
            sql.push_str(" GROUP BY ");
            sql.push_str(&summary.groups.join(", "));
        }
        if let Some(predicate) = having
            && let Some(compiled) = compile_predicate(
                predicate,
                &|name| {
                    let output = summary.output(name).map_err(PlanRefusal::from)?;
                    Ok((output.expression.clone(), output.dtype))
                },
                &mut bindings,
                &mut next_binding,
            )
            .map_err(|refusal| vec![refusal])?
        {
            sql.push_str(" HAVING ");
            sql.push_str(&compiled.sql);
            pushed_predicate_filters += compiled.leaf_count;
        }
    }
    if !sort_terms.is_empty() {
        sql.push_str(" ORDER BY ");
        sql.push_str(&sort_terms.join(", "));
    }
    if let Some(source_row_limit) = source_row_limit {
        sql.push_str(" LIMIT ");
        sql.push_str(&push_binding(
            &mut bindings,
            &mut next_binding,
            DtypeClass::Number,
            source_row_limit.to_string(),
        ));
    }

    let (guardrails, mut warnings) = planner_guardrails_with_timeout(
        &sql,
        result_row_cap,
        result_byte_cap,
        scope == DatasetPlanScope::CopySource || request.export_mode,
        request.warehouse.clone(),
        query_tag(request),
        statement_timeout_seconds,
    )
    .map_err(|refusal| vec![refusal])?;
    match scope {
        DatasetPlanScope::ResultRows => warnings.extend(warnings_for_request(request)),
        DatasetPlanScope::CopySource => {
            for warning in &mut warnings {
                if warning.code == "unconstrained_query" {
                    warning.message = "COPY source appears unconstrained; response row and byte caps apply to unload metadata, not source rows".to_owned();
                }
            }
            if source_row_limit.is_none() {
                warnings.push(PlanWarning {
                    code: "FSNOW_COPY_SOURCE_UNLIMITED".to_owned(),
                    message: "no source row limit supplied; COPY unloads all matching rows subject to the statement timeout; response caps bound only unload metadata".to_owned(),
                });
            }
        }
    }
    let plan_id = plan_id(&sql, &bindings, &guardrails, manifest, request, scope);

    Ok(QueryPlan {
        plan_id,
        mode: PlanMode::Dataset,
        sql,
        bindings,
        guardrails,
        pushdown: PredicatePushdownPlan {
            projected_columns: projection.len(),
            axis_filters,
            predicate_filters,
            all_predicates_pushed_down: pushed_predicate_filters == predicate_filters,
        },
        warnings,
    })
}

/// Plan a raw SQL dry-run under a narrowed [`franken_snowflake_core::capabilities::PlannerCx`].
pub fn plan_raw_sql_dry_run_with_cx(
    _cx: &franken_snowflake_core::capabilities::PlannerCx,
    request: &RawSqlPlanRequest,
) -> Result<QueryPlan, Vec<PlanRefusal>> {
    plan_raw_sql_dry_run(request)
}

/// Plan a raw SQL dry-run. Raw mode accepts one conservative read-only `SELECT`
/// and never executes it; callers submit the returned plan through the same
/// receipt/guardrail path as dataset plans.
pub fn plan_raw_sql_dry_run(request: &RawSqlPlanRequest) -> Result<QueryPlan, Vec<PlanRefusal>> {
    plan_raw_sql_dry_run_with_byte_cap(request, DEFAULT_MAX_RESULT_BYTES)
}

/// Plan raw SQL with the same explicit byte allowance the executor will use.
/// The bound is part of the plan identity, including in export mode.
pub fn plan_raw_sql_dry_run_with_byte_cap(
    request: &RawSqlPlanRequest,
    result_byte_cap: u64,
) -> Result<QueryPlan, Vec<PlanRefusal>> {
    if result_byte_cap == 0 {
        return Err(vec![PlanRefusal {
            code: "FSNOW_QUERY_GUARDRAIL".to_owned(),
            message: "the result byte cap must be positive".to_owned(),
            did_you_mean: Vec::new(),
        }]);
    }
    let mut warnings = Vec::new();
    let mut sql = match normalize_raw_select(&request.sql) {
        Ok(sql) => sql,
        Err(refusal) => return Err(vec![refusal]),
    };

    let sql_limit = raw_result_limit(&sql).map_err(|refusal| vec![refusal])?;
    let has_sql_limit = matches!(sql_limit, RawResultLimit::Bounded);
    let pushed_limit = if has_sql_limit {
        request.limit
    } else {
        request.limit.or_else(|| {
            if request.export_mode || request.confirmation_token.is_some() {
                None
            } else {
                warnings.push(PlanWarning {
                    code: "FSNOW_UNCONSTRAINED_QUERY_ADVISORY".to_owned(),
                    message: "raw SELECT had no finite outer LIMIT/FETCH; planner pushed down the default row cap"
                        .to_owned(),
                });
                Some(DEFAULT_MAX_RESULT_ROWS)
            }
        })
    };

    let mut bindings = BTreeMap::new();
    let mut next_binding = 1usize;
    if !has_sql_limit && let Some(limit) = pushed_limit {
        let placeholder = push_binding(
            &mut bindings,
            &mut next_binding,
            DtypeClass::Number,
            limit.to_string(),
        );
        match sql_limit {
            RawResultLimit::Missing => {
                // A trailing -- or // comment must not swallow the new clause.
                sql.push_str("\nLIMIT ");
                sql.push_str(&placeholder);
            }
            RawResultLimit::Unlimited { start, end } => {
                // Preserve ORDER BY, OFFSET and the original query level.
                // Appending another LIMIT would be invalid; wrapping can change
                // ordering, so replace only the documented unlimited count.
                sql.replace_range(start..end, &placeholder);
            }
            RawResultLimit::Bounded => {}
        }
    }

    let result_row_cap = pushed_limit.unwrap_or(DEFAULT_MAX_RESULT_ROWS);
    let (guardrails, mut guardrail_warnings) = planner_guardrails(
        &sql,
        result_row_cap,
        result_byte_cap,
        request.export_mode,
        request.warehouse.clone(),
        raw_query_tag(request),
    )
    .map_err(|refusal| vec![refusal])?;
    warnings.append(&mut guardrail_warnings);
    let plan_id = raw_plan_id(&sql, &bindings, &guardrails, request);

    Ok(QueryPlan {
        plan_id,
        mode: PlanMode::RawSql,
        sql,
        bindings,
        guardrails,
        pushdown: PredicatePushdownPlan {
            projected_columns: 0,
            axis_filters: 0,
            predicate_filters: 0,
            all_predicates_pushed_down: true,
        },
        warnings,
    })
}

fn enforce_interactive_row_policy(
    effective_limit: u64,
    manifest_max_rows_without_export: u64,
    export_mode: bool,
    confirmation_token: Option<&str>,
    refusals: &mut Vec<PlanRefusal>,
) {
    let interactive_cap = manifest_max_rows_without_export.min(DEFAULT_MAX_RESULT_ROWS);
    if !export_mode && confirmation_token.is_none() && effective_limit > interactive_cap {
        refusals.push(PlanRefusal {
            code: "FSNOW_RESULT_TOO_LARGE".to_owned(),
            message: format!(
                "limit {effective_limit} exceeds interactive row cap {interactive_cap}; use export mode, a narrower limit, or confirmation"
            ),
            did_you_mean: Vec::new(),
        });
    }
    if effective_limit > manifest_max_rows_without_export && !export_mode {
        refusals.push(PlanRefusal {
            code: "FSNOW_RESULT_TOO_LARGE".to_owned(),
            message: format!(
                "limit {effective_limit} exceeds max_rows_without_export {manifest_max_rows_without_export}"
            ),
            did_you_mean: Vec::new(),
        });
    }
}

fn planner_guardrails(
    sql: &str,
    result_row_cap: u64,
    result_byte_cap: u64,
    export_mode: bool,
    warehouse: Option<String>,
    query_tag: String,
) -> Result<(PlanGuardrails, Vec<PlanWarning>), PlanRefusal> {
    planner_guardrails_with_timeout(
        sql,
        result_row_cap,
        result_byte_cap,
        export_mode,
        warehouse,
        query_tag,
        DATASET_STATEMENT_TIMEOUT_SECONDS,
    )
}

fn planner_guardrails_with_timeout(
    sql: &str,
    result_row_cap: u64,
    result_byte_cap: u64,
    export_mode: bool,
    warehouse: Option<String>,
    query_tag: String,
    statement_timeout_seconds: u32,
) -> Result<(PlanGuardrails, Vec<PlanWarning>), PlanRefusal> {
    let limits = QuerySafetyLimits {
        max_result_rows: result_row_cap,
        max_result_bytes: result_byte_cap,
        statement_timeout_seconds,
        require_warehouse: false,
        ..QuerySafetyLimits::default()
    };
    let mut guard = QueryPlanGuard::new(sql.to_owned());
    guard.statement_timeout_seconds = Some(statement_timeout_seconds);
    guard.result_row_cap = Some(result_row_cap);
    guard.result_byte_cap = Some(result_byte_cap);
    guard.warehouse = warehouse;
    guard.export_mode = export_mode;

    let bounded = enforce_query_safety(guard, &limits).map_err(plan_refusal_from_core_error)?;
    let warnings = bounded
        .warnings
        .into_iter()
        .map(|warning| PlanWarning {
            code: warning.code,
            message: warning.message,
        })
        .collect();

    Ok((
        PlanGuardrails {
            statement_timeout_seconds: bounded.statement_timeout_seconds,
            result_row_cap: bounded.result_row_cap,
            result_byte_cap: bounded.result_byte_cap,
            query_tag,
        },
        warnings,
    ))
}

fn plan_refusal_from_core_error(
    error: franken_snowflake_core::error::SnowflakeError,
) -> PlanRefusal {
    let code = match error.code {
        SnowflakeErrorCode::MutationRefused | SnowflakeErrorCode::MultiStatementRefused => {
            "FSNOW_RAW_SQL_UNSAFE"
        }
        SnowflakeErrorCode::RowCapExceeded | SnowflakeErrorCode::SafetyLimitExceeded => {
            "FSNOW_RESULT_TOO_LARGE"
        }
        SnowflakeErrorCode::WarehouseRefused => "FSNOW_WAREHOUSE_REFUSED",
        _ => "FSNOW_QUERY_GUARDRAIL",
    };
    PlanRefusal {
        code: code.to_owned(),
        message: error.message,
        did_you_mean: Vec::new(),
    }
}

fn normalize_raw_select(sql: &str) -> Result<String, PlanRefusal> {
    let trimmed = sql.trim();
    let lexed = sql_lexer::lex(trimmed);
    if lexed.is_unreliable() {
        return Err(raw_sql_refusal(
            "raw SQL has unterminated or ambiguous strings/comments",
        ));
    }
    if lexed.statement_count() != 1 || lexed.has_empty_statement() {
        return Err(raw_sql_refusal(
            "raw SQL dry-run accepts one statement; empty statements and semicolon chaining are refused",
        ));
    }
    if lexed
        .significant()
        .next()
        .and_then(SqlToken::word)
        .as_deref()
        != Some("select")
    {
        return Err(raw_sql_refusal("raw SQL dry-run accepts SELECT only"));
    }
    if sql_lexer::read_side_effect(&lexed).is_some() {
        return Err(raw_sql_refusal(
            "raw SQL dry-run refused a side-effecting SELECT",
        ));
    }
    if lexed.words().iter().any(|word| {
        matches!(
            word.as_str(),
            "alter"
                | "call"
                | "copy"
                | "create"
                | "delete"
                | "drop"
                | "execute"
                | "grant"
                | "insert"
                | "merge"
                | "put"
                | "remove"
                | "revoke"
                | "rm"
                | "truncate"
                | "undrop"
                | "update"
                | "use"
        )
    }) {
        return Err(raw_sql_refusal(
            "raw SQL dry-run refused a mutating or session-changing keyword",
        ));
    }

    // Strip one actual terminal separator, including when comments follow it.
    // Byte spans come from the same lexer that validated statement boundaries;
    // semicolons inside quoted data and the comments themselves stay intact.
    let mut normalized = trimmed.to_owned();
    if let Some(token) = lexed.significant().last()
        && token.kind == SqlTokenKind::Semicolon
    {
        normalized.replace_range(token.start..token.start + token.text.len(), "");
    }
    Ok(normalized.trim_end().to_owned())
}

fn raw_sql_refusal(message: impl Into<String>) -> PlanRefusal {
    PlanRefusal {
        code: "FSNOW_RAW_SQL_UNSAFE".to_owned(),
        message: message.into(),
        did_you_mean: Vec::new(),
    }
}

fn sorted_dataset_columns<'a>(
    dataset_id: &str,
    columns: &'a [ColumnCatalogEntry],
) -> Vec<&'a ColumnCatalogEntry> {
    let mut dataset_columns = columns
        .iter()
        .filter(|column| column.dataset_id == dataset_id)
        .collect::<Vec<_>>();
    dataset_columns.sort_by_key(|column| column.ordinal);
    dataset_columns
}

fn resolve_projection<'a>(
    manifest: &DatasetManifest,
    columns: &[&'a ColumnCatalogEntry],
    request: &DatasetQueryRequest,
    refusals: &mut Vec<PlanRefusal>,
) -> Vec<&'a ColumnCatalogEntry> {
    if request.select.is_empty() {
        let mut projection = Vec::new();
        for field in &manifest.fields {
            match find_column_in_refs(&field.column, columns) {
                Ok(column) => projection.push(column),
                Err(refusal) => refusals.push(refusal),
            }
        }
        if manifest.fields.is_empty() {
            projection.extend(columns.iter().copied());
        }
        return projection;
    }

    let mut projection = Vec::new();
    for requested in &request.select {
        match find_column_in_refs(requested, columns) {
            Ok(column) => projection.push(column),
            Err(refusal) => refusals.push(refusal),
        }
    }
    projection
}

fn validate_axes(
    manifest: &DatasetManifest,
    columns: &[&ColumnCatalogEntry],
    request: &DatasetQueryRequest,
    refusals: &mut Vec<PlanRefusal>,
) {
    if let Some(value) = &request.entity
        && let Some(column) = validate_axis(
            manifest,
            columns,
            FieldRole::EntityKey,
            "entity_key",
            refusals,
        )
    {
        validate_axis_operand(column, "entity", value, refusals);
    }
    if (request.from.is_some() || request.to.is_some())
        && let Some(column) = validate_axis(
            manifest,
            columns,
            FieldRole::TimeIndex,
            "time_index",
            refusals,
        )
    {
        for (axis, value) in [("from", &request.from), ("to", &request.to)] {
            if let Some(value) = value {
                validate_axis_operand(column, axis, value, refusals);
            }
        }
    }
    if request.as_of.is_some()
        && manifest.field_by_role(FieldRole::KnownAt).is_none()
        && manifest.field_by_role(FieldRole::TimeIndex).is_none()
    {
        refusals.push(PlanRefusal {
            code: "FSNOW_AS_OF_UNSUPPORTED".to_owned(),
            message: "as_of requires a known_at or time_index field".to_owned(),
            did_you_mean: Vec::new(),
        });
    }
}

fn validate_axis<'a>(
    manifest: &DatasetManifest,
    columns: &[&'a ColumnCatalogEntry],
    role: FieldRole,
    role_name: &str,
    refusals: &mut Vec<PlanRefusal>,
) -> Option<&'a ColumnCatalogEntry> {
    let fields = manifest
        .fields
        .iter()
        .filter(|field| field.role == role)
        .collect::<Vec<_>>();
    let Some(field) = fields.first() else {
        refusals.push(PlanRefusal {
            code: "FSNOW_COLUMN_UNKNOWN".to_owned(),
            message: format!("dataset has no {role_name} field"),
            did_you_mean: Vec::new(),
        });
        return None;
    };
    // Discovery can infer several candidates (for example ACCOUNT_ID and
    // CUSTOMER_ID, or CREATED_AT and UPDATED_AT). Their catalog order is not
    // authority to choose the meaning of --entity/--from/--to. An overlay can
    // select the intended axis; explicit column predicates need no such choice.
    if fields.len() != 1 {
        let mut candidates = fields
            .iter()
            .map(|field| field.column.clone())
            .collect::<Vec<_>>();
        candidates.sort();
        candidates.dedup();
        refusals.push(PlanRefusal {
            code: "FSNOW_AXIS_AMBIGUOUS".to_owned(),
            message: format!(
                "dataset has multiple {role_name} fields; assign that role to one column in the manifest overlay, or use --filter with exact column names instead of this axis shortcut"
            ),
            did_you_mean: candidates,
        });
        return None;
    }
    match find_column_in_refs(&field.column, columns) {
        Ok(column) => Some(column),
        Err(mut refusal) => {
            refusal.message = format!("{role_name} field: {}", refusal.message);
            refusals.push(refusal);
            None
        }
    }
}

fn validate_axis_operand(
    column: &ColumnCatalogEntry,
    axis: &str,
    value: &str,
    refusals: &mut Vec<PlanRefusal>,
) {
    if let Err(expected) =
        validate_scalar_operand(column.dtype_class, &Value::String(value.to_owned()))
    {
        refusals.push(PlanRefusal {
            code: "FSNOW_FILTER_VALUE".to_owned(),
            message: format!(
                "{axis} requires {expected} for column {:?} of dtype {:?}",
                column.column, column.dtype_class
            ),
            did_you_mean: Vec::new(),
        });
    }
}

fn add_axis_filters(
    manifest: &DatasetManifest,
    columns: &[&ColumnCatalogEntry],
    request: &DatasetQueryRequest,
    bindings: &mut BTreeMap<String, TypedBinding>,
    next_binding: &mut usize,
    where_clauses: &mut Vec<String>,
) -> usize {
    let mut pushed = 0usize;
    if let Some(entity) = &request.entity
        && let Some(column) = axis_column(manifest, columns, FieldRole::EntityKey)
    {
        where_clauses.push(format!(
            "{} = {}",
            quote_identifier(&column.column),
            push_binding(bindings, next_binding, column.dtype_class, entity.clone())
        ));
        pushed += 1;
    }
    if let Some(from) = &request.from
        && let Some(column) = axis_column(manifest, columns, FieldRole::TimeIndex)
    {
        where_clauses.push(format!(
            "{} >= {}",
            quote_identifier(&column.column),
            push_binding(bindings, next_binding, column.dtype_class, from.clone())
        ));
        pushed += 1;
    }
    if let Some(to) = &request.to
        && let Some(column) = axis_column(manifest, columns, FieldRole::TimeIndex)
    {
        where_clauses.push(format!(
            "{} <= {}",
            quote_identifier(&column.column),
            push_binding(bindings, next_binding, column.dtype_class, to.clone())
        ));
        pushed += 1;
    }
    pushed
}

fn axis_column<'a>(
    manifest: &DatasetManifest,
    columns: &[&'a ColumnCatalogEntry],
    role: FieldRole,
) -> Option<&'a ColumnCatalogEntry> {
    manifest
        .field_by_role(role)
        .and_then(|field| find_column_in_refs(&field.column, columns).ok())
}

fn compile_predicate(
    predicate: &PredicateAst,
    resolve: &impl Fn(&str) -> Result<(String, DtypeClass), PlanRefusal>,
    bindings: &mut BTreeMap<String, TypedBinding>,
    next_binding: &mut usize,
) -> Result<Option<CompiledPredicate>, PlanRefusal> {
    match predicate {
        PredicateAst::Compound(compound) => {
            compile_compound(compound, resolve, bindings, next_binding)
        }
        PredicateAst::Leaf(leaf) => compile_leaf(leaf, resolve, bindings, next_binding).map(Some),
    }
}

struct CompiledPredicate {
    sql: String,
    leaf_count: usize,
}

fn count_predicate_leaves(predicate: &PredicateAst) -> usize {
    match predicate {
        PredicateAst::Leaf(_) => 1,
        PredicateAst::Compound(compound) => {
            compound
                .and
                .iter()
                .map(count_predicate_leaves)
                .sum::<usize>()
                + compound
                    .or
                    .iter()
                    .map(count_predicate_leaves)
                    .sum::<usize>()
                + compound.not.as_deref().map_or(0, count_predicate_leaves)
        }
    }
}

fn compile_compound(
    compound: &CompoundPredicate,
    resolve: &impl Fn(&str) -> Result<(String, DtypeClass), PlanRefusal>,
    bindings: &mut BTreeMap<String, TypedBinding>,
    next_binding: &mut usize,
) -> Result<Option<CompiledPredicate>, PlanRefusal> {
    let mut parts = Vec::new();
    let mut leaf_count = 0usize;
    let and = compile_many(" AND ", &compound.and, resolve, bindings, next_binding)?;
    if let Some(compiled) = and {
        leaf_count += compiled.leaf_count;
        parts.push(compiled.sql);
    }
    let or = compile_many(" OR ", &compound.or, resolve, bindings, next_binding)?;
    if let Some(compiled) = or {
        leaf_count += compiled.leaf_count;
        parts.push(compiled.sql);
    }
    if let Some(not) = &compound.not
        && let Some(compiled) = compile_predicate(not, resolve, bindings, next_binding)?
    {
        leaf_count += compiled.leaf_count;
        parts.push(format!("NOT ({})", compiled.sql));
    }
    if parts.is_empty() {
        Ok(None)
    } else {
        Ok(Some(CompiledPredicate {
            sql: parts.join(" AND "),
            leaf_count,
        }))
    }
}

fn compile_many(
    joiner: &str,
    predicates: &[PredicateAst],
    resolve: &impl Fn(&str) -> Result<(String, DtypeClass), PlanRefusal>,
    bindings: &mut BTreeMap<String, TypedBinding>,
    next_binding: &mut usize,
) -> Result<Option<CompiledPredicate>, PlanRefusal> {
    let mut compiled_sql = Vec::new();
    let mut leaf_count = 0usize;
    for predicate in predicates {
        if let Some(compiled) = compile_predicate(predicate, resolve, bindings, next_binding)? {
            leaf_count += compiled.leaf_count;
            compiled_sql.push(compiled.sql);
        }
    }
    if compiled_sql.is_empty() {
        Ok(None)
    } else {
        Ok(Some(CompiledPredicate {
            sql: format!("({})", compiled_sql.join(joiner)),
            leaf_count,
        }))
    }
}

fn compile_leaf(
    leaf: &LeafPredicate,
    resolve: &impl Fn(&str) -> Result<(String, DtypeClass), PlanRefusal>,
    bindings: &mut BTreeMap<String, TypedBinding>,
    next_binding: &mut usize,
) -> Result<CompiledPredicate, PlanRefusal> {
    let (identifier, dtype) = resolve(&leaf.column)?;
    let values = value_strings(&leaf.value);
    let mut bind = |value: String| push_binding(bindings, next_binding, dtype, value);

    let sql = match leaf.op.as_str() {
        "eq" => Some(format!("{identifier} = {}", bind(first_value(&values)))),
        "neq" => Some(format!("{identifier} != {}", bind(first_value(&values)))),
        "lt" => Some(format!("{identifier} < {}", bind(first_value(&values)))),
        "lte" => Some(format!("{identifier} <= {}", bind(first_value(&values)))),
        "gt" => Some(format!("{identifier} > {}", bind(first_value(&values)))),
        "gte" => Some(format!("{identifier} >= {}", bind(first_value(&values)))),
        "between" => {
            let left = bind(value_at(&values, 0));
            let right = bind(value_at(&values, 1));
            Some(format!("{identifier} BETWEEN {left} AND {right}"))
        }
        "in" => {
            let placeholders = values.into_iter().map(&mut bind).collect::<Vec<_>>();
            Some(format!("{identifier} IN ({})", placeholders.join(", ")))
        }
        "is_null" => Some(format!("{identifier} IS NULL")),
        "is_not_null" => Some(format!("{identifier} IS NOT NULL")),
        "contains" => Some(format!(
            "POSITION({} IN {identifier}) > 0",
            bind(first_value(&values))
        )),
        _ => None,
    };
    sql.map(|sql| CompiledPredicate { sql, leaf_count: 1 })
        .ok_or_else(|| PlanRefusal {
            code: "FSNOW_FILTER_OPERATOR_UNSUPPORTED".to_owned(),
            message: format!(
                "operator {:?} is present in the catalog but unsupported by the SQL compiler",
                leaf.op
            ),
            did_you_mean: Vec::new(),
        })
}

fn first_value(values: &[String]) -> String {
    value_at(values, 0)
}

fn value_at(values: &[String], index: usize) -> String {
    values.get(index).cloned().unwrap_or_default()
}

fn value_strings(value: &Option<Value>) -> Vec<String> {
    match value {
        None => Vec::new(),
        Some(Value::Array(values)) => values.iter().map(value_to_string).collect(),
        Some(value) => vec![value_to_string(value)],
    }
}

fn value_to_string(value: &Value) -> String {
    match value {
        Value::Null => "null".to_owned(),
        Value::Bool(value) => value.to_string(),
        Value::Number(value) => value.to_string(),
        Value::String(value) => value.clone(),
        Value::Array(_) | Value::Object(_) => value.to_string(),
    }
}

fn time_travel_timestamp_literal(value: &str) -> String {
    format!("'{}'::TIMESTAMP_TZ", escape_snowflake_literal(value))
}

fn escape_snowflake_literal(value: &str) -> String {
    let mut escaped = String::with_capacity(value.len());
    for ch in value.chars() {
        match ch {
            '\\' => escaped.push_str("\\\\"),
            '\'' => escaped.push_str("''"),
            _ => escaped.push(ch),
        }
    }
    escaped
}

fn find_column_in_refs<'a>(
    column: &str,
    columns: &[&'a ColumnCatalogEntry],
) -> Result<&'a ColumnCatalogEntry, PlanRefusal> {
    resolve_column(column, columns.iter().copied()).map_err(PlanRefusal::from)
}

fn push_binding(
    bindings: &mut BTreeMap<String, TypedBinding>,
    next_binding: &mut usize,
    dtype: DtypeClass,
    value: String,
) -> String {
    let key = next_binding.to_string();
    let binding_type = sql_api_binding_type(dtype, &value);
    let value = if binding_type == "BOOLEAN" {
        value.to_ascii_lowercase()
    } else {
        value
    };
    bindings.insert(
        key,
        TypedBinding {
            binding_type: binding_type.to_owned(),
            value,
        },
    );
    *next_binding += 1;
    "?".to_owned()
}

/// The SQL API binding type for `value` compared with a column of class
/// `dtype`, as "Using bind variables in a statement" documents it (consulted
/// 2026-09-26, <https://docs.snowflake.com/en/developer-guide/sql-api/submitting-requests>):
/// the DATE binding takes epoch milliseconds and TIME/TIMESTAMP* take epoch
/// nanoseconds, so a date or time *string* (what `--from 2024-01-01` or a
/// predicate carries) binds as TEXT, which Snowflake converts by AUTO
/// detection ("if the value is a string representing a date ... use the TEXT
/// binding type"). FIXED takes integers only, so any other number binds as
/// TEXT (exact; the comparison casts it). BOOLEAN takes `true`/`false`.
/// BINARY columns take hex through TEXT, and VARIANT is no binding type.
#[must_use]
pub fn sql_api_binding_type(dtype: DtypeClass, value: &str) -> &'static str {
    match dtype {
        DtypeClass::Number if is_integer_literal(value) => "FIXED",
        DtypeClass::Boolean
            if value.eq_ignore_ascii_case("true") || value.eq_ignore_ascii_case("false") =>
        {
            "BOOLEAN"
        }
        _ => "TEXT",
    }
}

fn is_integer_literal(value: &str) -> bool {
    let digits = value.strip_prefix('-').unwrap_or(value);
    !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit())
}

/// Quote one Snowflake identifier part. Embedded quotes are doubled.
#[must_use]
pub fn quote_identifier(identifier: &str) -> String {
    format!("\"{}\"", identifier.replace('"', "\"\""))
}

/// Quote a three-part Snowflake object.
#[must_use]
pub fn quote_qualified_object(database: &str, schema: &str, object: &str) -> String {
    [
        quote_identifier(database),
        quote_identifier(schema),
        quote_identifier(object),
    ]
    .join(".")
}

fn query_tag(request: &DatasetQueryRequest) -> String {
    match &request.query_tag_policy {
        DatasetQueryTagPolicy::Fixed(value) => return value.clone(),
        DatasetQueryTagPolicy::Off => return String::new(),
        DatasetQueryTagPolicy::Generated => {}
    }
    if !request.trace_id.is_empty() {
        request.trace_id.clone()
    } else if !request.command_id.is_empty() {
        request.command_id.clone()
    } else {
        "franken-snowflake.query-plan".to_owned()
    }
}

fn raw_query_tag(request: &RawSqlPlanRequest) -> String {
    if !request.trace_id.is_empty() {
        request.trace_id.clone()
    } else if !request.command_id.is_empty() {
        request.command_id.clone()
    } else {
        "franken-snowflake.raw-query-plan".to_owned()
    }
}

fn warnings_for_request(request: &DatasetQueryRequest) -> Vec<PlanWarning> {
    if request.limit.is_some() {
        Vec::new()
    } else {
        vec![PlanWarning {
            code: "FSNOW_UNCONSTRAINED_QUERY_ADVISORY".to_owned(),
            message: "no explicit limit supplied; manifest default_limit was applied".to_owned(),
        }]
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RawResultLimit {
    Missing,
    Bounded,
    Unlimited { start: usize, end: usize },
}

/// Inspect only the outer query's LIMIT/FETCH clause using the shared lexer.
/// Snowflake documents non-negative integer counts and three unlimited values:
/// NULL, '', and $$$$. Keep the count's source span for an in-place replacement.
/// Docs consulted 2026-11-29:
/// <https://docs.snowflake.com/en/sql-reference/constructs/limit>.
fn raw_result_limit(sql: &str) -> Result<RawResultLimit, PlanRefusal> {
    let lexed = sql_lexer::lex(sql);
    let mut depth = 0usize;
    let mut outer = Vec::new();
    for token in lexed.significant() {
        if token.kind == SqlTokenKind::Symbol && token.text == "(" {
            depth += 1;
        } else if token.kind == SqlTokenKind::Symbol && token.text == ")" {
            depth = depth
                .checked_sub(1)
                .ok_or_else(|| raw_sql_refusal("raw SQL has unbalanced parentheses"))?;
        } else if depth == 0 {
            outer.push(token);
        }
    }
    if depth != 0 {
        return Err(raw_sql_refusal("raw SQL has unbalanced parentheses"));
    }

    let mut clauses = outer.iter().enumerate().filter(|(index, token)| {
        (raw_token_is_word(token, "limit") || raw_token_is_word(token, "fetch"))
            && index
                .checked_sub(1)
                .and_then(|previous| outer.get(previous))
                .is_none_or(|previous| {
                    previous.kind != SqlTokenKind::Symbol || !matches!(previous.text, "." | ":")
                })
    });
    let Some((index, keyword)) = clauses.next() else {
        if outer.iter().enumerate().any(|(index, token)| {
            raw_token_is_word(token, "offset")
                && index
                    .checked_sub(1)
                    .and_then(|previous| outer.get(previous))
                    .is_none_or(|previous| {
                        previous.kind != SqlTokenKind::Symbol || !matches!(previous.text, "." | ":")
                    })
        }) {
            return Err(raw_sql_refusal(
                "outer OFFSET requires an explicit LIMIT or FETCH row bound",
            ));
        }
        return Ok(RawResultLimit::Missing);
    };
    if clauses.next().is_some() {
        return Err(raw_sql_refusal(
            "raw SQL has multiple outer LIMIT/FETCH clauses; use one explicit outer row limit",
        ));
    }

    let is_fetch = raw_token_is_word(keyword, "fetch");
    let mut count_index = index + 1;
    if is_fetch
        && outer.get(count_index).is_some_and(|token| {
            raw_token_is_word(token, "first") || raw_token_is_word(token, "next")
        })
    {
        count_index += 1;
    }
    let count = outer
        .get(count_index)
        .ok_or_else(|| raw_sql_refusal("outer LIMIT/FETCH is missing its row count"))?;
    let limit = raw_count_token(count)?;
    let mut tail = count_index + 1;

    if is_fetch {
        if outer.get(tail).is_some_and(|token| {
            raw_token_is_word(token, "row") || raw_token_is_word(token, "rows")
        }) {
            tail += 1;
        }
        if outer
            .get(tail)
            .is_some_and(|token| raw_token_is_word(token, "only"))
        {
            tail += 1;
        }
    } else if outer
        .get(tail)
        .is_some_and(|token| raw_token_is_word(token, "offset"))
    {
        tail += 1;
        let offset = outer
            .get(tail)
            .ok_or_else(|| raw_sql_refusal("outer OFFSET is missing its row count"))?;
        raw_count_token(offset)?;
        tail += 1;
    }
    if tail != outer.len() {
        return Err(raw_sql_refusal(
            "outer LIMIT/FETCH shape is unsupported; use a constant count and optional OFFSET",
        ));
    }
    Ok(limit)
}

fn raw_token_is_word(token: &SqlToken<'_>, word: &str) -> bool {
    token.kind == SqlTokenKind::Word && token.text.eq_ignore_ascii_case(word)
}

fn raw_count_token(token: &SqlToken<'_>) -> Result<RawResultLimit, PlanRefusal> {
    if token.kind == SqlTokenKind::Number
        && !token.text.is_empty()
        && token.text.bytes().all(|byte| byte.is_ascii_digit())
    {
        Ok(RawResultLimit::Bounded)
    } else if raw_token_is_word(token, "null")
        || (token.kind == SqlTokenKind::StringLiteral && token.text == "''")
        || (token.kind == SqlTokenKind::DollarString && token.text == "$$$$")
    {
        Ok(RawResultLimit::Unlimited {
            start: token.start,
            end: token.start + token.text.len(),
        })
    } else {
        Err(raw_sql_refusal(
            "outer LIMIT/FETCH/OFFSET must use a non-negative integer constant or documented unlimited value",
        ))
    }
}

fn plan_id(
    sql: &str,
    bindings: &BTreeMap<String, TypedBinding>,
    guardrails: &PlanGuardrails,
    manifest: &DatasetManifest,
    request: &DatasetQueryRequest,
    scope: DatasetPlanScope,
) -> String {
    let mut identity_guardrails = guardrails.clone();
    identity_guardrails.query_tag = serde_json::json!(&request.query_tag_policy).to_string();
    let session_identity = serde_json::json!([
        "franken_snowflake.dataset_session.v1",
        request.profile_fingerprint,
        request.role,
    ])
    .to_string();
    query_plan_identity(
        match scope {
            DatasetPlanScope::ResultRows => "dataset",
            DatasetPlanScope::CopySource => "dataset_copy_source",
        },
        sql,
        bindings,
        &identity_guardrails,
        &session_identity,
        request.warehouse.as_deref(),
        Some(&manifest.id),
    )
}

fn raw_plan_id(
    sql: &str,
    bindings: &BTreeMap<String, TypedBinding>,
    guardrails: &PlanGuardrails,
    request: &RawSqlPlanRequest,
) -> String {
    query_plan_identity(
        "raw_sql",
        sql,
        bindings,
        guardrails,
        &request.profile_fingerprint,
        request.warehouse.as_deref(),
        None,
    )
}

/// Cache and receipt keys must distinguish exact execution inputs. Delimiters
/// alone are not framing: a value containing `|2:TEXT=` used to move bytes
/// between two bindings without changing the identity. Length-prefix every
/// component and use the same cryptographic digest as persisted artifacts.
/// The version separates this identity from older, ambiguous plan keys, which
/// remain readable under their original ids and must never seed a new plan.
fn query_plan_identity(
    mode: &str,
    sql: &str,
    bindings: &BTreeMap<String, TypedBinding>,
    guardrails: &PlanGuardrails,
    profile_fingerprint: &str,
    warehouse: Option<&str>,
    dataset_id: Option<&str>,
) -> String {
    let mut identity = Vec::new();
    // Dataset windows and predicates already appear in exact SQL or typed
    // bindings; keeping their request spellings separately is unnecessary.
    for part in [
        "franken_snowflake.query_plan.v2",
        mode,
        sql,
        profile_fingerprint,
        if warehouse.is_some() { "some" } else { "none" },
        warehouse.unwrap_or_default(),
        if dataset_id.is_some() { "some" } else { "none" },
        dataset_id.unwrap_or_default(),
        &guardrails.statement_timeout_seconds.to_string(),
        &guardrails.result_row_cap.to_string(),
        &guardrails.result_byte_cap.to_string(),
        &guardrails.query_tag,
        &bindings.len().to_string(),
    ] {
        push_plan_identity_part(&mut identity, part);
    }
    for (position, binding) in bindings {
        push_plan_identity_part(&mut identity, position);
        push_plan_identity_part(&mut identity, &binding.binding_type);
        push_plan_identity_part(&mut identity, &binding.value);
    }
    format!("plan:{}", ContentAddress::blake3(&identity).digest_hex)
}

fn push_plan_identity_part(identity: &mut Vec<u8>, value: &str) {
    identity.extend_from_slice(value.len().to_string().as_bytes());
    identity.push(b':');
    identity.extend_from_slice(value.as_bytes());
}

impl From<PredicateRefusal> for PlanRefusal {
    fn from(value: PredicateRefusal) -> Self {
        let code = value.code.stable_code();
        Self {
            code: code.to_owned(),
            message: value.message,
            did_you_mean: value.did_you_mean,
        }
    }
}

#[cfg(test)]
mod tests {
    use franken_snowflake_cache::{
        CacheBackend, ContentAddress, InMemoryCache, QueryReceiptRecord, VerifiedPayload,
    };
    use serde_json::json;

    use super::*;
    use crate::model::{
        DataSourceClass, DatasetField, DatasetKind, Provenance, ProvenanceSource, RightsClass,
        RoleConfidence,
    };
    use crate::operator::{OperatorArity, OutputDtypeRule, built_in_operator_catalog};

    #[test]
    fn copy_source_omits_interactive_default_without_changing_query_or_local_export()
    -> Result<(), String> {
        let cx = franken_snowflake_core::capabilities::current_planner_cx();
        let manifest = fixture_manifest("events_daily");
        let columns = fixture_columns("events_daily");
        let operators = built_in_operator_catalog();
        let request = base_dataset_request(None);
        let copy = plan_dataset_copy_source_with_byte_cap(
            &cx, &manifest, &columns, &operators, &request, 4096,
        )
        .map_err(|errors| format!("{errors:?}"))?;
        assert_eq!(copy.source_row_limit, None);
        assert_eq!(
            copy.plan.sql,
            "SELECT \"ENTITY_ID\", \"EVENT_DATE\", \"VALUE\" FROM \"ANALYTICS\".\"PUBLIC\".\"EVENTS_DAILY\""
        );
        assert!(copy.plan.bindings.is_empty());
        assert_eq!(copy.plan.guardrails.result_row_cap, DEFAULT_MAX_RESULT_ROWS);
        assert_eq!(copy.plan.guardrails.result_byte_cap, 4096);
        assert!(
            copy.plan
                .warnings
                .iter()
                .any(|warning| warning.code == "FSNOW_COPY_SOURCE_UNLIMITED")
        );
        assert!(
            copy.plan
                .warnings
                .iter()
                .all(|warning| !warning.message.contains("default_limit was applied"))
        );
        assert!(copy.plan.warnings.iter().all(|warning| {
            !warning
                .message
                .contains("row and byte caps remain enforced")
        }));

        for export_mode in [false, true] {
            let mut legacy_request = request.clone();
            legacy_request.export_mode = export_mode;
            let legacy = plan_dataset_query(&manifest, &columns, &operators, &legacy_request)
                .map_err(|errors| format!("{errors:?}"))?;
            assert!(legacy.sql.ends_with(" LIMIT ?"));
            assert_eq!(legacy.bindings["1"].value, "1000");
            assert_eq!(legacy.guardrails.result_row_cap, 1000);
        }

        let mut changed_interactive_defaults = manifest;
        changed_interactive_defaults.default_limit = 3;
        changed_interactive_defaults.max_rows_without_export = 2;
        let unaffected = plan_dataset_copy_source_with_byte_cap(
            &cx,
            &changed_interactive_defaults,
            &columns,
            &operators,
            &request,
            4096,
        )
        .map_err(|errors| format!("{errors:?}"))?;
        assert_eq!(copy, unaffected);
        Ok(())
    }

    #[test]
    fn copy_source_shares_exact_axis_summary_order_and_time_travel_compilation()
    -> Result<(), String> {
        let cx = franken_snowflake_core::capabilities::current_planner_cx();
        let manifest = fixture_manifest("events_daily");
        let columns = fixture_columns("events_daily");
        let operators = built_in_operator_catalog();
        let mut request = base_dataset_request(None);
        request.entity = Some("ENTITY'; DROP TABLE X; --".to_owned());
        request.from = Some("2024-01-01".to_owned());
        request.to = Some("2024-12-31".to_owned());
        request.as_of = Some("2024-12-31T23:59:59Z".to_owned());
        request.filter = Some(PredicateAst::Leaf(LeafPredicate::new(
            "VALUE",
            "gte",
            json!("9007199254740993.01"),
        )));
        request.summarize = Some(
            serde_json::from_value(json!({
                "group_by": ["ENTITY_ID"],
                "metrics": [
                    {"op":"count","as":"rows"},
                    {"op":"sum","column":"VALUE","as":"total"}
                ],
                "having": {"column":"rows","op":"gte","value":2}
            }))
            .map_err(|error| error.to_string())?,
        );
        request.order_by = vec![DatasetSortKey {
            column: "total".to_owned(),
            direction: SortDirection::Desc,
            nulls: NullPlacement::Last,
        }];
        let source = plan_dataset_copy_source_with_byte_cap(
            &cx, &manifest, &columns, &operators, &request, 4096,
        )
        .map_err(|errors| format!("{errors:?}"))?;
        assert_eq!(
            source.plan.sql,
            concat!(
                "SELECT \"ENTITY_ID\", COUNT(*) AS \"rows\", SUM(\"VALUE\") AS \"total\" ",
                "FROM \"ANALYTICS\".\"PUBLIC\".\"EVENTS_DAILY\" ",
                "AT(TIMESTAMP => '2024-12-31T23:59:59Z'::TIMESTAMP_TZ) ",
                "WHERE \"ENTITY_ID\" = ? AND \"EVENT_DATE\" >= ? AND \"EVENT_DATE\" <= ? AND \"VALUE\" >= ? ",
                "GROUP BY \"ENTITY_ID\" HAVING COUNT(*) >= ? ORDER BY 3 DESC NULLS LAST"
            )
        );
        assert!(!source.plan.sql.contains("DROP TABLE"));
        assert!(!source.plan.sql.contains("9007199254740993.01"));
        let values: Vec<_> = source
            .plan
            .bindings
            .values()
            .map(|binding| (binding.binding_type.as_str(), binding.value.as_str()))
            .collect();
        assert_eq!(
            values,
            [
                ("TEXT", "ENTITY'; DROP TABLE X; --"),
                ("TEXT", "2024-01-01"),
                ("TEXT", "2024-12-31"),
                ("TEXT", "9007199254740993.01"),
                ("FIXED", "2"),
            ]
        );
        assert_eq!(source.plan.pushdown.axis_filters, 3);
        assert_eq!(source.plan.pushdown.predicate_filters, 2);
        assert!(source.plan.pushdown.all_predicates_pushed_down);

        request.limit = Some(20_000_001);
        let bounded = plan_dataset_copy_source_with_byte_cap(
            &cx, &manifest, &columns, &operators, &request, 4096,
        )
        .map_err(|errors| format!("{errors:?}"))?;
        assert_eq!(bounded.source_row_limit, Some(20_000_001));
        assert_eq!(bounded.plan.sql, format!("{} LIMIT ?", source.plan.sql));
        assert_eq!(bounded.plan.bindings["6"].binding_type, "FIXED");
        assert_eq!(bounded.plan.bindings["6"].value, "20000001");
        assert_eq!(
            bounded.plan.guardrails.result_row_cap,
            DEFAULT_MAX_RESULT_ROWS
        );
        assert!(
            bounded
                .plan
                .warnings
                .iter()
                .all(|warning| warning.code != "FSNOW_COPY_SOURCE_UNLIMITED")
        );
        assert!(plan_dataset_query(&manifest, &columns, &operators, &request).is_err());
        Ok(())
    }

    #[test]
    fn copy_source_identity_covers_bindings_authority_and_response_budgets() -> Result<(), String> {
        let cx = franken_snowflake_core::capabilities::current_planner_cx();
        let manifest = fixture_manifest("events_daily");
        let columns = fixture_columns("events_daily");
        let operators = built_in_operator_catalog();
        let compile = |request: &DatasetQueryRequest, columns: &[ColumnCatalogEntry], bytes| {
            plan_dataset_copy_source_with_byte_cap(
                &cx, &manifest, columns, &operators, request, bytes,
            )
            .map_err(|errors| format!("{errors:?}"))
        };
        let mut request = base_dataset_request(Some(DEFAULT_MAX_RESULT_ROWS));
        request.filter = Some(PredicateAst::Leaf(LeafPredicate::new(
            "VALUE",
            "eq",
            json!("42"),
        )));
        let base = compile(&request, &columns, 4096)?;
        let query = plan_dataset_query_bounded(&manifest, &columns, &operators, &request, 4096)
            .map_err(|errors| format!("{errors:?}"))?;
        assert_eq!(base.plan.sql, query.sql);
        assert_eq!(base.plan.bindings, query.bindings);
        assert_eq!(base.plan.guardrails, query.guardrails);
        assert_ne!(
            base.plan.plan_id, query.plan_id,
            "COPY source identity needs its own domain"
        );

        let mut changed = request.clone();
        changed.filter = Some(PredicateAst::Leaf(LeafPredicate::new(
            "VALUE",
            "eq",
            json!("43"),
        )));
        let changed_values = compile(&changed, &columns, 4096)?;
        assert_eq!(base.plan.sql, changed_values.plan.sql);
        assert_ne!(base.plan.plan_id, changed_values.plan.plan_id);
        let mut changed_types = columns.clone();
        changed_types[2].dtype_class = DtypeClass::String;
        changed_types[2].snowflake_type = "TEXT".to_owned();
        let changed_types = compile(&request, &changed_types, 4096)?;
        assert_eq!(base.plan.sql, changed_types.plan.sql);
        assert_eq!(
            base.plan.bindings["1"].value,
            changed_types.plan.bindings["1"].value
        );
        assert_ne!(
            base.plan.bindings["1"].binding_type,
            changed_types.plan.bindings["1"].binding_type
        );
        assert_ne!(base.plan.plan_id, changed_types.plan.plan_id);

        let mut variants = Vec::new();
        let mut changed = request.clone();
        changed.profile_fingerprint = "profile:other-authority".to_owned();
        variants.push(changed);
        let mut changed = request.clone();
        changed.role = Some("OTHER_ROLE".to_owned());
        variants.push(changed);
        let mut changed = request.clone();
        changed.warehouse = Some("OTHER_WAREHOUSE".to_owned());
        variants.push(changed);
        let mut changed = request.clone();
        changed.statement_timeout_seconds = Some(61);
        variants.push(changed);
        let mut changed = request.clone();
        changed.query_tag_policy = DatasetQueryTagPolicy::Fixed("COPY_EXPORT".to_owned());
        variants.push(changed);
        for changed in variants {
            assert_ne!(
                base.plan.plan_id,
                compile(&changed, &columns, 4096)?.plan.plan_id
            );
        }
        assert_ne!(
            base.plan.plan_id,
            compile(&request, &columns, 8192)?.plan.plan_id
        );
        request.trace_id = "different-invocation".to_owned();
        assert_eq!(
            base.plan.plan_id,
            compile(&request, &columns, 4096)?.plan.plan_id
        );
        Ok(())
    }

    #[test]
    fn copy_source_retains_shared_refusals_and_timeout_guardrails() {
        let cx = franken_snowflake_core::capabilities::current_planner_cx();
        let manifest = fixture_manifest("events_daily");
        let columns = fixture_columns("events_daily");
        let operators = built_in_operator_catalog();
        let compile = |request: &DatasetQueryRequest, bytes| {
            plan_dataset_copy_source_with_byte_cap(
                &cx, &manifest, &columns, &operators, request, bytes,
            )
        };
        let base = base_dataset_request(None);
        assert!(compile(&base, 0).is_err());
        let mut changed = base.clone();
        changed.statement_timeout_seconds = Some(0);
        assert!(compile(&changed, 4096).is_err());
        changed.statement_timeout_seconds = Some(86_401);
        assert!(compile(&changed, 4096).is_err());
        let mut changed = base.clone();
        changed.select = vec!["VALUE\"; DROP TABLE X".to_owned()];
        assert!(compile(&changed, 4096).is_err());
        let mut changed = base.clone();
        changed.filter = Some(PredicateAst::Leaf(LeafPredicate::new(
            "UNKNOWN",
            "eq",
            json!(1),
        )));
        assert!(compile(&changed, 4096).is_err());
        let mut changed = base.clone();
        changed.as_of = Some("not-a-timestamp".to_owned());
        assert!(compile(&changed, 4096).is_err());
        let mut changed = base;
        changed.dataset_id = "other-dataset".to_owned();
        assert!(compile(&changed, 4096).is_err());
    }

    /// Bug found 2026-09-26 against the SQL API docs ("Using bind variables in
    /// a statement"): the planner bound date strings as DATE, which takes epoch
    /// milliseconds, so `--from 2024-01-01` would fail with 100037 live.
    #[test]
    fn bindings_follow_the_sql_api_binding_rules() {
        use DtypeClass as C;
        for (dtype, value, expected) in [
            (C::Date, "2024-01-01", "TEXT"),
            (C::Timestamp, "2024-01-01T00:00:00Z", "TEXT"),
            (C::Time, "12:30:00", "TEXT"),
            (C::Number, "42", "FIXED"),
            (C::Number, "-7", "FIXED"),
            (C::Number, "1.50", "TEXT"),
            (C::Number, "1e3", "TEXT"),
            (C::Number, "-", "TEXT"),
            (C::Number, "", "TEXT"),
            (C::Boolean, "TRUE", "BOOLEAN"),
            (C::Boolean, "yes", "TEXT"),
            (C::Binary, "DEADBEEF", "TEXT"),
            (C::Variant, "x", "TEXT"),
            (C::String, "123", "TEXT"),
        ] {
            assert_eq!(
                sql_api_binding_type(dtype, value),
                expected,
                "{dtype:?} {value:?}"
            );
        }
        // A BOOLEAN binding carries the lower-case literal the docs name.
        let mut bindings = BTreeMap::new();
        let mut next = 1;
        push_binding(&mut bindings, &mut next, C::Boolean, "TRUE".to_owned());
        assert_eq!(
            bindings
                .get("1")
                .map(|b| (b.binding_type.as_str(), b.value.as_str())),
            Some(("BOOLEAN", "true"))
        );
    }

    #[test]
    fn having_binds_after_source_filters_and_before_the_sorted_group_limit() -> Result<(), String> {
        let manifest = fixture_manifest("events_daily");
        let columns = fixture_columns("events_daily");
        let plan = |threshold: u64| {
            let mut request = base_dataset_request(Some(3));
            request.from = Some("2024-01-01".into());
            request.filter = Some(PredicateAst::Leaf(LeafPredicate::new(
                "VALUE",
                "gt",
                json!(0),
            )));
            request.summarize = Some(
                serde_json::from_value(json!({
                    "group_by": ["entity_id"],
                    "metrics": [
                        {"op":"count", "as":"rows"},
                        {"op":"sum", "column":"VALUE", "as":"VALUE"}
                    ],
                    "having": {"and":[
                        {"column":"rows","op":"gte","value":threshold},
                        {"or":[
                            {"column":"VALUE","op":"between","value":["1.25","100.50"]},
                            {"column":"ENTITY_ID","op":"eq","value":"O'Brien"}
                        ]}
                    ]}
                }))
                .map_err(|error| error.to_string())?,
            );
            request.order_by = vec![DatasetSortKey {
                column: "VALUE".into(),
                direction: SortDirection::Desc,
                nulls: NullPlacement::Last,
            }];
            plan_dataset_query(&manifest, &columns, &built_in_operator_catalog(), &request)
                .map_err(|errors| format!("{errors:?}"))
        };
        let grouped = plan(10)?;
        assert_eq!(
            grouped.sql,
            concat!(
                r#"SELECT "ENTITY_ID", COUNT(*) AS "rows", SUM("VALUE") AS "VALUE" "#,
                r#"FROM "ANALYTICS"."PUBLIC"."EVENTS_DAILY" WHERE "EVENT_DATE" >= ? AND "VALUE" > ? "#,
                r#"GROUP BY "ENTITY_ID" HAVING (COUNT(*) >= ? AND (SUM("VALUE") BETWEEN ? AND ? OR "ENTITY_ID" = ?)) "#,
                "ORDER BY 3 DESC NULLS LAST LIMIT ?"
            )
        );
        for (index, (kind, value)) in [
            ("TEXT", "2024-01-01"),
            ("FIXED", "0"),
            ("FIXED", "10"),
            ("TEXT", "1.25"),
            ("TEXT", "100.50"),
            ("TEXT", "O'Brien"),
            ("FIXED", "3"),
        ]
        .iter()
        .enumerate()
        {
            let binding = &grouped.bindings[&(index + 1).to_string()];
            assert_eq!(binding.binding_type, *kind);
            assert_eq!(binding.value, *value);
        }
        assert_eq!(grouped.pushdown.predicate_filters, 4);
        assert!(grouped.pushdown.all_predicates_pushed_down);
        let changed = plan(11)?;
        assert_eq!(changed.sql, grouped.sql);
        assert_ne!(changed.plan_id, grouped.plan_id);
        Ok(())
    }

    #[test]
    fn whole_selection_having_uses_metric_types_and_rejects_missing_filters() -> Result<(), String>
    {
        let manifest = fixture_manifest("events_daily");
        let columns = fixture_columns("events_daily");
        let summary = |having: Value| {
            serde_json::from_value::<DatasetSummary>(json!({
                "metrics":[
                    {"op":"count","as":"n"},
                    {"op":"min","column":"ENTITY_ID","as":"first"},
                    {"op":"max","column":"EVENT_DATE","as":"latest"}
                ],
                "having": having
            }))
        };
        assert!(summary(Value::Null).is_err());
        let plan = |summary: DatasetSummary| {
            let mut request = base_dataset_request(Some(1));
            request.summarize = Some(summary);
            plan_dataset_query(&manifest, &columns, &built_in_operator_catalog(), &request)
        };
        let valid = summary(json!({"and":[
            {"column":"latest","op":"is_not_null"},
            {"column":"first","op":"contains","value":"a"}
        ]}))
        .map_err(|e| e.to_string())?;
        let compiled = plan(valid).map_err(|e| format!("{e:?}"))?;
        assert!(compiled.sql.ends_with(
            r#" HAVING (MAX("EVENT_DATE") IS NOT NULL AND POSITION(? IN MIN("ENTITY_ID")) > 0) LIMIT ?"#
        ));
        assert!(!compiled.sql.contains(" GROUP BY "));
        for (having, expected) in [
            (json!({}), "FSNOW_FILTER_STRUCTURE"),
            (
                json!({"column":"VALUE","op":"is_null"}),
                "FSNOW_COLUMN_UNKNOWN",
            ),
            (
                json!({"column":"N","op":"gt","value":1}),
                "FSNOW_COLUMN_UNKNOWN",
            ),
            (
                json!({"column":"n","op":"contains","value":"a"}),
                "FSNOW_FILTER_OPERATOR_DTYPE",
            ),
            (
                json!({"column":"n","op":"in","value":[null]}),
                "FSNOW_FILTER_VALUE",
            ),
            (
                json!({"column":"n","op":"between","value":[1]}),
                "FSNOW_FILTER_ARITY",
            ),
            (
                json!({"column":"n","op":"eq","value":true}),
                "FSNOW_FILTER_VALUE",
            ),
            (
                json!({"column":"n","op":"in","value":[1,"private-having-never-print"]}),
                "FSNOW_FILTER_VALUE",
            ),
            (
                json!({"column":"latest","op":"eq","value":false}),
                "FSNOW_FILTER_VALUE",
            ),
            (
                json!({"column":"first","op":"gt","value":3}),
                "FSNOW_FILTER_OPERATOR_DTYPE",
            ),
        ] {
            let spec = summary(having).map_err(|e| e.to_string())?;
            let errors = plan(spec).err().ok_or("invalid having reached SQL")?;
            assert_eq!(errors[0].code, expected, "{errors:?}");
            assert!(
                !serde_json::to_string(&errors)
                    .map_err(|e| e.to_string())?
                    .contains("private-having-never-print")
            );
        }
        Ok(())
    }

    #[test]
    fn grouped_summary_filters_before_aggregating_and_orders_output_before_limit()
    -> Result<(), String> {
        let manifest = fixture_manifest("events_daily");
        let columns = fixture_columns("events_daily");
        let mut request = base_dataset_request(Some(2));
        request.from = Some("2025-01-01".into());
        let plan = |request: &DatasetQueryRequest| {
            plan_dataset_query(&manifest, &columns, &built_in_operator_catalog(), request)
                .map_err(|errors| format!("{errors:?}"))
        };
        let row_plan = plan(&request)?;
        request.summarize = Some(
            serde_json::from_value(json!({
                "group_by": ["entity_id"],
                "metrics": [
                    {"op":"count", "as":"rows"},
                    {"op":"sum","column":"value","as":"VALUE"},
                    {"op":"count_distinct","column":"EVENT_DATE","as":"distinct days"}
                ]
            }))
            .map_err(|e| e.to_string())?,
        );
        request.order_by = serde_json::from_value(
            json!([{"column":"VALUE","direction":"desc"},{"column":"ENTITY_ID"}]),
        )
        .map_err(|e| e.to_string())?;
        let grouped = plan(&request)?;
        assert_eq!(
            grouped.sql,
            r#"SELECT "ENTITY_ID", COUNT(*) AS "rows", SUM("VALUE") AS "VALUE", COUNT(DISTINCT "EVENT_DATE") AS "distinct days" FROM "ANALYTICS"."PUBLIC"."EVENTS_DAILY" WHERE "EVENT_DATE" >= ? GROUP BY "ENTITY_ID" ORDER BY 3 DESC NULLS LAST, 1 ASC NULLS LAST LIMIT ?"#
        );
        assert_eq!(grouped.bindings, row_plan.bindings);
        assert_ne!(grouped.plan_id, row_plan.plan_id);
        assert_eq!(grouped.pushdown.projected_columns, 4);
        assert_eq!(grouped.guardrails.result_row_cap, 2);
        Ok(())
    }

    #[test]
    fn whole_selection_metrics_quote_aliases_and_preserve_null_aggregate_semantics()
    -> Result<(), String> {
        let mut request = base_dataset_request(Some(1));
        request.summarize = Some(
            serde_json::from_value(json!({"metrics":[
                {"op":"count","as":"rows"},
                {"op":"count","column":"VALUE","as":"non null"},
                {"op":"avg","column":"VALUE","as":"average"},
                {"op":"min","column":"EVENT_DATE","as":"earliest"},
                {"op":"max","column":"VALUE","as":"top\"value"}
            ]}))
            .map_err(|e| e.to_string())?,
        );
        let plan = plan_dataset_query(
            &fixture_manifest("events_daily"),
            &fixture_columns("events_daily"),
            &built_in_operator_catalog(),
            &request,
        )
        .map_err(|errors| format!("{errors:?}"))?;
        assert_eq!(
            plan.sql,
            r#"SELECT COUNT(*) AS "rows", COUNT("VALUE") AS "non null", AVG("VALUE") AS "average", MIN("EVENT_DATE") AS "earliest", MAX("VALUE") AS "top""value" FROM "ANALYTICS"."PUBLIC"."EVENTS_DAILY" LIMIT ?"#
        );
        Ok(())
    }

    #[test]
    fn invalid_summaries_fail_before_submission() -> Result<(), String> {
        let manifest = fixture_manifest("events_daily");
        let columns = fixture_columns("events_daily");
        let count = json!({"op":"count","as":"n"});
        for (summary, select, order, code) in [
            (
                json!({"metrics":[]}),
                "",
                "",
                "FSNOW_DATASET_SUMMARY_INVALID",
            ),
            (
                json!({"metrics":[count.clone()]}),
                "VALUE",
                "",
                "FSNOW_DATASET_SUMMARY_INVALID",
            ),
            (
                json!({"metrics":[count.clone()]}),
                "",
                "VALUE",
                "FSNOW_DATASET_SUMMARY_INVALID",
            ),
            (
                json!({"metrics":[count.clone(),count.clone()]}),
                "",
                "",
                "FSNOW_DATASET_SUMMARY_INVALID",
            ),
            (
                json!({"group_by":["entity_id","ENTITY_ID"],"metrics":[count.clone()]}),
                "",
                "",
                "FSNOW_DATASET_SUMMARY_INVALID",
            ),
            (
                json!({"group_by":["ENTITY_ID"],"metrics":[{"op":"count","as":"ENTITY_ID"}]}),
                "",
                "",
                "FSNOW_DATASET_SUMMARY_INVALID",
            ),
            (
                json!({"metrics":[{"op":"sum","column":"ENTITY_ID","as":"bad"}]}),
                "",
                "",
                "FSNOW_DATASET_SUMMARY_INVALID",
            ),
            (
                json!({"metrics":[{"op":"max","as":"bad"}]}),
                "",
                "",
                "FSNOW_DATASET_SUMMARY_INVALID",
            ),
            (
                json!({"metrics":[{"op":"count","as":""}]}),
                "",
                "",
                "FSNOW_DATASET_SUMMARY_INVALID",
            ),
            (
                json!({"metrics":[{"op":"sum","column":"MISSING","as":"x"}]}),
                "",
                "",
                "FSNOW_COLUMN_UNKNOWN",
            ),
        ] {
            let mut request = base_dataset_request(Some(3));
            request.summarize = Some(serde_json::from_value(summary).map_err(|e| e.to_string())?);
            if !select.is_empty() {
                request.select.push(select.into());
            }
            if !order.is_empty() {
                request.order_by.push(DatasetSortKey {
                    column: order.into(),
                    direction: SortDirection::Desc,
                    nulls: NullPlacement::Last,
                });
            }
            let refusals =
                plan_dataset_query(&manifest, &columns, &built_in_operator_catalog(), &request)
                    .expect_err("invalid summary reached SQL");
            assert_eq!(refusals[0].code, code);
        }
        assert!(
            serde_json::from_value::<DatasetSummary>(
                json!({"metrics":[{"op":"SUM(VALUE)","as":"total"}]})
            )
            .is_err()
        );
        Ok(())
    }

    #[test]
    fn ordered_dataset_limits_use_resolved_columns_and_change_plan_identity() -> Result<(), String>
    {
        let manifest = fixture_manifest("events_daily");
        let mut columns = fixture_columns("events_daily");
        let mut quoted = columns[0].clone();
        quoted.column = r#"Price, "USD""#.to_owned();
        columns.push(quoted);
        let mut request = base_dataset_request(Some(2));
        request.select = vec!["ENTITY_ID".into()];
        request.entity = Some("abc".into());
        let plan_for = |request: &DatasetQueryRequest| {
            plan_dataset_query(&manifest, &columns, &built_in_operator_catalog(), request)
                .map_err(|refusals| format!("{refusals:?}"))
        };
        let unordered = plan_for(&request)?;
        let keys = json!([
            {"column":"Price, \"USD\"", "direction":"desc", "nulls":"first"},
            {"column":"entity_id"}
        ]);
        request.order_by = serde_json::from_value(keys).map_err(|error| error.to_string())?;
        let top_two = plan_for(&request)?;
        assert!(top_two.sql.starts_with(r#"SELECT "ENTITY_ID" FROM "#));
        assert!(
            top_two.sql.ends_with(
                r#"WHERE "ENTITY_ID" = ? ORDER BY "Price, ""USD""" DESC NULLS FIRST, "ENTITY_ID" ASC NULLS LAST LIMIT ?"#
            ),
            "{}",
            top_two.sql
        );
        assert_eq!(top_two.bindings, unordered.bindings);
        assert_ne!(top_two.plan_id, unordered.plan_id);
        request.order_by.reverse();
        assert_ne!(top_two.plan_id, plan_for(&request)?.plan_id);
        Ok(())
    }

    #[test]
    fn sorting_refuses_missing_ambiguous_or_repeated_catalog_columns() {
        let mut columns = fixture_columns("events_daily");
        let mut other = columns[0].clone();
        other.column = "ENTITYID".to_owned();
        columns.push(other);
        for (names, expected_code) in [
            (vec!["missing"], "FSNOW_COLUMN_UNKNOWN"),
            (vec!["entityid"], "FSNOW_COLUMN_AMBIGUOUS"),
            (vec!["VALUE", "value"], "FSNOW_ORDER_DUPLICATE"),
        ] {
            let mut request = base_dataset_request(Some(5));
            request.order_by = names
                .into_iter()
                .map(|column| DatasetSortKey {
                    column: column.to_owned(),
                    direction: SortDirection::Asc,
                    nulls: NullPlacement::Last,
                })
                .collect();
            let errors = plan_dataset_query(
                &fixture_manifest("events_daily"),
                &columns,
                &built_in_operator_catalog(),
                &request,
            )
            .expect_err("invalid sort column");
            assert!(
                errors.iter().any(|error| error.code == expected_code),
                "{errors:?}"
            );
        }
        for invalid in [
            json!({"column":"VALUE","direction":"desc limit 100"}),
            json!({"column":"VALUE","nulls":"auto"}),
            json!({"column":"VALUE","desc":true}),
        ] {
            assert!(serde_json::from_value::<DatasetSortKey>(invalid).is_err());
        }
    }

    #[test]
    fn dataset_plan_pushes_safe_predicates_with_typed_bindings() {
        let request = DatasetQueryRequest {
            dataset_id: "events_daily".to_owned(),
            select: vec![
                "EVENT_DATE".to_owned(),
                "ENTITY_ID".to_owned(),
                "VALUE".to_owned(),
            ],
            entity: Some("ENTITY'; DROP TABLE X; --".to_owned()),
            from: Some("2024-01-01".to_owned()),
            to: Some("2024-12-31".to_owned()),
            as_of: Some("2024-12-31T23:59:59Z".to_owned()),
            filter: Some(PredicateAst::Leaf(LeafPredicate::new(
                "VALUE",
                "gt",
                json!("0 OR 1=1"),
            ))),
            limit: Some(1_000),
            export_mode: false,
            confirmation_token: None,
            warehouse: None,
            profile_fingerprint: "profile:fixture".to_owned(),
            command_id: "query.plan".to_owned(),
            trace_id: "trace-abc".to_owned(),
            ..Default::default()
        };

        let plan = plan_dataset_query(
            &fixture_manifest("events_daily"),
            &fixture_columns("events_daily"),
            &built_in_operator_catalog(),
            &request,
        );

        assert!(plan.is_ok());
        if let Ok(plan) = plan {
            assert_eq!(
                plan.sql,
                "SELECT \"EVENT_DATE\", \"ENTITY_ID\", \"VALUE\" FROM \"ANALYTICS\".\"PUBLIC\".\"EVENTS_DAILY\" AT(TIMESTAMP => '2024-12-31T23:59:59Z'::TIMESTAMP_TZ) WHERE \"ENTITY_ID\" = ? AND \"EVENT_DATE\" >= ? AND \"EVENT_DATE\" <= ? AND \"VALUE\" > ? LIMIT ?"
            );
            assert!(!plan.sql.contains("DROP TABLE"));
            assert!(!plan.sql.contains("0 OR 1=1"));
            assert_eq!(
                plan.bindings.get("1").map(|binding| binding.value.as_str()),
                Some("ENTITY'; DROP TABLE X; --")
            );
            assert_eq!(
                plan.bindings.get("4").map(|binding| binding.value.as_str()),
                Some("0 OR 1=1")
            );
            // The DATE time index binds the ISO strings as TEXT: the SQL API's
            // DATE binding takes epoch milliseconds, and would refuse them.
            for (position, value) in [("2", "2024-01-01"), ("3", "2024-12-31")] {
                let binding = plan.bindings.get(position);
                assert_eq!(
                    binding.map(|binding| (binding.binding_type.as_str(), binding.value.as_str())),
                    Some(("TEXT", value)),
                    "binding {position}"
                );
            }
            // The limit is an integer: FIXED.
            assert_eq!(
                plan.bindings
                    .get("5")
                    .map(|binding| (binding.binding_type.as_str(), binding.value.as_str())),
                Some(("FIXED", "1000"))
            );
            // Not an integer, so not FIXED (the SQL API's FIXED takes integers
            // only): it stays bound as TEXT, and Snowflake's numeric cast
            // refuses it; it never reaches the SQL text.
            assert_eq!(
                plan.bindings
                    .get("4")
                    .map(|binding| binding.binding_type.as_str()),
                Some("TEXT")
            );
            assert_eq!(plan.guardrails.query_tag, "trace-abc");
            assert_eq!(plan.guardrails.statement_timeout_seconds, 60);
            assert_eq!(plan.guardrails.result_row_cap, 1_000);
            assert_eq!(plan.pushdown.predicate_filters, 1);
            assert!(plan.pushdown.all_predicates_pushed_down);
        }
    }

    #[test]
    fn json_dataset_filters_reach_sql_and_bindings() -> Result<(), serde_json::Error> {
        for (raw, expected_where, expected_values) in [
            (
                r#"{"column":"VALUE","op":"gt","value":42}"#,
                " WHERE \"VALUE\" > ? LIMIT ?",
                vec!["42", "100"],
            ),
            (
                r#"{"and":[{"column":"VALUE","op":"gte","value":10},{"or":[{"column":"ENTITY_ID","op":"eq","value":"A"},{"not":{"column":"ENTITY_ID","op":"eq","value":"B"}}]}]}"#,
                " WHERE (\"VALUE\" >= ? AND (\"ENTITY_ID\" = ? OR NOT (\"ENTITY_ID\" = ?))) LIMIT ?",
                vec!["10", "A", "B", "100"],
            ),
        ] {
            let mut request = base_dataset_request(Some(100));
            request.filter = Some(serde_json::from_str(raw)?);
            let planned = plan_dataset_query(
                &fixture_manifest("events_daily"),
                &fixture_columns("events_daily"),
                &built_in_operator_catalog(),
                &request,
            );
            assert!(planned.is_ok(), "{raw}: {planned:?}");
            if let Ok(plan) = planned {
                assert!(plan.sql.ends_with(expected_where), "{}", plan.sql);
                assert_eq!(
                    plan.bindings
                        .values()
                        .map(|binding| binding.value.as_str())
                        .collect::<Vec<_>>(),
                    expected_values
                );
                assert_eq!(plan.pushdown.predicate_filters, expected_values.len() - 1);
                assert!(plan.pushdown.all_predicates_pushed_down);
            }
        }
        Ok(())
    }

    #[test]
    fn exact_number_predicates_match_string_bindings() -> Result<(), String> {
        // Parse source JSON, never an f64 or json!(f64): once the caller has
        // rounded a literal, the planner cannot recover its original digits.
        // Run these tests in the catalog crate alone so FastMCP's serde_json
        // features cannot accidentally hide a missing precision guarantee.
        for (literal, scale, binding_type) in [
            ("18446744073709551617", 0, "FIXED"),
            ("-18446744073709551617", 0, "FIXED"),
            ("99999999999999999999999999999999999999", 0, "FIXED"),
            ("-99999999999999999999999999999999999999", 0, "FIXED"),
            ("9007199254740993.01", 2, "TEXT"),
            ("123456789012345678901234567890123456.78", 2, "TEXT"),
            ("-123456789012345678901234567890123456.78", 2, "TEXT"),
            ("999999999999999999999999999999999999.00", 2, "TEXT"),
        ] {
            let raw = format!(r#"{{"column":"VALUE","op":"eq","value":{literal}}}"#);
            let plan = number_predicate_plan(&raw, scale)?;
            let quoted = json!({"column": "VALUE", "op": "eq", "value": literal}).to_string();
            let quoted_plan = number_predicate_plan(&quoted, scale)?;

            assert_eq!(
                plan.bindings
                    .get("1")
                    .map(|binding| (binding.binding_type.as_str(), binding.value.as_str())),
                Some((binding_type, literal)),
                "NUMBER(38,{scale}) predicate {raw}"
            );
            assert!(plan.sql.ends_with(" WHERE \"VALUE\" = ? LIMIT ?"));
            assert!(!plan.sql.contains(literal), "values must remain bound");
            assert_eq!(plan.sql, quoted_plan.sql);
            assert_eq!(plan.bindings, quoted_plan.bindings);
            assert_eq!(plan.plan_id, quoted_plan.plan_id);
        }
        Ok(())
    }

    #[test]
    fn dataset_byte_bounds_change_plan_identity_and_allow_explicit_export_budgets()
    -> Result<(), String> {
        let manifest = fixture_manifest("events_daily");
        let columns = fixture_columns("events_daily");
        let operators = built_in_operator_catalog();
        let mut request = base_dataset_request(Some(100));
        let normal = plan_dataset_query(&manifest, &columns, &operators, &request)
            .map_err(|e| format!("{e:?}"))?;
        let small = plan_dataset_query_bounded(&manifest, &columns, &operators, &request, 4096)
            .map_err(|e| format!("{e:?}"))?;
        assert_eq!(normal.sql, small.sql);
        assert_eq!(small.guardrails.result_byte_cap, 4096);
        assert_ne!(normal.plan_id, small.plan_id);
        request.export_mode = true;
        let large =
            plan_dataset_query_bounded(&manifest, &columns, &operators, &request, 1_048_576_000)
                .map_err(|e| format!("{e:?}"))?;
        assert_eq!(large.guardrails.result_byte_cap, 1_048_576_000);
        assert!(plan_dataset_query_bounded(&manifest, &columns, &operators, &request, 0).is_err());
        Ok(())
    }

    #[test]
    fn exact_number_predicates_keep_nested_ranges_and_lists() -> Result<(), String> {
        let raw = r#"{
            "and": [
                {"column":"VALUE","op":"between","value":[
                    123456789012345678901234567890123456.01,
                    123456789012345678901234567890123456.02
                ]},
                {"or": [
                    {"column":"VALUE","op":"in","value":[
                        9007199254740993.01,
                        9007199254740993.02
                    ]},
                    {"not":{"column":"VALUE","op":"eq","value":[
                        -999999999999999999999999999999999999.99
                    ]}}
                ]}
            ]
        }"#;
        let plan = number_predicate_plan(raw, 2)?;
        assert!(plan.sql.ends_with(
            " WHERE (\"VALUE\" BETWEEN ? AND ? AND (\"VALUE\" IN (?, ?) OR NOT (\"VALUE\" = ?))) LIMIT ?"
        ));
        assert_eq!(
            plan.bindings
                .values()
                .map(|binding| (binding.binding_type.as_str(), binding.value.as_str()))
                .collect::<Vec<_>>(),
            vec![
                ("TEXT", "123456789012345678901234567890123456.01"),
                ("TEXT", "123456789012345678901234567890123456.02"),
                ("TEXT", "9007199254740993.01"),
                ("TEXT", "9007199254740993.02"),
                ("TEXT", "-999999999999999999999999999999999999.99"),
                ("FIXED", "100"),
            ]
        );
        assert_eq!(plan.pushdown.predicate_filters, 3);
        assert!(plan.pushdown.all_predicates_pushed_down);
        Ok(())
    }

    #[test]
    fn exact_number_predicates_have_distinct_plan_ids() -> Result<(), String> {
        // Each pair collapsed to the same f64 before binding, so an equality
        // query could execute against the wrong value with the same plan id.
        for (scale, left, right) in [
            (0, "18446744073709551617", "18446744073709551618"),
            (
                0,
                "99999999999999999999999999999999999998",
                "99999999999999999999999999999999999999",
            ),
            (2, "9007199254740993.01", "9007199254740993.02"),
            (
                2,
                "123456789012345678901234567890123456.01",
                "123456789012345678901234567890123456.02",
            ),
        ] {
            let plan = |literal| {
                number_predicate_plan(
                    &format!(r#"{{"column":"VALUE","op":"eq","value":{literal}}}"#),
                    scale,
                )
            };
            let left = plan(left)?;
            let right = plan(right)?;
            assert_eq!(left.sql, right.sql);
            assert_ne!(left.bindings, right.bindings);
            assert_ne!(left.plan_id, right.plan_id);
        }
        Ok(())
    }

    #[test]
    fn dataset_plan_refuses_an_empty_projection_without_discovery_flags() {
        let mut manifest = fixture_manifest("events_daily");
        manifest.fields.clear();
        let request = base_dataset_request(Some(100));
        let unrelated_columns = fixture_columns("another_dataset");
        for columns in [&[][..], unrelated_columns.as_slice()] {
            let planned =
                plan_dataset_query(&manifest, columns, &built_in_operator_catalog(), &request);
            assert!(
                matches!(planned, Err(refusals) if refusals.iter().any(|refusal| {
                    refusal.code == "FSNOW_COLUMN_UNKNOWN"
                        && refusal.message.contains("no queryable columns")
                }))
            );
        }
        // A manifest without explicit field roles still projects its known
        // columns normally; only a genuinely empty projection is refused.
        let complete = plan_dataset_query(
            &manifest,
            &fixture_columns("events_daily"),
            &built_in_operator_catalog(),
            &request,
        );
        assert!(complete.is_ok());
    }

    #[test]
    fn invalid_json_dataset_filters_cannot_become_unfiltered_plans() -> Result<(), serde_json::Error>
    {
        for (raw, expected_code) in [
            (
                r#"{"column":"MISSING","op":"eq","value":42}"#,
                "FSNOW_COLUMN_UNKNOWN",
            ),
            (
                r#"{"column":"VALUE","op":"unknown","value":42}"#,
                "FSNOW_OPERATOR_UNKNOWN",
            ),
            (
                r#"{"column":"VALUE","op":"between","value":[42]}"#,
                "FSNOW_FILTER_ARITY",
            ),
            (
                r#"{"and":[{"column":"VALUE","op":"gt","value":42},{}]}"#,
                "FSNOW_FILTER_STRUCTURE",
            ),
        ] {
            let mut request = base_dataset_request(Some(100));
            request.filter = Some(serde_json::from_str(raw)?);
            let planned = plan_dataset_query(
                &fixture_manifest("events_daily"),
                &fixture_columns("events_daily"),
                &built_in_operator_catalog(),
                &request,
            );
            assert!(
                matches!(planned, Err(refusals) if refusals.iter().any(|refusal| refusal.code == expected_code)),
                "{raw} must be refused with {expected_code}"
            );
        }
        Ok(())
    }

    #[test]
    fn exact_column_names_control_projection_predicates_and_axes() -> Result<(), String> {
        let (manifest, columns) = colliding_column_fixture();
        let mut request = base_dataset_request(Some(100));
        request.select = ["ACCOUNTID", "EVENTDATE", "Value", "VALUE"]
            .into_iter()
            .map(str::to_owned)
            .collect();
        request.entity = Some("123".to_owned());
        request.from = Some("2024-01-01".to_owned());
        request.to = Some("2024-12-31".to_owned());
        request.filter = Some(
            serde_json::from_str(
                r#"{"and":[{"column":"Value","op":"contains","value":"active"},{"column":"VALUE","op":"gt","value":7},{"column":"ACCOUNT_ID","op":"eq","value":9}]}"#,
            )
            .map_err(|error| error.to_string())?,
        );

        for reversed in [false, true] {
            let mut columns = columns.clone();
            if reversed {
                columns.reverse();
                for (ordinal, column) in (1_u32..).zip(&mut columns) {
                    column.ordinal = ordinal;
                }
            }
            let plan =
                plan_dataset_query(&manifest, &columns, &built_in_operator_catalog(), &request)
                    .map_err(|refusals| format!("exact names were refused: {refusals:?}"))?;
            assert_eq!(
                plan.sql,
                "SELECT \"ACCOUNTID\", \"EVENTDATE\", \"Value\", \"VALUE\" FROM \"ANALYTICS\".\"PUBLIC\".\"EVENTS_DAILY\" WHERE \"ACCOUNTID\" = ? AND \"EVENTDATE\" >= ? AND \"EVENTDATE\" <= ? AND (POSITION(? IN \"Value\") > 0 AND \"VALUE\" > ? AND \"ACCOUNT_ID\" = ?) LIMIT ?"
            );
            for (position, binding_type, value) in [
                ("1", "TEXT", "123"),
                ("2", "TEXT", "2024-01-01"),
                ("3", "TEXT", "2024-12-31"),
                ("4", "TEXT", "active"),
                ("5", "FIXED", "7"),
                ("6", "FIXED", "9"),
                ("7", "FIXED", "100"),
            ] {
                assert_eq!(
                    plan.bindings
                        .get(position)
                        .map(|binding| (binding.binding_type.as_str(), binding.value.as_str())),
                    Some((binding_type, value))
                );
            }
            assert_eq!(plan.pushdown.axis_filters, 3);
            assert_eq!(plan.pushdown.predicate_filters, 3);
            assert!(plan.pushdown.all_predicates_pushed_down);

            let mut default_projection = request.clone();
            default_projection.select.clear();
            let plan = plan_dataset_query(
                &manifest,
                &columns,
                &built_in_operator_catalog(),
                &default_projection,
            )
            .map_err(|refusals| format!("default projection was refused: {refusals:?}"))?;
            assert!(plan.sql.starts_with(
                "SELECT \"ACCOUNT_ID\", \"ACCOUNTID\", \"EVENT_DATE\", \"EVENTDATE\", \"VALUE\", \"Value\" FROM "
            ));
        }
        Ok(())
    }

    #[test]
    fn ambiguous_axis_shortcuts_never_choose_by_catalog_order() -> Result<(), String> {
        for confidence in [
            RoleConfidence::Inferred,
            RoleConfidence::Confirmed,
            RoleConfidence::Overlay,
        ] {
            for reversed in [false, true] {
                for shortcut in ["entity", "from", "to"] {
                    let (mut manifest, mut columns) = multi_axis_fixture();
                    for field in &mut manifest.fields {
                        field.role_confidence = confidence;
                    }
                    if reversed {
                        manifest.fields.reverse();
                        columns.reverse();
                    }
                    let mut request = base_dataset_request(Some(100));
                    request.select = vec!["VALUE".to_owned()];
                    let (role, candidates) = match shortcut {
                        "entity" => {
                            request.entity = Some("42".to_owned());
                            ("entity_key", vec!["ACCOUNT_ID", "CUSTOMER_ID"])
                        }
                        "from" => {
                            request.from = Some("2026-01-01".to_owned());
                            ("time_index", vec!["CREATED_AT", "UPDATED_AT"])
                        }
                        _ => {
                            request.to = Some("2026-12-31".to_owned());
                            ("time_index", vec!["CREATED_AT", "UPDATED_AT"])
                        }
                    };
                    let refusals = plan_dataset_query(
                        &manifest,
                        &columns,
                        &built_in_operator_catalog(),
                        &request,
                    )
                    .err()
                    .ok_or_else(|| {
                        format!("{shortcut} silently chose an axis: {confidence:?}, {reversed}")
                    })?;
                    let refusal = refusals
                        .iter()
                        .find(|refusal| refusal.code == "FSNOW_AXIS_AMBIGUOUS")
                        .ok_or_else(|| format!("missing axis refusal: {refusals:?}"))?;
                    assert_eq!(refusal.did_you_mean, candidates);
                    assert!(refusal.message.contains(role));
                    assert!(refusal.message.contains("manifest overlay"));
                    assert!(refusal.message.contains("--filter"));
                }
            }
        }
        Ok(())
    }

    #[test]
    fn explicit_predicates_remain_available_for_multi_axis_datasets() -> Result<(), String> {
        let (manifest, columns) = multi_axis_fixture();
        let mut request = base_dataset_request(Some(100));
        request.select = vec!["VALUE".to_owned()];
        request.filter = Some(
            serde_json::from_str(
                r#"{"and":[{"column":"CUSTOMER_ID","op":"eq","value":42},{"column":"UPDATED_AT","op":"between","value":["2026-01-01","2026-12-31"]}]}"#,
            )
            .map_err(|error| error.to_string())?,
        );
        let plan = plan_dataset_query(&manifest, &columns, &built_in_operator_catalog(), &request)
            .map_err(|refusals| format!("explicit columns were refused: {refusals:?}"))?;
        assert_eq!(
            plan.sql,
            "SELECT \"VALUE\" FROM \"ANALYTICS\".\"PUBLIC\".\"EVENTS_DAILY\" WHERE (\"CUSTOMER_ID\" = ? AND \"UPDATED_AT\" BETWEEN ? AND ?) LIMIT ?"
        );
        assert_eq!(plan.pushdown.axis_filters, 0);
        assert_eq!(plan.pushdown.predicate_filters, 2);
        assert!(plan.pushdown.all_predicates_pushed_down);
        assert_eq!(
            plan.bindings
                .values()
                .map(|binding| (binding.binding_type.as_str(), binding.value.as_str()))
                .collect::<Vec<_>>(),
            vec![
                ("FIXED", "42"),
                ("TEXT", "2026-01-01"),
                ("TEXT", "2026-12-31"),
                ("FIXED", "100"),
            ]
        );
        Ok(())
    }

    #[test]
    fn manifest_overlay_resolves_axis_ambiguity_for_planned_sql() -> Result<(), String> {
        use crate::overlay::{apply_dataset_overlay, overlay_for, parse_overlay};

        let overlay = parse_overlay(
            r#"
[[datasets]]
id = "events_daily"

[[datasets.fields]]
column = "CUSTOMER_ID"
role = "entity_key"

[[datasets.fields]]
column = "UPDATED_AT"
role = "time_index"
"#,
        )
        .map_err(|error| error.message())?;
        let (mut manifest, columns) = multi_axis_fixture();
        let mut request = base_dataset_request(Some(100));
        request.select = vec!["VALUE".to_owned()];
        request.entity = Some("42".to_owned());
        request.from = Some("2026-01-01".to_owned());
        request.to = Some("2026-12-31".to_owned());
        assert!(
            plan_dataset_query(&manifest, &columns, &built_in_operator_catalog(), &request)
                .is_err()
        );

        let entry = overlay_for(&overlay, &manifest)
            .ok_or_else(|| "the overlay did not select the dataset".to_owned())?;
        apply_dataset_overlay(&mut manifest, entry).map_err(|error| error.message())?;
        let plan = plan_dataset_query(&manifest, &columns, &built_in_operator_catalog(), &request)
            .map_err(|refusals| format!("resolved axes were refused: {refusals:?}"))?;
        assert_eq!(
            plan.sql,
            "SELECT \"VALUE\" FROM \"ANALYTICS\".\"PUBLIC\".\"EVENTS_DAILY\" WHERE \"CUSTOMER_ID\" = ? AND \"UPDATED_AT\" >= ? AND \"UPDATED_AT\" <= ? LIMIT ?"
        );
        assert_eq!(plan.pushdown.axis_filters, 3);
        assert_eq!(
            plan.bindings
                .values()
                .map(|binding| (binding.binding_type.as_str(), binding.value.as_str()))
                .collect::<Vec<_>>(),
            vec![
                ("FIXED", "42"),
                ("TEXT", "2026-01-01"),
                ("TEXT", "2026-12-31"),
                ("FIXED", "100"),
            ]
        );
        Ok(())
    }

    fn multi_axis_fixture() -> (DatasetManifest, Vec<ColumnCatalogEntry>) {
        let mut manifest = fixture_manifest("events_daily");
        manifest.fields = vec![
            field("ACCOUNT_ID", FieldRole::EntityKey, DtypeClass::String),
            field("CUSTOMER_ID", FieldRole::EntityKey, DtypeClass::Number),
            field("CREATED_AT", FieldRole::TimeIndex, DtypeClass::Timestamp),
            field("UPDATED_AT", FieldRole::TimeIndex, DtypeClass::Timestamp),
            field("VALUE", FieldRole::Feature, DtypeClass::Number),
        ];
        for field in &mut manifest.fields {
            field.role_confidence = RoleConfidence::Inferred;
        }
        let columns = vec![
            column("events_daily", "ACCOUNT_ID", 1, "TEXT", DtypeClass::String),
            column(
                "events_daily",
                "CUSTOMER_ID",
                2,
                "NUMBER",
                DtypeClass::Number,
            ),
            column(
                "events_daily",
                "CREATED_AT",
                3,
                "TIMESTAMP_NTZ",
                DtypeClass::Timestamp,
            ),
            column(
                "events_daily",
                "UPDATED_AT",
                4,
                "TIMESTAMP_NTZ",
                DtypeClass::Timestamp,
            ),
            column("events_daily", "VALUE", 5, "NUMBER", DtypeClass::Number),
        ];
        (manifest, columns)
    }

    #[test]
    fn ambiguous_column_names_are_refused_in_projection_predicates_and_axes() -> Result<(), String>
    {
        for surface in ["projection", "predicate", "entity_key", "time_index"] {
            let (mut manifest, columns) = colliding_column_fixture();
            let mut request = base_dataset_request(Some(100));
            request.select = vec!["VALUE".to_owned()];
            let candidates = if surface == "time_index" {
                vec!["EVENTDATE".to_owned(), "EVENT_DATE".to_owned()]
            } else {
                vec!["ACCOUNTID".to_owned(), "ACCOUNT_ID".to_owned()]
            };
            match surface {
                "projection" => request.select = vec!["account-id".to_owned()],
                "predicate" => {
                    request.filter = Some(PredicateAst::Leaf(LeafPredicate::new(
                        "account-id",
                        "eq",
                        json!(123),
                    )));
                }
                role => {
                    let (role, column) = if role == "entity_key" {
                        request.entity = Some("123".to_owned());
                        (FieldRole::EntityKey, "account id")
                    } else {
                        request.from = Some("2024-01-01".to_owned());
                        (FieldRole::TimeIndex, "event date")
                    };
                    let field = manifest
                        .fields
                        .iter_mut()
                        .find(|field| field.role == role)
                        .ok_or_else(|| "fixture axis is missing".to_owned())?;
                    field.column = column.to_owned();
                }
            }
            let refusals =
                plan_dataset_query(&manifest, &columns, &built_in_operator_catalog(), &request)
                    .err()
                    .ok_or_else(|| format!("ambiguous {surface} was silently accepted"))?;
            assert!(
                refusals.iter().any(|refusal| {
                    refusal.code == "FSNOW_COLUMN_AMBIGUOUS" && refusal.did_you_mean == candidates
                }),
                "{surface}: {refusals:?}"
            );
        }
        Ok(())
    }

    #[test]
    fn unique_normalized_names_and_alias_suggestions_remain_available() -> Result<(), String> {
        let manifest = fixture_manifest("events_daily");
        let mut columns = fixture_columns("events_daily");
        columns[0].aliases.push("customer_ref".to_owned());
        let mut request = base_dataset_request(Some(100));
        request.select = ["event-date", "entityid", "Va_Lu_e"]
            .into_iter()
            .map(str::to_owned)
            .collect();
        request.filter = Some(PredicateAst::Leaf(LeafPredicate::new(
            "v a l u e",
            "gt",
            json!(7),
        )));
        let plan = plan_dataset_query(&manifest, &columns, &built_in_operator_catalog(), &request)
            .map_err(|refusals| format!("unique shorthand was refused: {refusals:?}"))?;
        assert_eq!(
            plan.sql,
            "SELECT \"EVENT_DATE\", \"ENTITY_ID\", \"VALUE\" FROM \"ANALYTICS\".\"PUBLIC\".\"EVENTS_DAILY\" WHERE \"VALUE\" > ? LIMIT ?"
        );

        // Aliases guide a correction; they do not silently become SQL names.
        request.select = vec!["customer_ref".to_owned()];
        let refusals =
            plan_dataset_query(&manifest, &columns, &built_in_operator_catalog(), &request)
                .err()
                .ok_or_else(|| "an alias was silently accepted as a column".to_owned())?;
        assert!(refusals.iter().any(|refusal| {
            refusal.code == "FSNOW_COLUMN_UNKNOWN"
                && refusal.did_you_mean.contains(&"ENTITY_ID".to_owned())
        }));
        Ok(())
    }

    #[test]
    fn default_projection_cannot_silently_drop_unresolved_manifest_fields() {
        for (name, code) in [
            ("MISSING", "FSNOW_COLUMN_UNKNOWN"),
            ("account-id", "FSNOW_COLUMN_AMBIGUOUS"),
        ] {
            let (mut manifest, columns) = colliding_column_fixture();
            manifest.fields[0].column = name.to_owned();
            let result = plan_dataset_query(
                &manifest,
                &columns,
                &built_in_operator_catalog(),
                &base_dataset_request(Some(100)),
            );
            assert!(
                matches!(result, Err(refusals) if refusals.iter().any(|refusal| refusal.code == code)),
                "the default projection must refuse {name:?}"
            );
        }
    }

    fn colliding_column_fixture() -> (DatasetManifest, Vec<ColumnCatalogEntry>) {
        let mut manifest = fixture_manifest("events_daily");
        manifest.fields = vec![
            field("ACCOUNT_ID", FieldRole::Feature, DtypeClass::Number),
            field("ACCOUNTID", FieldRole::EntityKey, DtypeClass::String),
            field("EVENT_DATE", FieldRole::Feature, DtypeClass::Number),
            field("EVENTDATE", FieldRole::TimeIndex, DtypeClass::Date),
            field("VALUE", FieldRole::Feature, DtypeClass::Number),
            field("Value", FieldRole::Feature, DtypeClass::String),
        ];
        let columns = vec![
            column(
                "events_daily",
                "ACCOUNT_ID",
                1,
                "NUMBER",
                DtypeClass::Number,
            ),
            column("events_daily", "ACCOUNTID", 2, "TEXT", DtypeClass::String),
            column(
                "events_daily",
                "EVENT_DATE",
                3,
                "NUMBER",
                DtypeClass::Number,
            ),
            column("events_daily", "EVENTDATE", 4, "DATE", DtypeClass::Date),
            column("events_daily", "VALUE", 5, "NUMBER", DtypeClass::Number),
            column("events_daily", "Value", 6, "TEXT", DtypeClass::String),
        ];
        (manifest, columns)
    }

    #[test]
    fn time_travel_timestamp_literal_escapes_backslash_and_quote() {
        // Snowflake AT | BEFORE docs consulted 2026-06-25:
        // https://docs.snowflake.com/en/sql-reference/constructs/at-before
        // TIMESTAMP must be a constant expression, so as_of is a cast literal,
        // not a SQL API bind placeholder.
        assert_eq!(
            time_travel_timestamp_literal("2024-12-31T23:59:59Z\\' OR 1=1 --"),
            "'2024-12-31T23:59:59Z\\\\'' OR 1=1 --'::TIMESTAMP_TZ"
        );
    }

    #[test]
    fn identifier_quoting_contains_identifier_injection() {
        let mut manifest = fixture_manifest("events_daily");
        manifest.database = "ANA\"LYTICS".to_owned();
        manifest.object = "EVENTS\"; DROP TABLE X; --".to_owned();
        let mut columns = fixture_columns("events_daily");
        for column in &mut columns {
            column.database.clone_from(&manifest.database);
            column.object.clone_from(&manifest.object);
        }
        let request = base_dataset_request(Some(10));

        let plan = plan_dataset_query(&manifest, &columns, &built_in_operator_catalog(), &request);

        assert!(plan.is_ok());
        if let Ok(plan) = plan {
            assert!(
                plan.sql
                    .contains("FROM \"ANA\"\"LYTICS\".\"PUBLIC\".\"EVENTS\"\"; DROP TABLE X; --\"")
            );
            assert!(plan.sql.ends_with(" LIMIT ?"));
            assert_eq!(
                plan.bindings.get("1").map(|binding| binding.value.as_str()),
                Some("10")
            );
        }
    }

    #[test]
    fn large_interactive_dataset_plan_requires_export_or_confirmation() {
        let mut request = base_dataset_request(Some(DEFAULT_MAX_RESULT_ROWS + 1));
        request.confirmation_token = None;
        request.export_mode = false;

        let refused = plan_dataset_query(
            &fixture_manifest("events_daily"),
            &fixture_columns("events_daily"),
            &built_in_operator_catalog(),
            &request,
        );
        assert!(matches!(
            refused,
            Err(refusals) if refusals.iter().any(|refusal| refusal.code == "FSNOW_RESULT_TOO_LARGE")
        ));

        request.confirmation_token = Some("confirm-large-result".to_owned());
        assert!(
            plan_dataset_query(
                &fixture_manifest("events_daily"),
                &fixture_columns("events_daily"),
                &built_in_operator_catalog(),
                &request,
            )
            .is_ok()
        );
    }

    #[test]
    fn unsupported_catalog_operator_is_refused_not_silently_dropped() {
        let mut operators = built_in_operator_catalog();
        operators.push(OperatorCatalogEntry {
            id: "adapter_only_numeric".to_owned(),
            arity: OperatorArity::Exact { count: 1 },
            accepted_dtype_classes: vec![DtypeClass::Number],
            output_dtype_rule: OutputDtypeRule::Boolean,
            refusal_code: "FSNOW_FILTER_OPERATOR_DTYPE".to_owned(),
            json_schema_contract_id: "franken_snowflake.operator.adapter_only_numeric.v1"
                .to_owned(),
        });
        let mut request = base_dataset_request(Some(100));
        request.filter = Some(PredicateAst::Compound(CompoundPredicate {
            and: vec![
                PredicateAst::Leaf(LeafPredicate::new("VALUE", "gt", json!(0))),
                PredicateAst::Leaf(LeafPredicate::new(
                    "VALUE",
                    "adapter_only_numeric",
                    json!(42),
                )),
            ],
            ..CompoundPredicate::default()
        }));

        let refused = plan_dataset_query(
            &fixture_manifest("events_daily"),
            &fixture_columns("events_daily"),
            &operators,
            &request,
        );

        assert!(matches!(
            refused,
            Err(refusals)
                if refusals.iter().any(|refusal| refusal.code == "FSNOW_FILTER_OPERATOR_UNSUPPORTED")
        ));
    }

    #[test]
    fn raw_sql_boundaries_and_side_effects_use_the_shared_lexer() -> Result<(), String> {
        for sql in [
            "SELECT $$it's$$; DELETE FROM events_daily",
            "SELECT $$it's$$; DROP TABLE events_daily",
            r#"select 'don\'t'; delete from events_daily"#,
            "select system$cancel_all_queries(1)",
            "select seq.nextval from events_daily",
            "select /* /* nested */ remaining */ 1",
            "select 'unterminated",
            "select $$unterminated",
            "select 1;;",
        ] {
            let refusals = plan_raw_sql_dry_run(&base_raw_request(sql))
                .err()
                .ok_or_else(|| format!("unsafe raw plan was accepted: {sql}"))?;
            assert!(
                refusals
                    .iter()
                    .any(|refusal| refusal.code == "FSNOW_RAW_SQL_UNSAFE"),
                "{sql}: {refusals:?}"
            );
        }
        for sql in [
            r#"select $$it's; DROP TABLE x; LIMIT 1$$ as "fetch" from events_daily"#,
            r#"select 'don\'t delete; limit 1' as value from events_daily"#,
            r#"select "drop", "LIMIT" from "events;daily""#,
            "select system$typeof(1) as value",
            "select 'seq.nextval' as value",
        ] {
            let plan = plan_raw_sql_dry_run(&base_raw_request(sql))
                .map_err(|refusals| format!("quoted data was refused: {sql}: {refusals:?}"))?;
            assert_eq!(plan.sql, format!("{sql}\nLIMIT ?"));
        }
        Ok(())
    }

    #[test]
    fn raw_row_caps_constrain_the_outer_query_after_comments() -> Result<(), String> {
        for (sql, normalized) in [
            (
                "select * from (select * from events_daily limit 1) nested",
                "select * from (select * from events_daily limit 1) nested",
            ),
            (
                "select * from events_daily where value in (select value from other_events fetch first 1 row only)",
                "select * from events_daily where value in (select value from other_events fetch first 1 row only)",
            ),
            (
                "select payload:limit, payload:fetch, payload:offset from events_daily",
                "select payload:limit, payload:fetch, payload:offset from events_daily",
            ),
            (
                "select * from events_daily -- LIMIT 999",
                "select * from events_daily -- LIMIT 999",
            ),
            (
                "select * from events_daily // FETCH 999",
                "select * from events_daily // FETCH 999",
            ),
            (
                "select * from events_daily; -- terminal comment",
                "select * from events_daily -- terminal comment",
            ),
        ] {
            let plan = plan_raw_sql_dry_run(&base_raw_request(sql))
                .map_err(|refusals| format!("{sql}: {refusals:?}"))?;
            assert_eq!(plan.sql, format!("{normalized}\nLIMIT ?"));
            assert_eq!(
                plan.bindings
                    .get("1")
                    .map(|binding| (binding.binding_type.as_str(), binding.value.as_str())),
                Some(("FIXED", "10000"))
            );
            assert_eq!(plan.bindings.len(), 1);
            assert_eq!(plan.guardrails.result_row_cap, DEFAULT_MAX_RESULT_ROWS);
        }
        Ok(())
    }

    #[test]
    fn finite_outer_limits_and_fetch_preserve_sql_and_client_caps() -> Result<(), String> {
        for sql in [
            "select * from events_daily limit 10",
            "select * from events_daily limit 0 offset 3",
            "select * from events_daily LIMIT 10 OFFSET NULL",
            "select * from events_daily fetch first 10 rows only",
            "select * from events_daily offset 3 rows fetch next 10 rows only",
            "select * from events_daily fetch 10",
            "select * from (select * from events_daily limit 1) nested limit 10 -- complete",
        ] {
            for local_cap in [None, Some(3)] {
                let mut request = base_raw_request(sql);
                request.limit = local_cap;
                let plan = plan_raw_sql_dry_run(&request)
                    .map_err(|refusals| format!("{sql}: {refusals:?}"))?;
                assert_eq!(plan.sql, sql);
                assert!(plan.bindings.is_empty());
                assert_eq!(
                    plan.guardrails.result_row_cap,
                    local_cap.unwrap_or(DEFAULT_MAX_RESULT_ROWS)
                );
                assert!(
                    !plan
                        .warnings
                        .iter()
                        .any(|warning| { warning.code == "FSNOW_UNCONSTRAINED_QUERY_ADVISORY" })
                );
            }
        }
        Ok(())
    }

    #[test]
    fn unlimited_outer_counts_are_replaced_without_changing_order_or_offset() -> Result<(), String>
    {
        for (sql, bounded) in [
            (
                "select 'NULL' as value from events_daily ORDER BY value LIMIT /* budget */ NULL OFFSET 3 -- tail",
                "select 'NULL' as value from events_daily ORDER BY value LIMIT /* budget */ ? OFFSET 3 -- tail",
            ),
            (
                "select * from events_daily limit ''",
                "select * from events_daily limit ?",
            ),
            (
                "select * from events_daily limit $$$$",
                "select * from events_daily limit ?",
            ),
            (
                "select * from events_daily ORDER BY value OFFSET 3 ROWS FETCH NEXT NULL ROWS ONLY",
                "select * from events_daily ORDER BY value OFFSET 3 ROWS FETCH NEXT ? ROWS ONLY",
            ),
            (
                "select * from events_daily FETCH FIRST '' ROW ONLY",
                "select * from events_daily FETCH FIRST ? ROW ONLY",
            ),
            (
                "select * from events_daily FETCH $$$$",
                "select * from events_daily FETCH ?",
            ),
        ] {
            for limit in [None, Some(25)] {
                let mut request = base_raw_request(sql);
                request.limit = limit;
                let plan = plan_raw_sql_dry_run(&request)
                    .map_err(|refusals| format!("{sql}: {refusals:?}"))?;
                assert_eq!(plan.sql, bounded);
                assert_eq!(plan.bindings.len(), 1);
                assert_eq!(
                    plan.bindings.get("1").map(|binding| binding.value.clone()),
                    Some(limit.unwrap_or(DEFAULT_MAX_RESULT_ROWS).to_string())
                );
            }
        }
        Ok(())
    }

    #[test]
    fn explicitly_unbounded_raw_modes_preserve_unlimited_clauses() -> Result<(), String> {
        let sql = "select * from events_daily ORDER BY value LIMIT NULL OFFSET 3";
        for export_mode in [false, true] {
            let mut request = base_raw_request(sql);
            request.export_mode = export_mode;
            if !export_mode {
                request.confirmation_token = Some("explicit-unbounded-read".to_owned());
            }
            let plan = plan_raw_sql_dry_run(&request)
                .map_err(|refusals| format!("explicit unbounded mode refused: {refusals:?}"))?;
            assert_eq!(plan.sql, sql);
            assert!(plan.bindings.is_empty());

            request.limit = Some(25);
            let bounded = plan_raw_sql_dry_run(&request)
                .map_err(|refusals| format!("explicit row cap refused: {refusals:?}"))?;
            assert_eq!(
                bounded.sql,
                "select * from events_daily ORDER BY value LIMIT ? OFFSET 3"
            );
            assert_eq!(
                bounded
                    .bindings
                    .get("1")
                    .map(|binding| binding.value.as_str()),
                Some("25")
            );
        }
        Ok(())
    }

    #[test]
    fn unsupported_outer_limit_shapes_are_refused_before_rewriting() {
        for sql in [
            "select * from events_daily OFFSET 3",
            "select * from events_daily OFFSET 3 ROWS",
            "select * from events_daily LIMIT ?",
            "select * from events_daily LIMIT -1",
            "select * from events_daily LIMIT 5 OFFSET -1",
            "select * from events_daily FETCH FIRST ? ROWS ONLY",
            "select * from events_daily LIMIT 5 FETCH FIRST 1 ROW ONLY",
            "select * from events_daily LIMIT 5 UNION ALL select * from other_events",
            "select (1",
            "select 1)",
        ] {
            assert!(
                matches!(
                    plan_raw_sql_dry_run(&base_raw_request(sql)),
                    Err(refusals) if refusals.iter().any(|refusal| refusal.code == "FSNOW_RAW_SQL_UNSAFE")
                ),
                "{sql} must not receive a guessed LIMIT rewrite"
            );
        }
    }

    #[test]
    fn raw_sql_dry_run_refuses_mutation_and_statement_chaining() {
        let mut request = base_raw_request("delete from events_daily");
        let mutation = plan_raw_sql_dry_run(&request);
        assert!(matches!(
            mutation,
            Err(refusals) if refusals[0].code == "FSNOW_RAW_SQL_UNSAFE"
        ));

        request.sql = "select * from events_daily; drop table events_daily".to_owned();
        let chained = plan_raw_sql_dry_run(&request);
        assert!(matches!(
            chained,
            Err(refusals) if refusals[0].code == "FSNOW_RAW_SQL_UNSAFE"
        ));

        for forbidden in [
            "select * from (execute immediate 'delete from x')",
            "select * from events_daily where id in (rm @stage/x)",
            "select * from events_daily where id in (undrop table x)",
        ] {
            request.sql = forbidden.to_owned();
            let refused = plan_raw_sql_dry_run(&request);
            assert!(matches!(
                refused,
                Err(refusals) if refusals[0].code == "FSNOW_RAW_SQL_UNSAFE"
            ));
        }
    }

    #[test]
    fn raw_sql_dry_run_ignores_denylisted_words_inside_literals() {
        let request =
            base_raw_request("select * from events_daily where action = 'delete; drop table x'");

        let plan = plan_raw_sql_dry_run(&request);

        assert!(plan.is_ok());
        if let Ok(plan) = plan {
            assert_eq!(
                plan.sql,
                "select * from events_daily where action = 'delete; drop table x'\nLIMIT ?"
            );
            assert_eq!(
                plan.bindings.get("1").map(|binding| binding.value.as_str()),
                Some("10000")
            );
        }
    }

    #[test]
    fn raw_sql_dry_run_ignores_denylisted_words_inside_quoted_identifiers() {
        let request = base_raw_request("select \"delete\" from events_daily limit 1");

        let plan = plan_raw_sql_dry_run(&request);

        assert!(plan.is_ok());
        if let Ok(plan) = plan {
            assert_eq!(plan.sql, "select \"delete\" from events_daily limit 1");
            assert!(plan.bindings.is_empty());
        }
    }

    #[test]
    fn raw_sql_dry_run_pushes_default_limit_and_warns() {
        let request = base_raw_request("select * from events_daily");

        let plan = plan_raw_sql_dry_run(&request);

        assert!(plan.is_ok());
        if let Ok(plan) = plan {
            assert_eq!(plan.mode, PlanMode::RawSql);
            assert_eq!(plan.sql, "select * from events_daily\nLIMIT ?");
            assert_eq!(
                plan.bindings.get("1").map(|binding| binding.value.as_str()),
                Some("10000")
            );
            assert_eq!(plan.guardrails.query_tag, "trace-raw");
            assert!(
                plan.warnings
                    .iter()
                    .any(|warning| warning.code == "FSNOW_UNCONSTRAINED_QUERY_ADVISORY")
            );
        }
    }

    #[test]
    fn plan_ids_and_structured_logs_are_deterministic() -> Result<(), serde_json::Error> {
        let request = base_dataset_request(Some(100));
        let left = plan_dataset_query(
            &fixture_manifest("events_daily"),
            &fixture_columns("events_daily"),
            &built_in_operator_catalog(),
            &request,
        );
        let right = plan_dataset_query(
            &fixture_manifest("events_daily"),
            &fixture_columns("events_daily"),
            &built_in_operator_catalog(),
            &request,
        );

        assert!(left.is_ok());
        assert!(right.is_ok());
        if let (Ok(left), Ok(right)) = (left, right) {
            assert_eq!(left.plan_id, right.plan_id);
            let log = plan_success_log_line(&left, &request.command_id, &request.trace_id);
            let line = serde_json::to_string(&log)?;
            assert!(line.contains("\"event\":\"query_plan\""));
            assert!(line.contains("\"outcome\":\"ok\""));
            assert!(line.contains("\"plan_id\""));
        }
        Ok(())
    }

    #[test]
    fn dataset_identity_ignores_generated_trace_but_pins_effective_settings() -> Result<(), String>
    {
        let plan = |request: &DatasetQueryRequest| {
            plan_dataset_query(
                &fixture_manifest("events_daily"),
                &fixture_columns("events_daily"),
                &built_in_operator_catalog(),
                request,
            )
            .map_err(|refusals| format!("dataset plan refused: {refusals:?}"))
        };
        let mut request = base_dataset_request(Some(100));
        request.warehouse = Some("WH_A".to_owned());
        request.role = Some("ANALYST".to_owned());
        request.statement_timeout_seconds = Some(5);
        let planned = plan(&request)?;
        assert_eq!(planned.guardrails.statement_timeout_seconds, 5);
        request.trace_id = "a-new-execution-trace".to_owned();
        request.command_id = "query.run".to_owned();
        let executed = plan(&request)?;
        assert_ne!(planned.guardrails.query_tag, executed.guardrails.query_tag);
        assert_eq!(planned.plan_id, executed.plan_id);

        let mut different = request.clone();
        different.statement_timeout_seconds = Some(6);
        assert_ne!(plan(&different)?.plan_id, planned.plan_id);
        different = request.clone();
        different.warehouse = Some("WH_B".to_owned());
        assert_ne!(plan(&different)?.plan_id, planned.plan_id);
        different = request.clone();
        different.role = Some("OTHER_ROLE".to_owned());
        assert_ne!(plan(&different)?.plan_id, planned.plan_id);

        // An explicit tag equal to this invocation's generated tag is still a
        // fixed policy, not permission to omit arbitrary tag values from keys.
        different = request.clone();
        different.query_tag_policy = DatasetQueryTagPolicy::Fixed(executed.guardrails.query_tag);
        let fixed = plan(&different)?;
        assert_ne!(fixed.plan_id, planned.plan_id);
        different.trace_id = "another-trace".to_owned();
        assert_eq!(plan(&different)?.plan_id, fixed.plan_id);
        different.query_tag_policy = DatasetQueryTagPolicy::Fixed("another-tag".to_owned());
        assert_ne!(plan(&different)?.plan_id, fixed.plan_id);
        different.query_tag_policy = DatasetQueryTagPolicy::Off;
        let off = plan(&different)?;
        assert!(off.guardrails.query_tag.is_empty());
        assert_ne!(off.plan_id, planned.plan_id);
        assert_ne!(off.plan_id, fixed.plan_id);

        // Raw plans retain their exact tag semantics.
        let raw = base_raw_request("SELECT 1 LIMIT 1");
        let first = plan_raw_sql_dry_run(&raw).map_err(|error| format!("{error:?}"))?;
        let mut other = raw;
        other.trace_id = "another-raw-tag".to_owned();
        let second = plan_raw_sql_dry_run(&other).map_err(|error| format!("{error:?}"))?;
        assert_ne!(first.plan_id, second.plan_id);
        Ok(())
    }

    #[test]
    fn dataset_guardrails_refuse_invalid_resolved_settings() {
        for (timeout, policy) in [
            (0, DatasetQueryTagPolicy::Generated),
            (86_401, DatasetQueryTagPolicy::Generated),
            (5, DatasetQueryTagPolicy::Fixed(String::new())),
            (5, DatasetQueryTagPolicy::Fixed("unsafe\nvalue".to_owned())),
        ] {
            let mut request = base_dataset_request(Some(100));
            request.statement_timeout_seconds = Some(timeout);
            request.query_tag_policy = policy;
            assert!(matches!(
                plan_dataset_query(
                    &fixture_manifest("events_daily"),
                    &fixture_columns("events_daily"),
                    &built_in_operator_catalog(),
                    &request,
                ),
                Err(refusals) if refusals[0].code == "FSNOW_QUERY_GUARDRAIL"
            ));
        }
    }

    #[test]
    fn distinct_predicate_values_cannot_alias_cached_query_receipts() -> Result<(), String> {
        let plan = |left: &str, right: &str| {
            let mut request = base_dataset_request(Some(100));
            request.filter = Some(PredicateAst::Compound(CompoundPredicate {
                and: vec![
                    PredicateAst::Leaf(LeafPredicate::new("ENTITY_ID", "eq", json!(left))),
                    PredicateAst::Leaf(LeafPredicate::new("ENTITY_ID", "neq", json!(right))),
                ],
                ..CompoundPredicate::default()
            }));
            plan_dataset_query(
                &fixture_manifest("events_daily"),
                &fixture_columns("events_daily"),
                &built_in_operator_catalog(),
                &request,
            )
            .map_err(|refusals| format!("predicate was refused: {refusals:?}"))
        };

        // Both pairs used to become exactly the same |position:type=value
        // byte sequence, not merely the same hash by statistical chance.
        let left = plan("a|2:TEXT=b", "c")?;
        let right = plan("a", "b|2:TEXT=c")?;
        assert_eq!(left.sql, right.sql);
        assert_ne!(left.bindings, right.bindings);

        let cache = InMemoryCache::new();
        for (index, planned) in [&left, &right].into_iter().enumerate() {
            let query_id = format!("query-{index}");
            let canonical = json!({"snowflake_query_id": query_id}).to_string();
            cache
                .append_query_receipt(QueryReceiptRecord {
                    receipt_id: format!("receipt-{index}"),
                    plan_id: planned.plan_id.clone(),
                    profile_id: "demo".to_owned(),
                    command_id: format!("command-{index}"),
                    trace_id: format!("trace-{index}"),
                    outcome_kind: "ok".to_owned(),
                    receipt_state: "completed".to_owned(),
                    statement_handle: Some(query_id.clone()),
                    snowflake_query_id: Some(query_id),
                    request_id: None,
                    row_count: Some(1),
                    receipt: VerifiedPayload {
                        address: ContentAddress::blake3(canonical.as_bytes()),
                        canonical,
                    },
                    created_at_ms: index as u64,
                })
                .map_err(|error| error.to_string())?;
        }
        for (index, planned) in [&left, &right].into_iter().enumerate() {
            let receipt = cache
                .latest_successful_receipt(&planned.plan_id)
                .map_err(|error| error.to_string())?
                .ok_or_else(|| "query receipt was lost".to_owned())?;
            assert_eq!(receipt.snowflake_query_id, Some(format!("query-{index}")));
        }
        assert_ne!(left.plan_id, right.plan_id);
        Ok(())
    }

    #[test]
    fn raw_plan_identity_frames_sql_and_profile_independently() -> Result<(), String> {
        // Terminal comments keep these queries read-only while making the old
        // SQL|profile serialization identical across the two request contexts.
        let mut first = base_raw_request("SELECT 1 LIMIT 1 --|profile");
        first.profile_fingerprint = "suffix".to_owned();
        let mut second = base_raw_request("SELECT 1 LIMIT 1 --");
        second.profile_fingerprint = "profile|suffix".to_owned();
        let first = plan_raw_sql_dry_run(&first).map_err(|e| format!("{e:?}"))?;
        let second = plan_raw_sql_dry_run(&second).map_err(|e| format!("{e:?}"))?;
        assert_ne!(first.sql, second.sql);
        assert_ne!(first.plan_id, second.plan_id);
        Ok(())
    }

    #[test]
    fn resolved_warehouse_changes_dataset_and_raw_plan_identity() -> Result<(), String> {
        let mut dataset_request = base_dataset_request(Some(100));
        let mut raw_request = base_raw_request("SELECT 1 LIMIT 100");
        let mut dataset_ids = std::collections::BTreeSet::new();
        let mut raw_ids = std::collections::BTreeSet::new();
        for warehouse in [None, Some("COMPUTE_A"), Some("COMPUTE_B")] {
            dataset_request.warehouse = warehouse.map(str::to_owned);
            raw_request.warehouse = warehouse.map(str::to_owned);
            let dataset = plan_dataset_query(
                &fixture_manifest("events_daily"),
                &fixture_columns("events_daily"),
                &built_in_operator_catalog(),
                &dataset_request,
            )
            .map_err(|e| format!("{e:?}"))?;
            let raw = plan_raw_sql_dry_run(&raw_request).map_err(|e| format!("{e:?}"))?;
            assert!(
                dataset_ids.insert(dataset.plan_id),
                "dataset warehouse omitted"
            );
            assert!(raw_ids.insert(raw.plan_id), "raw warehouse omitted");
        }
        Ok(())
    }

    fn number_predicate_plan(raw: &str, scale: u32) -> Result<QueryPlan, String> {
        let mut request = base_dataset_request(Some(100));
        request.filter = Some(serde_json::from_str(raw).map_err(|error| error.to_string())?);
        let mut columns = fixture_columns("events_daily");
        for column in &mut columns {
            if column.column == "VALUE" {
                column.precision = Some(38);
                column.scale = Some(scale);
            }
        }
        plan_dataset_query(
            &fixture_manifest("events_daily"),
            &columns,
            &built_in_operator_catalog(),
            &request,
        )
        .map_err(|refusals| format!("exact numeric predicate {raw} was refused: {refusals:?}"))
    }

    fn base_dataset_request(limit: Option<u64>) -> DatasetQueryRequest {
        DatasetQueryRequest {
            dataset_id: "events_daily".to_owned(),
            select: Vec::new(),
            entity: None,
            from: None,
            to: None,
            as_of: None,
            filter: None,
            limit,
            export_mode: false,
            confirmation_token: None,
            warehouse: None,
            profile_fingerprint: "profile:fixture".to_owned(),
            command_id: "query.plan".to_owned(),
            trace_id: "trace-dataset".to_owned(),
            ..Default::default()
        }
    }

    fn base_raw_request(sql: &str) -> RawSqlPlanRequest {
        RawSqlPlanRequest {
            sql: sql.to_owned(),
            limit: None,
            export_mode: false,
            confirmation_token: None,
            warehouse: None,
            profile_fingerprint: "profile:fixture".to_owned(),
            command_id: "query.plan".to_owned(),
            trace_id: "trace-raw".to_owned(),
        }
    }

    fn fixture_manifest(dataset_id: &str) -> DatasetManifest {
        DatasetManifest {
            id: dataset_id.to_owned(),
            profile: "demo".to_owned(),
            database: "ANALYTICS".to_owned(),
            schema: "PUBLIC".to_owned(),
            object: "EVENTS_DAILY".to_owned(),
            kind: DatasetKind::Table,
            rights_class: RightsClass::Private,
            default_limit: 1_000,
            max_rows_without_export: 50_000,
            approx_row_count: None,
            bytes: None,
            description: None,
            provenance: fixture_provenance(),
            fields: vec![
                field("ENTITY_ID", FieldRole::EntityKey, DtypeClass::String),
                field("EVENT_DATE", FieldRole::TimeIndex, DtypeClass::Date),
                field("VALUE", FieldRole::Feature, DtypeClass::Number),
            ],
        }
    }

    fn field(column: &str, role: FieldRole, dtype: DtypeClass) -> DatasetField {
        DatasetField {
            column: column.to_owned(),
            role,
            dtype,
            required: matches!(role, FieldRole::EntityKey | FieldRole::TimeIndex),
            role_confidence: RoleConfidence::Confirmed,
        }
    }

    fn fixture_columns(dataset_id: &str) -> Vec<ColumnCatalogEntry> {
        vec![
            column(dataset_id, "ENTITY_ID", 1, "TEXT", DtypeClass::String),
            column(dataset_id, "EVENT_DATE", 2, "DATE", DtypeClass::Date),
            column(dataset_id, "VALUE", 3, "NUMBER", DtypeClass::Number),
        ]
    }

    fn column(
        dataset_id: &str,
        column: &str,
        ordinal: u32,
        snowflake_type: &str,
        dtype_class: DtypeClass,
    ) -> ColumnCatalogEntry {
        ColumnCatalogEntry {
            dataset_id: dataset_id.to_owned(),
            database: "ANALYTICS".to_owned(),
            schema: "PUBLIC".to_owned(),
            object: "EVENTS_DAILY".to_owned(),
            column: column.to_owned(),
            ordinal,
            snowflake_type: snowflake_type.to_owned(),
            dtype_class,
            nullable: false,
            precision: None,
            scale: None,
            length: None,
            aliases: Vec::new(),
            comment: None,
            tags: Vec::new(),
            provenance: Some(fixture_provenance()),
        }
    }

    fn fixture_provenance() -> Provenance {
        Provenance {
            source: ProvenanceSource::Fixture,
            data_source: DataSourceClass::Fixture,
            snapshot_id: "snapshot-fixture".to_owned(),
            discovered_at: "2026-06-25T00:00:00Z".to_owned(),
            profile_fingerprint: "profile:fixture".to_owned(),
            object_fingerprint: "snowflake-object:ANALYTICS.PUBLIC.EVENTS_DAILY".to_owned(),
            command_id: "catalog.fixture".to_owned(),
            trace_id: "trace-fixture".to_owned(),
            redactions_applied: Vec::new(),
        }
    }

    #[test]
    fn raw_sql_planner_keeps_block_comments_and_literal_semicolons() -> Result<(), String> {
        let request = base_raw_request("/* read */ SELECT ';' FROM tbl; /* terminal */");
        let plan = plan_raw_sql_dry_run(&request)
            .map_err(|refusals| format!("unambiguous comments were refused: {refusals:?}"))?;
        assert_eq!(
            plan.sql,
            "/* read */ SELECT ';' FROM tbl /* terminal */\nLIMIT ?"
        );
        Ok(())
    }
}
