//! `franken-snowflake-catalog` -- catalog manifests and safe dataset planning.
//!
//! This crate owns the three-part dataset model from
//! `docs/dataset_manifest_contract.md`, validates structural predicate ASTs
//! against a column/operator catalog, compiles fixture-testable dataset query
//! plans with quoted identifiers and positional typed bindings, and turns
//! completed SQL API statement results into deterministic catalog snapshots.
//!
//! Live network I/O stays in `franken-snowflake-sqlapi`/transport. Catalog
//! discovery builds SQL API submit requests and ingests completed statement
//! results, then persists through `franken-snowflake-cache`.

pub mod diff;
pub mod discovery;
pub mod model;
pub mod navigation;
pub mod operator;
pub mod overlay;
pub mod planner;
pub mod predicate;
pub mod profile;
pub mod relations;
pub mod search;
pub mod stage_formats;

/// Crate version string.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Convenient re-exports for callers and tests.
pub mod prelude {
    pub use crate::diff::{
        CatalogDiff, CatalogDiffSummary, ColumnDiff, DatasetDiff, MetricChange, ValueChange,
        diff_snapshots,
    };
    pub use crate::discovery::{
        CatalogDiscoveryInput, CatalogDiscoverySql, CatalogDiscoveryTables, DiscoveryStatementKind,
        InformationSchemaRow, build_information_schema_requests,
        build_snapshot_from_information_schema, persist_snapshot,
    };
    pub use crate::model::{
        CatalogRelation, CatalogSnapshot, ColumnCatalogEntry, DataSourceClass, DatasetField,
        DatasetKind, DatasetManifest, DiscoveryGap, DiscoveryGapKind, DtypeClass, FieldRole,
        FileFormatEntry, ForeignKey, ForeignKeyColumnPair, ObjectRef, PrimaryKey, Provenance,
        ProvenanceSource, RightsClass, RoleConfidence, SCHEMA_VERSION, StageEntry, TagAssignment,
    };
    pub use crate::operator::{
        OperatorArity, OperatorCatalogEntry, OutputDtypeRule, built_in_operator_catalog,
        describe_operator_json_schema,
    };
    pub use crate::overlay::{
        DatasetOverlay, FieldOverlay, ManifestOverlay, OverlayError, OverlayResolver,
        apply_dataset_overlay, overlay_for, parse_overlay, resolve_overlay,
    };
    pub use crate::planner::{
        DatasetQueryRequest, PlanGuardrails, PlanMode, PlanRefusal, PlanWarning, PlannerLogLine,
        PredicatePushdownPlan, QueryPlan, RawSqlPlanRequest, TypedBinding, plan_dataset_query,
        plan_dataset_query_with_cx, plan_raw_sql_dry_run, plan_raw_sql_dry_run_with_cx,
        plan_refusal_log_line, plan_success_log_line,
    };
    pub use crate::predicate::{
        LeafPredicate, PredicateAst, PredicateRefusal, PredicateRefusalCode,
        did_you_mean_operators, validate_predicate,
    };
    pub use crate::profile::ProfileProjection;
    pub use crate::relations::{
        RelationOptions, RelationOutcome, RelationPlan, RelationSource, RelationStatement,
        apply_relation_results, plan_relation_discovery,
    };
    pub use crate::search::{
        DEFAULT_SEARCH_LIMIT, MAX_SEARCH_LIMIT, SearchField, SearchHit, SearchMatch,
        search_snapshot, search_words,
    };
    pub use crate::stage_formats::{
        DEFAULT_STAGE_FORMAT_LIMIT, MAX_STAGE_FORMAT_LIMIT, STAGE_FORMAT_DOCUMENTATION,
        STAGE_FORMAT_SOURCE, StageFormatPlan, StageFormatStatement, apply_stage_format_results,
        plan_stage_format_discovery,
    };
}
