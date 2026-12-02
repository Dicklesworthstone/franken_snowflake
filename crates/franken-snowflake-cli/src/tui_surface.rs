//! `fsnow tui --profile <profile>`: the interactive catalog browser and query
//! planner (FrankenTUI) over the local store's current catalog scopes for the
//! profile. Compiled only with the `tui` feature; the default build answers a
//! typed refusal from `tui_dispatch`.
//!
//! What runs here is offline by default: browsing the persisted snapshot and
//! planning raw SQL through the shared planner. With the `live` feature the
//! launch injects an executor, so Enter on a planned query runs it through
//! the same live path as `query run` on a background task. Progress and
//! cancellation remain interactive, and quitting waits for query cleanup.
//! Without `live`, submit logs a typed pointer to `fsnow query run`.

use std::collections::BTreeSet;
use std::io::IsTerminal;

#[cfg(feature = "live")]
use std::collections::BTreeMap;

use franken_snowflake_cache::CatalogSnapshotRecord;
use franken_snowflake_catalog::model::CatalogSnapshot;
#[cfg(feature = "live")]
use franken_snowflake_catalog::planner::TypedBinding;
use franken_snowflake_core::error::SnowflakeErrorCode;
use franken_snowflake_core::exit::ExitCode as CoreExitCode;
use franken_snowflake_tui::SnowflakeTuiApp;
#[cfg(not(feature = "live"))]
use franken_snowflake_tui::run_terminal;
#[cfg(feature = "live")]
use franken_snowflake_tui::{ExecutorLine, run_terminal_with_executor};

use crate::catalog_surface::{
    DATA_SOURCE_CACHE, DatasetLookupError, current_catalog_snapshot, dataset_lookup_error_outcome,
    store_error, typed_error,
};
use crate::local_store;
use crate::{Body, Json, Outcome, OutputFormat, base_envelope, json_object, json_string};

const COMMAND_ID: &str = "tui";
const CONTRACT_ID: &str = "fsnow.tui.launch.v1";

struct TuiCatalog {
    snapshot: CatalogSnapshot,
    record: CatalogSnapshotRecord,
    omitted_datasets: usize,
}

/// Compose all current scopes, then keep the browser tied to the newest
/// scan's account/user/role identity. A profile name can be repointed between
/// scans; older metadata from another target must not produce queries against
/// a lookalike object on the newest target.
fn current_tui_catalog(
    store: &local_store::Store,
    profile: &str,
) -> Result<Option<TuiCatalog>, DatasetLookupError> {
    let Some((mut snapshot, record)) = current_catalog_snapshot(store, profile, None, None)? else {
        return Ok(None);
    };
    let original_count = snapshot.datasets.len();
    let fingerprint = snapshot.provenance.profile_fingerprint.as_str();
    snapshot
        .datasets
        .retain(|dataset| dataset.provenance.profile_fingerprint == fingerprint);
    let omitted_datasets = original_count.saturating_sub(snapshot.datasets.len());
    {
        let dataset_ids: BTreeSet<&str> = snapshot
            .datasets
            .iter()
            .map(|dataset| dataset.id.as_str())
            .collect();
        // Columns also create browser nodes, so filtering only the manifests
        // would reintroduce an omitted target through its column inventory.
        snapshot
            .columns
            .retain(|column| dataset_ids.contains(column.dataset_id.as_str()));
    }
    Ok(Some(TuiCatalog {
        snapshot,
        record,
        omitted_datasets,
    }))
}

/// Launch the interactive session and, once it ends, report what was browsed.
pub fn launch_outcome(
    format: OutputFormat,
    request_id: String,
    profile: Option<String>,
) -> Outcome {
    let profile = profile.filter(|profile| !profile.is_empty()).or_else(|| {
        std::env::var("FRANKEN_SNOWFLAKE_DEFAULT_PROFILE")
            .ok()
            .filter(|profile| !profile.is_empty())
    });
    let Some(profile) = profile else {
        return typed_error(
            format,
            COMMAND_ID,
            CONTRACT_ID,
            request_id,
            None,
            SnowflakeErrorCode::UsageError,
            "Missing --profile for `tui`. Pass --profile <profile> or set FRANKEN_SNOWFLAKE_DEFAULT_PROFILE."
                .to_owned(),
            Vec::new(),
            vec!["franken-snowflake tui --profile <profile>".to_owned()],
            Vec::new(),
            Vec::new(),
        );
    };
    let store = match local_store::open_store() {
        Ok(store) => store,
        Err(error) => {
            return store_error(
                format,
                COMMAND_ID,
                CONTRACT_ID,
                request_id,
                Some(profile),
                &error,
            );
        }
    };
    let scan_command = format!(
        "franken-snowflake catalog scan {profile} --database <db> --schema <schema> --json"
    );
    let TuiCatalog {
        snapshot,
        record,
        omitted_datasets,
    } = match current_tui_catalog(&store, &profile) {
        Ok(Some(catalog)) => catalog,
        Ok(None) => {
            return typed_error(
                format,
                COMMAND_ID,
                CONTRACT_ID,
                request_id,
                Some(profile.clone()),
                SnowflakeErrorCode::MetadataError,
                format!(
                    "no catalog snapshot for profile `{profile}` in the local store; run a catalog scan first (needs the live feature and credentials)"
                ),
                vec![json_string("local store")],
                vec![scan_command],
                Vec::new(),
                Vec::new(),
            );
        }
        Err(error) => {
            let mut outcome =
                dataset_lookup_error_outcome(format, COMMAND_ID, CONTRACT_ID, request_id, error);
            if let Body::Envelope { envelope, .. } = &mut outcome.body {
                envelope.profile_id = Some(profile);
            }
            return outcome;
        }
    };
    if !(std::io::stdin().is_terminal() && std::io::stdout().is_terminal()) {
        return typed_error(
            format,
            COMMAND_ID,
            CONTRACT_ID,
            request_id,
            Some(profile.clone()),
            SnowflakeErrorCode::UsageError,
            "`tui` needs an interactive terminal on stdin and stdout; agents and pipelines should use the JSON surfaces instead (catalog graph, dataset inspect, query plan)."
                .to_owned(),
            Vec::new(),
            vec![
                format!("franken-snowflake catalog graph {profile} --database <db> --json"),
                "franken-snowflake dataset inspect <dataset-id> --json".to_owned(),
                "franken-snowflake query plan --profile <profile> --sql <sql> --json".to_owned(),
            ],
            Vec::new(),
            Vec::new(),
        );
    }
    let result_byte_cap = match crate::query_options::result_byte_cap(&profile, false) {
        Ok(cap) => cap,
        Err(error) => {
            return typed_error(
                format,
                COMMAND_ID,
                CONTRACT_ID,
                request_id,
                Some(profile),
                error.code,
                error.message,
                Vec::new(),
                Vec::new(),
                Vec::new(),
                Vec::new(),
            );
        }
    };
    let dataset_count = snapshot.datasets.len();
    let column_count = snapshot.columns.len();
    let mut app = SnowflakeTuiApp::from_catalog_snapshot(&snapshot);
    app.query.profile_id = Some(profile.clone());
    app.query.profile_fingerprint = snapshot.provenance.profile_fingerprint.clone();
    app.query.result_byte_cap = result_byte_cap;
    let omitted_warning = (omitted_datasets > 0).then(|| {
        format!(
            "{omitted_datasets} catalog datasets whose account, user and role cannot be matched to the newest scan were omitted; rescan their scopes for this profile"
        )
    });
    if let Some(message) = &omitted_warning {
        app.logs.push(franken_snowflake_tui::TuiLogLine {
            event: "catalog_load".to_owned(),
            outcome: "refusal".to_owned(),
            message: message.clone(),
            code: None,
        });
    }
    let run_result = {
        #[cfg(feature = "live")]
        {
            let executor = build_query_executor(
                profile.clone(),
                snapshot.provenance.profile_fingerprint.clone(),
                result_byte_cap,
            );
            run_terminal_with_executor(app, Some(executor))
        }
        #[cfg(not(feature = "live"))]
        {
            run_terminal(app)
        }
    };
    if let Err(error) = run_result {
        return typed_error(
            format,
            COMMAND_ID,
            CONTRACT_ID,
            request_id,
            Some(profile),
            SnowflakeErrorCode::Internal,
            format!("the terminal session failed: {error}"),
            Vec::new(),
            vec!["franken-snowflake doctor --json".to_owned()],
            Vec::new(),
            Vec::new(),
        );
    }
    let mut envelope = base_envelope(
        true,
        "success",
        COMMAND_ID,
        CONTRACT_ID,
        request_id,
        json_object(vec![
            ("profile_id", json_string(profile.clone())),
            ("snapshot_id", json_string(record.snapshot_id.clone())),
            (
                "source_snapshot_ids",
                Json::Array(
                    snapshot
                        .source_snapshot_ids
                        .iter()
                        .cloned()
                        .map(json_string)
                        .collect(),
                ),
            ),
            (
                "profile_fingerprint",
                json_string(snapshot.provenance.profile_fingerprint.clone()),
            ),
            (
                "omitted_datasets",
                Json::Number(i64::try_from(omitted_datasets).unwrap_or(i64::MAX)),
            ),
            (
                "datasets",
                Json::Number(i64::try_from(dataset_count).unwrap_or(i64::MAX)),
            ),
            (
                "columns",
                Json::Number(i64::try_from(column_count).unwrap_or(i64::MAX)),
            ),
            ("session", json_string("ended")),
        ]),
    );
    envelope.data_source = DATA_SOURCE_CACHE;
    envelope.profile_id = Some(profile);
    envelope.safe_next_commands = vec![
        "franken-snowflake query plan --profile <profile> --sql <sql> --json".to_owned(),
        "franken-snowflake dataset inspect <dataset-id> --json".to_owned(),
    ];
    if let Some(message) = omitted_warning {
        envelope.warnings.push(json_string(message));
        envelope.safe_next_commands.push(scan_command);
    }
    Outcome {
        status: CoreExitCode::Success,
        body: Body::Envelope { envelope, format },
    }
}

/// Omit absent positional bindings instead of passing an invalid empty
/// bindings payload to the shared live query validator.
#[cfg(feature = "live")]
fn planned_query_options(
    profile_fingerprint: &str,
    bindings: &BTreeMap<String, TypedBinding>,
    result_byte_cap: u64,
) -> Result<crate::QueryRunOptions, serde_json::Error> {
    let bindings_json = (!bindings.is_empty())
        .then(|| serde_json::to_string(bindings))
        .transpose()?;
    Ok(crate::QueryRunOptions {
        catalog_profile_fingerprint: Some(profile_fingerprint.to_owned()),
        bindings_json,
        result_byte_cap: Some(result_byte_cap),
        ..crate::QueryRunOptions::default()
    })
}

/// Build the host-side executor the TUI calls when the operator submits a
/// planned query: it drives the exact same live outcome path as `query run`
/// (on the TUI's background task), forwards the driver's events to the
/// progress pane, cancels the statement (remote cancel included) when the
/// operator raises the cancel flag, and renders compact result lines for the
/// log pane.
#[cfg(feature = "live")]
fn build_query_executor(
    profile: String,
    profile_fingerprint: String,
    result_byte_cap: u64,
) -> franken_snowflake_tui::QueryExecutor {
    std::sync::Arc::new(
        move |sql: &str,
              bindings: &BTreeMap<String, TypedBinding>,
              hooks: franken_snowflake_tui::ExecutionHooks| {
            // The planner refuses mutations before a plan exists, and this
            // closure re-checks the read-only shape so the executor itself stays
            // defense-in-depth: only a single read statement can run from here.
            if !crate::is_select_like(sql) || crate::has_multiple_statements(sql) {
                return vec![ExecutorLine {
                outcome: "refusal".to_owned(),
                message: "only a single read statement can run from the TUI; use `fsnow query write` for mutations"
                    .to_owned(),
            }];
            }
            let options =
                match planned_query_options(&profile_fingerprint, bindings, result_byte_cap) {
                    Ok(options) => options,
                    Err(_) => {
                        return vec![ExecutorLine {
                            outcome: "error".to_owned(),
                            message: "could not encode the planned query bindings".to_owned(),
                        }];
                    }
                };
            let cancel = hooks.cancel;
            let progress = std::sync::Mutex::new(hooks.progress);
            let polls_used = std::sync::atomic::AtomicU32::new(0);
            let mut outcome = crate::live::with_external_cancel(
                std::sync::Arc::new(move || cancel.load(std::sync::atomic::Ordering::SeqCst)),
                || {
                    crate::live::with_progress_sink(
                        std::sync::Arc::new(move |event| {
                            if let franken_snowflake_sqlapi::driver::DriverEvent::Polled { polls } =
                                event
                            {
                                polls_used.store(*polls, std::sync::atomic::Ordering::SeqCst);
                            }
                            let current_polls =
                                polls_used.load(std::sync::atomic::Ordering::SeqCst);
                            if let (Some(tick), Ok(progress)) = (
                                progress_tick_with_polls(event, current_polls),
                                progress.lock(),
                            ) {
                                let _ = progress.send(tick);
                            }
                        }),
                        || {
                            crate::live::run_query_outcome(
                                OutputFormat::Json,
                                local_store::invocation_id("tui-query-run"),
                                profile.clone(),
                                sql,
                                &options,
                            )
                        },
                    )
                },
            );
            render_outcome_lines(&mut outcome)
        },
    )
}

/// A driver event as a progress-pane tick: the handle once submitted, a
/// poll budget countdown as statement status is polled, a partition and its
/// rows as each is fetched, and the partition total at the end.
#[cfg(all(test, feature = "live"))]
fn progress_tick(
    event: &franken_snowflake_sqlapi::driver::DriverEvent,
) -> Option<franken_snowflake_tui::ProgressTick> {
    let polls_used = match event {
        franken_snowflake_sqlapi::driver::DriverEvent::Polled { polls } => *polls,
        _ => 0,
    };
    progress_tick_with_polls(event, polls_used)
}

#[cfg(feature = "live")]
fn progress_tick_with_polls(
    event: &franken_snowflake_sqlapi::driver::DriverEvent,
    polls_used: u32,
) -> Option<franken_snowflake_tui::ProgressTick> {
    use franken_snowflake_sqlapi::driver::DriverEvent;
    let base_budget =
        franken_snowflake_sqlapi::lifecycle::PollPlan::default().to_query_budget(None);
    let tick = |statement_handle, partitions_total, partitions_fetched_delta, rows_delta| {
        let mut budget = base_budget;
        budget.poll_quota = budget.poll_quota.saturating_sub(polls_used);
        // Polls and credits have different units. An absent credit cap stays
        // absent instead of being synthesized from the remaining poll quota.
        franken_snowflake_tui::ProgressTick {
            statement_handle,
            partitions_total,
            partitions_fetched_delta,
            rows_delta,
            budget: franken_snowflake_tui::ProgressBudget::from_budget(&budget),
        }
    };
    match event {
        DriverEvent::Attached { statement_handle } => {
            Some(tick(Some(statement_handle.clone()), None, 0, 0))
        }
        DriverEvent::Submitted {
            statement_handle, ..
        } => Some(tick(statement_handle.clone(), None, 0, 0)),
        DriverEvent::Polled { .. } => Some(tick(None, None, 0, 0)),
        DriverEvent::PartitionFetched { rows, .. } => Some(tick(None, None, 1, *rows)),
        DriverEvent::Completed { partitions, .. } => Some(tick(None, Some(*partitions), 0, 0)),
        DriverEvent::RemoteCancel { .. } => None,
    }
}

/// Render a `query run` outcome into TUI log lines: a summary line, the typed
/// error (if any), the statement handle and receipt hash, the row counts, and
/// up to ten result rows.
#[cfg(feature = "live")]
fn render_outcome_lines(outcome: &mut Outcome) -> Vec<ExecutorLine> {
    let status = outcome.status.code();
    let rendered = match &mut outcome.body {
        // Same crate-root redaction pass the main() output path runs; the TUI
        // log pane must never receive unsanitized envelope content.
        Body::Envelope { envelope, .. } => {
            crate::sanitize_envelope(envelope);
            crate::render_json(&crate::envelope_json(envelope))
        }
        Body::Raw { data } => data.clone(),
    };
    let value: serde_json::Value =
        serde_json::from_str(&rendered).unwrap_or(serde_json::Value::Null);
    let ok = value
        .get("ok")
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false);
    let data = value.get("data").unwrap_or(&value);
    let error = value.get("error").unwrap_or(&value);
    let get_top_str = |key: &str| {
        value
            .get(key)
            .or_else(|| data.get(key))
            .and_then(serde_json::Value::as_str)
            .map(str::to_owned)
    };
    let get_err_str = |key: &str| {
        error
            .get(key)
            .or_else(|| value.get(key))
            .and_then(serde_json::Value::as_str)
            .map(str::to_owned)
    };
    let get_data_u64 = |key: &str| {
        data.get(key)
            .or_else(|| value.get(key))
            .and_then(serde_json::Value::as_u64)
    };
    let get_data_bool = |key: &str| {
        data.get(key)
            .or_else(|| value.get(key))
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(false)
    };

    let mut lines = vec![ExecutorLine {
        outcome: if ok { "ok" } else { "error" }.to_owned(),
        message: format!(
            "query run exit={} data_source={}",
            status,
            get_top_str("data_source").unwrap_or_else(|| "unspecified".to_owned())
        ),
    }];
    if !ok {
        lines.push(ExecutorLine {
            outcome: "error".to_owned(),
            message: format!(
                "{}: {}",
                get_err_str("code").unwrap_or_else(|| "unknown".to_owned()),
                get_err_str("message").unwrap_or_else(|| "no detail".to_owned())
            ),
        });
        return lines;
    }
    if let Some(handle) = get_top_str("statement_handle") {
        lines.push(ExecutorLine {
            outcome: "ok".to_owned(),
            message: format!("statement handle {handle}"),
        });
    }
    if let Some(receipt) = get_top_str("receipt_hash") {
        lines.push(ExecutorLine {
            outcome: "ok".to_owned(),
            message: format!("receipt {receipt} (fsnow receipt show {receipt})"),
        });
    }
    lines.push(ExecutorLine {
        outcome: "ok".to_owned(),
        message: format!(
            "rows returned={} of {} total{} partitions={}",
            get_data_u64("returned_rows").map_or("?".to_owned(), |n| n.to_string()),
            get_data_u64("row_count")
                .or_else(|| get_data_u64("result_row_count"))
                .map_or("?".to_owned(), |n| n.to_string()),
            if get_data_bool("truncated") {
                " (truncated)"
            } else {
                ""
            },
            get_data_u64("partition_count").map_or("?".to_owned(), |n| n.to_string()),
        ),
    });
    if let Some(rows) = data
        .get("rows")
        .or_else(|| value.get("rows"))
        .and_then(serde_json::Value::as_array)
    {
        for (index, row) in rows.iter().take(10).enumerate() {
            let cells = row
                .as_array()
                .map(|cells| {
                    cells
                        .iter()
                        .map(serde_json::Value::to_string)
                        .collect::<Vec<_>>()
                        .join(" | ")
                })
                .unwrap_or_default();
            lines.push(ExecutorLine {
                outcome: "ok".to_owned(),
                message: format!("row {:>3} | {cells}", index.saturating_add(1)),
            });
        }
    }
    lines
}

#[cfg(test)]
mod tests {
    use super::*;
    use franken_snowflake_cache::{CatalogSnapshotRecord, ContentAddress, VerifiedPayload};

    fn memory_store() -> local_store::Store {
        local_store::Store {
            cache: Box::new(franken_snowflake_cache::InMemoryCache::new()),
            backend: local_store::StoreBackend::File,
            skipped_lines: 0,
            dir: std::path::PathBuf::new(),
        }
    }

    fn persist_scope(
        store: &local_store::Store,
        id: &str,
        database: &str,
        schema: &str,
        objects: &[&str],
        fingerprint: &str,
        captured_at_ms: u64,
    ) {
        use franken_snowflake_catalog::discovery::{CatalogDiscoveryInput, persist_snapshot};
        use franken_snowflake_catalog::model::{
            CatalogDiscoveryScope, ColumnCatalogEntry, DatasetKind, DatasetManifest, DtypeClass,
            RightsClass,
        };

        let input = CatalogDiscoveryInput {
            profile_id: "tui-fixture".to_owned(),
            profile_fingerprint: fingerprint.to_owned(),
            database: Some(database.to_owned()),
            schema: Some(schema.to_owned()),
            object: None,
            snapshot_id: id.to_owned(),
            discovered_at: "2026-11-30T00:00:00Z".to_owned(),
            data_source: DataSourceClass::Fixture,
            command_id: "catalog.scan".to_owned(),
            trace_id: id.to_owned(),
            redactions_applied: Vec::new(),
        };
        let mut snapshot = CatalogSnapshot::empty(input.provenance());
        snapshot.discovery_scope = Some(CatalogDiscoveryScope {
            database: input.database.clone(),
            schema: input.schema.clone(),
            object: None,
            tables_complete: true,
            columns_complete: Some(true),
        });
        for object in objects {
            let dataset_id = format!("tui-fixture:{database}:{schema}:{object}");
            snapshot.datasets.push(DatasetManifest {
                id: dataset_id.clone(),
                profile: input.profile_id.clone(),
                database: database.to_owned(),
                schema: schema.to_owned(),
                object: (*object).to_owned(),
                kind: DatasetKind::Table,
                rights_class: RightsClass::Restricted,
                default_limit: 100,
                max_rows_without_export: 1_000,
                approx_row_count: None,
                bytes: None,
                description: None,
                provenance: input.provenance(),
                fields: Vec::new(),
            });
            snapshot.columns.push(ColumnCatalogEntry {
                dataset_id,
                database: database.to_owned(),
                schema: schema.to_owned(),
                object: (*object).to_owned(),
                column: "ID".to_owned(),
                ordinal: 1,
                snowflake_type: "TEXT".to_owned(),
                dtype_class: DtypeClass::String,
                nullable: true,
                precision: None,
                scale: None,
                length: None,
                aliases: Vec::new(),
                comment: None,
                tags: Vec::new(),
                provenance: Some(input.provenance()),
            });
        }
        persist_snapshot(&*store.cache, &input, &snapshot, captured_at_ms)
            .expect("persist a valid catalog scope");
    }

    fn catalog(store: &local_store::Store) -> TuiCatalog {
        match current_tui_catalog(store, "tui-fixture") {
            Ok(Some(catalog)) => catalog,
            Ok(None) => panic!("expected persisted catalog scopes"),
            Err(_) => panic!("valid catalog scopes must compose"),
        }
    }

    fn browser_objects(snapshot: &CatalogSnapshot) -> BTreeSet<String> {
        let app = SnowflakeTuiApp::from_catalog_snapshot(snapshot);
        let mut objects = BTreeSet::new();
        for database in &app.catalog.databases {
            for schema in &database.schemas {
                for table in &schema.tables {
                    assert_eq!(
                        table.columns.len(),
                        1,
                        "each fixture table has its ID column"
                    );
                    objects.insert(format!("{}.{}.{}", database.name, schema.name, table.name));
                }
            }
        }
        objects
    }

    #[test]
    fn tui_browses_current_scopes_across_databases_and_respects_rescans() {
        let store = memory_store();
        let target = "catalog-target-v1:current";
        persist_scope(&store, "a", "DB", "PUBLIC", &["OLD", "KEEP"], target, 1);
        persist_scope(&store, "b", "DB", "OTHER", &["SALES"], target, 2);
        persist_scope(&store, "c", "WAREHOUSE", "RAW", &["DEVICES"], target, 3);
        persist_scope(&store, "d", "DB", "PUBLIC", &["KEEP"], target, 4);

        let current = catalog(&store);
        assert_eq!(current.omitted_datasets, 0);
        assert_eq!(current.snapshot.provenance.profile_fingerprint, target);
        assert_eq!(
            current.snapshot.provenance.snapshot_id,
            current.record.snapshot_id
        );
        assert_eq!(
            browser_objects(&current.snapshot),
            BTreeSet::from([
                "DB.PUBLIC.KEEP".to_owned(),
                "DB.OTHER.SALES".to_owned(),
                "WAREHOUSE.RAW.DEVICES".to_owned(),
            ])
        );
        assert_eq!(
            current
                .snapshot
                .source_snapshot_ids
                .into_iter()
                .collect::<BTreeSet<_>>(),
            BTreeSet::from(["b".to_owned(), "c".to_owned(), "d".to_owned()])
        );
    }

    #[test]
    fn tui_omits_other_targets_and_their_columns_without_rebinding_them() {
        for newest_objects in [vec!["CURRENT"], Vec::new()] {
            let store = memory_store();
            persist_scope(
                &store,
                "old-target",
                "DB",
                "OLD",
                &["LEGACY"],
                "profile:tui-fixture",
                1,
            );
            persist_scope(
                &store,
                "new-target",
                "DB",
                "PUBLIC",
                &newest_objects,
                "catalog-target-v1:current",
                2,
            );
            let current = catalog(&store);
            assert_eq!(current.omitted_datasets, 1);
            assert_eq!(
                current.snapshot.provenance.profile_fingerprint, "catalog-target-v1:current",
                "an empty newest scope must not adopt an older dataset's identity"
            );
            assert_eq!(current.snapshot.columns.len(), newest_objects.len());
            let expected = newest_objects
                .iter()
                .map(|object| format!("DB.PUBLIC.{object}"))
                .collect::<BTreeSet<_>>();
            assert_eq!(browser_objects(&current.snapshot), expected);
        }
    }

    #[cfg(feature = "live")]
    #[test]
    fn finite_tui_query_plans_do_not_send_empty_bindings() {
        use franken_snowflake_tui::{TuiAction, TuiEvent};

        for sql in ["SELECT 1 LIMIT 1", "SELECT 1 FETCH FIRST 1 ROW ONLY"] {
            let mut app = SnowflakeTuiApp::default();
            app.query.sql = sql.to_owned();
            let TuiAction::PlanQuery(plan) = app.apply_event(TuiEvent::QuerySubmit) else {
                panic!("finite query must produce a TUI plan");
            };
            assert!(plan.bindings.is_empty());
            let options = planned_query_options(
                "catalog-target-v1:current",
                &plan.bindings,
                plan.guardrails.result_byte_cap,
            )
            .expect("encode the plan");
            assert!(options.bindings_json.is_none());
            assert_eq!(
                options.catalog_profile_fingerprint.as_deref(),
                Some("catalog-target-v1:current")
            );
            assert!(
                crate::query_options::resolve_bindings(
                    options.bindings_env.as_deref(),
                    options.bindings_json.as_deref(),
                    &|_| None,
                )
                .expect("shared live validation accepts the unbound plan")
                .is_none()
            );
        }
    }

    #[cfg(feature = "live")]
    #[test]
    fn tui_default_limit_bindings_survive_shared_live_validation() {
        use franken_snowflake_tui::{TuiAction, TuiEvent};

        let mut app = SnowflakeTuiApp::default();
        let TuiAction::PlanQuery(plan) = app.apply_event(TuiEvent::QuerySubmit) else {
            panic!("the default query must produce a bounded TUI plan");
        };
        assert_eq!(plan.bindings.len(), 1);
        let options = planned_query_options(
            "catalog-target-v1:current",
            &plan.bindings,
            plan.guardrails.result_byte_cap,
        )
        .expect("encode the plan");
        let bindings = crate::query_options::resolve_bindings(
            options.bindings_env.as_deref(),
            options.bindings_json.as_deref(),
            &|_| None,
        )
        .expect("shared live validation accepts the bounded plan")
        .expect("the pushed limit remains bound");
        let bound = bindings.get("1").expect("first limit binding");
        let planned = plan.bindings.get("1").expect("planned limit binding");
        assert_eq!(bound.value_type, planned.binding_type);
        assert_eq!(bound.value, planned.value);
        assert_eq!(bindings.len(), plan.bindings.len());
    }

    #[cfg(feature = "live")]
    #[test]
    fn tui_byte_budget_stays_pinned_through_shared_live_options() {
        use franken_snowflake_tui::{TuiAction, TuiEvent};

        for cap in [4096, 1_073_741_824] {
            let mut app = SnowflakeTuiApp::default();
            app.query.result_byte_cap = cap;
            let TuiAction::PlanQuery(plan) = app.apply_event(TuiEvent::QuerySubmit) else {
                panic!("configured query must produce a bounded TUI plan");
            };
            let options = planned_query_options(
                "catalog-target-v1:current",
                &plan.bindings,
                plan.guardrails.result_byte_cap,
            )
            .expect("encode the plan");
            assert_eq!(options.result_byte_cap, Some(cap));
            for profile_cap in [cap / 2, cap, cap * 2] {
                let resolved = crate::query_options::raw_execution_plan(
                    "tui-byte-budget",
                    &plan.sql,
                    &options,
                    &|key| {
                        (key == "FRANKEN_SNOWFLAKE_TUI_BYTE_BUDGET_MAX_RESULT_BYTES")
                            .then(|| profile_cap.to_string())
                    },
                )
                .expect("shared live validation accepts the byte bound");
                assert_eq!(
                    resolved["guardrails"]["result_byte_cap"],
                    cap.min(profile_cap)
                );
            }
        }
    }

    /// Bead w0i.11 + 2yqv: driver events become progress-pane ticks with
    /// poll-bounded budget countdown on `DriverEvent::Polled`.
    #[cfg(feature = "live")]
    #[test]
    fn driver_events_become_progress_ticks() {
        use franken_snowflake_sqlapi::driver::DriverEvent;
        let max_polls = franken_snowflake_sqlapi::lifecycle::PollPlan::default().max_polls;
        let submitted = progress_tick(&DriverEvent::Submitted {
            statement_handle: Some("01b2-handle".to_owned()),
            running: true,
        });
        assert_eq!(
            submitted
                .as_ref()
                .and_then(|tick| tick.statement_handle.as_deref()),
            Some("01b2-handle")
        );
        assert_eq!(
            submitted.map(|tick| tick.budget.poll_quota),
            Some(max_polls)
        );
        let polled = progress_tick(&DriverEvent::Polled { polls: 4 });
        assert_eq!(
            polled.as_ref().map(|tick| tick.budget.poll_quota),
            Some(max_polls.saturating_sub(4))
        );
        assert_eq!(
            polled.and_then(|tick| tick.budget.cost_quota),
            None,
            "the default poll plan has no credit cap; polls are not credits"
        );
        let fetched = progress_tick_with_polls(
            &DriverEvent::PartitionFetched {
                index: 2,
                rows: 40,
                bytes: 900,
            },
            4,
        );
        assert_eq!(
            fetched.map(|tick| (
                tick.partitions_fetched_delta,
                tick.rows_delta,
                tick.budget.poll_quota
            )),
            Some((1, 40, max_polls.saturating_sub(4)))
        );
        let done = progress_tick_with_polls(
            &DriverEvent::Completed {
                rows: 41,
                partitions: 3,
            },
            4,
        );
        assert_eq!(done.and_then(|tick| tick.partitions_total), Some(3));
        assert_eq!(
            progress_tick(&DriverEvent::RemoteCancel {
                statement_handle: "01b2-handle".to_owned(),
                acknowledged: true,
                detail: "cancelled".to_owned(),
            }),
            None
        );
    }

    #[cfg(feature = "live")]
    #[test]
    fn inline_partition_progress_completes_without_counting_unfetched_rows() {
        use franken_snowflake_sqlapi::driver::DriverEvent;
        use franken_snowflake_tui::{StatementPhase, StatementProgress};

        // Empty/single-partition results, a full multi-partition result, and
        // row-cap completion after a prefix. Completed.rows remains the
        // server total, so only PartitionFetched events count received rows.
        for (partition_rows, server_rows) in [
            (vec![0], 0),
            (vec![2], 2),
            (vec![2, 2, 1], 5),
            (vec![2], 5),
            (vec![2, 2], 5),
        ] {
            let mut state = StatementProgress::default();
            let mut events = vec![
                DriverEvent::Submitted {
                    statement_handle: Some("01b2-handle".to_owned()),
                    running: true,
                },
                DriverEvent::Polled { polls: 4 },
            ];
            for (index, rows) in partition_rows.iter().enumerate() {
                events.push(DriverEvent::PartitionFetched {
                    index: u32::try_from(index).unwrap_or(u32::MAX),
                    rows: *rows,
                    bytes: 100,
                });
            }
            events.push(DriverEvent::Completed {
                rows: server_rows,
                partitions: u32::try_from(partition_rows.len()).unwrap_or(u32::MAX),
            });
            let mut polls_used = 0;
            for event in events {
                if let DriverEvent::Polled { polls } = &event {
                    polls_used = *polls;
                }
                if let Some(tick) = progress_tick_with_polls(&event, polls_used) {
                    state.apply_tick(tick);
                }
            }
            assert_eq!(state.phase, StatementPhase::Complete, "{state:?}");
            assert_eq!(state.partitions_total, Some(state.partitions_fetched));
            assert_eq!(
                usize::try_from(state.partitions_fetched).unwrap_or(0),
                partition_rows.len()
            );
            assert_eq!(state.rows_streamed, partition_rows.iter().sum::<u64>());
            assert_eq!(state.statement_handle.as_deref(), Some("01b2-handle"));
            assert_eq!(
                state.budget.poll_quota,
                franken_snowflake_sqlapi::lifecycle::PollPlan::default()
                    .max_polls
                    .saturating_sub(4)
            );
            assert_eq!(state.budget.cost_quota, None);
        }
    }

    #[cfg(feature = "live")]
    #[test]
    fn render_outcome_lines_reads_envelope_data_and_error_fields() {
        let mut envelope = base_envelope(
            true,
            "success",
            "query.run",
            "fsnow.query.run.v2",
            "req-tui-render-ok".to_owned(),
            json_object(vec![
                ("returned_rows", Json::Number(2)),
                ("row_count", Json::Number(5)),
                ("truncated", Json::Bool(true)),
                ("partition_count", Json::Number(2)),
                (
                    "rows",
                    Json::Array(vec![
                        Json::Array(vec![json_string("1"), json_string("alpha")]),
                        Json::Array(vec![json_string("2"), json_string("beta")]),
                    ]),
                ),
            ]),
        );
        envelope.data_source = "live";
        envelope.profile_id = Some("prod".to_owned());
        envelope.statement_handle = Some("01b2-9999".to_owned());
        envelope.receipt_hash = Some("blake3:deadbeef".to_owned());
        let mut ok_outcome = Outcome {
            status: CoreExitCode::Success,
            body: Body::Envelope {
                envelope,
                format: OutputFormat::Json,
            },
        };
        let ok_lines = render_outcome_lines(&mut ok_outcome);
        assert_eq!(
            ok_lines[0].message, "query run exit=0 data_source=live",
            "{ok_lines:?}"
        );
        assert_eq!(ok_lines[1].message, "statement handle 01b2-9999");
        assert_eq!(
            ok_lines[2].message,
            "receipt blake3:deadbeef (fsnow receipt show blake3:deadbeef)"
        );
        assert_eq!(
            ok_lines[3].message,
            "rows returned=2 of 5 total (truncated) partitions=2"
        );
        assert_eq!(ok_lines[4].message, "row   1 | \"1\" | \"alpha\"");
        assert_eq!(ok_lines[5].message, "row   2 | \"2\" | \"beta\"");

        let mut err_outcome = typed_error(
            OutputFormat::Json,
            "query.run",
            "fsnow.query.run.v2",
            "req-tui-render-err".to_owned(),
            Some("prod".to_owned()),
            SnowflakeErrorCode::CredentialExpired,
            "PAT rejected by Snowflake".to_owned(),
            Vec::new(),
            Vec::new(),
            Vec::new(),
            Vec::new(),
        );
        let err_lines = render_outcome_lines(&mut err_outcome);
        assert_eq!(err_lines.len(), 2, "{err_lines:?}");
        assert_eq!(err_lines[1].outcome, "error");
        assert!(
            err_lines[1].message.contains("FSNOW-2004")
                && err_lines[1].message.contains("PAT rejected by Snowflake"),
            "{err_lines:?}"
        );
    }
    use franken_snowflake_catalog::model::{DataSourceClass, Provenance, ProvenanceSource};

    fn envelope(outcome: Outcome) -> serde_json::Value {
        match outcome.body {
            Body::Envelope { envelope, .. } => {
                serde_json::from_str(&crate::render_json(&crate::envelope_json(&envelope)))
                    .unwrap_or_default()
            }
            Body::Raw { data } => serde_json::from_str(&data).unwrap_or(serde_json::json!({
                "raw": data,
            })),
        }
    }

    fn seed_empty_snapshot(profile: &str) -> Result<(), String> {
        let provenance = Provenance {
            source: ProvenanceSource::Fixture,
            data_source: DataSourceClass::Fixture,
            snapshot_id: format!("snap-{profile}"),
            discovered_at: "2026-01-01T00:00:00Z".to_owned(),
            profile_fingerprint: format!("profile:{profile}"),
            object_fingerprint: "snowflake-object:DB.PUBLIC".to_owned(),
            command_id: "test".to_owned(),
            trace_id: "test".to_owned(),
            redactions_applied: Vec::new(),
        };
        let snapshot = CatalogSnapshot::empty(provenance);
        let canonical = serde_json::to_string(&snapshot).map_err(|e| format!("{e:?}"))?;
        let store = local_store::open_store().map_err(|e| format!("{e:?}"))?;
        store
            .cache
            .insert_catalog_snapshot(CatalogSnapshotRecord {
                snapshot_id: format!("snap-{profile}"),
                profile_id: profile.to_owned(),
                source_kind: "fixture".to_owned(),
                database_name: Some("DB".to_owned()),
                schema_name: Some("PUBLIC".to_owned()),
                captured_at_ms: 1_700_000_000_000,
                payload: VerifiedPayload {
                    address: ContentAddress::blake3(canonical.as_bytes()),
                    canonical,
                },
            })
            .map_err(|e| format!("{e:?}"))?;
        Ok(())
    }

    #[test]
    fn missing_profile_is_a_usage_error() {
        let env = envelope(launch_outcome(
            OutputFormat::Json,
            "req-tui-0".to_owned(),
            None,
        ));
        assert_eq!(env["ok"], false, "{env}");
        assert!(
            env["error"]["message"]
                .as_str()
                .unwrap_or("")
                .contains("Missing --profile"),
            "{env}"
        );
    }

    #[test]
    fn no_snapshot_is_a_typed_metadata_error_naming_the_scan() {
        let env = envelope(launch_outcome(
            OutputFormat::Json,
            "req-tui-1".to_owned(),
            Some("never-scanned".to_owned()),
        ));
        assert_eq!(env["ok"], false, "{env}");
        assert!(
            env["error"]["message"]
                .as_str()
                .unwrap_or("")
                .contains("no catalog snapshot"),
            "{env}"
        );
        assert!(
            env.to_string().contains("catalog scan never-scanned"),
            "{env}"
        );
    }

    #[test]
    fn without_a_terminal_the_launch_refuses_before_touching_the_screen() -> Result<(), String> {
        // Under `cargo test` stdin/stdout are pipes, so a seeded snapshot gets
        // as far as the terminal check and no further: no alternate screen,
        // no raw mode, and the process does not hang waiting for keys.
        seed_empty_snapshot("tui-demo")?;
        let env = envelope(launch_outcome(
            OutputFormat::Json,
            "req-tui-2".to_owned(),
            Some("tui-demo".to_owned()),
        ));
        assert_eq!(env["ok"], false, "{env}");
        assert_eq!(env["profile_id"], "tui-demo", "{env}");
        assert!(
            env["error"]["message"]
                .as_str()
                .unwrap_or("")
                .contains("interactive terminal"),
            "{env}"
        );
        assert!(env.to_string().contains("catalog graph tui-demo"), "{env}");
        Ok(())
    }
}
