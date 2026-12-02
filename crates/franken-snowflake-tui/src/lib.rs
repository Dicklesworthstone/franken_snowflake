//! Optional FrankenTUI surface for `franken-snowflake`.
//!
//! The crate keeps terminal rendering behind the default-off `tui` feature, but
//! the model/update layer remains testable without a real terminal. Catalog
//! browsing is derived from `franken-snowflake-catalog` snapshots, query planning
//! delegates to the existing raw SQL dry-run planner, and progress telemetry is
//! driven by the connector's Asupersync budget type via `franken-snowflake-core`.

use std::collections::BTreeMap;

use franken_snowflake_catalog::planner::plan_raw_sql_dry_run_with_byte_cap;
use franken_snowflake_catalog::prelude::{
    CatalogSnapshot, PlanRefusal, QueryPlan, RawSqlPlanRequest,
};
use franken_snowflake_core::prelude::Budget;
use serde::{Deserialize, Serialize};

/// Marker for builds that omit the optional terminal dependency graph.
pub const TUI_SURFACE_STATUS: &str = "feature-gated: enable the `tui` feature";

const DEFAULT_QUERY_LIMIT: u64 = 1_000;
const DEFAULT_COMMAND_ID: &str = "tui.query.plan";
const DEFAULT_TRACE_ID: &str = "fsnow-tui-trace";

const fn default_result_byte_cap() -> u64 {
    franken_snowflake_core::guardrails::DEFAULT_MAX_RESULT_BYTES
}

/// Browser tree derived from catalog discovery output.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CatalogTree {
    /// Databases in deterministic display order.
    pub databases: Vec<DatabaseNode>,
}

impl CatalogTree {
    /// Convert a flat catalog snapshot into a database -> schema -> table ->
    /// column tree for terminal navigation.
    #[must_use]
    pub fn from_snapshot(snapshot: &CatalogSnapshot) -> Self {
        let mut databases: BTreeMap<String, BTreeMap<String, BTreeMap<String, Vec<ColumnNode>>>> =
            BTreeMap::new();

        for dataset in &snapshot.datasets {
            databases
                .entry(dataset.database.clone())
                .or_default()
                .entry(dataset.schema.clone())
                .or_default()
                .entry(dataset.object.clone())
                .or_default();
        }

        for column in &snapshot.columns {
            databases
                .entry(column.database.clone())
                .or_default()
                .entry(column.schema.clone())
                .or_default()
                .entry(column.object.clone())
                .or_default()
                .push(ColumnNode {
                    name: column.column.clone(),
                    ordinal: column.ordinal,
                    snowflake_type: column.snowflake_type.clone(),
                    nullable: column.nullable,
                });
        }

        Self {
            databases: databases
                .into_iter()
                .map(|(name, schemas)| DatabaseNode {
                    name,
                    schemas: schemas
                        .into_iter()
                        .map(|(name, tables)| SchemaNode {
                            name,
                            tables: tables
                                .into_iter()
                                .map(|(name, mut columns)| {
                                    columns.sort_by_key(|column| column.ordinal);
                                    TableNode { name, columns }
                                })
                                .collect(),
                        })
                        .collect(),
                })
                .collect(),
        }
    }

    /// True when the catalog tree has no databases.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.databases.is_empty()
    }
}

/// Database node in the browser tree.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DatabaseNode {
    /// Exact Snowflake database identifier.
    pub name: String,
    /// Schemas under the database.
    pub schemas: Vec<SchemaNode>,
}

/// Schema node in the browser tree.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SchemaNode {
    /// Exact Snowflake schema identifier.
    pub name: String,
    /// Tables/views under the schema.
    pub tables: Vec<TableNode>,
}

/// Table or view node in the browser tree.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TableNode {
    /// Exact Snowflake object identifier.
    pub name: String,
    /// Columns under the object.
    pub columns: Vec<ColumnNode>,
}

/// Column node in the browser tree.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ColumnNode {
    /// Exact Snowflake column identifier.
    pub name: String,
    /// 1-based ordinal position.
    pub ordinal: u32,
    /// Snowflake logical type.
    pub snowflake_type: String,
    /// SQL nullability.
    pub nullable: bool,
}

/// Focusable TUI pane.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FocusPane {
    /// Catalog browser.
    #[default]
    Catalog,
    /// Raw SQL query runner.
    Query,
    /// Statement/partition progress.
    Progress,
    /// Structured activity log.
    Log,
}

impl FocusPane {
    fn next(self) -> Self {
        match self {
            Self::Catalog => Self::Query,
            Self::Query => Self::Progress,
            Self::Progress => Self::Log,
            Self::Log => Self::Catalog,
        }
    }

    fn previous(self) -> Self {
        match self {
            Self::Catalog => Self::Log,
            Self::Query => Self::Catalog,
            Self::Progress => Self::Query,
            Self::Log => Self::Progress,
        }
    }
}

/// Current depth and row selection in the catalog browser.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BrowserSelection {
    /// Selected database row.
    pub database: usize,
    /// Selected schema row.
    pub schema: usize,
    /// Selected table row.
    pub table: usize,
    /// Selected column row.
    pub column: usize,
    /// Browser depth, clamped to the current tree shape.
    pub depth: BrowserDepth,
}

impl BrowserSelection {
    fn move_down(&mut self, tree: &CatalogTree) {
        let len = self.visible_len(tree);
        if len > 0 {
            let active = self.active_index();
            self.set_active_index((active + 1).min(len - 1));
        }
    }

    fn move_up(&mut self) {
        let active = self.active_index();
        self.set_active_index(active.saturating_sub(1));
    }

    fn enter(&mut self, tree: &CatalogTree) {
        if self.visible_len(tree) == 0 {
            return;
        }
        self.depth = match self.depth {
            BrowserDepth::Databases => BrowserDepth::Schemas,
            BrowserDepth::Schemas => BrowserDepth::Tables,
            BrowserDepth::Tables => BrowserDepth::Columns,
            BrowserDepth::Columns => BrowserDepth::Columns,
        };
        self.clamp_to(tree);
    }

    fn back(&mut self, tree: &CatalogTree) {
        self.depth = match self.depth {
            BrowserDepth::Databases => BrowserDepth::Databases,
            BrowserDepth::Schemas => BrowserDepth::Databases,
            BrowserDepth::Tables => BrowserDepth::Schemas,
            BrowserDepth::Columns => BrowserDepth::Tables,
        };
        self.clamp_to(tree);
    }

    fn clamp_to(&mut self, tree: &CatalogTree) {
        self.database = clamp_index(self.database, tree.databases.len());
        self.schema = clamp_index(self.schema, self.schemas(tree).map_or(0, Vec::len));
        self.table = clamp_index(self.table, self.tables(tree).map_or(0, Vec::len));
        self.column = clamp_index(self.column, self.columns(tree).map_or(0, Vec::len));
    }

    fn active_index(&self) -> usize {
        match self.depth {
            BrowserDepth::Databases => self.database,
            BrowserDepth::Schemas => self.schema,
            BrowserDepth::Tables => self.table,
            BrowserDepth::Columns => self.column,
        }
    }

    fn set_active_index(&mut self, index: usize) {
        match self.depth {
            BrowserDepth::Databases => {
                self.database = index;
                self.schema = 0;
                self.table = 0;
                self.column = 0;
            }
            BrowserDepth::Schemas => {
                self.schema = index;
                self.table = 0;
                self.column = 0;
            }
            BrowserDepth::Tables => {
                self.table = index;
                self.column = 0;
            }
            BrowserDepth::Columns => {
                self.column = index;
            }
        }
    }

    fn visible_len(&self, tree: &CatalogTree) -> usize {
        match self.depth {
            BrowserDepth::Databases => tree.databases.len(),
            BrowserDepth::Schemas => self.schemas(tree).map_or(0, Vec::len),
            BrowserDepth::Tables => self.tables(tree).map_or(0, Vec::len),
            BrowserDepth::Columns => self.columns(tree).map_or(0, Vec::len),
        }
    }

    fn schemas<'a>(&self, tree: &'a CatalogTree) -> Option<&'a Vec<SchemaNode>> {
        tree.databases
            .get(self.database)
            .map(|database| &database.schemas)
    }

    fn tables<'a>(&self, tree: &'a CatalogTree) -> Option<&'a Vec<TableNode>> {
        self.schemas(tree)
            .and_then(|schemas| schemas.get(self.schema))
            .map(|schema| &schema.tables)
    }

    fn columns<'a>(&self, tree: &'a CatalogTree) -> Option<&'a Vec<ColumnNode>> {
        self.tables(tree)
            .and_then(|tables| tables.get(self.table))
            .map(|table| &table.columns)
    }
}

/// Catalog browser depth.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BrowserDepth {
    /// Showing databases.
    #[default]
    Databases,
    /// Showing schemas for the selected database.
    Schemas,
    /// Showing objects for the selected schema.
    Tables,
    /// Showing columns for the selected object.
    Columns,
}

/// Raw SQL editor state.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct QueryDraft {
    /// Optional non-secret profile identifier.
    pub profile_id: Option<String>,
    /// Secret-free profile fingerprint used by the planner.
    pub profile_fingerprint: String,
    /// SQL text in the runner.
    pub sql: String,
    /// Optional row limit pushed down by the planner.
    pub limit: Option<u64>,
    /// Aggregate result bytes allowed by the host profile, pinned in each plan.
    #[serde(default = "default_result_byte_cap")]
    pub result_byte_cap: u64,
    /// Optional warehouse chosen by profile resolution.
    pub warehouse: Option<String>,
}

impl Default for QueryDraft {
    fn default() -> Self {
        Self {
            profile_id: None,
            profile_fingerprint: "profile:unset".to_owned(),
            sql: "SELECT 1".to_owned(),
            limit: Some(DEFAULT_QUERY_LIMIT),
            result_byte_cap: default_result_byte_cap(),
            warehouse: None,
        }
    }
}

impl QueryDraft {
    fn to_raw_request(&self) -> RawSqlPlanRequest {
        RawSqlPlanRequest {
            sql: self.sql.clone(),
            limit: self.limit,
            export_mode: false,
            confirmation_token: None,
            warehouse: self.warehouse.clone(),
            profile_fingerprint: self.profile_fingerprint.clone(),
            command_id: DEFAULT_COMMAND_ID.to_owned(),
            trace_id: DEFAULT_TRACE_ID.to_owned(),
        }
    }
}

/// Statement lifecycle phase shown in the progress pane.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StatementPhase {
    /// No submitted statement yet.
    #[default]
    Idle,
    /// Plan accepted and ready for submission.
    Planned,
    /// Statement submitted.
    Submitted,
    /// Polling the statement handle.
    Polling,
    /// Fetching result partitions.
    FetchingPartitions,
    /// Statement completed successfully.
    Complete,
    /// Statement cancelled locally or remotely.
    Cancelled,
    /// Planner or lifecycle refusal.
    Refused,
}

/// Redaction-safe live progress model.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StatementProgress {
    /// Stable statement handle when one exists.
    pub statement_handle: Option<String>,
    /// Current lifecycle phase.
    pub phase: StatementPhase,
    /// Number of result partitions fetched.
    pub partitions_fetched: u32,
    /// Total partition count, when known.
    pub partitions_total: Option<u32>,
    /// Rows streamed into the client.
    pub rows_streamed: u64,
    /// Budget telemetry from the same Asupersync budget path as execution.
    pub budget: ProgressBudget,
}

impl Default for StatementProgress {
    fn default() -> Self {
        Self {
            statement_handle: None,
            phase: StatementPhase::Idle,
            partitions_fetched: 0,
            partitions_total: None,
            rows_streamed: 0,
            budget: ProgressBudget::from_budget(&Budget::new()),
        }
    }
}

impl StatementProgress {
    /// Apply a live tick emitted by a statement lifecycle or partition fetcher.
    pub fn apply_tick(&mut self, tick: ProgressTick) {
        if let Some(handle) = tick.statement_handle {
            self.statement_handle = Some(handle);
        }
        if let Some(total) = tick.partitions_total {
            self.partitions_total = Some(total);
        }
        self.partitions_fetched = self
            .partitions_fetched
            .saturating_add(tick.partitions_fetched_delta);
        if let Some(total) = self.partitions_total {
            self.partitions_fetched = self.partitions_fetched.min(total);
        }
        self.rows_streamed = self.rows_streamed.saturating_add(tick.rows_delta);
        self.budget = tick.budget;
        if self.phase == StatementPhase::Idle
            || self.phase == StatementPhase::Planned
            || self.phase == StatementPhase::Submitted
        {
            self.phase = StatementPhase::Polling;
        }
        if self.partitions_fetched > 0
            && (self.phase == StatementPhase::Polling || self.phase == StatementPhase::Submitted)
        {
            self.phase = StatementPhase::FetchingPartitions;
        }
        if self
            .partitions_total
            .is_some_and(|total| total == self.partitions_fetched)
            && self.phase != StatementPhase::Cancelled
            && self.phase != StatementPhase::Refused
        {
            self.phase = StatementPhase::Complete;
        }
    }
}

/// Budget details safe to render and log.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProgressBudget {
    /// Poll quota copied from the execution budget.
    pub poll_quota: u32,
    /// Cost quota copied from the execution budget.
    pub cost_quota: Option<u64>,
    /// Scheduling priority copied from the execution budget.
    pub priority: u8,
    /// Whether an absolute deadline was configured.
    pub has_deadline: bool,
}

impl ProgressBudget {
    /// Capture stable fields from the connector's Asupersync budget type.
    #[must_use]
    pub fn from_budget(budget: &Budget) -> Self {
        Self {
            poll_quota: budget.poll_quota,
            cost_quota: budget.cost_quota,
            priority: budget.priority,
            has_deadline: budget.deadline.is_some(),
        }
    }
}

/// Progress update emitted by lifecycle workers or tests.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProgressTick {
    /// Optional statement handle update.
    pub statement_handle: Option<String>,
    /// Optional known partition total update.
    pub partitions_total: Option<u32>,
    /// Fetched partition delta.
    pub partitions_fetched_delta: u32,
    /// Streamed row delta.
    pub rows_delta: u64,
    /// Current budget telemetry.
    pub budget: ProgressBudget,
}

/// Structured, secret-free TUI log line.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TuiLogLine {
    /// Event name.
    pub event: String,
    /// `ok`, `refusal`, or `progress`.
    pub outcome: String,
    /// Redaction-safe message.
    pub message: String,
    /// Optional stable code.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
}

/// Terminal-independent app model.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnowflakeTuiApp {
    /// Catalog browser data.
    pub catalog: CatalogTree,
    /// Browser selection.
    pub selection: BrowserSelection,
    /// Focused pane.
    pub focus: FocusPane,
    /// Query runner draft.
    pub query: QueryDraft,
    /// Last accepted query plan.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_plan: Option<QueryPlan>,
    /// Last planner refusals.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub last_refusals: Vec<PlanRefusal>,
    /// Live progress panel state.
    pub progress: StatementProgress,
    /// Structured UI activity.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub logs: Vec<TuiLogLine>,
}

impl Default for SnowflakeTuiApp {
    fn default() -> Self {
        Self {
            catalog: CatalogTree::default(),
            selection: BrowserSelection::default(),
            focus: FocusPane::Catalog,
            query: QueryDraft::default(),
            last_plan: None,
            last_refusals: Vec::new(),
            progress: StatementProgress::default(),
            logs: Vec::new(),
        }
    }
}

impl SnowflakeTuiApp {
    /// Construct an app model from catalog discovery output.
    #[must_use]
    pub fn from_catalog_snapshot(snapshot: &CatalogSnapshot) -> Self {
        Self {
            catalog: CatalogTree::from_snapshot(snapshot),
            ..Self::default()
        }
    }

    /// Apply one terminal-independent event.
    #[must_use]
    pub fn apply_event(&mut self, event: TuiEvent) -> TuiAction {
        match event {
            TuiEvent::NextPane => {
                self.focus = self.focus.next();
                TuiAction::None
            }
            TuiEvent::PreviousPane => {
                self.focus = self.focus.previous();
                TuiAction::None
            }
            TuiEvent::CatalogDown => {
                self.selection.move_down(&self.catalog);
                TuiAction::None
            }
            TuiEvent::CatalogUp => {
                self.selection.move_up();
                TuiAction::None
            }
            TuiEvent::CatalogEnter => {
                self.selection.enter(&self.catalog);
                TuiAction::None
            }
            TuiEvent::CatalogBack => {
                self.selection.back(&self.catalog);
                TuiAction::None
            }
            TuiEvent::QueryInput(ch) => {
                self.query.sql.push(ch);
                TuiAction::None
            }
            TuiEvent::QueryBackspace => {
                self.query.sql.pop();
                TuiAction::None
            }
            TuiEvent::QuerySubmit => self.plan_query(),
            TuiEvent::CancelStatement => self.cancel_statement(),
            TuiEvent::Progress(tick) => {
                self.progress.apply_tick(tick);
                self.logs.push(TuiLogLine {
                    event: "statement_progress".to_owned(),
                    outcome: "progress".to_owned(),
                    message: format!(
                        "{} partitions, {} rows",
                        self.progress.partitions_fetched, self.progress.rows_streamed
                    ),
                    code: None,
                });
                TuiAction::None
            }
            TuiEvent::Quit => TuiAction::Quit,
        }
    }

    /// Return deterministic text rows used by the FrankenTUI renderer and tests.
    #[must_use]
    pub fn render_lines(&self) -> Vec<String> {
        let mut lines = Vec::new();
        lines.push(format!("franken-snowflake tui | focus={:?}", self.focus));
        lines.push(format!(
            "catalog | {} databases | depth={:?}",
            self.catalog.databases.len(),
            self.selection.depth
        ));
        for row in self.browser_rows().into_iter().take(8) {
            lines.push(row);
        }
        lines.push(format!("query | {}", self.query.sql));
        if let Some(plan) = &self.last_plan {
            lines.push(format!("plan | {} | {}", plan.plan_id, plan.sql));
        }
        for refusal in &self.last_refusals {
            lines.push(format!("refusal | {} | {}", refusal.code, refusal.message));
        }
        lines.push(format!(
            "progress | {:?} | {}/{} partitions | {} rows | polls={} priority={}",
            self.progress.phase,
            self.progress.partitions_fetched,
            self.progress
                .partitions_total
                .map_or_else(|| "?".to_owned(), |total| total.to_string()),
            self.progress.rows_streamed,
            self.progress.budget.poll_quota,
            self.progress.budget.priority
        ));
        for log in self.logs.iter().rev().take(4).rev() {
            lines.push(format!(
                "log | {} | {} | {}",
                log.outcome, log.event, log.message
            ));
        }
        lines
    }

    fn plan_query(&mut self) -> TuiAction {
        let request = self.query.to_raw_request();
        match plan_raw_sql_dry_run_with_byte_cap(&request, self.query.result_byte_cap) {
            Ok(plan) => {
                self.progress = StatementProgress::default();
                self.progress.phase = StatementPhase::Planned;
                self.last_refusals.clear();
                self.last_plan = Some(plan.clone());
                self.logs.push(TuiLogLine {
                    event: "query_plan".to_owned(),
                    outcome: "ok".to_owned(),
                    message: "query plan accepted".to_owned(),
                    code: None,
                });
                TuiAction::PlanQuery(plan)
            }
            Err(refusals) => {
                self.progress = StatementProgress::default();
                self.progress.phase = StatementPhase::Refused;
                self.last_plan = None;
                self.last_refusals = refusals.clone();
                for refusal in &refusals {
                    self.logs.push(TuiLogLine {
                        event: "query_plan".to_owned(),
                        outcome: "refusal".to_owned(),
                        message: refusal.message.clone(),
                        code: Some(refusal.code.clone()),
                    });
                }
                TuiAction::Refused(refusals)
            }
        }
    }

    fn cancel_statement(&mut self) -> TuiAction {
        let Some(handle) = self.progress.statement_handle.clone() else {
            self.logs.push(TuiLogLine {
                event: "statement_cancel".to_owned(),
                outcome: "refusal".to_owned(),
                message: "no active statement handle".to_owned(),
                code: None,
            });
            return TuiAction::None;
        };

        self.progress.phase = StatementPhase::Cancelled;
        self.logs.push(TuiLogLine {
            event: "statement_cancel".to_owned(),
            outcome: "cancelled".to_owned(),
            message: "cancel requested".to_owned(),
            code: None,
        });
        TuiAction::CancelStatement(handle)
    }

    fn browser_rows(&self) -> Vec<String> {
        match self.selection.depth {
            BrowserDepth::Databases => self
                .catalog
                .databases
                .iter()
                .enumerate()
                .map(|(index, database)| {
                    format_browser_row(index == self.selection.database, &database.name)
                })
                .collect(),
            BrowserDepth::Schemas => self
                .selection
                .schemas(&self.catalog)
                .into_iter()
                .flatten()
                .enumerate()
                .map(|(index, schema)| {
                    format_browser_row(index == self.selection.schema, &schema.name)
                })
                .collect(),
            BrowserDepth::Tables => self
                .selection
                .tables(&self.catalog)
                .into_iter()
                .flatten()
                .enumerate()
                .map(|(index, table)| {
                    format_browser_row(index == self.selection.table, &table.name)
                })
                .collect(),
            BrowserDepth::Columns => self
                .selection
                .columns(&self.catalog)
                .into_iter()
                .flatten()
                .enumerate()
                .map(|(index, column)| {
                    format_browser_row(
                        index == self.selection.column,
                        &format!(
                            "{} {} nullable={}",
                            column.name, column.snowflake_type, column.nullable
                        ),
                    )
                })
                .collect(),
        }
    }
}

/// Terminal-independent app event.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum TuiEvent {
    /// Focus the next pane.
    NextPane,
    /// Focus the previous pane.
    PreviousPane,
    /// Move down in the catalog browser.
    CatalogDown,
    /// Move up in the catalog browser.
    CatalogUp,
    /// Descend one catalog level.
    CatalogEnter,
    /// Ascend one catalog level.
    CatalogBack,
    /// Append a query character.
    QueryInput(char),
    /// Remove one query character.
    QueryBackspace,
    /// Dry-run plan the query.
    QuerySubmit,
    /// Apply a progress tick.
    Progress(ProgressTick),
    /// Request cancellation of the active statement handle.
    CancelStatement,
    /// Quit the program.
    Quit,
}

/// Action requested by a model update.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TuiAction {
    /// No side effect needed.
    None,
    /// Query was accepted by the shared planner.
    PlanQuery(QueryPlan),
    /// Query was refused by the shared planner.
    Refused(Vec<PlanRefusal>),
    /// Request cancellation of a live statement handle.
    CancelStatement(String),
    /// Exit the UI.
    Quit,
}

fn clamp_index(index: usize, len: usize) -> usize {
    if len == 0 { 0 } else { index.min(len - 1) }
}

fn format_browser_row(selected: bool, label: &str) -> String {
    if selected {
        format!("> {label}")
    } else {
        format!("  {label}")
    }
}

#[cfg(feature = "tui")]
mod ftui_surface {
    use ftui::render::drawing::Draw;
    use ftui::{Cell, Cmd, Event, Frame, KeyCode, KeyEvent, KeyEventKind, Model, PackedRgba};

    use std::collections::BTreeMap;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::mpsc::{Receiver, Sender, channel};
    use std::time::Duration;

    use super::{
        FocusPane, ProgressTick, SnowflakeTuiApp, StatementPhase, TuiAction, TuiEvent, TuiLogLine,
    };
    use franken_snowflake_catalog::planner::TypedBinding;

    /// FrankenTUI message wrapper for the app model.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub enum TuiMessage {
        /// Raw key event interpreted against the current focused pane.
        Key(KeyEvent),
        /// Terminal-independent app event.
        App(TuiEvent),
        /// Runtime tick: drain the running statement's progress.
        Tick,
        /// A background query finished with these result lines.
        Executed(Vec<ExecutorLine>),
        /// Ignore key-release and unsupported terminal events.
        Ignore,
    }

    impl From<Event> for TuiMessage {
        fn from(event: Event) -> Self {
            match event {
                Event::Tick => Self::Tick,
                Event::Key(key) if key.kind == KeyEventKind::Release => Self::Ignore,
                Event::Key(key) => Self::Key(key),
                _ => Self::Ignore,
            }
        }
    }

    impl Model for SnowflakeTuiApp {
        type Message = TuiMessage;

        fn update(&mut self, msg: Self::Message) -> Cmd<Self::Message> {
            match msg {
                TuiMessage::App(TuiEvent::Quit) => Cmd::quit(),
                TuiMessage::Key(key) => match event_for_key(self.focus, key) {
                    Some(TuiEvent::Quit) => Cmd::quit(),
                    Some(event) => {
                        let _ = self.apply_event(event);
                        Cmd::none()
                    }
                    None => Cmd::none(),
                },
                TuiMessage::App(event) => {
                    let _ = self.apply_event(event);
                    Cmd::none()
                }
                TuiMessage::Tick | TuiMessage::Executed(_) | TuiMessage::Ignore => Cmd::none(),
            }
        }

        fn view(&self, frame: &mut Frame) {
            frame.clear();
            frame.set_cursor_visible(false);
            let width = frame.width();
            let height = frame.height();
            if width == 0 || height == 0 {
                return;
            }

            let base = Cell::from_char(' ')
                .with_fg(PackedRgba::rgb(220, 225, 232))
                .with_bg(PackedRgba::rgb(20, 24, 28));
            let heading = Cell::from_char(' ')
                .with_fg(PackedRgba::rgb(255, 255, 255))
                .with_bg(PackedRgba::rgb(41, 77, 97));
            let accent = Cell::from_char(' ')
                .with_fg(PackedRgba::rgb(126, 210, 164))
                .with_bg(PackedRgba::rgb(20, 24, 28));

            for y in 0..height {
                for x in 0..width {
                    frame.buffer.set_fast(x, y, base);
                }
            }

            for (row, line) in self.render_lines().iter().enumerate() {
                let y = row as u16;
                if y >= height {
                    break;
                }
                let cell = if row == 0 {
                    heading
                } else if line.starts_with("> ") || line.starts_with("plan |") {
                    accent
                } else {
                    base
                };
                frame.buffer.print_text_clipped(0, y, line, cell, width);
            }
        }
    }

    fn event_for_key(focus: FocusPane, key: KeyEvent) -> Option<TuiEvent> {
        if key.ctrl() && matches!(key.code, KeyCode::Char('c')) {
            return Some(TuiEvent::Quit);
        }

        match key.code {
            KeyCode::Tab => Some(TuiEvent::NextPane),
            KeyCode::BackTab => Some(TuiEvent::PreviousPane),
            KeyCode::Char('q') if focus != FocusPane::Query && !key.ctrl() => Some(TuiEvent::Quit),
            KeyCode::Down if focus == FocusPane::Catalog => Some(TuiEvent::CatalogDown),
            KeyCode::Up if focus == FocusPane::Catalog => Some(TuiEvent::CatalogUp),
            KeyCode::Right | KeyCode::Enter if focus == FocusPane::Catalog => {
                Some(TuiEvent::CatalogEnter)
            }
            KeyCode::Left | KeyCode::Escape if focus == FocusPane::Catalog => {
                Some(TuiEvent::CatalogBack)
            }
            KeyCode::Escape if focus == FocusPane::Progress => Some(TuiEvent::CancelStatement),
            KeyCode::Enter if focus == FocusPane::Query => Some(TuiEvent::QuerySubmit),
            KeyCode::Backspace if focus == FocusPane::Query => Some(TuiEvent::QueryBackspace),
            KeyCode::Char(ch) if focus == FocusPane::Query && !key.ctrl() => {
                Some(TuiEvent::QueryInput(ch))
            }
            _ => None,
        }
    }

    /// Public alias for the model type when the terminal feature is enabled.
    pub type FrankenSnowflakeTuiModel = SnowflakeTuiApp;

    /// Run the interactive program loop on the current terminal (crossterm
    /// backend) until the user quits, then restore the terminal.
    ///
    /// # Errors
    /// Any terminal setup or event-loop I/O error from FrankenTUI.
    pub fn run_terminal(app: SnowflakeTuiApp) -> std::io::Result<()> {
        let mut program = ftui::Program::new(app)?;
        program.run()
    }

    /// One rendered result line from an executed query.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct ExecutorLine {
        /// `"ok"`, `"error"`, or `"refusal"` — drives the progress phase.
        pub outcome: String,
        /// Redaction-safe display text.
        pub message: String,
    }

    /// What a running query gets from the TUI (bead w0i.11): a channel for
    /// live progress, and a flag the operator sets to cancel it.
    pub struct ExecutionHooks {
        /// Progress ticks for the progress pane, in order.
        pub progress: Sender<ProgressTick>,
        /// Set when the operator cancels the statement or quits while it runs.
        pub cancel: Arc<AtomicBool>,
    }

    /// Host-injected executor: runs the planned SQL through the host's live
    /// path on a background thread, reporting progress and honoring the cancel
    /// flag, and returns rendered lines for the log pane. The tui crate cannot
    /// depend on the CLI, so the CLI embeds its own closure.
    pub type QueryExecutor = Arc<
        dyn Fn(&str, &BTreeMap<String, TypedBinding>, ExecutionHooks) -> Vec<ExecutorLine>
            + Send
            + Sync,
    >;

    /// How often the progress pane is refreshed while a statement runs.
    const PROGRESS_TICK: Duration = Duration::from_millis(100);
    /// Once idle, ticks slow to this (FrankenTUI cannot stop a tick rate).
    const IDLE_TICK: Duration = Duration::from_secs(60);

    struct Running {
        progress: Receiver<ProgressTick>,
        cancel: Arc<AtomicBool>,
    }

    /// The app model plus an optional executor: identical rendering and key
    /// handling to the bare model, except a planned query is executed through
    /// the injected live path on a background task while the UI stays live:
    /// the progress pane follows the driver's events and Esc on it cancels the
    /// statement. Without an executor, submit logs a typed pointer to
    /// `fsnow query run` instead of silently doing nothing.
    pub struct ExecutorModel {
        app: SnowflakeTuiApp,
        executor: Option<QueryExecutor>,
        running: Option<Running>,
        quit_requested: bool,
    }

    impl ExecutorModel {
        /// Wrap an app model with an optional query executor.
        #[must_use]
        pub fn new(app: SnowflakeTuiApp, executor: Option<QueryExecutor>) -> Self {
            Self {
                app,
                executor,
                running: None,
                quit_requested: false,
            }
        }

        fn log(&mut self, outcome: &str, message: String) {
            self.app.logs.push(TuiLogLine {
                event: "query_run".to_owned(),
                outcome: outcome.to_owned(),
                message,
                code: None,
            });
        }

        /// Apply an operator event. While a query runs, a submit is refused
        /// before it can reset the running statement's progress, and Esc
        /// raises the cancel flag at once, even before the handle is known.
        fn apply(&mut self, event: TuiEvent) -> Cmd<TuiMessage> {
            if let Some(running) = &self.running {
                match event {
                    TuiEvent::QuerySubmit => {
                        self.log(
                            "refusal",
                            "a statement is already running; Esc on the progress pane cancels it"
                                .to_owned(),
                        );
                        return Cmd::none();
                    }
                    TuiEvent::CancelStatement => {
                        running.cancel.store(true, Ordering::SeqCst);
                        self.app.progress.phase = StatementPhase::Cancelled;
                        self.app.logs.push(TuiLogLine {
                            event: "statement_cancel".to_owned(),
                            outcome: "cancelled".to_owned(),
                            message: "cancel requested".to_owned(),
                            code: None,
                        });
                        return Cmd::none();
                    }
                    _ => {}
                }
            }
            let action = self.app.apply_event(event);
            self.act(action)
        }

        fn act(&mut self, action: TuiAction) -> Cmd<TuiMessage> {
            match action {
                TuiAction::Quit => self.request_quit(),
                TuiAction::PlanQuery(plan) => {
                    let Some(executor) = self.executor.clone() else {
                        self.log(
                            "refusal",
                            "query execution is not wired in this build (rebuild with --features \
                             live); use `fsnow query run`"
                                .to_owned(),
                        );
                        return Cmd::none();
                    };
                    if self.running.is_some() {
                        self.log(
                            "refusal",
                            "a statement is already running; Esc on the progress pane cancels it"
                                .to_owned(),
                        );
                        return Cmd::none();
                    }
                    let (progress, ticks) = channel();
                    let cancel = Arc::new(AtomicBool::new(false));
                    self.running = Some(Running {
                        progress: ticks,
                        cancel: Arc::clone(&cancel),
                    });
                    self.app.progress = super::StatementProgress::default();
                    self.app.progress.phase = StatementPhase::Submitted;
                    let hooks = ExecutionHooks { progress, cancel };
                    Cmd::batch(vec![
                        Cmd::task(move || {
                            TuiMessage::Executed(executor(plan.sql.as_str(), &plan.bindings, hooks))
                        }),
                        Cmd::tick(PROGRESS_TICK),
                    ])
                }
                TuiAction::CancelStatement(_) => {
                    if let Some(running) = &self.running {
                        running.cancel.store(true, Ordering::SeqCst);
                    }
                    Cmd::none()
                }
                _ => Cmd::none(),
            }
        }

        /// Keep the event loop alive until the executor has finished its remote
        /// cancellation and local cleanup. Exiting now would drop the result
        /// channel while the statement may still be running on Snowflake.
        fn request_quit(&mut self) -> Cmd<TuiMessage> {
            let Some(running) = &self.running else {
                return Cmd::quit();
            };
            running.cancel.store(true, Ordering::SeqCst);
            if !self.quit_requested {
                self.quit_requested = true;
                self.log(
                    "progress",
                    "quit requested; cancelling the active statement and waiting for cleanup"
                        .to_owned(),
                );
            }
            Cmd::none()
        }

        fn drain_progress(&mut self) {
            let Some(running) = &self.running else {
                return;
            };
            let ticks: Vec<ProgressTick> = running.progress.try_iter().collect();
            for tick in ticks {
                self.app.progress.apply_tick(tick);
            }
        }

        fn finish(&mut self, lines: Vec<ExecutorLine>) -> Cmd<TuiMessage> {
            self.drain_progress();
            let cancelled = self
                .running
                .take()
                .is_some_and(|running| running.cancel.load(Ordering::SeqCst));
            let failed = lines.iter().any(|line| line.outcome != "ok");
            for line in lines {
                self.log(&line.outcome, line.message);
            }
            self.app.progress.phase = if cancelled {
                StatementPhase::Cancelled
            } else if failed {
                StatementPhase::Refused
            } else {
                StatementPhase::Complete
            };
            if self.quit_requested {
                Cmd::quit()
            } else {
                Cmd::tick(IDLE_TICK)
            }
        }

        /// Read-only access to the wrapped app (test and overlay support).
        #[cfg(test)]
        #[must_use]
        pub fn app(&self) -> &SnowflakeTuiApp {
            &self.app
        }
    }

    impl Drop for ExecutorModel {
        fn drop(&mut self) {
            // Terminal I/O failures can end the loop without a Quit event.
            // Request cancellation on that path too; ordinary quits wait for
            // finish() before dropping the model.
            if let Some(running) = &self.running {
                running.cancel.store(true, Ordering::SeqCst);
            }
        }
    }

    impl Model for ExecutorModel {
        type Message = TuiMessage;

        fn update(&mut self, msg: Self::Message) -> Cmd<Self::Message> {
            match msg {
                TuiMessage::Key(key) => match event_for_key(self.app.focus, key) {
                    Some(event) => self.apply(event),
                    None => Cmd::none(),
                },
                TuiMessage::App(event) => self.apply(event),
                TuiMessage::Tick => {
                    self.drain_progress();
                    Cmd::none()
                }
                TuiMessage::Executed(lines) => self.finish(lines),
                TuiMessage::Ignore => Cmd::none(),
            }
        }

        fn view(&self, frame: &mut Frame) {
            self.app.view(frame);
        }
    }

    /// Run the interactive program loop with a host-injected query executor
    /// (the live path when the host build links it), then restore the
    /// terminal.
    ///
    /// # Errors
    /// Any terminal setup or event-loop I/O error from FrankenTUI.
    pub fn run_terminal_with_executor(
        app: SnowflakeTuiApp,
        executor: Option<QueryExecutor>,
    ) -> std::io::Result<()> {
        let model = ExecutorModel::new(app, executor);
        let mut program = ftui::Program::new(model)?;
        program.run()
    }
}

#[cfg(feature = "tui")]
pub use ftui_surface::{
    ExecutionHooks, ExecutorLine, FrankenSnowflakeTuiModel, QueryExecutor, TuiMessage,
    run_terminal, run_terminal_with_executor,
};
#[cfg(test)]
mod tests {
    use franken_snowflake_catalog::prelude::{
        CatalogSnapshot, ColumnCatalogEntry, DataSourceClass, DatasetKind, DatasetManifest,
        DtypeClass, Provenance, ProvenanceSource, RightsClass,
    };
    use franken_snowflake_core::budget::query_budget;

    use super::*;

    #[test]
    fn catalog_browser_reflects_snapshot_hierarchy() {
        let snapshot = fixture_snapshot();
        let mut app = SnowflakeTuiApp::from_catalog_snapshot(&snapshot);

        assert_eq!(app.catalog.databases[0].name, "DB1");
        assert_eq!(app.apply_event(TuiEvent::CatalogEnter), TuiAction::None);
        assert_eq!(app.selection.depth, BrowserDepth::Schemas);
        assert_eq!(app.apply_event(TuiEvent::CatalogEnter), TuiAction::None);
        assert_eq!(app.selection.depth, BrowserDepth::Tables);
        assert_eq!(app.apply_event(TuiEvent::CatalogEnter), TuiAction::None);
        assert_eq!(app.selection.depth, BrowserDepth::Columns);

        let rows = app.render_lines().join("\n");
        assert!(rows.contains("ID NUMBER nullable=false"));
        assert!(rows.contains("NAME TEXT nullable=true"));
    }

    #[test]
    fn query_runner_uses_shared_raw_sql_planner() {
        let mut app = SnowflakeTuiApp {
            query: QueryDraft {
                sql: "SELECT ID FROM DB1.PUBLIC.POSITIONS".to_owned(),
                ..QueryDraft::default()
            },
            ..SnowflakeTuiApp::default()
        };

        let action = app.apply_event(TuiEvent::QuerySubmit);

        let TuiAction::PlanQuery(plan) = action else {
            unreachable!("expected accepted raw SQL plan")
        };
        assert!(plan.sql.contains("SELECT ID FROM DB1.PUBLIC.POSITIONS"));
        assert!(plan.sql.contains("LIMIT ?"));
        assert_eq!(
            plan.bindings.get("1").map(|binding| binding.value.as_str()),
            Some("1000")
        );
        assert_eq!(app.progress.phase, StatementPhase::Planned);
        assert!(app.last_refusals.is_empty());
    }

    #[test]
    fn query_runner_pins_the_configured_byte_budget_in_plan_identity() {
        let mut app = SnowflakeTuiApp::default();
        let TuiAction::PlanQuery(default_plan) = app.apply_event(TuiEvent::QuerySubmit) else {
            panic!("default query must produce a plan");
        };
        assert_eq!(
            default_plan.guardrails.result_byte_cap,
            default_result_byte_cap()
        );
        let mut plan_ids = std::collections::BTreeSet::from([default_plan.plan_id.clone()]);
        for cap in [4096, 1_073_741_824] {
            app.query.result_byte_cap = cap;
            let TuiAction::PlanQuery(plan) = app.apply_event(TuiEvent::QuerySubmit) else {
                panic!("positive configured byte budget must produce a plan");
            };
            assert_eq!(plan.guardrails.result_byte_cap, cap);
            assert_eq!(plan.sql, default_plan.sql);
            assert_eq!(plan.bindings, default_plan.bindings);
            assert!(
                plan_ids.insert(plan.plan_id.clone()),
                "byte budget changes plan identity"
            );
            assert_eq!(app.last_plan.as_ref(), Some(&plan));
        }
    }

    #[test]
    fn query_runner_refuses_a_zero_byte_budget() {
        let mut app = SnowflakeTuiApp::default();
        app.query.result_byte_cap = 0;
        let TuiAction::Refused(refusals) = app.apply_event(TuiEvent::QuerySubmit) else {
            panic!("a zero byte budget must refuse before execution");
        };
        assert_eq!(refusals[0].code, "FSNOW_QUERY_GUARDRAIL");
        assert_eq!(app.progress.phase, StatementPhase::Refused);
        assert!(app.last_plan.is_none());
    }

    #[test]
    fn query_runner_refuses_mutation() {
        let mut app = SnowflakeTuiApp {
            query: QueryDraft {
                sql: "DROP TABLE DB1.PUBLIC.POSITIONS".to_owned(),
                ..QueryDraft::default()
            },
            ..SnowflakeTuiApp::default()
        };

        let action = app.apply_event(TuiEvent::QuerySubmit);

        let TuiAction::Refused(refusals) = action else {
            unreachable!("expected raw SQL refusal")
        };
        assert_eq!(refusals[0].code, "FSNOW_RAW_SQL_UNSAFE");
        assert_eq!(app.progress.phase, StatementPhase::Refused);
        assert!(app.last_plan.is_none());
    }

    #[test]
    fn query_submit_resets_stale_progress_before_plan_or_refusal() {
        let mut app = SnowflakeTuiApp {
            query: QueryDraft {
                sql: "SELECT ID FROM DB1.PUBLIC.POSITIONS".to_owned(),
                ..QueryDraft::default()
            },
            progress: StatementProgress {
                statement_handle: Some("old-handle".to_owned()),
                phase: StatementPhase::Complete,
                partitions_fetched: 3,
                partitions_total: Some(3),
                rows_streamed: 900,
                ..StatementProgress::default()
            },
            ..SnowflakeTuiApp::default()
        };

        assert!(matches!(
            app.apply_event(TuiEvent::QuerySubmit),
            TuiAction::PlanQuery(_)
        ));
        assert_eq!(app.progress.phase, StatementPhase::Planned);
        assert!(app.progress.statement_handle.is_none());
        assert_eq!(app.progress.partitions_fetched, 0);
        assert_eq!(app.progress.partitions_total, None);
        assert_eq!(app.progress.rows_streamed, 0);

        app.progress.statement_handle = Some("stale-cancel-target".to_owned());
        app.progress.phase = StatementPhase::Polling;
        app.progress.rows_streamed = 42;
        app.query.sql = "DELETE FROM DB1.PUBLIC.POSITIONS".to_owned();

        assert!(matches!(
            app.apply_event(TuiEvent::QuerySubmit),
            TuiAction::Refused(_)
        ));
        assert_eq!(app.progress.phase, StatementPhase::Refused);
        assert!(app.progress.statement_handle.is_none());
        assert_eq!(app.progress.rows_streamed, 0);
    }

    #[test]
    fn progress_tick_uses_budget_and_clamps_partitions() {
        let mut app = SnowflakeTuiApp::default();
        let budget = query_budget(None, 7, Some(55), 200);
        let tick = ProgressTick {
            statement_handle: Some("01abc".to_owned()),
            partitions_total: Some(2),
            partitions_fetched_delta: 5,
            rows_delta: 42,
            budget: ProgressBudget::from_budget(&budget),
        };

        assert_eq!(app.apply_event(TuiEvent::Progress(tick)), TuiAction::None);

        assert_eq!(app.progress.statement_handle.as_deref(), Some("01abc"));
        assert_eq!(app.progress.partitions_fetched, 2);
        assert_eq!(app.progress.rows_streamed, 42);
        assert_eq!(app.progress.phase, StatementPhase::Complete);
        assert_eq!(app.progress.budget.poll_quota, 7);
        assert_eq!(app.progress.budget.cost_quota, Some(55));
        assert_eq!(app.progress.budget.priority, 200);
    }

    #[test]
    fn progress_tick_transitions_to_fetching_partitions() {
        let mut app = SnowflakeTuiApp::default();
        let budget = query_budget(None, 10, None, 100);
        let tick = ProgressTick {
            statement_handle: Some("01abc".to_owned()),
            partitions_total: Some(5),
            partitions_fetched_delta: 2,
            rows_delta: 100,
            budget: ProgressBudget::from_budget(&budget),
        };

        assert_eq!(app.apply_event(TuiEvent::Progress(tick)), TuiAction::None);
        assert_eq!(app.progress.partitions_fetched, 2);
        assert_eq!(app.progress.phase, StatementPhase::FetchingPartitions);
    }

    #[test]
    fn progress_tick_preserves_refused_phase() {
        let mut app = SnowflakeTuiApp {
            progress: StatementProgress {
                statement_handle: Some("01abc".to_owned()),
                phase: StatementPhase::Refused,
                ..StatementProgress::default()
            },
            ..SnowflakeTuiApp::default()
        };
        let budget = query_budget(None, 10, None, 100);
        let tick = ProgressTick {
            statement_handle: Some("01abc".to_owned()),
            partitions_total: Some(2),
            partitions_fetched_delta: 2,
            rows_delta: 0,
            budget: ProgressBudget::from_budget(&budget),
        };

        assert_eq!(app.apply_event(TuiEvent::Progress(tick)), TuiAction::None);
        assert_eq!(app.progress.phase, StatementPhase::Refused);
    }

    #[test]
    fn cancel_statement_returns_active_handle_and_marks_cancelled() {
        let mut app = SnowflakeTuiApp {
            progress: StatementProgress {
                statement_handle: Some("01abc".to_owned()),
                phase: StatementPhase::Polling,
                ..StatementProgress::default()
            },
            ..SnowflakeTuiApp::default()
        };

        assert_eq!(
            app.apply_event(TuiEvent::CancelStatement),
            TuiAction::CancelStatement("01abc".to_owned())
        );
        assert_eq!(app.progress.phase, StatementPhase::Cancelled);
        assert!(
            app.logs
                .iter()
                .any(|log| log.event == "statement_cancel" && log.outcome == "cancelled")
        );
    }

    #[test]
    fn focus_cycles_across_expected_panes() {
        let mut app = SnowflakeTuiApp::default();

        assert_eq!(app.focus, FocusPane::Catalog);
        assert_eq!(app.apply_event(TuiEvent::NextPane), TuiAction::None);
        assert_eq!(app.focus, FocusPane::Query);
        assert_eq!(app.apply_event(TuiEvent::NextPane), TuiAction::None);
        assert_eq!(app.focus, FocusPane::Progress);
        assert_eq!(app.apply_event(TuiEvent::PreviousPane), TuiAction::None);
        assert_eq!(app.focus, FocusPane::Query);
    }

    #[cfg(feature = "tui")]
    #[test]
    fn terminal_enter_submits_query_when_query_pane_is_focused() {
        use ftui::{Event, KeyCode, KeyEvent, Model};

        let mut app = SnowflakeTuiApp {
            focus: FocusPane::Query,
            query: QueryDraft {
                sql: "SELECT ID FROM DB1.PUBLIC.POSITIONS".to_owned(),
                ..QueryDraft::default()
            },
            ..SnowflakeTuiApp::default()
        };

        let _ = app.update(TuiMessage::from(Event::Key(KeyEvent::new(KeyCode::Enter))));

        assert!(app.last_plan.is_some());
        assert_eq!(app.progress.phase, StatementPhase::Planned);
    }

    #[cfg(feature = "tui")]
    #[test]
    fn terminal_character_input_is_scoped_to_query_focus() {
        use ftui::{Event, KeyCode, KeyEvent, Model};

        let mut app = SnowflakeTuiApp::default();
        let original = app.query.sql.clone();
        let _ = app.update(TuiMessage::from(Event::Key(KeyEvent::new(KeyCode::Char(
            'X',
        )))));
        assert_eq!(app.query.sql, original);

        app.focus = FocusPane::Query;
        app.query.sql.clear();
        let _ = app.update(TuiMessage::from(Event::Key(KeyEvent::new(KeyCode::Char(
            'q',
        )))));
        assert_eq!(app.query.sql, "q");
        assert!(app.last_plan.is_none());
    }

    #[cfg(feature = "tui")]
    #[test]
    fn terminal_escape_requests_cancel_when_progress_pane_is_focused() {
        use ftui::{Event, KeyCode, KeyEvent, Model};

        let mut app = SnowflakeTuiApp {
            focus: FocusPane::Progress,
            progress: StatementProgress {
                statement_handle: Some("01abc".to_owned()),
                phase: StatementPhase::Polling,
                ..StatementProgress::default()
            },
            ..SnowflakeTuiApp::default()
        };

        let _ = app.update(TuiMessage::from(Event::Key(KeyEvent::new(KeyCode::Escape))));

        assert_eq!(app.progress.phase, StatementPhase::Cancelled);
    }

    fn fixture_snapshot() -> CatalogSnapshot {
        let provenance = Provenance {
            source: ProvenanceSource::Fixture,
            data_source: DataSourceClass::Fixture,
            snapshot_id: "snapshot-fixture".to_owned(),
            discovered_at: "1970-01-01T00:00:00Z".to_owned(),
            profile_fingerprint: "profile:fixture".to_owned(),
            object_fingerprint: "snowflake-scope:DB1.PUBLIC.POSITIONS".to_owned(),
            command_id: "catalog.scan".to_owned(),
            trace_id: "trace-fixture".to_owned(),
            redactions_applied: Vec::new(),
        };
        CatalogSnapshot {
            schema_version: "franken_snowflake.dataset_manifest.v1".to_owned(),
            provenance: provenance.clone(),
            datasets: vec![DatasetManifest {
                id: "DB1.PUBLIC.POSITIONS".to_owned(),
                profile: "fixture".to_owned(),
                database: "DB1".to_owned(),
                schema: "PUBLIC".to_owned(),
                object: "POSITIONS".to_owned(),
                kind: DatasetKind::Table,
                rights_class: RightsClass::Restricted,
                default_limit: 100,
                max_rows_without_export: 1_000,
                approx_row_count: None,
                bytes: None,
                description: None,
                provenance: provenance.clone(),
                fields: Vec::new(),
            }],
            columns: vec![
                ColumnCatalogEntry {
                    dataset_id: "DB1.PUBLIC.POSITIONS".to_owned(),
                    database: "DB1".to_owned(),
                    schema: "PUBLIC".to_owned(),
                    object: "POSITIONS".to_owned(),
                    column: "NAME".to_owned(),
                    ordinal: 2,
                    snowflake_type: "TEXT".to_owned(),
                    dtype_class: DtypeClass::String,
                    nullable: true,
                    precision: None,
                    scale: None,
                    length: Some(255),
                    aliases: Vec::new(),
                    comment: None,
                    tags: Vec::new(),
                    provenance: Some(provenance.clone()),
                },
                ColumnCatalogEntry {
                    dataset_id: "DB1.PUBLIC.POSITIONS".to_owned(),
                    database: "DB1".to_owned(),
                    schema: "PUBLIC".to_owned(),
                    object: "POSITIONS".to_owned(),
                    column: "ID".to_owned(),
                    ordinal: 1,
                    snowflake_type: "NUMBER".to_owned(),
                    dtype_class: DtypeClass::Number,
                    nullable: false,
                    precision: Some(38),
                    scale: Some(0),
                    length: None,
                    aliases: Vec::new(),
                    comment: None,
                    tags: Vec::new(),
                    provenance: Some(provenance.clone()),
                },
            ],
            operators: Vec::new(),
            ..CatalogSnapshot::empty(provenance.clone())
        }
    }

    #[cfg(feature = "tui")]
    mod executor_model {
        use std::collections::BTreeMap;

        use super::*;
        use crate::ftui_surface::{ExecutionHooks, ExecutorLine, ExecutorModel, TuiMessage};
        use franken_snowflake_catalog::planner::TypedBinding;
        use ftui::{Cmd, Model};
        use std::sync::Arc;
        use std::sync::atomic::Ordering;

        fn ok_executor() -> crate::ftui_surface::QueryExecutor {
            Arc::new(
                |sql: &str, _: &BTreeMap<String, TypedBinding>, _: ExecutionHooks| {
                    vec![ExecutorLine {
                        outcome: "ok".to_owned(),
                        message: format!("ran {sql}"),
                    }]
                },
            )
        }

        /// The background tasks a command starts, in order (the runtime would
        /// run each on its own thread and send its message back).
        fn tasks(cmd: Cmd<TuiMessage>) -> Vec<Box<dyn FnOnce() -> TuiMessage + Send>> {
            match cmd {
                Cmd::Task(_, task) => vec![task],
                Cmd::Batch(cmds) | Cmd::Sequence(cmds) => {
                    cmds.into_iter().flat_map(tasks).collect()
                }
                _ => Vec::new(),
            }
        }

        /// Submit, then run the background task and hand its message back.
        fn submit_and_finish(model: &mut ExecutorModel) {
            let cmd = model.update(TuiMessage::App(TuiEvent::QuerySubmit));
            for task in tasks(cmd) {
                let message = task();
                let _ = model.update(message);
            }
        }

        #[test]
        fn submit_runs_the_planned_query_through_the_injected_executor() -> Result<(), String> {
            let mut model = ExecutorModel::new(SnowflakeTuiApp::default(), Some(ok_executor()));
            submit_and_finish(&mut model);
            let app = model.app();
            assert_eq!(app.progress.phase, StatementPhase::Complete);
            let run_line = app
                .logs
                .iter()
                .find(|line| line.event == "query_run")
                .ok_or_else(|| "executor output logged".to_string())?;
            assert!(
                run_line.message.starts_with("ran SELECT 1"),
                "{}",
                run_line.message
            );
            Ok(())
        }

        #[test]
        fn executor_error_lines_flip_the_progress_phase_to_refused() {
            let executor: crate::ftui_surface::QueryExecutor = Arc::new(
                |sql: &str, _: &BTreeMap<String, TypedBinding>, _: ExecutionHooks| {
                    vec![
                        ExecutorLine {
                            outcome: "error".to_owned(),
                            message: format!("boom for {sql}"),
                        },
                        ExecutorLine {
                            outcome: "error".to_owned(),
                            message: "FSNOW-4001: statement failed".to_owned(),
                        },
                    ]
                },
            );
            let mut model = ExecutorModel::new(SnowflakeTuiApp::default(), Some(executor));
            submit_and_finish(&mut model);
            assert_eq!(model.app().progress.phase, StatementPhase::Refused);
            assert_eq!(
                model
                    .app()
                    .logs
                    .iter()
                    .filter(|line| line.event == "query_run")
                    .count(),
                2
            );
        }

        #[test]
        fn without_an_executor_submit_logs_a_typed_pointer_instead_of_no_op() -> Result<(), String>
        {
            let mut model = ExecutorModel::new(SnowflakeTuiApp::default(), None);
            let cmd = model.update(TuiMessage::App(TuiEvent::QuerySubmit));
            assert!(tasks(cmd).is_empty(), "nothing runs without an executor");
            let app = model.app();
            let pointer = app
                .logs
                .iter()
                .find(|line| line.event == "query_run")
                .ok_or_else(|| "not-wired pointer logged".to_string())?;
            assert_eq!(pointer.outcome, "refusal");
            assert!(
                pointer.message.contains("fsnow query run"),
                "{:?}",
                pointer.message
            );
            Ok(())
        }

        #[test]
        fn quitting_before_the_task_starts_cancels_and_waits_for_its_result() {
            use ftui::{KeyCode, KeyEvent, Modifiers};

            for (focus, quit) in [
                (FocusPane::Catalog, TuiMessage::App(TuiEvent::Quit)),
                (
                    FocusPane::Catalog,
                    TuiMessage::Key(KeyEvent::new(KeyCode::Char('q'))),
                ),
                (
                    FocusPane::Query,
                    TuiMessage::Key(
                        KeyEvent::new(KeyCode::Char('c')).with_modifiers(Modifiers::CTRL),
                    ),
                ),
            ] {
                let executor: crate::ftui_surface::QueryExecutor = Arc::new(
                    |_: &str, _: &BTreeMap<String, TypedBinding>, hooks: ExecutionHooks| {
                        assert!(
                            hooks.cancel.load(Ordering::SeqCst),
                            "quit must reach a task that has not submitted yet"
                        );
                        vec![ExecutorLine {
                            outcome: "error".to_owned(),
                            message: "cancelled before submission".to_owned(),
                        }]
                    },
                );
                let mut model = ExecutorModel::new(
                    SnowflakeTuiApp {
                        focus,
                        ..SnowflakeTuiApp::default()
                    },
                    Some(executor),
                );
                let submitted = model.update(TuiMessage::App(TuiEvent::QuerySubmit));
                let mut background = tasks(submitted);
                assert_eq!(background.len(), 1);
                assert!(matches!(model.update(quit.clone()), Cmd::None));
                assert!(matches!(model.update(quit), Cmd::None));
                assert!(matches!(
                    model.update(TuiMessage::App(TuiEvent::QuerySubmit)),
                    Cmd::None
                ));
                assert_eq!(
                    model
                        .app()
                        .logs
                        .iter()
                        .filter(|line| line.message.contains("waiting for cleanup"))
                        .count(),
                    1,
                    "repeated quit requests must not bypass cleanup or flood the log"
                );

                let finished = background.remove(0)();
                assert!(matches!(model.update(finished), Cmd::Quit));
                assert_eq!(model.app().progress.phase, StatementPhase::Cancelled);
            }
        }

        #[test]
        fn quitting_a_running_query_waits_for_remote_cleanup() {
            let (started, running) = std::sync::mpsc::channel::<ExecutionHooks>();
            let (release, released) = std::sync::mpsc::channel::<()>();
            let released = std::sync::Mutex::new(released);
            let executor: crate::ftui_surface::QueryExecutor = Arc::new(
                move |_: &str, _: &BTreeMap<String, TypedBinding>, hooks: ExecutionHooks| {
                    let cancel = Arc::clone(&hooks.cancel);
                    started.send(hooks).expect("report running query");
                    released
                        .lock()
                        .expect("cleanup gate")
                        .recv()
                        .expect("release cleanup");
                    assert!(cancel.load(Ordering::SeqCst));
                    vec![ExecutorLine {
                        outcome: "error".to_owned(),
                        message: "remote cancellation and receipt cleanup finished".to_owned(),
                    }]
                },
            );
            let mut model = ExecutorModel::new(SnowflakeTuiApp::default(), Some(executor));
            let submitted = model.update(TuiMessage::App(TuiEvent::QuerySubmit));
            let task = tasks(submitted).remove(0);
            let worker = std::thread::spawn(task);
            let hooks = running
                .recv_timeout(std::time::Duration::from_secs(5))
                .expect("the executor started");

            assert!(matches!(
                model.update(TuiMessage::App(TuiEvent::Quit)),
                Cmd::None
            ));
            assert!(hooks.cancel.load(Ordering::SeqCst));
            assert!(matches!(model.update(TuiMessage::Tick), Cmd::None));
            assert!(matches!(
                model.update(TuiMessage::App(TuiEvent::Quit)),
                Cmd::None
            ));
            assert!(!model.app().logs.iter().any(|line| {
                line.message == "remote cancellation and receipt cleanup finished"
            }));

            release.send(()).expect("release cleanup");
            let finished = worker.join().expect("executor finishes");
            assert!(matches!(model.update(finished), Cmd::Quit));
            assert!(model.app().logs.iter().any(|line| {
                line.message == "remote cancellation and receipt cleanup finished"
            }));
            assert_eq!(model.app().progress.phase, StatementPhase::Cancelled);
        }

        #[test]
        fn quitting_an_idle_model_exits_immediately() {
            let mut model = ExecutorModel::new(SnowflakeTuiApp::default(), Some(ok_executor()));
            assert!(matches!(
                model.update(TuiMessage::App(TuiEvent::Quit)),
                Cmd::Quit
            ));
        }

        #[test]
        fn dropping_the_model_requests_cancellation_after_terminal_failure() {
            let executor: crate::ftui_surface::QueryExecutor = Arc::new(
                |_: &str, _: &BTreeMap<String, TypedBinding>, hooks: ExecutionHooks| {
                    assert!(hooks.cancel.load(Ordering::SeqCst));
                    Vec::new()
                },
            );
            let mut model = ExecutorModel::new(SnowflakeTuiApp::default(), Some(executor));
            let submitted = model.update(TuiMessage::App(TuiEvent::QuerySubmit));
            let task = tasks(submitted).remove(0);
            drop(model);
            let _ = task();
        }

        /// Bead w0i.11: submit returns at once (the query runs on a task), the
        /// progress pane follows the executor's ticks while it runs, Esc on
        /// the pane raises the cancel flag the executor sees, a second submit
        /// meanwhile is refused, and the run ends as cancelled.
        #[test]
        fn a_running_query_streams_progress_and_can_be_cancelled() {
            let (started, running) = std::sync::mpsc::channel::<ExecutionHooks>();
            let (release, released) = std::sync::mpsc::channel::<()>();
            let released = std::sync::Mutex::new(released);
            let executor: crate::ftui_surface::QueryExecutor = Arc::new(
                move |_: &str, _: &BTreeMap<String, TypedBinding>, hooks: ExecutionHooks| {
                    let cancel = Arc::clone(&hooks.cancel);
                    let _ = started.send(hooks);
                    if let Ok(released) = released.lock() {
                        let _ = released.recv();
                    }
                    vec![ExecutorLine {
                        outcome: "error".to_owned(),
                        message: format!("cancelled={}", cancel.load(Ordering::SeqCst)),
                    }]
                },
            );
            let mut model = ExecutorModel::new(SnowflakeTuiApp::default(), Some(executor));
            let cmd = model.update(TuiMessage::App(TuiEvent::QuerySubmit));
            assert_eq!(model.app().progress.phase, StatementPhase::Submitted);
            let mut background = tasks(cmd);
            assert_eq!(background.len(), 1, "the query runs on one background task");
            let task = background.remove(0);
            let worker = std::thread::spawn(task);
            let hooks = running.recv().expect("the executor started");

            let budget = ProgressBudget::from_budget(&query_budget(None, 10, None, 100));
            let tick = |handle: Option<&str>, partitions_fetched_delta, rows_delta| ProgressTick {
                statement_handle: handle.map(str::to_owned),
                partitions_total: Some(4),
                partitions_fetched_delta,
                rows_delta,
                budget,
            };
            hooks
                .progress
                .send(tick(Some("01b2-handle"), 0, 0))
                .expect("send");
            hooks.progress.send(tick(None, 1, 25)).expect("send");
            let _ = model.update(TuiMessage::Tick);
            let progress = &model.app().progress;
            assert_eq!(progress.statement_handle.as_deref(), Some("01b2-handle"));
            assert_eq!(progress.partitions_fetched, 1);
            assert_eq!(progress.rows_streamed, 25);
            assert_eq!(progress.phase, StatementPhase::FetchingPartitions);

            // One statement at a time.
            let again = model.update(TuiMessage::App(TuiEvent::QuerySubmit));
            assert!(tasks(again).is_empty());
            assert!(
                model
                    .app()
                    .logs
                    .iter()
                    .any(|line| line.message.contains("already running"))
            );
            // The refused submit left the running statement's progress alone.
            assert_eq!(
                model.app().progress.statement_handle.as_deref(),
                Some("01b2-handle")
            );
            assert_eq!(model.app().progress.rows_streamed, 25);

            assert!(!hooks.cancel.load(Ordering::SeqCst));
            let _ = model.update(TuiMessage::App(TuiEvent::CancelStatement));
            assert!(
                hooks.cancel.load(Ordering::SeqCst),
                "Esc reached the executor"
            );

            release.send(()).expect("release");
            let message = worker.join().expect("the task returns");
            let _ = model.update(message);
            let app = model.app();
            assert_eq!(app.progress.phase, StatementPhase::Cancelled);
            assert!(
                app.logs.iter().any(|line| line.message == "cancelled=true"),
                "{:?}",
                app.logs
            );
        }
    }
}
