//! Information Schema catalog discovery and cache persistence.
//!
//! This module keeps the live boundary narrow. It builds SQL API
//! [`SubmitStatementRequest`] values for `INFORMATION_SCHEMA` scans, consumes
//! completed statement results returned by the SQL API lifecycle driver, and
//! emits deterministic catalog artifacts. No network transport or credential
//! lookup happens here.

use std::collections::{BTreeMap, BTreeSet};

use franken_snowflake_cache::{
    CacheBackend, CacheResult, CatalogSnapshotRecord, ContentAddress, DatasetManifestRecord,
    VerifiedPayload,
};
use franken_snowflake_sqlapi::lifecycle::CompletedStatement;
use franken_snowflake_sqlapi::request::{Binding, SubmitStatementRequest};
use franken_snowflake_sqlapi::response::ColumnType;
use serde::{Deserialize, Serialize};

use crate::model::{
    CatalogDiscoveryScope, CatalogSnapshot, ColumnCatalogEntry, DataSourceClass, DatasetField,
    DatasetKind, DtypeClass, FieldRole, Provenance, ProvenanceSource, RightsClass, RoleConfidence,
    normalize_identifier,
};
use crate::operator::built_in_operator_catalog;

const DEFAULT_LIMIT: u64 = 1_000;
const DEFAULT_MAX_ROWS_WITHOUT_EXPORT: u64 = 50_000;

/// Discovery input shared by SQL construction, manifest generation, and cache
/// records. All fields are secret-free.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CatalogDiscoveryInput {
    /// Non-secret profile ID.
    pub profile_id: String,
    /// Secret-free profile fingerprint.
    pub profile_fingerprint: String,
    /// Optional database scope.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub database: Option<String>,
    /// Optional schema scope.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub schema: Option<String>,
    /// Optional object scope.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub object: Option<String>,
    /// Stable snapshot ID.
    pub snapshot_id: String,
    /// Deterministic test clock or wall clock timestamp.
    pub discovered_at: String,
    /// Envelope-compatible data source class.
    pub data_source: DataSourceClass,
    /// CLI/MCP command identifier.
    pub command_id: String,
    /// End-to-end trace identifier.
    pub trace_id: String,
    /// Redaction markers applied before the artifact is emitted.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub redactions_applied: Vec<String>,
}

impl CatalogDiscoveryInput {
    /// Snapshot-wide provenance.
    #[must_use]
    pub fn provenance(&self) -> Provenance {
        Provenance {
            source: ProvenanceSource::InformationSchema,
            data_source: self.data_source,
            snapshot_id: self.snapshot_id.clone(),
            discovered_at: self.discovered_at.clone(),
            profile_fingerprint: self.profile_fingerprint.clone(),
            object_fingerprint: self.object_fingerprint(),
            command_id: self.command_id.clone(),
            trace_id: self.trace_id.clone(),
            redactions_applied: self.redactions_applied.clone(),
        }
    }

    fn object_fingerprint(&self) -> String {
        let database = self.database.as_deref().unwrap_or("*");
        let schema = self.schema.as_deref().unwrap_or("*");
        let object = self.object.as_deref().unwrap_or("*");
        format!("snowflake-scope:{database}.{schema}.{object}")
    }
}

/// SQL statements required for the first Information Schema catalog pass.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CatalogDiscoverySql {
    /// Statement kind.
    pub kind: DiscoveryStatementKind,
    /// SQL API submit request.
    pub request: SubmitStatementRequest,
}

/// The supported discovery statement kinds.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiscoveryStatementKind {
    /// `INFORMATION_SCHEMA.DATABASES`.
    Databases,
    /// `INFORMATION_SCHEMA.SCHEMATA`.
    Schemas,
    /// `INFORMATION_SCHEMA.TABLES`.
    Tables,
    /// `INFORMATION_SCHEMA.COLUMNS`.
    Columns,
}

/// Completed result set group for snapshot generation.
///
/// Only `tables` and `columns` feed the snapshot today; the database and
/// schema listings are optional so a caller can skip two metadata round trips
/// (the CLI only runs the `Tables` and `Columns` statements).
#[derive(Clone, Debug, PartialEq)]
pub struct CatalogDiscoveryTables {
    /// Database rows (optional; not used by snapshot generation).
    pub databases: Option<CompletedStatement>,
    /// Schema rows (optional; not used by snapshot generation).
    pub schemas: Option<CompletedStatement>,
    /// Table/view rows.
    pub tables: CompletedStatement,
    /// Column rows.
    pub columns: CompletedStatement,
}

/// A normalized Information Schema row retained in output-neutral form.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct InformationSchemaRow {
    /// Stable row fields in normalized uppercase keys.
    pub fields: BTreeMap<String, Option<String>>,
}

impl InformationSchemaRow {
    /// Get a field by normalized key.
    #[must_use]
    pub fn get(&self, key: &str) -> Option<&str> {
        self.fields
            .get(&normalize_key(key))
            .and_then(Option::as_deref)
    }
}

/// Build deterministic SQL API submit requests for the discovery scan.
#[must_use]
pub fn build_information_schema_requests(
    input: &CatalogDiscoveryInput,
) -> Vec<CatalogDiscoverySql> {
    vec![
        discovery_sql(
            DiscoveryStatementKind::Databases,
            databases_sql(input),
            input,
        ),
        discovery_sql(DiscoveryStatementKind::Schemas, schemas_sql(input), input),
        discovery_sql(DiscoveryStatementKind::Tables, tables_sql(input), input),
        discovery_sql(DiscoveryStatementKind::Columns, columns_sql(input), input),
    ]
}

fn discovery_sql(
    kind: DiscoveryStatementKind,
    built: BuiltStatement,
    input: &CatalogDiscoveryInput,
) -> CatalogDiscoverySql {
    CatalogDiscoverySql {
        kind,
        request: statement_request(input, built),
    }
}

/// A discovery submit request: the scan's database/schema as session context,
/// a 60 s statement timeout, and every filter value bound positionally.
pub(crate) fn statement_request(
    input: &CatalogDiscoveryInput,
    built: BuiltStatement,
) -> SubmitStatementRequest {
    let mut request = SubmitStatementRequest::new(built.sql);
    request.timeout = Some(60);
    request.database = input
        .database
        .as_ref()
        .map(|database| database.as_str().into());
    request.schema = input.schema.as_ref().map(|schema| schema.as_str().into());
    // Filter values are bound as positional typed parameters, never interpolated
    // into the SQL text (quote-doubling alone is not a sound defense: Snowflake
    // string literals also honor backslash escapes, so a value such as `x\'` can
    // break out of a doubled-quote literal). Mirrors the planner's `push_binding`.
    if !built.binding_values.is_empty() {
        let mut bindings = BTreeMap::new();
        for (index, value) in built.binding_values.into_iter().enumerate() {
            bindings.insert((index + 1).to_string(), Binding::new("TEXT", value));
        }
        request.bindings = Some(bindings);
    }
    request
}

/// Build a deterministic snapshot from completed Information Schema statements.
#[must_use]
pub fn build_snapshot_from_information_schema(
    input: &CatalogDiscoveryInput,
    tables: &CatalogDiscoveryTables,
) -> CatalogSnapshot {
    let mut table_rows = rows_from_completed(&tables.tables);
    let mut column_rows = rows_from_completed(&tables.columns);
    table_rows.sort_by_key(table_sort_key);
    column_rows.sort_by_key(column_sort_key);

    // TABLES and COLUMNS run separately. A concurrent create can appear only
    // in COLUMNS, and a concurrent drop only in TABLES. Match exact quoted
    // identities in both directions before using either listing as proof.
    let table_objects: BTreeSet<_> = table_rows
        .iter()
        .filter_map(|row| scoped_table_identity(input, row))
        .collect();
    let mut columns_by_object = BTreeMap::<_, Vec<_>>::new();
    for row in &column_rows {
        if let Some(object) = scoped_table_identity(input, row) {
            columns_by_object.entry(object).or_default().push(row);
        }
    }

    let provenance = input.provenance();
    let mut snapshot = CatalogSnapshot::empty(provenance.clone());
    snapshot.discovery_scope = Some(CatalogDiscoveryScope {
        database: input.database.clone(),
        schema: input.schema.clone(),
        object: input.object.clone(),
        tables_complete: complete_information_schema_listing(
            &tables.tables,
            &table_rows,
            &["TABLE_CATALOG", "TABLE_SCHEMA", "TABLE_NAME"],
        ) && table_objects.len() == table_rows.len()
            && columns_by_object
                .keys()
                .all(|object| table_objects.contains(object)),
        columns_complete: Some(
            complete_information_schema_listing(
                &tables.columns,
                &column_rows,
                &[
                    "TABLE_CATALOG",
                    "TABLE_SCHEMA",
                    "TABLE_NAME",
                    "COLUMN_NAME",
                    "DATA_TYPE",
                    "ORDINAL_POSITION",
                ],
            ) && complete_column_identities(input, &column_rows)
                && table_objects
                    .iter()
                    .all(|object| columns_by_object.contains_key(object)),
        ),
    });
    snapshot.dataset_kinds_complete = snapshot
        .discovery_scope
        .as_ref()
        .is_some_and(|scope| scope.tables_complete)
        && table_rows
            .iter()
            .all(|row| dataset_kind(row.get("TABLE_TYPE")).is_some());
    snapshot.operators = built_in_operator_catalog();

    for table in &table_rows {
        let Some((database, schema, object)) = scoped_table_identity(input, table) else {
            continue;
        };
        let dataset_id = dataset_id(&input.profile_id, database, schema, object);
        let kind = dataset_kind(table.get("TABLE_TYPE")).unwrap_or(DatasetKind::Table);
        let description = table
            .get("COMMENT")
            .filter(|comment| !comment.is_empty())
            .map(ToOwned::to_owned);
        let object_columns = columns_by_object
            .get(&(database, schema, object))
            .map(Vec::as_slice)
            .unwrap_or_default();

        let fields = object_columns
            .iter()
            .map(|column| dataset_field(column))
            .collect::<Vec<_>>();

        snapshot.datasets.push(crate::model::DatasetManifest {
            id: dataset_id.clone(),
            profile: input.profile_id.clone(),
            database: database.to_owned(),
            schema: schema.to_owned(),
            object: object.to_owned(),
            kind,
            rights_class: RightsClass::Restricted,
            default_limit: DEFAULT_LIMIT,
            max_rows_without_export: DEFAULT_MAX_ROWS_WITHOUT_EXPORT,
            approx_row_count: parse_u64(table.get("ROW_COUNT")),
            bytes: parse_u64(table.get("BYTES")),
            description,
            provenance: provenance_for_object(input, database, schema, object),
            fields,
        });

        for column in object_columns {
            snapshot.columns.push(column_entry(
                input,
                &dataset_id,
                database,
                schema,
                object,
                column,
            ));
        }
    }

    snapshot
        .datasets
        .sort_by_key(|dataset| dataset.id.to_ascii_lowercase());
    snapshot.columns.sort_by_key(|column| {
        (
            column.dataset_id.to_ascii_lowercase(),
            column.ordinal,
            column.column.to_ascii_lowercase(),
        )
    });
    snapshot
        .operators
        .sort_by_key(|operator| operator.id.clone());
    snapshot
}

/// Persist a snapshot and every dataset manifest through the local cache
/// repository contract.
pub fn persist_snapshot<B: CacheBackend + ?Sized>(
    cache: &B,
    input: &CatalogDiscoveryInput,
    snapshot: &CatalogSnapshot,
    captured_at_ms: u64,
) -> CacheResult<()> {
    let snapshot_json = canonical_json(snapshot);
    cache.insert_catalog_snapshot(CatalogSnapshotRecord {
        snapshot_id: input.snapshot_id.clone(),
        profile_id: input.profile_id.clone(),
        source_kind: "information_schema".to_owned(),
        database_name: input.database.clone(),
        schema_name: input.schema.clone(),
        captured_at_ms,
        payload: verified_payload(snapshot_json),
    })?;

    for manifest in &snapshot.datasets {
        let manifest_json = canonical_json(manifest);
        cache.upsert_dataset_manifest(DatasetManifestRecord {
            dataset_id: manifest.id.clone(),
            profile_id: manifest.profile.clone(),
            snapshot_id: Some(input.snapshot_id.clone()),
            database_name: manifest.database.clone(),
            schema_name: manifest.schema.clone(),
            object_name: manifest.object.clone(),
            rights_class: rights_class_label(manifest.rights_class).to_owned(),
            default_limit: manifest.default_limit,
            max_rows_without_export: manifest.max_rows_without_export,
            manifest: verified_payload(manifest_json),
            created_at_ms: captured_at_ms,
        })?;
    }

    Ok(())
}

fn verified_payload(canonical: String) -> VerifiedPayload {
    let address = ContentAddress::blake3(canonical.as_bytes());
    VerifiedPayload { canonical, address }
}

fn canonical_json<T: Serialize>(value: &T) -> String {
    serde_json::to_string(value).unwrap_or_else(|_| "{}".to_owned())
}

/// A complete listing requires every result partition and row, unique required
/// metadata headers, and nonempty values for those fields in every decoded row.
/// Capped, streamed or malformed results remain useful for inspection but cannot
/// establish absence or authorize queries against an incomplete column schema.
fn complete_information_schema_listing(
    statement: &CompletedStatement,
    rows: &[InformationSchemaRow],
    required_fields: &[&str],
) -> bool {
    let columns = &statement.result_set.result_set_meta_data.row_type;
    let headers = columns
        .iter()
        .map(|column| normalize_key(&column.name))
        .collect::<BTreeSet<_>>();
    !statement.is_partial()
        && usize::try_from(statement.result_set.total_rows()).ok() == Some(rows.len())
        && statement.rows.iter().all(|row| row.len() == columns.len())
        // Row decoding stores normalized labels in a map. Duplicate labels,
        // including optional metadata, must not silently overwrite evidence.
        && headers.len() == columns.len()
        && !headers.contains("")
        && required_fields.iter().all(|name| {
            columns
                .iter()
                .filter(|column| column.name.eq_ignore_ascii_case(name))
                .count()
                == 1
        })
        && rows.iter().all(|row| {
            required_fields
                .iter()
                .all(|name| row.get(name).is_some_and(|value| !value.is_empty()))
        })
}

/// A complete source must honor the same exact scope used to build its SQL.
/// Filtering an unexpected object out of the useful partial inventory does not
/// establish that the requested object was absent from Snowflake.
fn scoped_table_identity<'a>(
    input: &CatalogDiscoveryInput,
    row: &'a InformationSchemaRow,
) -> Option<(&'a str, &'a str, &'a str)> {
    let database = row.get("TABLE_CATALOG")?;
    let schema = row.get("TABLE_SCHEMA")?;
    let object = row.get("TABLE_NAME")?;
    if database.is_empty() || schema.is_empty() || object.is_empty() {
        return None;
    }
    in_scope(input, database, schema, object).then_some((database, schema, object))
}

fn complete_column_identities(
    input: &CatalogDiscoveryInput,
    rows: &[InformationSchemaRow],
) -> bool {
    let mut names = BTreeSet::new();
    let mut ordinals = BTreeSet::new();
    rows.iter().all(|row| {
        let (Some(object), Some(column), Some(ordinal)) = (
            scoped_table_identity(input, row),
            row.get("COLUMN_NAME").filter(|name| !name.is_empty()),
            parse_u32(row.get("ORDINAL_POSITION")).filter(|ordinal| *ordinal > 0),
        ) else {
            return false;
        };
        // Exact quoted names are distinct. Ordinals need not be contiguous
        // (for example after schema changes), but one slot cannot name two
        // columns and one exact column cannot occupy two slots.
        names.insert((object, column)) && ordinals.insert((object, ordinal))
    })
}

pub(crate) fn rows_from_completed(completed: &CompletedStatement) -> Vec<InformationSchemaRow> {
    completed
        .rows
        .iter()
        .map(|row| row_from_values(&completed.result_set.result_set_meta_data.row_type, row))
        .collect()
}

fn row_from_values(columns: &[ColumnType], values: &[Option<String>]) -> InformationSchemaRow {
    let fields = columns
        .iter()
        .enumerate()
        .map(|(index, column)| {
            (
                normalize_key(&column.name),
                values.get(index).cloned().unwrap_or(None),
            )
        })
        .collect();
    InformationSchemaRow { fields }
}

/// A discovery statement plus its ordered positional binding values. The `?`
/// placeholders in `sql` are bound 1-based in `binding_values` order.
pub(crate) struct BuiltStatement {
    pub(crate) sql: String,
    pub(crate) binding_values: Vec<String>,
}

fn databases_sql(input: &CatalogDiscoveryInput) -> BuiltStatement {
    build_statement(
        "SELECT DATABASE_NAME, COMMENT FROM INFORMATION_SCHEMA.DATABASES",
        &[("DATABASE_NAME", input.database.as_deref())],
        "DATABASE_NAME",
    )
}

fn schemas_sql(input: &CatalogDiscoveryInput) -> BuiltStatement {
    build_statement(
        "SELECT CATALOG_NAME, SCHEMA_NAME, COMMENT FROM INFORMATION_SCHEMA.SCHEMATA",
        &[
            ("CATALOG_NAME", input.database.as_deref()),
            ("SCHEMA_NAME", input.schema.as_deref()),
        ],
        "CATALOG_NAME, SCHEMA_NAME",
    )
}

fn tables_sql(input: &CatalogDiscoveryInput) -> BuiltStatement {
    build_statement(
        "SELECT TABLE_CATALOG, TABLE_SCHEMA, TABLE_NAME, TABLE_TYPE, COMMENT, ROW_COUNT, BYTES FROM INFORMATION_SCHEMA.TABLES",
        &[
            ("TABLE_CATALOG", input.database.as_deref()),
            ("TABLE_SCHEMA", input.schema.as_deref()),
            ("TABLE_NAME", input.object.as_deref()),
        ],
        "TABLE_CATALOG, TABLE_SCHEMA, TABLE_NAME",
    )
}

fn columns_sql(input: &CatalogDiscoveryInput) -> BuiltStatement {
    build_statement(
        "SELECT TABLE_CATALOG, TABLE_SCHEMA, TABLE_NAME, COLUMN_NAME, ORDINAL_POSITION, DATA_TYPE, NUMERIC_PRECISION, NUMERIC_SCALE, CHARACTER_MAXIMUM_LENGTH, IS_NULLABLE, COMMENT FROM INFORMATION_SCHEMA.COLUMNS",
        &[
            ("TABLE_CATALOG", input.database.as_deref()),
            ("TABLE_SCHEMA", input.schema.as_deref()),
            ("TABLE_NAME", input.object.as_deref()),
        ],
        "TABLE_CATALOG, TABLE_SCHEMA, TABLE_NAME, ORDINAL_POSITION",
    )
}

/// Build a deterministic `SELECT ... [WHERE col = ? AND ...] ORDER BY ...`
/// statement using positional `?` placeholders for every present filter value,
/// never string interpolation. `filters` preserves placeholder order.
pub(crate) fn build_statement(
    select_from: &str,
    filters: &[(&str, Option<&str>)],
    order_by: &str,
) -> BuiltStatement {
    let mut sql = select_from.to_owned();
    let mut clauses = Vec::new();
    let mut binding_values = Vec::new();
    for (column, value) in filters {
        if let Some(value) = value {
            clauses.push(format!("{column} = ?"));
            binding_values.push((*value).to_owned());
        }
    }
    if !clauses.is_empty() {
        sql.push_str(" WHERE ");
        sql.push_str(&clauses.join(" AND "));
    }
    sql.push_str(" ORDER BY ");
    sql.push_str(order_by);
    BuiltStatement {
        sql,
        binding_values,
    }
}

fn in_scope(input: &CatalogDiscoveryInput, database: &str, schema: &str, object: &str) -> bool {
    input
        .database
        .as_deref()
        .is_none_or(|scope| scope == database)
        && input.schema.as_deref().is_none_or(|scope| scope == schema)
        && input.object.as_deref().is_none_or(|scope| scope == object)
}

fn dataset_id(profile: &str, database: &str, schema: &str, object: &str) -> String {
    let readable_slug = readable_dataset_slug(database, schema, object);
    // A cache is shared by all profiles. Object names alone do not identify a
    // dataset: two accounts commonly have the same DATABASE.SCHEMA.TABLE.
    // Frame each exact component so profile/name boundaries and quoted case
    // remain unambiguous; the snapshot id is deliberately not part of identity.
    let identity_digest = dataset_identity_digest(&[profile, database, schema, object]);
    format!("{readable_slug}_b3_{identity_digest}")
}

/// Whether an id uses the former, profile-independent discovery identity.
///
/// Such an id may already have been rebound by a scan under another profile.
/// Consumers must require a new scan before resolving it; inspecting the current
/// cache record cannot recover the profile its original caller intended. This
/// is an exact digest comparison, not a heuristic rejection of custom ids.
#[must_use]
pub fn is_legacy_dataset_id(id: &str, database: &str, schema: &str, object: &str) -> bool {
    let readable_slug = readable_dataset_slug(database, schema, object);
    let identity_digest = dataset_identity_digest(&[database, schema, object]);
    id == format!("{readable_slug}_b3_{identity_digest}")
}

fn dataset_identity_digest(parts: &[&str]) -> String {
    let mut identity = Vec::new();
    for part in parts {
        push_identity_part(&mut identity, part);
    }
    ContentAddress::blake3(&identity).digest_hex
}

fn push_identity_part(identity: &mut Vec<u8>, value: &str) {
    identity.extend_from_slice(value.len().to_string().as_bytes());
    identity.push(b':');
    identity.extend_from_slice(value.as_bytes());
    identity.push(b';');
}

fn readable_dataset_slug(database: &str, schema: &str, object: &str) -> String {
    format!(
        "{}_{}_{}",
        slug_part(database),
        slug_part(schema),
        slug_part(object)
    )
}

fn slug_part(value: &str) -> String {
    let mut slug = String::new();
    let mut pending_underscore = false;
    for character in value.chars().flat_map(char::to_lowercase) {
        if character.is_ascii_alphanumeric() {
            if pending_underscore && !slug.is_empty() {
                slug.push('_');
            }
            pending_underscore = false;
            slug.push(character);
        } else {
            pending_underscore = true;
        }
    }
    if slug.is_empty() {
        "dataset".to_owned()
    } else {
        slug
    }
}

// TABLE_TYPE values documented at https://docs.snowflake.com/en/sql-reference/info-schema/tables
// (consulted 2026-12-06). The caller retains the historical fallback for display.
fn dataset_kind(table_type: Option<&str>) -> Option<DatasetKind> {
    match table_type?.to_ascii_uppercase().as_str() {
        "BASE TABLE" | "TEMPORARY TABLE" | "EVENT TABLE" => Some(DatasetKind::Table),
        "VIEW" => Some(DatasetKind::View),
        "MATERIALIZED VIEW" => Some(DatasetKind::MaterializedView),
        "EXTERNAL TABLE" => Some(DatasetKind::ExternalTable),
        _ => None,
    }
}

fn dataset_field(column: &InformationSchemaRow) -> DatasetField {
    let column_name = column.get("COLUMN_NAME").unwrap_or_default().to_owned();
    let dtype = dtype_class(column.get("DATA_TYPE").unwrap_or_default());
    let role = infer_field_role(&column_name, dtype);
    DatasetField {
        column: column_name,
        role,
        dtype,
        required: matches!(role, FieldRole::EntityKey | FieldRole::TimeIndex),
        role_confidence: RoleConfidence::Inferred,
    }
}

fn column_entry(
    input: &CatalogDiscoveryInput,
    dataset_id: &str,
    database: &str,
    schema: &str,
    object: &str,
    row: &InformationSchemaRow,
) -> ColumnCatalogEntry {
    let column = row.get("COLUMN_NAME").unwrap_or_default().to_owned();
    let snowflake_type = row.get("DATA_TYPE").unwrap_or("UNKNOWN").to_owned();
    ColumnCatalogEntry {
        dataset_id: dataset_id.to_owned(),
        database: database.to_owned(),
        schema: schema.to_owned(),
        object: object.to_owned(),
        column: column.clone(),
        ordinal: parse_u32(row.get("ORDINAL_POSITION")).unwrap_or(0),
        snowflake_type: snowflake_type.clone(),
        dtype_class: dtype_class(&snowflake_type),
        nullable: row
            .get("IS_NULLABLE")
            .is_none_or(|value| value.eq_ignore_ascii_case("YES")),
        precision: parse_u32(row.get("NUMERIC_PRECISION")),
        scale: parse_u32(row.get("NUMERIC_SCALE")),
        length: parse_u64(row.get("CHARACTER_MAXIMUM_LENGTH")),
        aliases: aliases_for_column(&column),
        comment: row
            .get("COMMENT")
            .filter(|comment| !comment.is_empty())
            .map(ToOwned::to_owned),
        tags: Vec::new(),
        provenance: Some(provenance_for_object(input, database, schema, object)),
    }
}

fn dtype_class(snowflake_type: &str) -> DtypeClass {
    let base = snowflake_type
        .split('(')
        .next()
        .unwrap_or(snowflake_type)
        .trim();
    let normalized = base.to_ascii_uppercase();
    match normalized.as_str() {
        "TEXT" | "VARCHAR" | "CHAR" | "CHARACTER" | "STRING" => DtypeClass::String,
        "FIXED" | "NUMBER" | "NUMERIC" | "DECIMAL" | "REAL" | "FLOAT" | "DOUBLE" | "DECFLOAT"
        | "INT" | "INTEGER" | "BIGINT" | "SMALLINT" | "TINYINT" | "BYTEINT" => DtypeClass::Number,
        "BOOLEAN" | "BOOL" => DtypeClass::Boolean,
        "DATE" => DtypeClass::Date,
        "TIME" => DtypeClass::Time,
        "TIMESTAMP" | "TIMESTAMP_NTZ" | "TIMESTAMP_LTZ" | "TIMESTAMP_TZ" | "DATETIME" => {
            DtypeClass::Timestamp
        }
        "BINARY" | "VARBINARY" => DtypeClass::Binary,
        "VARIANT" | "OBJECT" | "ARRAY" => DtypeClass::Variant,
        _ => DtypeClass::Unknown,
    }
}

fn infer_field_role(column: &str, dtype: DtypeClass) -> FieldRole {
    let normalized = normalize_identifier(column);
    if normalized == "entityid"
        || normalized == "entitykey"
        || normalized.ends_with("entityid")
        || normalized.ends_with("securityid")
        || normalized.ends_with("accountid")
        || normalized.ends_with("customerid")
    {
        FieldRole::EntityKey
    } else if normalized == "knownat"
        || normalized.ends_with("knownat")
        || normalized.ends_with("asof")
        || normalized.ends_with("asofdate")
    {
        FieldRole::KnownAt
    } else if matches!(
        dtype,
        DtypeClass::Date | DtypeClass::Time | DtypeClass::Timestamp
    ) && is_time_index_column_name(column)
    {
        FieldRole::TimeIndex
    } else if normalized.contains("label") || normalized.contains("target") {
        FieldRole::Label
    } else if matches!(dtype, DtypeClass::Variant | DtypeClass::Unknown) {
        FieldRole::Metadata
    } else {
        FieldRole::Feature
    }
}

fn is_time_index_column_name(column: &str) -> bool {
    let normalized = normalize_identifier(column);
    if matches!(
        normalized.as_str(),
        "date" | "dt" | "time" | "datetime" | "timestamp"
    ) {
        return true;
    }

    let tokens = identifier_tokens(column);
    tokens.iter().any(|token| {
        matches!(
            token.as_str(),
            "date" | "dt" | "time" | "datetime" | "timestamp"
        )
    }) || tokens
        .last()
        .is_some_and(|token| matches!(token.as_str(), "at" | "ts"))
}

fn identifier_tokens(identifier: &str) -> Vec<String> {
    identifier
        .split(|ch: char| !ch.is_ascii_alphanumeric())
        .filter(|token| !token.is_empty())
        .map(str::to_ascii_lowercase)
        .collect()
}

fn aliases_for_column(column: &str) -> Vec<String> {
    let mut aliases = BTreeSet::new();
    aliases.insert(column.to_ascii_lowercase());
    aliases.insert(normalize_identifier(column));
    if column.eq_ignore_ascii_case("event_date") {
        aliases.insert("date".to_owned());
        aliases.insert("dt".to_owned());
    }
    if column.eq_ignore_ascii_case("entity_id") {
        aliases.insert("entity".to_owned());
    }
    aliases
        .into_iter()
        .filter(|alias| !alias.is_empty() && alias != column)
        .collect()
}

fn provenance_for_object(
    input: &CatalogDiscoveryInput,
    database: &str,
    schema: &str,
    object: &str,
) -> Provenance {
    Provenance {
        source: ProvenanceSource::InformationSchema,
        data_source: input.data_source,
        snapshot_id: input.snapshot_id.clone(),
        discovered_at: input.discovered_at.clone(),
        profile_fingerprint: input.profile_fingerprint.clone(),
        object_fingerprint: format!("snowflake-object:{database}.{schema}.{object}"),
        command_id: input.command_id.clone(),
        trace_id: input.trace_id.clone(),
        redactions_applied: input.redactions_applied.clone(),
    }
}

fn table_sort_key(row: &InformationSchemaRow) -> (String, String, String) {
    (
        row.get("TABLE_CATALOG")
            .unwrap_or_default()
            .to_ascii_lowercase(),
        row.get("TABLE_SCHEMA")
            .unwrap_or_default()
            .to_ascii_lowercase(),
        row.get("TABLE_NAME")
            .unwrap_or_default()
            .to_ascii_lowercase(),
    )
}

fn column_sort_key(row: &InformationSchemaRow) -> (String, String, String, u32) {
    (
        row.get("TABLE_CATALOG")
            .unwrap_or_default()
            .to_ascii_lowercase(),
        row.get("TABLE_SCHEMA")
            .unwrap_or_default()
            .to_ascii_lowercase(),
        row.get("TABLE_NAME")
            .unwrap_or_default()
            .to_ascii_lowercase(),
        parse_u32(row.get("ORDINAL_POSITION")).unwrap_or(0),
    )
}

fn normalize_key(key: &str) -> String {
    key.to_ascii_uppercase()
}

fn parse_u32(value: Option<&str>) -> Option<u32> {
    value.and_then(|value| value.parse::<u32>().ok())
}

fn parse_u64(value: Option<&str>) -> Option<u64> {
    value.and_then(|value| value.parse::<u64>().ok())
}

fn rights_class_label(rights: RightsClass) -> &'static str {
    match rights {
        RightsClass::Public => "public",
        RightsClass::Internal => "internal",
        RightsClass::Private => "private",
        RightsClass::Restricted => "restricted",
    }
}

#[cfg(test)]
mod tests {
    use franken_snowflake_cache::{CacheBackend, InMemoryCache};
    use franken_snowflake_core::ids::StatementHandle;
    use franken_snowflake_sqlapi::response::{
        ColumnType, PartitionInfo, ResultSet, ResultSetMetaData,
    };

    use super::*;
    use crate::model::{DatasetKind, FieldRole};

    #[test]
    fn discovery_requests_are_scoped_and_stable() -> Result<(), String> {
        let mut input = fixture_input();
        input.object = Some("EVENTS\\' OR 1=1 --".to_owned());

        let requests = build_information_schema_requests(&input);

        assert_eq!(requests.len(), 4);
        assert_eq!(requests[0].kind, DiscoveryStatementKind::Databases);
        assert_eq!(requests[1].kind, DiscoveryStatementKind::Schemas);
        assert_eq!(requests[2].kind, DiscoveryStatementKind::Tables);
        assert_eq!(requests[3].kind, DiscoveryStatementKind::Columns);
        assert_eq!(requests[0].request.timeout, Some(60));
        assert_eq!(
            requests[0]
                .request
                .database
                .as_ref()
                .map(|value| value.as_str()),
            Some("DB")
        );
        assert_eq!(
            requests[0]
                .request
                .schema
                .as_ref()
                .map(|value| value.as_str()),
            Some("PUBLIC")
        );
        // The filter value is a positional binding, never interpolated into SQL.
        let columns = &requests[3].request;
        assert!(columns.statement.contains("TABLE_NAME = ?"));
        assert!(!columns.statement.contains("EVENTS"));
        assert!(!columns.statement.contains("OR 1=1"));
        assert!(!columns.statement.contains('\''));
        let bindings = columns
            .bindings
            .as_ref()
            .ok_or_else(|| "columns scan has bound filters".to_owned())?;
        // database, schema, object bind 1-based in placeholder order.
        assert_eq!(bindings.get("1").map(|b| b.value.as_str()), Some("DB"));
        assert_eq!(bindings.get("2").map(|b| b.value.as_str()), Some("PUBLIC"));
        assert_eq!(
            bindings.get("3").map(|b| b.value.as_str()),
            Some("EVENTS\\' OR 1=1 --")
        );
        assert_eq!(
            bindings.get("3").map(|b| b.value_type.as_str()),
            Some("TEXT")
        );
        assert!(
            columns
                .statement
                .ends_with("ORDER BY TABLE_CATALOG, TABLE_SCHEMA, TABLE_NAME, ORDINAL_POSITION")
        );
        Ok(())
    }

    #[test]
    fn completed_information_schema_rows_build_dataset_manifests() {
        let input = fixture_input();
        let discovery_tables = fixture_tables();

        let snapshot = build_snapshot_from_information_schema(&input, &discovery_tables);

        assert_eq!(snapshot.datasets.len(), 2);
        let events_id = dataset_id("profile-fixture", "DB", "PUBLIC", "EVENTS");
        let v_events_id = dataset_id("profile-fixture", "DB", "PUBLIC", "V_EVENTS");
        assert_eq!(snapshot.datasets[0].id, events_id);
        assert_eq!(snapshot.datasets[0].kind, DatasetKind::Table);
        assert_eq!(snapshot.datasets[1].id, v_events_id);
        assert_eq!(snapshot.datasets[1].kind, DatasetKind::View);
        assert_eq!(snapshot.columns.len(), 3);

        let events = snapshot.dataset(&events_id);
        assert!(events.is_some());
        if let Some(events) = events {
            assert_eq!(events.profile, "profile-fixture");
            assert_eq!(events.provenance.snapshot_id, "snap-001");
            assert_eq!(
                events
                    .field_by_role(FieldRole::EntityKey)
                    .map(|field| field.column.as_str()),
                Some("ENTITY_ID")
            );
            assert_eq!(
                events
                    .field_by_role(FieldRole::TimeIndex)
                    .map(|field| field.column.as_str()),
                Some("EVENT_DATE")
            );
        }
    }

    #[test]
    fn missing_or_unknown_table_type_cannot_prove_a_replacement() {
        let input = fixture_input();
        let base = build_snapshot_from_information_schema(&input, &fixture_tables());
        assert!(base.dataset_kinds_complete);
        for kind in [Some("FUTURE KIND"), Some(""), None] {
            let mut tables = fixture_tables();
            tables.tables.rows[0][3] = kind.map(str::to_owned);
            let target = build_snapshot_from_information_schema(&input, &tables);
            assert!(!target.dataset_kinds_complete);
            let diff = target.diff_from(&base);
            assert_eq!(diff.summary.unverified_differences, 1);
            assert!(!diff.has_changes() && !diff.is_breaking());
        }
    }

    #[test]
    fn time_index_role_requires_temporal_identifier_boundaries() {
        assert_eq!(
            infer_field_role("EVENT_DATE", DtypeClass::Date),
            FieldRole::TimeIndex
        );
        assert_eq!(
            infer_field_role("EVENT_TS", DtypeClass::Timestamp),
            FieldRole::TimeIndex
        );
        assert_eq!(
            infer_field_role("UPDATED_AT", DtypeClass::Timestamp),
            FieldRole::TimeIndex
        );
        assert_eq!(
            infer_field_role("KNOWN_AT", DtypeClass::Timestamp),
            FieldRole::KnownAt
        );

        for (column, dtype) in [
            ("SEAT", DtypeClass::Date),
            ("HEARTBEAT", DtypeClass::Time),
            ("STAT", DtypeClass::Timestamp),
            ("FORMAT", DtypeClass::Time),
            ("REPORTS", DtypeClass::Timestamp),
            ("RESULTS", DtypeClass::Timestamp),
        ] {
            assert_eq!(
                infer_field_role(column, dtype),
                FieldRole::Feature,
                "{column} should not be inferred as a time axis"
            );
        }
    }

    #[test]
    fn snapshot_persistence_writes_verified_cache_records() {
        let input = fixture_input();
        let snapshot = build_snapshot_from_information_schema(&input, &fixture_tables());
        let cache = InMemoryCache::new();

        assert!(persist_snapshot(&cache, &input, &snapshot, 1_700_000_000).is_ok());

        let snapshot_record = cache.catalog_snapshot("snap-001");
        assert!(matches!(snapshot_record, Ok(Some(_))));

        let events_id = dataset_id("profile-fixture", "DB", "PUBLIC", "EVENTS");
        let manifest_record = cache.dataset_manifest(&events_id);
        assert!(matches!(manifest_record, Ok(Some(_))));
        if let Ok(Some(record)) = manifest_record {
            assert_eq!(record.profile_id, "profile-fixture");
            assert_eq!(record.snapshot_id.as_deref(), Some("snap-001"));
            assert_eq!(record.rights_class, "restricted");
            assert!(record.manifest.verify("dataset_manifest").is_ok());
            assert!(record.manifest.canonical.contains("\"object\":\"EVENTS\""));
        }
    }

    #[test]
    fn discovery_scope_records_exact_bounds_and_complete_table_inventory() {
        let mut input = fixture_input();
        input.database = Some("database.with.dots".to_owned());
        input.schema = Some("*".to_owned());
        input.object = Some("*".to_owned());
        let mut tables = fixture_tables();
        tables.tables = completed_statement(
            "quoted-table-scope",
            &["TABLE_CATALOG", "TABLE_SCHEMA", "TABLE_NAME"],
            vec![vec![
                input.database.as_deref(),
                input.schema.as_deref(),
                input.object.as_deref(),
            ]],
        );
        tables.columns = completed_statement(
            "quoted-column-scope",
            &[
                "TABLE_CATALOG",
                "TABLE_SCHEMA",
                "TABLE_NAME",
                "COLUMN_NAME",
                "DATA_TYPE",
                "ORDINAL_POSITION",
            ],
            vec![vec![
                input.database.as_deref(),
                input.schema.as_deref(),
                input.object.as_deref(),
                Some("ID"),
                Some("NUMBER"),
                Some("1"),
            ]],
        );
        let snapshot = build_snapshot_from_information_schema(&input, &tables);
        assert_eq!(snapshot.datasets.len(), 1);
        assert_eq!(snapshot.columns.len(), 1);
        assert_eq!(
            snapshot.discovery_scope,
            Some(CatalogDiscoveryScope {
                database: input.database,
                schema: input.schema,
                object: input.object,
                tables_complete: true,
                columns_complete: Some(true),
            })
        );
    }

    #[test]
    fn out_of_scope_table_results_cannot_falsely_remove_known_datasets() {
        let input = fixture_input();
        let base = build_snapshot_from_information_schema(&input, &fixture_tables());
        for (position, unexpected) in [(0, "OTHER_DB"), (1, "OTHER_SCHEMA")] {
            let mut tables = fixture_tables();
            for row in &mut tables.tables.rows {
                row[position] = Some(unexpected.to_owned());
            }
            let target = build_snapshot_from_information_schema(&input, &tables);
            assert!(target.datasets.is_empty());
            let diff = target.diff_from(&base);
            assert!(diff.datasets_removed.is_empty());
            assert!(!diff.is_breaking());
            assert_eq!(diff.summary.unverified_differences, base.datasets.len());
            assert!(matches!(target.discovery_scope, Some(scope)
                if !scope.tables_complete && scope.columns_complete == Some(true)));
        }

        let mut object_input = input;
        object_input.object = Some("EVENTS".to_owned());
        // A response containing V_EVENTS does not honor the exact object filter.
        let target = build_snapshot_from_information_schema(&object_input, &fixture_tables());
        assert_eq!(target.datasets.len(), 1, "retain useful in-scope rows");
        assert!(matches!(target.discovery_scope, Some(scope)
            if !scope.tables_complete && scope.columns_complete == Some(false)));
    }

    #[test]
    fn duplicate_table_identities_and_malformed_layouts_are_incomplete() {
        for case in 0..4 {
            let mut tables = fixture_tables();
            match case {
                0 => {
                    tables.tables.rows.push(tables.tables.rows[0].clone());
                    tables.tables.result_set.result_set_meta_data.num_rows += 1;
                }
                1 => {
                    // Even a missing optional COMMENT cell invalidates the layout.
                    tables.tables.rows[0].pop();
                }
                2 => tables.tables.rows[0].push(Some("unmapped".to_owned())),
                _ => {
                    tables
                        .tables
                        .result_set
                        .result_set_meta_data
                        .row_type
                        .push(column_type("comment"));
                    for row in &mut tables.tables.rows {
                        row.push(Some("conflicting comment".to_owned()));
                    }
                }
            }
            for reverse in [false, true] {
                if reverse {
                    tables.tables.rows.reverse();
                }
                let snapshot = build_snapshot_from_information_schema(&fixture_input(), &tables);
                assert!(!snapshot.datasets.is_empty(), "retain partial inventory");
                assert!(
                    matches!(snapshot.discovery_scope, Some(scope) if !scope.tables_complete),
                    "malformed table source was authoritative: case={case}, reverse={reverse}"
                );
            }
        }
    }

    #[test]
    fn conflicting_column_identities_slots_and_scopes_cannot_authorize_queries() {
        for case in 0..8 {
            let mut tables = fixture_tables();
            match case {
                0 => tables.columns.rows[0][3] = Some("ENTITY_ID".to_owned()),
                1 => tables.columns.rows[0][4] = Some("1".to_owned()),
                2 => {
                    tables.columns.rows.push(tables.columns.rows[0].clone());
                    tables.columns.result_set.result_set_meta_data.num_rows += 1;
                }
                3 => tables.columns.rows[0][0] = Some("OTHER_DB".to_owned()),
                4 => tables.columns.rows[0][1] = Some("OTHER_SCHEMA".to_owned()),
                5 => {
                    tables.columns.rows[0].pop();
                }
                6 => tables.columns.rows[0].push(Some("unmapped".to_owned())),
                _ => {
                    tables
                        .columns
                        .result_set
                        .result_set_meta_data
                        .row_type
                        .push(column_type("is_nullable"));
                    for row in &mut tables.columns.rows {
                        row.push(Some("NO".to_owned()));
                    }
                }
            }
            for reverse in [false, true] {
                if reverse {
                    tables.columns.rows.reverse();
                }
                let snapshot = build_snapshot_from_information_schema(&fixture_input(), &tables);
                assert_eq!(snapshot.datasets.len(), 2);
                assert!(
                    matches!(snapshot.discovery_scope, Some(scope)
                        if scope.tables_complete && scope.columns_complete == Some(false)),
                    "malformed columns authorized a schema: case={case}, reverse={reverse}"
                );
            }
        }
    }

    #[test]
    fn exact_case_distinct_columns_and_noncontiguous_ordinals_remain_complete() {
        let mut tables = fixture_tables();
        tables.columns.rows[0][3] = Some("Entity_Id".to_owned());
        tables.columns.rows[0][4] = Some("3".to_owned());
        let snapshot = build_snapshot_from_information_schema(&fixture_input(), &tables);
        assert_eq!(snapshot.columns.len(), 3);
        assert!(
            snapshot
                .columns
                .iter()
                .any(|column| column.column == "ENTITY_ID")
        );
        assert!(
            snapshot
                .columns
                .iter()
                .any(|column| column.column == "Entity_Id")
        );
        assert!(matches!(snapshot.discovery_scope, Some(scope)
            if scope.tables_complete && scope.columns_complete == Some(true)));
    }

    #[test]
    fn incomplete_or_malformed_tables_cannot_prove_dataset_absence() {
        for case in 0..4 {
            let mut tables = fixture_tables();
            match case {
                0 => tables.tables.total_partitions = tables.tables.fetched_partitions + 1,
                1 => tables.tables.result_set.result_set_meta_data.num_rows += 1,
                2 => {
                    tables.tables.rows.clear();
                    tables.tables.result_set.result_set_meta_data.num_rows = 0;
                    tables
                        .tables
                        .result_set
                        .result_set_meta_data
                        .row_type
                        .clear();
                }
                _ => {
                    let object_column = tables
                        .tables
                        .result_set
                        .result_set_meta_data
                        .row_type
                        .iter()
                        .position(|column| column.name == "TABLE_NAME");
                    assert!(object_column.is_some());
                    if let Some(index) = object_column {
                        tables.tables.rows[0][index] = None;
                    }
                }
            }
            let snapshot = build_snapshot_from_information_schema(&fixture_input(), &tables);
            assert!(
                matches!(snapshot.discovery_scope, Some(scope) if !scope.tables_complete),
                "case {case} incorrectly claimed a complete inventory"
            );
        }
    }

    #[test]
    fn columns_observed_after_table_listing_prevent_false_dataset_retirement() {
        let input = fixture_input();
        let base = build_snapshot_from_information_schema(&input, &fixture_tables());
        for retained_tables in [
            vec![],
            vec![vec![Some("DB"), Some("PUBLIC"), Some("EVENTS")]],
        ] {
            let mut tables = fixture_tables();
            tables.tables = completed_statement(
                "racing-tables",
                &["TABLE_CATALOG", "TABLE_SCHEMA", "TABLE_NAME"],
                retained_tables,
            );
            let target = build_snapshot_from_information_schema(&input, &tables);
            let missing = base.datasets.len() - target.datasets.len();
            assert!(missing > 0);
            assert!(matches!(target.discovery_scope.as_ref(), Some(scope)
                if !scope.tables_complete && scope.columns_complete == Some(true)));
            let diff = target.diff_from(&base);
            assert!(diff.datasets_removed.is_empty());
            assert_eq!(diff.summary.unverified_differences, missing);
        }
    }

    #[test]
    fn incomplete_columns_are_marked_without_weakening_table_absence_proof() {
        for case in 0..9 {
            let mut tables = fixture_tables();
            match case {
                0 => {
                    tables.columns.rows.pop();
                }
                1 => tables.columns.rows.clear(),
                2 => tables.columns.total_partitions = tables.columns.fetched_partitions + 1,
                3 => {
                    tables.columns.result_set.result_set_meta_data.row_type[3].name =
                        "UNKNOWN".to_owned();
                }
                4 => {
                    let duplicate =
                        tables.columns.result_set.result_set_meta_data.row_type[3].clone();
                    tables
                        .columns
                        .result_set
                        .result_set_meta_data
                        .row_type
                        .push(duplicate);
                }
                5 => tables.columns.rows[0][0] = None,
                6 => tables.columns.rows[0][3] = Some(String::new()),
                7 => tables.columns.rows[0][5] = None,
                _ => tables.columns.rows[0][4] = Some("0".to_owned()),
            }
            let snapshot = build_snapshot_from_information_schema(&fixture_input(), &tables);
            assert_eq!(snapshot.datasets.len(), 2);
            assert!(
                matches!(snapshot.discovery_scope, Some(scope)
                    if scope.tables_complete && scope.columns_complete == Some(false)),
                "case {case} incorrectly authorized a complete column schema"
            );
        }
    }

    #[test]
    fn default_database_scans_also_record_incomplete_columns() {
        let mut input = fixture_input();
        input.database = None;
        let mut tables = fixture_tables();
        tables.columns.rows.clear();
        let snapshot = build_snapshot_from_information_schema(&input, &tables);
        assert!(matches!(snapshot.discovery_scope, Some(scope)
                if scope.database.is_none() && scope.columns_complete == Some(false)));
    }

    #[test]
    fn empty_complete_inventory_is_recorded_as_complete() {
        let mut tables = fixture_tables();
        tables.tables = completed_statement(
            "empty-tables",
            &["TABLE_CATALOG", "TABLE_SCHEMA", "TABLE_NAME"],
            Vec::new(),
        );
        tables.columns = completed_statement(
            "empty-columns",
            &[
                "TABLE_CATALOG",
                "TABLE_SCHEMA",
                "TABLE_NAME",
                "COLUMN_NAME",
                "DATA_TYPE",
                "ORDINAL_POSITION",
            ],
            Vec::new(),
        );
        let snapshot = build_snapshot_from_information_schema(&fixture_input(), &tables);
        assert!(snapshot.datasets.is_empty());
        assert!(snapshot.columns.is_empty());
        assert!(matches!(snapshot.discovery_scope, Some(scope)
                if scope.tables_complete && scope.columns_complete == Some(true)));
    }

    #[test]
    fn tables_without_column_evidence_leave_columns_incomplete() {
        for column_rows in [
            Vec::new(),
            vec![vec![
                Some("DB"),
                Some("PUBLIC"),
                Some("EVENTS"),
                Some("ENTITY_ID"),
                Some("NUMBER"),
                Some("1"),
            ]],
        ] {
            let mut tables = fixture_tables();
            tables.columns = completed_statement(
                "columns-after-schema-change",
                &[
                    "TABLE_CATALOG",
                    "TABLE_SCHEMA",
                    "TABLE_NAME",
                    "COLUMN_NAME",
                    "DATA_TYPE",
                    "ORDINAL_POSITION",
                ],
                column_rows,
            );
            let snapshot = build_snapshot_from_information_schema(&fixture_input(), &tables);
            assert_eq!(snapshot.datasets.len(), 2, "retain the known inventory");
            assert!(
                snapshot
                    .datasets
                    .iter()
                    .any(|dataset| dataset.fields.is_empty())
            );
            assert!(matches!(snapshot.discovery_scope, Some(scope)
                if scope.tables_complete && scope.columns_complete == Some(false)));
        }
    }

    #[test]
    fn dataset_ids_keep_colliding_slugs_separate() {
        let mut input = fixture_input();
        input.schema = None;
        let snapshot = build_snapshot_from_information_schema(&input, &slug_collision_tables());

        let left_id = dataset_id("profile-fixture", "DB", "A_B", "C");
        let right_id = dataset_id("profile-fixture", "DB", "A", "B_C");
        assert_ne!(left_id, right_id);
        assert!(left_id.starts_with("db_a_b_c_b3_"));
        assert!(right_id.starts_with("db_a_b_c_b3_"));
        assert_eq!(readable_dataset_slug("DB", "A_B", "C"), "db_a_b_c");
        assert_eq!(readable_dataset_slug("DB", "A", "B_C"), "db_a_b_c");

        assert_eq!(snapshot.datasets.len(), 2);
        assert_eq!(
            snapshot
                .dataset(&left_id)
                .map(|dataset| dataset.schema.as_str()),
            Some("A_B")
        );
        assert_eq!(
            snapshot
                .dataset(&right_id)
                .map(|dataset| dataset.schema.as_str()),
            Some("A")
        );

        let left_columns = snapshot
            .columns_for_dataset(&left_id)
            .into_iter()
            .map(|column| column.column.as_str())
            .collect::<Vec<_>>();
        let right_columns = snapshot
            .columns_for_dataset(&right_id)
            .into_iter()
            .map(|column| column.column.as_str())
            .collect::<Vec<_>>();
        assert_eq!(left_columns, vec!["LEFT_ONLY"]);
        assert_eq!(right_columns, vec!["RIGHT_ONLY"]);

        let quoted_mixed_case = dataset_id("profile-fixture", "DB", "Public", "Events");
        let unquoted_upper_case = dataset_id("profile-fixture", "DB", "PUBLIC", "EVENTS");
        assert_ne!(quoted_mixed_case, unquoted_upper_case);
        assert!(quoted_mixed_case.starts_with("db_public_events_b3_"));
        assert!(unquoted_upper_case.starts_with("db_public_events_b3_"));
    }

    #[test]
    fn scans_of_the_same_objects_under_two_profiles_keep_both_manifests() -> Result<(), String> {
        let mut development = fixture_input();
        development.profile_id = "development".to_owned();
        development.snapshot_id = "snap-development".to_owned();
        let mut production = development.clone();
        production.profile_id = "production".to_owned();
        production.snapshot_id = "snap-production".to_owned();
        let tables = fixture_tables();
        let dev_snapshot = build_snapshot_from_information_schema(&development, &tables);
        let prod_snapshot = build_snapshot_from_information_schema(&production, &tables);
        let cache = InMemoryCache::new();
        persist_snapshot(&cache, &development, &dev_snapshot, 1)
            .map_err(|error| error.to_string())?;
        persist_snapshot(&cache, &production, &prod_snapshot, 2)
            .map_err(|error| error.to_string())?;

        for dev_manifest in &dev_snapshot.datasets {
            let prod_manifest = prod_snapshot
                .datasets
                .iter()
                .find(|manifest| manifest.object == dev_manifest.object)
                .ok_or_else(|| "production scan did not contain the fixture object".to_owned())?;
            assert_ne!(dev_manifest.id, prod_manifest.id);
            for manifest in [dev_manifest, prod_manifest] {
                let stored = cache
                    .dataset_manifest(&manifest.id)
                    .map_err(|error| error.to_string())?
                    .ok_or_else(|| "a profile's manifest was overwritten".to_owned())?;
                assert_eq!(stored.profile_id, manifest.profile);
                assert_eq!(
                    stored.snapshot_id.as_deref(),
                    Some(manifest.provenance.snapshot_id.as_str())
                );
            }
        }
        assert_eq!(
            cache
                .dataset_ids()
                .map_err(|error| error.to_string())?
                .len(),
            4
        );

        // Rescanning one profile changes provenance, not its stable dataset ids
        // or the other profile's cached metadata.
        development.snapshot_id = "snap-development-rescan".to_owned();
        let rescanned = build_snapshot_from_information_schema(&development, &tables);
        assert_eq!(
            dev_snapshot
                .datasets
                .iter()
                .map(|d| &d.id)
                .collect::<Vec<_>>(),
            rescanned.datasets.iter().map(|d| &d.id).collect::<Vec<_>>()
        );
        persist_snapshot(&cache, &development, &rescanned, 3).map_err(|error| error.to_string())?;
        for manifest in &prod_snapshot.datasets {
            let stored = cache
                .dataset_manifest(&manifest.id)
                .map_err(|error| error.to_string())?
                .ok_or_else(|| "rescan lost a production dataset".to_owned())?;
            assert_eq!(stored.profile_id, "production");
            assert_eq!(stored.snapshot_id.as_deref(), Some("snap-production"));
        }
        Ok(())
    }

    #[test]
    fn legacy_dataset_id_detection_requires_the_exact_old_digest() {
        let old_digest = ContentAddress::blake3(b"2:DB;6:PUBLIC;6:EVENTS;").digest_hex;
        let old_id = format!("db_public_events_b3_{old_digest}");
        assert!(is_legacy_dataset_id(&old_id, "DB", "PUBLIC", "EVENTS"));
        assert!(!is_legacy_dataset_id(&old_id, "DB", "PUBLIC", "OTHER"));
        assert!(!is_legacy_dataset_id(
            "db_public_events_b3_custom",
            "DB",
            "PUBLIC",
            "EVENTS"
        ));
        assert!(!is_legacy_dataset_id(
            &dataset_id("development", "DB", "PUBLIC", "EVENTS"),
            "DB",
            "PUBLIC",
            "EVENTS"
        ));
    }

    fn fixture_input() -> CatalogDiscoveryInput {
        CatalogDiscoveryInput {
            profile_id: "profile-fixture".to_owned(),
            profile_fingerprint: "profile:abc123".to_owned(),
            database: Some("DB".to_owned()),
            schema: Some("PUBLIC".to_owned()),
            object: None,
            snapshot_id: "snap-001".to_owned(),
            discovered_at: "2026-06-24T12:00:00Z".to_owned(),
            data_source: DataSourceClass::Fixture,
            command_id: "catalog.scan.fixture".to_owned(),
            trace_id: "trace-001".to_owned(),
            redactions_applied: vec!["account_locator".to_owned()],
        }
    }

    fn slug_collision_tables() -> CatalogDiscoveryTables {
        CatalogDiscoveryTables {
            databases: some_statement(
                "h-db-collision",
                &["DATABASE_NAME", "COMMENT"],
                vec![vec![Some("DB"), Some("fixture database")]],
            ),
            schemas: some_statement(
                "h-schema-collision",
                &["CATALOG_NAME", "SCHEMA_NAME", "COMMENT"],
                vec![
                    vec![Some("DB"), Some("A_B"), Some("left schema")],
                    vec![Some("DB"), Some("A"), Some("right schema")],
                ],
            ),
            tables: completed_statement(
                "h-table-collision",
                &[
                    "TABLE_CATALOG",
                    "TABLE_SCHEMA",
                    "TABLE_NAME",
                    "TABLE_TYPE",
                    "COMMENT",
                ],
                vec![
                    vec![
                        Some("DB"),
                        Some("A_B"),
                        Some("C"),
                        Some("BASE TABLE"),
                        Some("left table"),
                    ],
                    vec![
                        Some("DB"),
                        Some("A"),
                        Some("B_C"),
                        Some("BASE TABLE"),
                        Some("right table"),
                    ],
                ],
            ),
            columns: completed_statement(
                "h-column-collision",
                &[
                    "TABLE_CATALOG",
                    "TABLE_SCHEMA",
                    "TABLE_NAME",
                    "COLUMN_NAME",
                    "ORDINAL_POSITION",
                    "DATA_TYPE",
                    "NUMERIC_PRECISION",
                    "NUMERIC_SCALE",
                    "CHARACTER_MAXIMUM_LENGTH",
                    "IS_NULLABLE",
                    "COMMENT",
                ],
                vec![
                    vec![
                        Some("DB"),
                        Some("A_B"),
                        Some("C"),
                        Some("LEFT_ONLY"),
                        Some("1"),
                        Some("NUMBER"),
                        Some("38"),
                        Some("0"),
                        None,
                        Some("NO"),
                        Some("left only"),
                    ],
                    vec![
                        Some("DB"),
                        Some("A"),
                        Some("B_C"),
                        Some("RIGHT_ONLY"),
                        Some("1"),
                        Some("TEXT"),
                        None,
                        None,
                        Some("128"),
                        Some("YES"),
                        Some("right only"),
                    ],
                ],
            ),
        }
    }

    #[test]
    fn snapshot_builds_without_database_and_schema_listings_and_carries_size_hints()
    -> Result<(), String> {
        let input = fixture_input();
        let mut tables = fixture_tables();
        tables.databases = None;
        tables.schemas = None;
        tables.tables = completed_statement(
            "h-table",
            &[
                "TABLE_CATALOG",
                "TABLE_SCHEMA",
                "TABLE_NAME",
                "TABLE_TYPE",
                "COMMENT",
                "ROW_COUNT",
                "BYTES",
            ],
            vec![vec![
                Some("DB"),
                Some("PUBLIC"),
                Some("EVENTS"),
                Some("BASE TABLE"),
                Some("event facts"),
                Some("12345"),
                Some("67890"),
            ]],
        );
        let snapshot = build_snapshot_from_information_schema(&input, &tables);
        assert_eq!(snapshot.datasets.len(), 1);
        assert_eq!(snapshot.datasets[0].approx_row_count, Some(12_345));
        assert_eq!(snapshot.datasets[0].bytes, Some(67_890));
        let json = serde_json::to_string(&snapshot.datasets[0])
            .map_err(|e| format!("serialize failed: {e}"))?;
        assert!(json.contains("\"approx_row_count\":12345"));
        Ok(())
    }

    fn fixture_tables() -> CatalogDiscoveryTables {
        CatalogDiscoveryTables {
            databases: some_statement(
                "h-db",
                &["DATABASE_NAME", "COMMENT"],
                vec![vec![Some("DB"), Some("fixture database")]],
            ),
            schemas: some_statement(
                "h-schema",
                &["CATALOG_NAME", "SCHEMA_NAME", "COMMENT"],
                vec![vec![Some("DB"), Some("PUBLIC"), Some("fixture schema")]],
            ),
            tables: completed_statement(
                "h-table",
                &[
                    "TABLE_CATALOG",
                    "TABLE_SCHEMA",
                    "TABLE_NAME",
                    "TABLE_TYPE",
                    "COMMENT",
                ],
                vec![
                    vec![
                        Some("DB"),
                        Some("PUBLIC"),
                        Some("V_EVENTS"),
                        Some("VIEW"),
                        Some("view manifest"),
                    ],
                    vec![
                        Some("DB"),
                        Some("PUBLIC"),
                        Some("EVENTS"),
                        Some("BASE TABLE"),
                        Some("event facts"),
                    ],
                ],
            ),
            columns: completed_statement(
                "h-column",
                &[
                    "TABLE_CATALOG",
                    "TABLE_SCHEMA",
                    "TABLE_NAME",
                    "COLUMN_NAME",
                    "ORDINAL_POSITION",
                    "DATA_TYPE",
                    "NUMERIC_PRECISION",
                    "NUMERIC_SCALE",
                    "CHARACTER_MAXIMUM_LENGTH",
                    "IS_NULLABLE",
                    "COMMENT",
                ],
                vec![
                    vec![
                        Some("DB"),
                        Some("PUBLIC"),
                        Some("EVENTS"),
                        Some("EVENT_DATE"),
                        Some("2"),
                        Some("DATE"),
                        None,
                        None,
                        None,
                        Some("YES"),
                        Some("event date"),
                    ],
                    vec![
                        Some("DB"),
                        Some("PUBLIC"),
                        Some("EVENTS"),
                        Some("ENTITY_ID"),
                        Some("1"),
                        Some("NUMBER"),
                        Some("38"),
                        Some("0"),
                        None,
                        Some("NO"),
                        Some("entity key"),
                    ],
                    vec![
                        Some("DB"),
                        Some("PUBLIC"),
                        Some("V_EVENTS"),
                        Some("EVENT_DATE"),
                        Some("1"),
                        Some("DATE"),
                        None,
                        None,
                        None,
                        Some("YES"),
                        Some("view date"),
                    ],
                ],
            ),
        }
    }

    fn some_statement(
        handle: &str,
        column_names: &[&str],
        rows: Vec<Vec<Option<&str>>>,
    ) -> Option<CompletedStatement> {
        Some(completed_statement(handle, column_names, rows))
    }

    fn completed_statement(
        handle: &str,
        column_names: &[&str],
        rows: Vec<Vec<Option<&str>>>,
    ) -> CompletedStatement {
        let statement_handle = StatementHandle::new(handle);
        let owned_rows = rows
            .into_iter()
            .map(|row| {
                row.into_iter()
                    .map(|value| value.map(ToOwned::to_owned))
                    .collect::<Vec<_>>()
            })
            .collect::<Vec<_>>();
        let row_type = column_names
            .iter()
            .map(|name| column_type(name))
            .collect::<Vec<_>>();
        let result_set = ResultSet {
            result_set_meta_data: ResultSetMetaData {
                num_rows: owned_rows.len() as i64,
                format: "jsonv2".to_owned(),
                row_type,
                partition_info: vec![PartitionInfo {
                    row_count: owned_rows.len() as i64,
                    compressed_size: Some(0),
                    uncompressed_size: Some(0),
                }],
            },
            data: owned_rows.clone(),
            code: "090001".to_owned(),
            statement_handle: statement_handle.clone(),
            statement_status_url: None,
            statement_handles: None,
            sql_state: None,
            message: None,
            request_id: None,
            created_on: None,
            stats: None,
        };
        CompletedStatement {
            statement_handle,
            result_set,
            rows: owned_rows,
            raw_partitions: Vec::new(),
            fetched_partitions: 1,
            total_partitions: 1,
        }
    }

    fn column_type(name: &str) -> ColumnType {
        ColumnType {
            name: name.to_owned(),
            column_type: "TEXT".to_owned(),
            scale: None,
            precision: None,
            nullable: true,
            length: None,
            byte_length: None,
            database: None,
            schema: None,
            table: None,
            collation: None,
        }
    }

    #[test]
    fn dtype_class_handles_parameters_and_aliases() {
        assert_eq!(dtype_class("NUMBER(38,0)"), DtypeClass::Number);
        assert_eq!(dtype_class("DECIMAL(10, 2)"), DtypeClass::Number);
        assert_eq!(dtype_class("INT"), DtypeClass::Number);
        assert_eq!(dtype_class("BIGINT"), DtypeClass::Number);
        assert_eq!(dtype_class("VARCHAR(255)"), DtypeClass::String);
        assert_eq!(dtype_class("BOOL"), DtypeClass::Boolean);
        assert_eq!(dtype_class("DATETIME"), DtypeClass::Timestamp);
        assert_eq!(dtype_class("TIMESTAMP_NTZ(9)"), DtypeClass::Timestamp);
        assert_eq!(dtype_class("VARBINARY"), DtypeClass::Binary);
    }
}
