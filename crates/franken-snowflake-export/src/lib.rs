#![forbid(unsafe_code)]

//! `franken-snowflake-export` -- content-addressed result export.
//!
//! COPY INTO plans are always available because large exports should run
//! Snowflake-side. Local CSV/JSONL writers are compiled for proof coverage here,
//! but their public API is re-exported only behind the `export` feature. This
//! crate deliberately avoids `fp-io`, Arrow, Parquet, ORC, Tokio, and any
//! Snowflake driver dependency.

use std::borrow::Cow;
use std::collections::BTreeSet;
use std::error::Error;
use std::fmt;

use franken_snowflake_core::redact::redact;
use franken_snowflake_core::sql_lexer::{self, SqlTokenKind};
use serde::{Deserialize, Serialize};

/// Crate version string.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Contract id for deterministic COPY INTO export plans.
pub const COPY_INTO_PLAN_CONTRACT_ID: &str = "fsnow.export.copy_into_plan.v1";

/// Contract id for content-addressed export receipts.
pub const EXPORT_RECEIPT_CONTRACT_ID: &str = "fsnow.export.receipt.v1";

/// Contract id for structured JSON-line export logs.
pub const EXPORT_LOG_CONTRACT_ID: &str = "fsnow.export.log.v1";

/// Whether the public local CSV/JSONL backend API is enabled.
pub const LOCAL_BACKENDS_ENABLED: bool = cfg!(feature = "export");

/// Result alias for export operations.
pub type ExportResult<T> = Result<T, ExportError>;

/// Export error vocabulary.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ExportError {
    /// A result set had no columns.
    EmptySchema,
    /// A column name was duplicated, which would make JSONL objects ambiguous.
    DuplicateColumn { name: String },
    /// Result partitions must be streamed in increasing partition-index order.
    PartitionOrder { previous: u32, next: u32 },
    /// A row width did not match the schema width.
    RowWidthMismatch {
        partition_index: u32,
        row_index: usize,
        expected: usize,
        actual: usize,
    },
    /// The COPY INTO location is not a safe Snowflake stage URI.
    InvalidCopyLocation { location: String, reason: String },
    /// The COPY INTO query/source text is empty or unsafe for a single statement.
    UnsafeCopySource { reason: String },
    /// A supplied source-plan identity is not a catalog planner content hash.
    InvalidSourcePlanId,
    /// This format can only be produced by a local writer.
    UnsupportedCopyFormat { format: ExportFormat },
    /// Snowflake cannot unload the requested format with this compression.
    UnsupportedCopyCompression {
        format: ExportFormat,
        compression: CopyCompression,
    },
    /// Content address verification failed because byte length differed.
    ByteLengthMismatch { expected: u64, actual: u64 },
    /// Content address verification failed because the BLAKE3 digest differed.
    HashMismatch { expected: String, actual: String },
    /// A non-BLAKE3 content address was supplied.
    UnsupportedAddressAlgorithm { algorithm: String },
    /// The caller-provided sink rejected a streamed byte chunk.
    Sink { message: String },
    /// Deterministic JSON serialization failed.
    Json { message: String },
    /// A date/time/timestamp cell did not follow its type's SQL API wire
    /// convention. The value itself is never included.
    CellDecode {
        column: String,
        reason: &'static str,
    },
}

impl fmt::Display for ExportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptySchema => write!(f, "local export requires at least one column"),
            Self::DuplicateColumn { name } => {
                write!(f, "local export column name is duplicated: {name}")
            }
            Self::PartitionOrder { previous, next } => write!(
                f,
                "result partitions must be streamed in increasing order: {next} followed {previous}"
            ),
            Self::RowWidthMismatch {
                partition_index,
                row_index,
                expected,
                actual,
            } => write!(
                f,
                "row width mismatch in partition {partition_index}, row {row_index}: expected {expected}, got {actual}"
            ),
            Self::InvalidCopyLocation { location, reason } => {
                write!(f, "invalid COPY INTO location {location:?}: {reason}")
            }
            Self::UnsafeCopySource { reason } => write!(f, "unsafe COPY INTO source: {reason}"),
            Self::InvalidSourcePlanId => write!(
                f,
                "COPY INTO source_plan_id must be plan: followed by 64 lowercase hexadecimal digits"
            ),
            Self::UnsupportedCopyFormat { format } => {
                write!(
                    f,
                    "{format} is a local export format and cannot be used with COPY INTO"
                )
            }
            Self::UnsupportedCopyCompression {
                format,
                compression,
            } => write!(
                f,
                "COPY INTO {format} does not support {} compression; use {}",
                compression.snowflake_sql(),
                match format {
                    ExportFormat::Csv | ExportFormat::Jsonl => "NONE or GZIP",
                    ExportFormat::Parquet => "NONE or SNAPPY",
                    ExportFormat::Frame => "a local frame export",
                }
            ),
            Self::ByteLengthMismatch { expected, actual } => {
                write!(
                    f,
                    "content byte length mismatch: expected {expected}, got {actual}"
                )
            }
            Self::HashMismatch { expected, actual } => {
                write!(
                    f,
                    "content hash mismatch: expected {expected}, got {actual}"
                )
            }
            Self::UnsupportedAddressAlgorithm { algorithm } => write!(
                f,
                "unsupported content-address algorithm {algorithm:?}; only blake3 is verifiable"
            ),
            Self::Sink { message } => write!(f, "export sink rejected bytes: {message}"),
            Self::Json { message } => write!(f, "export JSON serialization failed: {message}"),
            Self::CellDecode { column, reason } => {
                write!(f, "column `{column}`: a cell {reason}")
            }
        }
    }
}

impl Error for ExportError {}

impl From<serde_json::Error> for ExportError {
    fn from(value: serde_json::Error) -> Self {
        Self::Json {
            message: value.to_string(),
        }
    }
}

/// A byte-length-verified content address.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ContentAddress {
    /// Hash algorithm label. Only `blake3` is verifiable in this crate.
    pub algorithm: String,
    /// Lowercase hex digest.
    pub digest_hex: String,
    /// Canonical byte length.
    pub byte_len: u64,
}

impl ContentAddress {
    /// Construct a verified BLAKE3 address from canonical bytes.
    #[must_use]
    pub fn blake3(payload: &[u8]) -> Self {
        Self {
            algorithm: "blake3".to_owned(),
            digest_hex: blake3_hex(payload),
            byte_len: usize_to_u64(payload.len()),
        }
    }

    /// Address the complete encoded byte stream, retaining only a bounded read buffer.
    pub fn blake3_reader(reader: impl std::io::Read) -> std::io::Result<Self> {
        let mut hasher = blake3::Hasher::new();
        hasher.update_reader(reader)?;
        Ok(Self {
            algorithm: "blake3".to_owned(),
            byte_len: hasher.count(),
            digest_hex: hasher.finalize().to_hex().to_string(),
        })
    }

    /// Verify byte length and digest against canonical bytes.
    pub fn verify(&self, payload: &[u8]) -> ExportResult<()> {
        let actual_len = usize_to_u64(payload.len());
        if self.byte_len != actual_len {
            return Err(ExportError::ByteLengthMismatch {
                expected: self.byte_len,
                actual: actual_len,
            });
        }
        if self.algorithm != "blake3" {
            return Err(ExportError::UnsupportedAddressAlgorithm {
                algorithm: self.algorithm.clone(),
            });
        }
        let actual = blake3_hex(payload);
        if self.digest_hex != actual {
            return Err(ExportError::HashMismatch {
                expected: self.digest_hex.clone(),
                actual,
            });
        }
        Ok(())
    }
}

/// Export artifact format.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExportFormat {
    /// RFC 4180-style comma-separated text with LF record separators.
    Csv,
    /// One JSON object per row.
    Jsonl,
    /// Apache Parquet binary columnar format.
    Parquet,
    /// A single columnar FrankenPandas frame encoded as JSON (local only).
    Frame,
}

impl ExportFormat {
    /// Stable format label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Csv => "csv",
            Self::Jsonl => "jsonl",
            Self::Parquet => "parquet",
            Self::Frame => "frame",
        }
    }
}

impl fmt::Display for ExportFormat {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// COPY INTO output compression.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CopyCompression {
    /// No compression.
    None,
    /// Snowflake-side gzip compression.
    Gzip,
    /// Snowflake-side snappy compression.
    Snappy,
}

impl CopyCompression {
    fn snowflake_sql(self) -> &'static str {
        match self {
            Self::None => "NONE",
            Self::Gzip => "GZIP",
            Self::Snappy => "SNAPPY",
        }
    }
}

/// Source rows for a Snowflake-side COPY INTO export.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum CopySource {
    /// A single read-only SELECT or WITH query. One trailing terminator and
    /// surrounding comments are removed before nesting it in the export SQL.
    Query { sql: String },
    /// Re-fetch a completed query through RESULT_SCAN using its query id.
    ResultScan { query_id: String },
}

impl CopySource {
    /// Render the source SELECT for a COPY INTO plan.
    pub fn to_sql(&self) -> ExportResult<String> {
        match self {
            Self::Query { sql } => normalized_copy_source_sql(sql),
            Self::ResultScan { query_id } => {
                validate_result_scan_query_id(query_id)?;
                Ok(format!(
                    "SELECT * FROM TABLE(RESULT_SCAN({}))",
                    sql_string_literal(query_id)
                ))
            }
        }
    }
}

/// Deterministic COPY INTO plan options.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CopyIntoOptions {
    /// Snowflake file format.
    pub format: ExportFormat,
    /// Snowflake-side compression.
    pub compression: CopyCompression,
    /// Include a CSV header row or preserve Parquet column names. Ignored for JSONL.
    pub header: bool,
    /// Ask Snowflake to overwrite target files.
    pub overwrite: bool,
    /// Ask Snowflake to emit one output file.
    pub single: bool,
    /// Optional Snowflake MAX_FILE_SIZE.
    pub max_file_size: Option<u64>,
}

impl Default for CopyIntoOptions {
    fn default() -> Self {
        Self {
            format: ExportFormat::Csv,
            compression: CopyCompression::None,
            header: true,
            overwrite: false,
            single: false,
            max_file_size: Some(16 * 1024 * 1024),
        }
    }
}

/// A Snowflake-side large-export plan.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CopyIntoPlan {
    /// Snowflake stage URI, for example `@analytics_exports/run_001`.
    pub location: String,
    /// Source rows to unload.
    pub source: CopySource,
    /// Deterministic unload options.
    pub options: CopyIntoOptions,
    /// Redacted profile/account label for receipts and logs.
    pub profile_ref_redacted: Option<String>,
    /// Exact source planner identity, including its typed values, authority and
    /// guardrails. The values themselves remain outside the export plan.
    /// This is identity evidence, not permission to execute a write.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_plan_id: Option<String>,
}

impl CopyIntoPlan {
    /// Build a COPY INTO plan with default CSV options.
    #[must_use]
    pub fn new(location: impl Into<String>, source: CopySource) -> Self {
        Self {
            location: location.into(),
            source,
            options: CopyIntoOptions::default(),
            profile_ref_redacted: None,
            source_plan_id: None,
        }
    }

    /// Override COPY INTO options.
    #[must_use]
    pub fn with_options(mut self, options: CopyIntoOptions) -> Self {
        self.options = options;
        self
    }

    /// Attach a redacted profile/account label.
    #[must_use]
    pub fn with_profile_ref_redacted(mut self, profile_ref_redacted: impl Into<String>) -> Self {
        let value = profile_ref_redacted.into();
        self.profile_ref_redacted = Some(redact_to_owned(&value));
        self
    }

    /// Attach the exact catalog source-plan identity without copying its bound
    /// values into an export receipt. The caller must retain those bindings and
    /// the source authority through write admission and SQL API execution.
    #[must_use]
    pub fn with_source_plan_id(mut self, source_plan_id: impl Into<String>) -> Self {
        self.source_plan_id = Some(source_plan_id.into());
        self
    }

    /// Render deterministic COPY INTO SQL. JSONL constructs one object per
    /// source row, retaining the column names and SQL NULL-valued fields.
    pub fn to_sql(&self) -> ExportResult<String> {
        if let Some(source_plan_id) = &self.source_plan_id
            && !source_plan_id.strip_prefix("plan:").is_some_and(|digest| {
                digest.len() == 64
                    && digest
                        .bytes()
                        .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
            })
        {
            return Err(ExportError::InvalidSourcePlanId);
        }
        // Snowflake's server-side codecs differ from the local Parquet writer.
        // https://docs.snowflake.com/en/sql-reference/sql/copy-into-location
        // (format type options, consulted 2026-12-03).
        if matches!(
            (self.options.format, self.options.compression),
            (
                ExportFormat::Csv | ExportFormat::Jsonl,
                CopyCompression::Snappy
            ) | (ExportFormat::Parquet, CopyCompression::Gzip)
        ) {
            return Err(ExportError::UnsupportedCopyCompression {
                format: self.options.format,
                compression: self.options.compression,
            });
        }
        let location_sql = copy_location_sql(&self.location)?;
        let source_sql = self.source.to_sql()?;
        // JSON unloads require one semi-structured value, not arbitrary
        // relational columns. Match local JSONL's object-per-row contract and
        // retain NULL fields (OBJECT_CONSTRUCT alone would omit them).
        // https://docs.snowflake.com/en/user-guide/data-unload-considerations#unload-a-relational-table-to-json
        // https://docs.snowflake.com/en/sql-reference/functions/object_construct_keep_null
        // (consulted 2026-12-03).
        let source_sql = if self.options.format == ExportFormat::Jsonl {
            format!("SELECT OBJECT_CONSTRUCT_KEEP_NULL(*) FROM ({source_sql})")
        } else {
            source_sql
        };
        let mut sql = format!(
            "COPY INTO {} FROM ({}) FILE_FORMAT = ({})",
            location_sql,
            source_sql,
            self.file_format_clause()?
        );
        if matches!(
            self.options.format,
            ExportFormat::Csv | ExportFormat::Parquet
        ) {
            sql.push_str(if self.options.header {
                " HEADER = TRUE"
            } else {
                " HEADER = FALSE"
            });
        }
        sql.push_str(if self.options.overwrite {
            " OVERWRITE = TRUE"
        } else {
            " OVERWRITE = FALSE"
        });
        sql.push_str(if self.options.single {
            " SINGLE = TRUE"
        } else {
            " SINGLE = FALSE"
        });
        if let Some(max_file_size) = self.options.max_file_size {
            sql.push_str(&format!(" MAX_FILE_SIZE = {max_file_size}"));
        }
        Ok(sql)
    }

    /// Canonical bytes addressed by this plan and its receipt.
    ///
    /// Legacy plans address the rendered COPY SQL verbatim. A plan with a
    /// source identity addresses a versioned JSON tuple of that identity and
    /// the rendered SQL. JSON framing prevents components from moving across
    /// separators; distinct bindings or source authorities cannot alias merely
    /// because they render the same placeholder SQL. No bound values are added.
    pub fn plan_identity_bytes(&self) -> ExportResult<Vec<u8>> {
        let sql = self.to_sql()?;
        match &self.source_plan_id {
            Some(source_plan_id) => serde_json::to_vec(&(
                "franken_snowflake.copy_into_source_plan.v1",
                source_plan_id,
                sql,
            ))
            .map_err(ExportError::from),
            None => Ok(sql.into_bytes()),
        }
    }

    /// Content-address the canonical plan identity. For a source-qualified
    /// plan this includes its source plan ID as well as the rendered COPY SQL.
    pub fn plan_address(&self) -> ExportResult<ContentAddress> {
        Ok(ContentAddress::blake3(&self.plan_identity_bytes()?))
    }

    /// Build a receipt for the plan itself. Execution is external to this crate.
    pub fn plan_receipt(&self, created_at_ms: u64) -> ExportResult<ExportReceipt> {
        let address = self.plan_address()?;
        let plan_hash = address.digest_hex.clone();
        Ok(ExportReceipt::new(
            ExportReceiptKind::CopyIntoPlan,
            Some(self.options.format),
            redact_to_owned(&self.location),
            address,
            None,
            None,
            Some(plan_hash),
            created_at_ms,
            vec!["copy_into_plan_only_execution_deferred".to_owned()],
        ))
    }

    /// Stable BLAKE3 digest of the canonical plan identity.
    pub fn plan_hash(&self) -> ExportResult<String> {
        Ok(self.plan_address()?.digest_hex)
    }

    fn file_format_clause(&self) -> ExportResult<String> {
        Ok(match self.options.format {
            ExportFormat::Csv => format!(
                "TYPE = CSV COMPRESSION = {} FIELD_OPTIONALLY_ENCLOSED_BY = '\"' NULL_IF = () EMPTY_FIELD_AS_NULL = FALSE",
                self.options.compression.snowflake_sql()
            ),
            ExportFormat::Jsonl => format!(
                "TYPE = JSON COMPRESSION = {}",
                self.options.compression.snowflake_sql()
            ),
            ExportFormat::Parquet => format!(
                "TYPE = PARQUET COMPRESSION = {}",
                self.options.compression.snowflake_sql()
            ),
            ExportFormat::Frame => {
                return Err(ExportError::UnsupportedCopyFormat {
                    format: self.options.format,
                });
            }
        })
    }
}

/// Receipt kind.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExportReceiptKind {
    /// Local CSV artifact.
    LocalCsv,
    /// Local JSONL artifact.
    LocalJsonl,
    /// Local Parquet artifact.
    LocalParquet,
    /// Snowflake-side COPY INTO plan.
    CopyIntoPlan,
    /// Local FrankenPandas frame artifact.
    LocalFrame,
}

impl ExportReceiptKind {
    /// Stable kind label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::LocalCsv => "local_csv",
            Self::LocalJsonl => "local_jsonl",
            Self::LocalParquet => "local_parquet",
            Self::LocalFrame => "local_frame",
            Self::CopyIntoPlan => "copy_into_plan",
        }
    }
}

/// Content-addressed export receipt.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExportReceipt {
    /// Stable export id keyed by the content digest.
    pub export_id: String,
    /// Receipt contract id.
    pub output_contract_id: String,
    /// Export kind.
    pub kind: ExportReceiptKind,
    /// Artifact format, when applicable.
    pub format: Option<ExportFormat>,
    /// Encoding of the artifact bytes, when the whole file is compressed.
    /// Parquet's page codec is part of the format, not a content encoding.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content_encoding: Option<String>,
    /// Redacted local path or Snowflake stage URI.
    pub target_uri_redacted: String,
    /// Artifact or plan content address.
    pub content_address: ContentAddress,
    /// Number of exported result rows when known.
    pub row_count: Option<u64>,
    /// BLAKE3 digest of the canonical schema, for local exports.
    pub schema_hash: Option<String>,
    /// BLAKE3 digest of the COPY plan identity, including its source plan ID
    /// when one was supplied.
    pub plan_hash: Option<String>,
    /// Caller-supplied deterministic timestamp.
    pub created_at_ms: u64,
    /// Non-fatal warnings emitted with the receipt.
    pub warnings: Vec<String>,
}

impl ExportReceipt {
    /// Construct a content-addressed receipt.
    #[allow(clippy::too_many_arguments)]
    #[must_use]
    pub fn new(
        kind: ExportReceiptKind,
        format: Option<ExportFormat>,
        target_uri_redacted: String,
        content_address: ContentAddress,
        row_count: Option<u64>,
        schema_hash: Option<String>,
        plan_hash: Option<String>,
        created_at_ms: u64,
        warnings: Vec<String>,
    ) -> Self {
        let export_id = format!("fsnow-export-{}", content_address.digest_hex);
        Self {
            export_id,
            output_contract_id: EXPORT_RECEIPT_CONTRACT_ID.to_owned(),
            kind,
            format,
            content_encoding: None,
            target_uri_redacted,
            content_address,
            row_count,
            schema_hash,
            plan_hash,
            created_at_ms,
            warnings,
        }
    }

    /// Deterministic JSON representation.
    pub fn canonical_json(&self) -> ExportResult<String> {
        serde_json::to_string(self).map_err(ExportError::from)
    }

    /// BLAKE3 digest of the deterministic receipt JSON.
    pub fn record_hash(&self) -> ExportResult<String> {
        Ok(blake3_hex(self.canonical_json()?.as_bytes()))
    }
}

/// Structured JSON-line export log.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExportLogEvent {
    /// Log contract id.
    pub output_contract_id: String,
    /// Stable event kind.
    pub event_kind: String,
    /// Export id.
    pub export_id: String,
    /// BLAKE3 digest of the export receipt record.
    pub record_hash: String,
    /// Artifact or plan content hash.
    pub content_hash: String,
    /// Artifact or plan byte length.
    pub byte_len: u64,
    /// Number of rows when known.
    pub row_count: Option<u64>,
}

impl ExportLogEvent {
    /// Build a log event from an export receipt.
    pub fn from_receipt(receipt: &ExportReceipt) -> ExportResult<Self> {
        Ok(Self {
            output_contract_id: EXPORT_LOG_CONTRACT_ID.to_owned(),
            event_kind: "export_recorded".to_owned(),
            export_id: receipt.export_id.clone(),
            record_hash: receipt.record_hash()?,
            content_hash: receipt.content_address.digest_hex.clone(),
            byte_len: receipt.content_address.byte_len,
            row_count: receipt.row_count,
        })
    }

    /// Deterministic JSON line with a trailing newline.
    pub fn to_json_line(&self) -> ExportResult<String> {
        let mut line = serde_json::to_string(self)?;
        line.push('\n');
        Ok(line)
    }
}

#[allow(dead_code)]
mod local {
    use super::*;

    /// A Snowflake result column as reported by result metadata.
    #[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
    pub struct ExportColumn {
        /// Column name.
        pub name: String,
        /// Snowflake logical type label.
        pub snowflake_type: String,
        /// Whether Snowflake reports the column as nullable.
        pub nullable: bool,
        /// Declared precision (`rowType[].precision`) for `FIXED`/`NUMBER`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub precision: Option<u32>,
        /// Declared scale (`rowType[].scale`): decimal digits for `FIXED`/`NUMBER`,
        /// fractional-second digits for `TIME`/`TIMESTAMP_*`. The SQL API reports
        /// these separately from the bare type name (`"fixed"`), so typed writers
        /// must use them rather than parse `NUMBER(p,s)` out of the type string.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub scale: Option<u32>,
    }

    impl ExportColumn {
        /// Construct an export column descriptor.
        #[must_use]
        pub fn new(name: impl Into<String>, snowflake_type: impl Into<String>) -> Self {
            Self {
                name: name.into(),
                snowflake_type: snowflake_type.into(),
                nullable: true,
                precision: None,
                scale: None,
            }
        }

        /// Set nullability.
        #[must_use]
        pub const fn nullable(mut self, nullable: bool) -> Self {
            self.nullable = nullable;
            self
        }

        /// Set the result-metadata precision and scale.
        #[must_use]
        pub const fn precision_scale(mut self, precision: Option<u32>, scale: Option<u32>) -> Self {
            self.precision = precision;
            self.scale = scale;
            self
        }
    }

    /// One fetched result partition. Non-null cells are SQL API `jsonv2` strings.
    #[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
    pub struct ResultPartition {
        /// Partition index. Partition 0 is the inline result payload.
        pub index: u32,
        /// Rows in this partition.
        pub rows: Vec<Vec<Option<String>>>,
    }

    impl ResultPartition {
        /// Build a partition.
        #[must_use]
        pub fn new(index: u32, rows: Vec<Vec<Option<String>>>) -> Self {
            Self { index, rows }
        }
    }

    /// Local export input.
    #[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
    pub struct LocalExportInput {
        /// Schema columns, preserving result-set order.
        pub columns: Vec<ExportColumn>,
        /// Fetched partitions, already in stream order.
        pub partitions: Vec<ResultPartition>,
    }

    impl LocalExportInput {
        /// Build local export input.
        #[must_use]
        pub fn new(columns: Vec<ExportColumn>, partitions: Vec<ResultPartition>) -> Self {
            Self {
                columns,
                partitions,
            }
        }

        /// Count rows without materializing new row buffers.
        #[must_use]
        pub fn row_count(&self) -> u64 {
            self.partitions
                .iter()
                .map(|partition| usize_to_u64(partition.rows.len()))
                .sum()
        }
    }

    /// Caller-provided byte sink for streaming local exports.
    pub trait ExportByteSink {
        /// Write one chunk. Writers call this for headers and every row.
        fn write_chunk(&mut self, chunk: &[u8]) -> ExportResult<()>;
    }

    impl ExportByteSink for Vec<u8> {
        fn write_chunk(&mut self, chunk: &[u8]) -> ExportResult<()> {
            self.extend_from_slice(chunk);
            Ok(())
        }
    }

    /// Sink wrapper that computes a BLAKE3 address while streaming bytes onward.
    #[derive(Debug)]
    pub struct AddressingSink<S> {
        inner: S,
        hasher: blake3::Hasher,
        byte_len: u64,
        write_count: u64,
        max_chunk_len: usize,
    }

    impl<S> AddressingSink<S> {
        /// Wrap a sink.
        #[must_use]
        pub fn new(inner: S) -> Self {
            Self {
                inner,
                hasher: blake3::Hasher::new(),
                byte_len: 0,
                write_count: 0,
                max_chunk_len: 0,
            }
        }

        /// Finish hashing and return the wrapped sink plus content address.
        #[must_use]
        pub fn finish(self) -> (S, ContentAddress) {
            let digest_hex = self.hasher.finalize().to_hex().to_string();
            (
                self.inner,
                ContentAddress {
                    algorithm: "blake3".to_owned(),
                    digest_hex,
                    byte_len: self.byte_len,
                },
            )
        }

        /// Number of write calls observed.
        #[must_use]
        pub const fn write_count(&self) -> u64 {
            self.write_count
        }

        /// Maximum streamed chunk length observed.
        #[must_use]
        pub const fn max_chunk_len(&self) -> usize {
            self.max_chunk_len
        }
    }

    impl<S: ExportByteSink> ExportByteSink for AddressingSink<S> {
        fn write_chunk(&mut self, chunk: &[u8]) -> ExportResult<()> {
            self.inner.write_chunk(chunk)?;
            self.hasher.update(chunk);
            self.byte_len = self.byte_len.saturating_add(usize_to_u64(chunk.len()));
            self.write_count = self.write_count.saturating_add(1);
            self.max_chunk_len = self.max_chunk_len.max(chunk.len());
            Ok(())
        }
    }

    /// One CSV record with temporal cells in their typed text form.
    fn csv_text_record(columns: &[ExportColumn], row: &[Option<String>]) -> ExportResult<String> {
        let cells = columns
            .iter()
            .zip(row)
            .map(|(column, cell)| match cell {
                Some(value) => Ok(Some(
                    temporal_text(column, value)?.unwrap_or_else(|| value.clone()),
                )),
                None => Ok(None),
            })
            .collect::<ExportResult<Vec<Option<String>>>>()?;
        Ok(csv_record(cells.iter().map(Option::as_deref)))
    }

    /// The streamable local formats.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum TextFormat {
        /// RFC 4180 CSV with a header row.
        Csv,
        /// One JSON object per line.
        Jsonl,
    }

    /// Whole-file compression for a streaming CSV or JSONL artifact.
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
    #[serde(rename_all = "snake_case")]
    pub enum TextCompression {
        /// Write the text bytes unchanged (the default).
        #[default]
        None,
        /// Write a single deterministic gzip member, including its trailer.
        Gzip,
    }

    impl TextCompression {
        /// Stable option and receipt label.
        #[must_use]
        pub const fn as_str(self) -> &'static str {
            match self {
                Self::None => "none",
                Self::Gzip => "gzip",
            }
        }
    }

    /// Compress before hashing, so the content address covers exactly the
    /// published bytes. Drain after bounded input chunks rather than retaining
    /// the compressed result or an entire incompressible partition in memory.
    struct EncodedTextSink<S> {
        output: AddressingSink<S>,
        compressor: Option<asupersync::http::compress::GzipCompressor>,
        buffer: Vec<u8>,
    }

    impl<S: ExportByteSink> EncodedTextSink<S> {
        fn new(inner: S, compression: TextCompression) -> Self {
            Self {
                output: AddressingSink::new(inner),
                compressor: (compression == TextCompression::Gzip)
                    .then(asupersync::http::compress::GzipCompressor::new),
                buffer: Vec::new(),
            }
        }

        fn finish(mut self) -> ExportResult<(S, ContentAddress)> {
            use asupersync::http::compress::Compressor;
            if let Some(compressor) = &mut self.compressor {
                self.buffer.clear();
                compressor
                    .finish(&mut self.buffer)
                    .map_err(compression_error)?;
                self.output.write_chunk(&self.buffer)?;
            }
            Ok(self.output.finish())
        }
    }

    fn compression_error(error: std::io::Error) -> ExportError {
        ExportError::Sink {
            message: format!("gzip export failed: {error}"),
        }
    }

    impl<S: ExportByteSink> ExportByteSink for EncodedTextSink<S> {
        fn write_chunk(&mut self, chunk: &[u8]) -> ExportResult<()> {
            use asupersync::http::compress::Compressor;
            let Some(compressor) = &mut self.compressor else {
                return self.output.write_chunk(chunk);
            };
            for part in chunk.chunks(64 * 1024) {
                self.buffer.clear();
                compressor
                    .compress(part, &mut self.buffer)
                    .map_err(compression_error)?;
                if !self.buffer.is_empty() {
                    self.output.write_chunk(&self.buffer)?;
                }
            }
            Ok(())
        }
    }

    /// Writes a CSV or JSONL export incrementally (reality-check bead E5): rows
    /// arrive batch by batch and go straight to the sink, hashed as they pass,
    /// so memory stays bounded by one batch. The bytes are identical to
    /// [`export_csv`] / [`export_jsonl`] over the same rows.
    ///
    /// A failed batch may have partially advanced the sink or compressor.
    /// Subsequent writes and finalization return that first error so callers
    /// cannot publish a partial artifact with a successful receipt.
    pub struct StreamingTextExport<S: ExportByteSink> {
        format: TextFormat,
        columns: Vec<ExportColumn>,
        sink: EncodedTextSink<S>,
        compression: TextCompression,
        rows: u64,
        batches: u32,
        failure: Option<ExportError>,
    }

    impl<S: ExportByteSink> StreamingTextExport<S> {
        /// Start an export into `inner` (the CSV header is written now).
        ///
        /// # Errors
        /// An empty or duplicated schema, or a sink failure.
        pub fn new(format: TextFormat, columns: Vec<ExportColumn>, inner: S) -> ExportResult<Self> {
            Self::with_compression(format, columns, inner, TextCompression::None)
        }

        /// Start a streaming export with explicit whole-file compression.
        /// The returned receipt hashes the encoded bytes, including the gzip
        /// trailer, and records `content_encoding` for downstream readers.
        ///
        /// # Errors
        /// An empty or duplicated schema, or an encoding/sink failure.
        pub fn with_compression(
            format: TextFormat,
            columns: Vec<ExportColumn>,
            inner: S,
            compression: TextCompression,
        ) -> ExportResult<Self> {
            validate_columns(&columns)?;
            let mut sink = EncodedTextSink::new(inner, compression);
            if format == TextFormat::Csv {
                let header = csv_record(columns.iter().map(|column| Some(column.name.as_str())));
                sink.write_chunk(header.as_bytes())?;
            }
            Ok(Self {
                format,
                columns,
                sink,
                compression,
                rows: 0,
                batches: 0,
                failure: None,
            })
        }

        /// Append the next rows, in result order.
        ///
        /// # Errors
        /// A row whose width differs from the schema, a malformed temporal
        /// cell, or a sink failure.
        pub fn write_rows(&mut self, rows: &[Vec<Option<String>>]) -> ExportResult<()> {
            self.write_batch(|writer| writer.append_rows(rows))
        }

        // Save the first error even when it occurs after some rows reached the
        // sink. Neither a successful retry nor finish can repair that prefix.
        fn write_batch(
            &mut self,
            append: impl FnOnce(&mut Self) -> ExportResult<()>,
        ) -> ExportResult<()> {
            if let Some(error) = &self.failure {
                return Err(error.clone());
            }
            append(self).inspect_err(|error| self.failure = Some(error.clone()))?;
            self.batches = self.batches.saturating_add(1);
            Ok(())
        }

        fn append_rows(&mut self, rows: &[Vec<Option<String>>]) -> ExportResult<()> {
            for (row_index, row) in rows.iter().enumerate() {
                if row.len() != self.columns.len() {
                    return Err(ExportError::RowWidthMismatch {
                        partition_index: self.batches,
                        row_index,
                        expected: self.columns.len(),
                        actual: row.len(),
                    });
                }
                let record = match self.format {
                    TextFormat::Csv => csv_text_record(&self.columns, row)?,
                    TextFormat::Jsonl => jsonl_record(&self.columns, row)?,
                };
                self.sink.write_chunk(record.as_bytes())?;
                self.rows = self.rows.saturating_add(1);
            }
            Ok(())
        }

        /// Append the next rows from a raw uncompressed `jsonv2` partition slice
        /// (`[[...]]` or `{"data": [[...]]}`) without materializing intermediate
        /// per-row `Vec<Option<String>>` buffers.
        ///
        /// # Errors
        /// Malformed `jsonv2` structure, row width mismatch, malformed temporal
        /// cell, or sink failure.
        pub fn write_raw_partition(&mut self, partition_bytes: &[u8]) -> ExportResult<()> {
            self.write_batch(|writer| writer.append_raw_partition(partition_bytes))
        }

        fn append_raw_partition(&mut self, partition_bytes: &[u8]) -> ExportResult<()> {
            let quoted_keys = if self.format == TextFormat::Jsonl {
                prequote_column_keys(&self.columns)?
            } else {
                Vec::new()
            };
            let mut scanner = franken_snowflake_core::jsonv2_scanner::ZeroCopyJsonv2Scanner::new();
            let mut row_buf = String::with_capacity(256);
            let written = stream_raw_partition_text(
                self.format,
                &self.columns,
                self.batches,
                partition_bytes,
                &mut scanner,
                &quoted_keys,
                &mut row_buf,
                &mut self.sink,
            )?;
            self.rows = self.rows.saturating_add(written);
            Ok(())
        }

        /// Rows written so far.
        #[must_use]
        pub const fn rows_written(&self) -> u64 {
            self.rows
        }

        /// Finish: the inner sink, the content-addressed receipt, and its log line.
        ///
        /// # Errors
        /// Serialization of the schema hash/log line or final encoding/sink I/O.
        pub fn finish(
            self,
            target_uri_redacted: impl Into<String>,
            created_at_ms: u64,
        ) -> ExportResult<(S, ExportReceipt, String)> {
            if let Some(error) = self.failure {
                return Err(error);
            }
            let schema = schema_hash(&self.columns)?;
            let (inner, address) = self.sink.finish()?;
            let (kind, format) = match self.format {
                TextFormat::Csv => (ExportReceiptKind::LocalCsv, ExportFormat::Csv),
                TextFormat::Jsonl => (ExportReceiptKind::LocalJsonl, ExportFormat::Jsonl),
            };
            let target = target_uri_redacted.into();
            let mut receipt = ExportReceipt::new(
                kind,
                Some(format),
                redact_to_owned(&target),
                address,
                Some(self.rows),
                Some(schema),
                None,
                created_at_ms,
                Vec::new(),
            );
            if self.compression == TextCompression::Gzip {
                receipt.content_encoding = Some("gzip".to_owned());
            }
            let log_line = ExportLogEvent::from_receipt(&receipt)?.to_json_line()?;
            Ok((inner, receipt, log_line))
        }
    }

    /// Local export artifact held in memory by the convenience helpers.
    #[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
    pub struct LocalExportArtifact {
        /// Export bytes.
        pub bytes: Vec<u8>,
        /// Content-addressed receipt.
        pub receipt: ExportReceipt,
        /// Structured JSON-line log event.
        pub log_line: String,
    }

    /// Stream CSV bytes to a caller-provided sink.
    pub fn write_csv_stream<'a, I, S>(
        columns: &[ExportColumn],
        partitions: I,
        sink: &mut S,
    ) -> ExportResult<u64>
    where
        I: IntoIterator<Item = &'a ResultPartition>,
        S: ExportByteSink,
    {
        validate_columns(columns)?;
        let header = csv_record(columns.iter().map(|column| Some(column.name.as_str())));
        sink.write_chunk(header.as_bytes())?;
        stream_rows(columns, partitions, sink, |row, sink| {
            let record = csv_text_record(columns, row)?;
            sink.write_chunk(record.as_bytes())
        })
    }

    /// Stream CSV bytes directly from raw `jsonv2` partition byte slices without
    /// materializing intermediate `Vec<Vec<Option<String>>>` rows.
    pub fn write_csv_raw_stream<'a, I, S>(
        columns: &[ExportColumn],
        partitions: I,
        sink: &mut S,
    ) -> ExportResult<u64>
    where
        I: IntoIterator<Item = franken_snowflake_core::jsonv2_scanner::RawResultPartition<'a>>,
        S: ExportByteSink,
    {
        validate_columns(columns)?;
        let header = csv_record(columns.iter().map(|column| Some(column.name.as_str())));
        sink.write_chunk(header.as_bytes())?;
        stream_raw_partitions_text(TextFormat::Csv, columns, partitions, sink)
    }

    /// Stream JSONL bytes to a caller-provided sink.
    pub fn write_jsonl_stream<'a, I, S>(
        columns: &[ExportColumn],
        partitions: I,
        sink: &mut S,
    ) -> ExportResult<u64>
    where
        I: IntoIterator<Item = &'a ResultPartition>,
        S: ExportByteSink,
    {
        validate_columns(columns)?;
        stream_rows(columns, partitions, sink, |row, sink| {
            let line = jsonl_record(columns, row)?;
            sink.write_chunk(line.as_bytes())
        })
    }

    /// Stream JSONL bytes directly from raw `jsonv2` partition byte slices without
    /// materializing intermediate `Vec<Vec<Option<String>>>` rows.
    pub fn write_jsonl_raw_stream<'a, I, S>(
        columns: &[ExportColumn],
        partitions: I,
        sink: &mut S,
    ) -> ExportResult<u64>
    where
        I: IntoIterator<Item = franken_snowflake_core::jsonv2_scanner::RawResultPartition<'a>>,
        S: ExportByteSink,
    {
        validate_columns(columns)?;
        stream_raw_partitions_text(TextFormat::Jsonl, columns, partitions, sink)
    }

    /// Build an in-memory CSV artifact and receipt.
    pub fn export_csv(
        input: &LocalExportInput,
        target_uri_redacted: impl Into<String>,
        created_at_ms: u64,
    ) -> ExportResult<LocalExportArtifact> {
        let mut sink = AddressingSink::new(Vec::new());
        let row_count = write_csv_stream(&input.columns, input.partitions.iter(), &mut sink)?;
        let (bytes, address) = sink.finish();
        address.verify(&bytes)?;
        local_artifact(
            bytes,
            address,
            ExportReceiptKind::LocalCsv,
            ExportFormat::Csv,
            target_uri_redacted,
            Some(row_count),
            Some(schema_hash(&input.columns)?),
            created_at_ms,
        )
    }

    /// Build an in-memory CSV artifact and receipt directly from raw `jsonv2` partition slices.
    pub fn export_csv_raw<'a, I>(
        columns: &[ExportColumn],
        partitions: I,
        target_uri_redacted: impl Into<String>,
        created_at_ms: u64,
    ) -> ExportResult<LocalExportArtifact>
    where
        I: IntoIterator<Item = franken_snowflake_core::jsonv2_scanner::RawResultPartition<'a>>,
    {
        let mut sink = AddressingSink::new(Vec::new());
        let row_count = write_csv_raw_stream(columns, partitions, &mut sink)?;
        let (bytes, address) = sink.finish();
        address.verify(&bytes)?;
        local_artifact(
            bytes,
            address,
            ExportReceiptKind::LocalCsv,
            ExportFormat::Csv,
            target_uri_redacted,
            Some(row_count),
            Some(schema_hash(columns)?),
            created_at_ms,
        )
    }

    /// Build an in-memory JSONL artifact and receipt.
    pub fn export_jsonl(
        input: &LocalExportInput,
        target_uri_redacted: impl Into<String>,
        created_at_ms: u64,
    ) -> ExportResult<LocalExportArtifact> {
        let mut sink = AddressingSink::new(Vec::new());
        let row_count = write_jsonl_stream(&input.columns, input.partitions.iter(), &mut sink)?;
        let (bytes, address) = sink.finish();
        address.verify(&bytes)?;
        local_artifact(
            bytes,
            address,
            ExportReceiptKind::LocalJsonl,
            ExportFormat::Jsonl,
            target_uri_redacted,
            Some(row_count),
            Some(schema_hash(&input.columns)?),
            created_at_ms,
        )
    }

    /// Build an in-memory JSONL artifact and receipt directly from raw `jsonv2` partition slices.
    pub fn export_jsonl_raw<'a, I>(
        columns: &[ExportColumn],
        partitions: I,
        target_uri_redacted: impl Into<String>,
        created_at_ms: u64,
    ) -> ExportResult<LocalExportArtifact>
    where
        I: IntoIterator<Item = franken_snowflake_core::jsonv2_scanner::RawResultPartition<'a>>,
    {
        let mut sink = AddressingSink::new(Vec::new());
        let row_count = write_jsonl_raw_stream(columns, partitions, &mut sink)?;
        let (bytes, address) = sink.finish();
        address.verify(&bytes)?;
        local_artifact(
            bytes,
            address,
            ExportReceiptKind::LocalJsonl,
            ExportFormat::Jsonl,
            target_uri_redacted,
            Some(row_count),
            Some(schema_hash(columns)?),
            created_at_ms,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn local_artifact(
        bytes: Vec<u8>,
        address: ContentAddress,
        kind: ExportReceiptKind,
        format: ExportFormat,
        target_uri_redacted: impl Into<String>,
        row_count: Option<u64>,
        schema_hash: Option<String>,
        created_at_ms: u64,
    ) -> ExportResult<LocalExportArtifact> {
        let target = target_uri_redacted.into();
        let receipt = ExportReceipt::new(
            kind,
            Some(format),
            redact_to_owned(&target),
            address,
            row_count,
            schema_hash,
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

    pub(super) fn scan_error_to_export(
        err: franken_snowflake_core::jsonv2_scanner::Jsonv2ScanError,
    ) -> ExportError {
        use franken_snowflake_core::jsonv2_scanner::Jsonv2ScanError;
        match err {
            Jsonv2ScanError::RowWidthMismatch {
                partition_index,
                row_index,
                expected,
                actual,
            } => ExportError::RowWidthMismatch {
                partition_index,
                row_index,
                expected,
                actual,
            },
            Jsonv2ScanError::RowCountOverflow => ExportError::Json {
                message: "row count overflowed usize".to_owned(),
            },
            Jsonv2ScanError::Decode { reason } => ExportError::Json {
                message: reason.to_owned(),
            },
        }
    }

    fn prequote_column_keys(columns: &[ExportColumn]) -> ExportResult<Vec<String>> {
        columns
            .iter()
            .map(|col| {
                let mut key = serde_json::to_string(&col.name)?;
                key.push(':');
                Ok(key)
            })
            .collect()
    }

    #[allow(clippy::too_many_arguments)]
    fn stream_raw_partition_text<S: ExportByteSink>(
        format: TextFormat,
        columns: &[ExportColumn],
        partition_index: u32,
        partition_bytes: &[u8],
        scanner: &mut franken_snowflake_core::jsonv2_scanner::ZeroCopyJsonv2Scanner,
        quoted_keys: &[String],
        row_buf: &mut String,
        sink: &mut S,
    ) -> ExportResult<u64> {
        row_buf.clear();
        let rows_in_partition = scanner.scan_rows_with(
            partition_bytes,
            partition_index,
            columns.len(),
            scan_error_to_export,
            |row_index, col_index, cell| {
                if col_index == 0 {
                    if row_index > 0 {
                        sink.write_chunk(row_buf.as_bytes())?;
                        row_buf.clear();
                    }
                    if format == TextFormat::Jsonl {
                        row_buf.push('{');
                    }
                } else {
                    row_buf.push(',');
                }
                let column = &columns[col_index];
                match format {
                    TextFormat::Csv => {
                        if let Some(value) = cell.as_str() {
                            match temporal_text(column, value)? {
                                Some(typed_text) => push_csv_field(row_buf, &typed_text),
                                None => push_csv_field(row_buf, value),
                            }
                        }
                    }
                    TextFormat::Jsonl => {
                        row_buf.push_str(&quoted_keys[col_index]);
                        match cell.as_str() {
                            Some(value) => row_buf.push_str(&json_cell_value(column, value)?),
                            None => row_buf.push_str("null"),
                        }
                    }
                }
                if col_index + 1 == columns.len() {
                    if format == TextFormat::Jsonl {
                        row_buf.push('}');
                    }
                    row_buf.push('\n');
                }
                Ok(())
            },
        )?;
        if rows_in_partition > 0 {
            sink.write_chunk(row_buf.as_bytes())?;
            row_buf.clear();
        }
        Ok(usize_to_u64(rows_in_partition))
    }

    fn stream_raw_partitions_text<'a, I, S>(
        format: TextFormat,
        columns: &[ExportColumn],
        partitions: I,
        sink: &mut S,
    ) -> ExportResult<u64>
    where
        I: IntoIterator<Item = franken_snowflake_core::jsonv2_scanner::RawResultPartition<'a>>,
        S: ExportByteSink,
    {
        let quoted_keys = if format == TextFormat::Jsonl {
            prequote_column_keys(columns)?
        } else {
            Vec::new()
        };
        let mut scanner = franken_snowflake_core::jsonv2_scanner::ZeroCopyJsonv2Scanner::new();
        let mut row_buf = String::with_capacity(256);
        let mut previous_partition = None;
        let mut row_count = 0_u64;

        for partition in partitions {
            if let Some(previous) = previous_partition
                && partition.index <= previous
            {
                return Err(ExportError::PartitionOrder {
                    previous,
                    next: partition.index,
                });
            }
            previous_partition = Some(partition.index);
            let rows_in_partition = stream_raw_partition_text(
                format,
                columns,
                partition.index,
                partition.bytes,
                &mut scanner,
                &quoted_keys,
                &mut row_buf,
                sink,
            )?;
            row_count = row_count.saturating_add(rows_in_partition);
        }
        Ok(row_count)
    }

    fn stream_rows<'a, I, S, F>(
        columns: &[ExportColumn],
        partitions: I,
        sink: &mut S,
        mut write_row: F,
    ) -> ExportResult<u64>
    where
        I: IntoIterator<Item = &'a ResultPartition>,
        S: ExportByteSink,
        F: FnMut(&[Option<String>], &mut S) -> ExportResult<()>,
    {
        let mut previous_partition = None;
        let mut row_count = 0_u64;
        for partition in partitions {
            if let Some(previous) = previous_partition
                && partition.index <= previous
            {
                return Err(ExportError::PartitionOrder {
                    previous,
                    next: partition.index,
                });
            }
            previous_partition = Some(partition.index);
            for (row_index, row) in partition.rows.iter().enumerate() {
                if row.len() != columns.len() {
                    return Err(ExportError::RowWidthMismatch {
                        partition_index: partition.index,
                        row_index,
                        expected: columns.len(),
                        actual: row.len(),
                    });
                }
                write_row(row, sink)?;
                row_count = row_count.saturating_add(1);
            }
        }
        Ok(row_count)
    }

    fn validate_columns(columns: &[ExportColumn]) -> ExportResult<()> {
        if columns.is_empty() {
            return Err(ExportError::EmptySchema);
        }
        let mut seen = BTreeSet::new();
        for column in columns {
            if !seen.insert(column.name.as_str()) {
                return Err(ExportError::DuplicateColumn {
                    name: column.name.clone(),
                });
            }
        }
        Ok(())
    }

    fn csv_record<'a, I>(fields: I) -> String
    where
        I: IntoIterator<Item = Option<&'a str>>,
    {
        let mut record = String::new();
        for (index, field) in fields.into_iter().enumerate() {
            if index > 0 {
                record.push(',');
            }
            if let Some(value) = field {
                push_csv_field(&mut record, value);
            }
        }
        record.push('\n');
        record
    }

    fn push_csv_field(out: &mut String, value: &str) {
        // SQL NULL is an unquoted empty field. A present empty string needs
        // quotes so a reader can distinguish it from that missing value.
        let requires_quotes = value.is_empty()
            || value
                .chars()
                .any(|ch| matches!(ch, ',' | '"' | '\n' | '\r'));
        if requires_quotes {
            out.push('"');
            for ch in value.chars() {
                if ch == '"' {
                    out.push('"');
                    out.push('"');
                } else {
                    out.push(ch);
                }
            }
            out.push('"');
        } else {
            out.push_str(value);
        }
    }

    fn jsonl_record(columns: &[ExportColumn], row: &[Option<String>]) -> ExportResult<String> {
        let mut line = String::new();
        line.push('{');
        for (index, (column, cell)) in columns.iter().zip(row.iter()).enumerate() {
            if index > 0 {
                line.push(',');
            }
            line.push_str(&serde_json::to_string(&column.name)?);
            line.push(':');
            match cell {
                Some(value) => line.push_str(&json_cell_value(column, value)?),
                None => line.push_str("null"),
            }
        }
        line.push('}');
        line.push('\n');
        Ok(line)
    }

    /// The `typed.v1` text form of a DATE, TIME or TIMESTAMP_* cell
    /// (`"2020-01-01"`, `"23:01:59.000000000"`, `"2021-03-19T18:06:59.000000000+01:00"`)
    /// from the same codec as the query envelopes (reality-check bead C1);
    /// `None` for every other type, which keeps its wire text.
    fn temporal_text(column: &ExportColumn, value: &str) -> ExportResult<Option<String>> {
        use franken_snowflake_core::typed::{ColumnCodec, JsonRepr};
        let codec = ColumnCodec::new(
            &column.snowflake_type,
            column.precision.map(i64::from),
            column.scale.map(i64::from),
        );
        if !matches!(
            codec.json_repr(),
            JsonRepr::Date
                | JsonRepr::Time
                | JsonRepr::TimestampNtz
                | JsonRepr::TimestampUtc
                | JsonRepr::TimestampOffset
        ) {
            return Ok(None);
        }
        match codec.decode(Some(value)) {
            Ok(serde_json::Value::String(text)) => Ok(Some(text)),
            Ok(_) => Ok(None),
            Err(error) => Err(ExportError::CellDecode {
                column: column.name.clone(),
                reason: error.reason,
            }),
        }
    }

    fn json_cell_value(column: &ExportColumn, value: &str) -> ExportResult<String> {
        if let Some(text) = temporal_text(column, value)? {
            return serde_json::to_string(&text).map_err(ExportError::from);
        }
        match snowflake_type_family(&column.snowflake_type) {
            SnowflakeTypeFamily::Boolean if matches!(value, "true" | "false") => {
                Ok(value.to_owned())
            }
            SnowflakeTypeFamily::Number if is_json_number(value) => Ok(value.to_owned()),
            SnowflakeTypeFamily::SemiStructured => compact_json_cell(value),
            _ => serde_json::to_string(value).map_err(ExportError::from),
        }
    }

    /// Keep each exported row on one physical JSONL line. Validate before
    /// removing insignificant JSON whitespace: compaction must not turn an
    /// invalid value such as `1 2` into a valid one. Avoid a Value round trip so
    /// number spellings, object key order and string escapes remain exact even
    /// without serde_json's arbitrary_precision / preserve_order features.
    fn compact_json_cell(value: &str) -> ExportResult<String> {
        serde_json::from_str::<serde::de::IgnoredAny>(value)?;
        let mut compact = String::with_capacity(value.len());
        let mut in_string = false;
        let mut escaped = false;
        for ch in value.chars() {
            if in_string {
                compact.push(ch);
                if escaped {
                    escaped = false;
                } else if ch == '\\' {
                    escaped = true;
                } else if ch == '"' {
                    in_string = false;
                }
            } else if ch == '"' {
                in_string = true;
                compact.push(ch);
            } else if !matches!(ch, ' ' | '\t' | '\r' | '\n') {
                compact.push(ch);
            }
        }
        Ok(compact)
    }

    fn schema_hash(columns: &[ExportColumn]) -> ExportResult<String> {
        Ok(blake3_hex(serde_json::to_string(columns)?.as_bytes()))
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub(super) enum SnowflakeTypeFamily {
        Boolean,
        Number,
        SemiStructured,
        Other,
    }

    pub(super) fn snowflake_type_family(snowflake_type: &str) -> SnowflakeTypeFamily {
        let base = snowflake_type
            .split('(')
            .next()
            .unwrap_or(snowflake_type)
            .trim();
        match base.to_ascii_uppercase().as_str() {
            "BOOLEAN" | "BOOL" => SnowflakeTypeFamily::Boolean,
            "FIXED" | "NUMBER" | "DECIMAL" | "NUMERIC" | "DECFLOAT" | "INT" | "INTEGER"
            | "BIGINT" | "SMALLINT" | "TINYINT" | "BYTEINT" | "FLOAT" | "FLOAT4" | "FLOAT8"
            | "DOUBLE" | "DOUBLE PRECISION" | "REAL" => SnowflakeTypeFamily::Number,
            "VARIANT" | "OBJECT" | "ARRAY" => SnowflakeTypeFamily::SemiStructured,
            _ => SnowflakeTypeFamily::Other,
        }
    }

    fn is_json_number(value: &str) -> bool {
        serde_json::from_str::<serde_json::Number>(value).is_ok()
    }
}

#[cfg(any(feature = "export", feature = "parquet"))]
pub use franken_snowflake_core::jsonv2_scanner::RawResultPartition;

#[cfg(any(feature = "export", feature = "parquet"))]
pub use local::{
    AddressingSink, ExportByteSink, ExportColumn, LocalExportArtifact, LocalExportInput,
    ResultPartition,
};

#[cfg(feature = "export")]
pub use local::{
    StreamingTextExport, TextCompression, TextFormat, export_csv, export_csv_raw, export_jsonl,
    export_jsonl_raw, write_csv_raw_stream, write_csv_stream, write_jsonl_raw_stream,
    write_jsonl_stream,
};

#[cfg(feature = "parquet")]
pub mod parquet;

#[cfg(feature = "parquet")]
pub use parquet::{
    CellCodec, PARQUET_MAGIC, ParquetColumnDescriptor, ParquetColumnPlan, ParquetCompression,
    ParquetInspection, ParquetLogicalType, ParquetStreamLimits, ParquetType, ParquetWriterOptions,
    StreamingParquetExport, TZ_OFFSET_SUFFIX, ThriftCompactReader, ThriftCompactWriter, TimeUnit,
    decimal_byte_width, decode_definition_levels, encode_column_plain, encode_definition_levels,
    export_parquet, export_parquet_raw, gzip_compress, gzip_decompress, plan_parquet_columns,
    read_parquet_records, snappy_compress, snappy_decompress, validate_parquet,
    write_parquet_raw_stream, write_parquet_stream,
};

/// Convenient re-exports for callers.
pub mod prelude {
    pub use super::{
        COPY_INTO_PLAN_CONTRACT_ID, ContentAddress, CopyCompression, CopyIntoOptions, CopyIntoPlan,
        CopySource, EXPORT_LOG_CONTRACT_ID, EXPORT_RECEIPT_CONTRACT_ID, ExportError, ExportFormat,
        ExportLogEvent, ExportReceipt, ExportReceiptKind, ExportResult, LOCAL_BACKENDS_ENABLED,
        VERSION,
    };

    #[cfg(any(feature = "export", feature = "parquet"))]
    pub use super::{
        AddressingSink, ExportByteSink, ExportColumn, LocalExportArtifact, LocalExportInput,
        RawResultPartition, ResultPartition,
    };

    #[cfg(feature = "export")]
    pub use super::{
        StreamingTextExport, TextCompression, TextFormat, export_csv, export_csv_raw, export_jsonl,
        export_jsonl_raw, write_csv_raw_stream, write_csv_stream, write_jsonl_raw_stream,
        write_jsonl_stream,
    };

    #[cfg(feature = "parquet")]
    pub use super::{
        PARQUET_MAGIC, ParquetCompression, ParquetInspection, ParquetWriterOptions,
        decode_definition_levels, encode_definition_levels, export_parquet, export_parquet_raw,
        read_parquet_records, validate_parquet, write_parquet_raw_stream, write_parquet_stream,
    };
}

fn copy_location_sql(location: &str) -> ExportResult<String> {
    let trimmed = location.trim();
    if trimmed.is_empty() || !trimmed.starts_with('@') {
        return Err(ExportError::InvalidCopyLocation {
            location: location.to_owned(),
            reason: "location must be a Snowflake stage URI starting with @".to_owned(),
        });
    }
    if trimmed != location {
        return Err(ExportError::InvalidCopyLocation {
            location: location.to_owned(),
            reason: "leading or trailing whitespace is not allowed".to_owned(),
        });
    }
    if location.len() == 1 {
        return Err(ExportError::InvalidCopyLocation {
            location: location.to_owned(),
            reason: "location must name a stage or stage path after @".to_owned(),
        });
    }
    if franken_snowflake_core::redact::contains_secret(location) {
        return Err(ExportError::InvalidCopyLocation {
            location: redact_to_owned(location),
            reason: "location appears to contain a secret-shaped token".to_owned(),
        });
    }
    if !location.bytes().all(is_copy_location_byte) {
        return Err(ExportError::InvalidCopyLocation {
            location: location.to_owned(),
            reason: "location contains characters outside the safe stage URI allowlist".to_owned(),
        });
    }
    if location.contains("--") {
        return Err(ExportError::InvalidCopyLocation {
            location: location.to_owned(),
            reason: "location must not contain SQL comment markers".to_owned(),
        });
    }
    Ok(location.to_owned())
}

fn is_copy_location_byte(byte: u8) -> bool {
    matches!(
        byte,
        b'@' | b'~' | b'%' | b'_' | b'/' | b'.' | b'-' | b'0'..=b'9' | b'a'..=b'z' | b'A'..=b'Z'
    )
}

fn normalized_copy_source_sql(sql: &str) -> ExportResult<String> {
    let refused = |reason: &str| ExportError::UnsafeCopySource {
        reason: reason.to_owned(),
    };
    // Use the same Snowflake string/comment rules as the read guard. Taking
    // the significant source span removes a trailing ';' and line comments
    // that would otherwise swallow the generated closing parentheses.
    let lexed = sql_lexer::lex(sql);
    if lexed.is_unreliable() {
        return Err(refused("source query has unterminated or ambiguous SQL"));
    }
    let Some(first) = lexed.significant().next() else {
        return Err(refused("source query is empty"));
    };
    if lexed.statement_count() != 1 || lexed.has_empty_statement() {
        return Err(refused("source query must contain exactly one statement"));
    }
    if !matches!(first.word().as_deref(), Some("select" | "with")) {
        return Err(refused("source query must begin with SELECT or WITH"));
    }
    if !sql_lexer::is_read_statement(&lexed) || sql_lexer::read_side_effect(&lexed).is_some() {
        return Err(refused("source query must be a side-effect-free read"));
    }
    let mut paren_depth = 0usize;
    let mut end = first.start + first.text.len();
    for token in lexed.significant() {
        if token.kind == SqlTokenKind::Semicolon {
            break;
        }
        match token.text {
            "(" => paren_depth += 1,
            ")" => {
                paren_depth = paren_depth
                    .checked_sub(1)
                    .ok_or_else(|| refused("source query closes the COPY INTO wrapper"))?;
            }
            _ => {}
        }
        end = token.start + token.text.len();
    }
    if paren_depth != 0 {
        return Err(refused("source query has unbalanced parentheses"));
    }
    Ok(sql[first.start..end].to_owned())
}

fn validate_result_scan_query_id(query_id: &str) -> ExportResult<()> {
    if query_id.trim().is_empty() {
        return Err(ExportError::UnsafeCopySource {
            reason: "RESULT_SCAN query id is empty".to_owned(),
        });
    }
    if query_id.trim() != query_id {
        return Err(ExportError::UnsafeCopySource {
            reason: "RESULT_SCAN query id must not contain leading or trailing whitespace"
                .to_owned(),
        });
    }
    if franken_snowflake_core::redact::contains_secret(query_id) {
        return Err(ExportError::UnsafeCopySource {
            reason: "RESULT_SCAN query id appears to contain a secret-shaped token".to_owned(),
        });
    }
    if !query_id.bytes().all(is_result_scan_query_id_byte) {
        return Err(ExportError::UnsafeCopySource {
            reason: "RESULT_SCAN query id contains characters outside the safe allowlist"
                .to_owned(),
        });
    }
    Ok(())
}

fn is_result_scan_query_id_byte(byte: u8) -> bool {
    matches!(byte, b'-' | b'_' | b'0'..=b'9' | b'a'..=b'z' | b'A'..=b'Z')
}

fn sql_string_literal(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 2);
    out.push('\'');
    for ch in input.chars() {
        match ch {
            '\'' => {
                out.push('\'');
                out.push('\'');
            }
            '\\' => {
                out.push('\\');
                out.push('\\');
            }
            _ => out.push(ch),
        }
    }
    out.push('\'');
    out
}

fn redact_to_owned(input: &str) -> String {
    match redact(input) {
        Cow::Borrowed(value) => value.to_owned(),
        Cow::Owned(value) => value,
    }
}

fn blake3_hex(payload: &[u8]) -> String {
    blake3::hash(payload).to_hex().to_string()
}

fn usize_to_u64(value: usize) -> u64 {
    value as u64
}

#[cfg(test)]
mod tests {
    use super::local::*;
    use super::*;

    fn fixture_input() -> LocalExportInput {
        LocalExportInput::new(
            vec![
                ExportColumn::new("id", "NUMBER").nullable(false),
                ExportColumn::new("name", "TEXT"),
                ExportColumn::new("active", "BOOLEAN"),
                ExportColumn::new("payload", "VARIANT"),
            ],
            vec![
                ResultPartition::new(
                    0,
                    vec![
                        vec![
                            Some("1".to_owned()),
                            Some("Ada".to_owned()),
                            Some("true".to_owned()),
                            Some("{\"rank\":1}".to_owned()),
                        ],
                        vec![
                            Some("2".to_owned()),
                            Some("Grace, Hopper".to_owned()),
                            Some("false".to_owned()),
                            None,
                        ],
                    ],
                ),
                ResultPartition::new(
                    1,
                    vec![vec![
                        Some("3".to_owned()),
                        Some("quote \"inside\"".to_owned()),
                        Some("true".to_owned()),
                        Some("[1,2]".to_owned()),
                    ]],
                ),
            ],
        )
    }

    #[test]
    fn copy_into_plan_renders_deterministic_csv_sql() {
        let plan = CopyIntoPlan::new(
            "@exports/run_001",
            CopySource::Query {
                sql: "select id, name from analytics.people".to_owned(),
            },
        );
        let sql = plan.to_sql();
        assert_eq!(
            sql.as_deref(),
            Ok(
                "COPY INTO @exports/run_001 FROM (select id, name from analytics.people) FILE_FORMAT = (TYPE = CSV COMPRESSION = NONE FIELD_OPTIONALLY_ENCLOSED_BY = '\"' NULL_IF = () EMPTY_FIELD_AS_NULL = FALSE) HEADER = TRUE OVERWRITE = FALSE SINGLE = FALSE MAX_FILE_SIZE = 16777216"
            )
        );
        let address = plan.plan_address();
        assert!(address.is_ok());
        assert_eq!(
            address.map(|value| value.algorithm),
            Ok("blake3".to_owned())
        );
    }

    #[test]
    fn copy_into_source_identity_separates_equal_placeholder_sql() -> ExportResult<()> {
        let base = CopyIntoPlan::new(
            "@exports/dataset",
            CopySource::Query {
                sql: "SELECT \"ID\" FROM \"DB\".\"PUBLIC\".\"T\" WHERE \"ID\" = ?".to_owned(),
            },
        );
        let first_id = format!("plan:{}", "a".repeat(64));
        let second_id = format!("plan:{}", "b".repeat(64));
        let first = base.clone().with_source_plan_id(&first_id);
        let second = base.clone().with_source_plan_id(&second_id);
        assert_eq!(first.to_sql()?, second.to_sql()?);
        assert_ne!(first.plan_hash()?, second.plan_hash()?);
        assert_ne!(first.plan_hash()?, base.plan_hash()?);

        let canonical = serde_json::to_vec(&(
            "franken_snowflake.copy_into_source_plan.v1",
            &first_id,
            base.to_sql()?,
        ))?;
        assert_eq!(first.plan_identity_bytes()?, canonical);
        let receipt = first.plan_receipt(123)?;
        receipt.content_address.verify(&canonical)?;
        assert_eq!(receipt.content_address, first.plan_address()?);
        assert_eq!(receipt.plan_hash, Some(first.plan_hash()?));
        assert_ne!(receipt.export_id, second.plan_receipt(123)?.export_id);

        let mut other_destination = first.clone();
        other_destination.location = "@exports/other".to_owned();
        assert_ne!(first.plan_hash()?, other_destination.plan_hash()?);
        let mut other_options = first.clone();
        other_options.options.overwrite = true;
        assert_ne!(first.plan_hash()?, other_options.plan_hash()?);
        Ok(())
    }

    #[test]
    fn copy_into_legacy_identity_remains_sql_addressed() -> ExportResult<()> {
        let json = r#"{
            "location":"@exports/legacy",
            "source":{"kind":"query","sql":"SELECT 1; -- end"},
            "options":{"format":"csv","compression":"none","header":true,"overwrite":false,"single":false,"max_file_size":16777216},
            "profile_ref_redacted":null
        }"#;
        let plan: CopyIntoPlan = serde_json::from_str(json)?;
        assert_eq!(plan.source_plan_id, None);
        let sql = plan.to_sql()?;
        assert_eq!(plan.plan_identity_bytes()?, sql.as_bytes());
        assert_eq!(plan.plan_address()?, ContentAddress::blake3(sql.as_bytes()));
        plan.plan_receipt(123)?
            .content_address
            .verify(sql.as_bytes())?;
        assert!(serde_json::to_value(&plan)?.get("source_plan_id").is_none());
        Ok(())
    }

    #[test]
    fn copy_into_preserves_positional_bindings_through_all_server_formats() -> ExportResult<()> {
        // COPY accepts a SELECT source; its bind-variable exclusions concern
        // CREDENTIALS, ENCRYPTION and FILE_FORMAT, not SELECT predicate values.
        // https://docs.snowflake.com/en/sql-reference/sql/copy-into-location
        // https://docs.snowflake.com/en/sql-reference/bind-variables#limitations-for-bind-variables
        // (consulted 2026-12-14).
        let source = concat!(
            "WITH filtered AS (SELECT \"ID\" FROM \"DB\".\"PUBLIC\".\"T\" ",
            "WHERE \"ENTITY\" = ? AND \"VALUE\" > ?) ",
            "SELECT \"ID\" FROM filtered ORDER BY \"ID\" LIMIT ?"
        );
        for format in [
            ExportFormat::Csv,
            ExportFormat::Jsonl,
            ExportFormat::Parquet,
        ] {
            let plan = CopyIntoPlan::new(
                "@exports/bound",
                CopySource::Query {
                    sql: format!("{source}; -- trailing ? and )"),
                },
            )
            .with_options(CopyIntoOptions {
                format,
                ..Default::default()
            })
            .with_source_plan_id(format!("plan:{}", "c".repeat(64)));
            let sql = plan.to_sql()?;
            assert!(sql.contains(source));
            assert_eq!(
                sql_lexer::lex(&sql)
                    .significant()
                    .filter(|token| token.kind == SqlTokenKind::Symbol && token.text == "?")
                    .count(),
                3
            );
            assert!(!sql.contains("trailing"));
            assert!(
                (format == ExportFormat::Jsonl) == sql.contains("OBJECT_CONSTRUCT_KEEP_NULL(*)")
            );
        }
        Ok(())
    }

    #[test]
    fn copy_into_source_identity_cannot_bypass_validation() {
        let source = CopySource::Query {
            sql: "SELECT 1".to_owned(),
        };
        for source_id in [
            String::new(),
            "opaque-request-id".to_owned(),
            format!("plan:{}", "a".repeat(63)),
            format!("plan:{}", "A".repeat(64)),
            format!("plan:{}\n", "a".repeat(64)),
        ] {
            let plan = CopyIntoPlan::new("@exports/identity", source.clone())
                .with_source_plan_id(source_id);
            assert_eq!(plan.to_sql(), Err(ExportError::InvalidSourcePlanId));
            assert_eq!(plan.plan_hash(), Err(ExportError::InvalidSourcePlanId));
            assert_eq!(plan.plan_receipt(0), Err(ExportError::InvalidSourcePlanId));
        }
        let unsafe_source = CopyIntoPlan::new(
            "@exports/identity",
            CopySource::Query {
                sql: "SELECT 1; DROP TABLE T".to_owned(),
            },
        )
        .with_source_plan_id(format!("plan:{}", "d".repeat(64)));
        assert!(matches!(
            unsafe_source.plan_address(),
            Err(ExportError::UnsafeCopySource { .. })
        ));
    }

    #[test]
    fn copy_into_plan_refuses_multistatement_sql() {
        let plan = CopyIntoPlan::new(
            "@exports/run_001",
            CopySource::Query {
                sql: "select 1; drop table t".to_owned(),
            },
        );
        assert!(matches!(
            plan.to_sql(),
            Err(ExportError::UnsafeCopySource { .. })
        ));
    }

    #[test]
    fn copy_into_plan_refuses_injectable_stage_locations() {
        let source = CopySource::Query {
            sql: "select id from analytics.people".to_owned(),
        };
        for location in [
            "@evil FROM (SELECT * FROM SENSITIVE) FILE_FORMAT=(TYPE=CSV) --",
            "@evil/path'quote",
            "@evil/path;drop",
            "@evil/path(comment)",
            "@evil/path--comment",
        ] {
            let plan = CopyIntoPlan::new(location, source.clone());
            assert!(matches!(
                plan.to_sql(),
                Err(ExportError::InvalidCopyLocation { .. })
            ));
        }
    }

    #[test]
    fn copy_into_plan_refuses_source_breakout_attempts() {
        for sql in [
            "select 1) FILE_FORMAT=(TYPE=CSV) --",
            "select (1",
            "select 1 -- comment\n) FILE_FORMAT=(TYPE=CSV)",
            "select 1 /* unterminated comment",
            "select 1 /* /* ambiguous */ ) */",
            "select 'safe\\'s fine') FILE_FORMAT=(TYPE=CSV)",
            "select $$it's safe$$; drop table t",
            "select 1;;",
            ";select 1",
            "with x as (select 1) delete from t",
            "select system$abort_session(1)",
            "select my_sequence.nextval",
            "a€€ select 1",
        ] {
            let plan = CopyIntoPlan::new(
                "@exports/run_001",
                CopySource::Query {
                    sql: sql.to_owned(),
                },
            );
            assert!(
                matches!(plan.to_sql(), Err(ExportError::UnsafeCopySource { .. })),
                "{sql}"
            );
        }
    }

    #[test]
    fn copy_into_source_preserves_sql_while_removing_wrapper_unsafe_trivia() -> ExportResult<()> {
        for (sql, expected) in [
            ("-- before\nSELECT 1; -- after ) ; DROP TABLE t", "SELECT 1"),
            ("SELECT 1 /* trailing block */;", "SELECT 1"),
            ("SELECT 1 // trailing line ) ;", "SELECT 1"),
            ("SELECT 1 -- trailing line ) ;", "SELECT 1"),
            ("SELECT 1 /* trailing block */", "SELECT 1"),
            (
                "SELECT 1 -- keep this newline\n + 2; /* after */",
                "SELECT 1 -- keep this newline\n + 2",
            ),
            ("SELECT/* a separator */1;", "SELECT/* a separator */1"),
            (
                "SELECT $$it's a ); -- literal$$ AS \"Semi;\"\"Quote\", NULL AS \"日本語\";",
                "SELECT $$it's a ); -- literal$$ AS \"Semi;\"\"Quote\", NULL AS \"日本語\"",
            ),
            (
                "WITH x AS (SELECT ';' AS n) SELECT n FROM x;",
                "WITH x AS (SELECT ';' AS n) SELECT n FROM x",
            ),
        ] {
            let source = CopySource::Query {
                sql: sql.to_owned(),
            };
            assert_eq!(source.to_sql()?, expected, "{sql}");
            let plan = CopyIntoPlan::new("@exports/sources", source);
            let canonical = CopyIntoPlan::new(
                "@exports/sources",
                CopySource::Query {
                    sql: expected.to_owned(),
                },
            );
            assert_eq!(plan.to_sql()?, canonical.to_sql()?, "{sql}");
            assert_eq!(plan.plan_hash()?, canonical.plan_hash()?, "{sql}");
        }
        Ok(())
    }

    #[test]
    fn copy_into_jsonl_constructs_named_rows_and_keeps_nulls() -> ExportResult<()> {
        for source_sql in [
            "SELECT 7 AS \"Event ID\", NULL AS \"nullable\", 'a  b' AS \"quoted\"\"name\"",
            "SELECT PARSE_JSON('{\"a\":1}') AS \"Payload\"",
        ] {
            let plan = CopyIntoPlan::new(
                "@exports/rows",
                CopySource::Query {
                    sql: format!("{source_sql}; -- end"),
                },
            )
            .with_options(CopyIntoOptions {
                format: ExportFormat::Jsonl,
                max_file_size: None,
                ..Default::default()
            });
            assert_eq!(
                plan.to_sql()?,
                format!(
                    "COPY INTO @exports/rows FROM (SELECT OBJECT_CONSTRUCT_KEEP_NULL(*) FROM ({source_sql})) FILE_FORMAT = (TYPE = JSON COMPRESSION = NONE) OVERWRITE = FALSE SINGLE = FALSE"
                )
            );
        }
        Ok(())
    }

    #[test]
    fn copy_into_parquet_preserves_column_names_and_honors_header_choice() -> ExportResult<()> {
        let mut plan = CopyIntoPlan::new(
            "@exports/rows",
            CopySource::Query {
                sql: "SELECT 7 AS \"Event ID\", 'x' AS NAME".to_owned(),
            },
        )
        .with_options(CopyIntoOptions {
            format: ExportFormat::Parquet,
            compression: CopyCompression::Snappy,
            max_file_size: None,
            ..Default::default()
        });
        assert_eq!(
            plan.to_sql()?,
            "COPY INTO @exports/rows FROM (SELECT 7 AS \"Event ID\", 'x' AS NAME) FILE_FORMAT = (TYPE = PARQUET COMPRESSION = SNAPPY) HEADER = TRUE OVERWRITE = FALSE SINGLE = FALSE"
        );
        let with_names = plan.plan_hash()?;
        plan.options.header = false;
        assert!(plan.to_sql()?.contains(" HEADER = FALSE "));
        assert_ne!(with_names, plan.plan_hash()?);
        Ok(())
    }

    #[test]
    fn copy_into_plan_refuses_server_format_codec_mismatches() -> ExportResult<()> {
        for (format, compression) in [
            (ExportFormat::Csv, CopyCompression::None),
            (ExportFormat::Csv, CopyCompression::Gzip),
            (ExportFormat::Jsonl, CopyCompression::None),
            (ExportFormat::Jsonl, CopyCompression::Gzip),
            (ExportFormat::Parquet, CopyCompression::None),
            (ExportFormat::Parquet, CopyCompression::Snappy),
        ] {
            CopyIntoPlan::new(
                "@exports/codecs",
                CopySource::Query {
                    sql: "SELECT 1 AS ID".to_owned(),
                },
            )
            .with_options(CopyIntoOptions {
                format,
                compression,
                ..Default::default()
            })
            .to_sql()?;
        }
        for (format, compression) in [
            (ExportFormat::Csv, CopyCompression::Snappy),
            (ExportFormat::Jsonl, CopyCompression::Snappy),
            (ExportFormat::Parquet, CopyCompression::Gzip),
        ] {
            let plan = CopyIntoPlan::new(
                "@exports/codecs",
                CopySource::Query {
                    sql: "SELECT 1 AS ID".to_owned(),
                },
            )
            .with_options(CopyIntoOptions {
                format,
                compression,
                ..Default::default()
            });
            let expected = ExportError::UnsupportedCopyCompression {
                format,
                compression,
            };
            assert_eq!(plan.to_sql(), Err(expected.clone()));
            assert_eq!(plan.plan_hash(), Err(expected.clone()));
            assert_eq!(plan.plan_receipt(123), Err(expected));
        }
        Ok(())
    }

    #[test]
    fn frame_is_a_local_format_only() {
        assert_eq!(ExportFormat::Frame.as_str(), "frame");
        assert_eq!(ExportReceiptKind::LocalFrame.as_str(), "local_frame");
        let plan = CopyIntoPlan::new(
            "@exports/frames",
            CopySource::Query {
                sql: "SELECT 1 AS ID".to_owned(),
            },
        )
        .with_options(CopyIntoOptions {
            format: ExportFormat::Frame,
            ..Default::default()
        });
        let expected = ExportError::UnsupportedCopyFormat {
            format: ExportFormat::Frame,
        };
        assert_eq!(plan.to_sql(), Err(expected.clone()));
        assert_eq!(plan.plan_hash(), Err(expected.clone()));
        assert_eq!(plan.plan_address(), Err(expected.clone()));
        assert_eq!(plan.plan_receipt(123), Err(expected));
    }

    #[test]
    fn copy_into_plan_handles_snowflake_backslash_escaped_source_literals() {
        // Snowflake string literal escapes checked 2026-06-25:
        // https://docs.snowflake.com/en/sql-reference/data-types-text
        let plan = CopyIntoPlan::new(
            "@exports/run_001",
            CopySource::Query {
                sql: "select 'it\\'s fine', 'path\\\\file'".to_owned(),
            },
        );

        assert!(plan.to_sql().is_ok());
    }

    #[test]
    fn copy_into_plan_keeps_backslash_escaped_breakout_inside_source_literal() {
        let plan = CopyIntoPlan::new(
            "@exports/run_001",
            CopySource::Query {
                sql: "select 'safe\\') FILE_FORMAT=(TYPE=CSV) --'".to_owned(),
            },
        );

        assert!(plan.to_sql().is_ok());
    }

    #[test]
    fn copy_into_plan_refuses_trailing_backslash_source_literal() {
        let plan = CopyIntoPlan::new(
            "@exports/run_001",
            CopySource::Query {
                sql: "select 'unterminated\\".to_owned(),
            },
        );

        assert!(matches!(
            plan.to_sql(),
            Err(ExportError::UnsafeCopySource { .. })
        ));
    }

    #[test]
    fn copy_into_result_scan_refuses_source_id_injection_attempts() {
        for query_id in [
            "01bad) FILE_FORMAT=(TYPE=CSV)--",
            " 01bcaafe-0000 ",
            "01bcaafe.0000",
            "sfpat_resultScanCredential001",
            "01bcaafe\\",
        ] {
            let plan = CopyIntoPlan::new(
                "@exports/run_001",
                CopySource::ResultScan {
                    query_id: query_id.to_owned(),
                },
            );
            assert!(matches!(
                plan.to_sql(),
                Err(ExportError::UnsafeCopySource { .. })
            ));
        }
    }

    #[test]
    fn copy_into_plan_allows_comment_markers_inside_string_literals() {
        let plan = CopyIntoPlan::new(
            "@exports/run_001",
            CopySource::Query {
                sql: "select '--not-comment', '/*not-comment*/'".to_owned(),
            },
        );
        assert!(plan.to_sql().is_ok());
    }

    #[test]
    fn copy_into_plan_allows_semicolons_inside_string_literals() {
        let plan = CopyIntoPlan::new(
            "@exports/run_001",
            CopySource::Query {
                sql: "select 'safe;semicolon' from t".to_owned(),
            },
        );
        assert!(plan.to_sql().is_ok());
    }

    #[test]
    fn copy_into_plan_refuses_unquoted_semicolons() {
        let plan = CopyIntoPlan::new(
            "@exports/run_001",
            CopySource::Query {
                sql: "select 1; select 2".to_owned(),
            },
        );
        assert!(matches!(
            plan.to_sql(),
            Err(ExportError::UnsafeCopySource { .. })
        ));
    }

    #[test]
    fn local_csv_export_has_golden_bytes_and_receipt() {
        let artifact = export_csv(&fixture_input(), "artifacts/people.csv", 1234);
        assert!(artifact.is_ok());
        let artifact = match artifact {
            Ok(value) => value,
            Err(error) => {
                assert_eq!(error.to_string(), "");
                return;
            }
        };
        assert_eq!(
            String::from_utf8_lossy(&artifact.bytes),
            "id,name,active,payload\n1,Ada,true,\"{\"\"rank\"\":1}\"\n2,\"Grace, Hopper\",false,\n3,\"quote \"\"inside\"\"\",true,\"[1,2]\"\n"
        );
        assert_eq!(artifact.receipt.row_count, Some(3));
        assert_eq!(artifact.receipt.content_address.byte_len, 108);
        assert!(
            artifact
                .receipt
                .content_address
                .verify(&artifact.bytes)
                .is_ok()
        );
        assert!(artifact.log_line.contains("\"record_hash\""));
    }

    #[test]
    fn local_jsonl_export_has_golden_bytes_and_receipt() {
        let artifact = export_jsonl(&fixture_input(), "artifacts/people.jsonl", 1234);
        assert!(artifact.is_ok());
        let artifact = match artifact {
            Ok(value) => value,
            Err(error) => {
                assert_eq!(error.to_string(), "");
                return;
            }
        };
        assert_eq!(
            String::from_utf8_lossy(&artifact.bytes),
            "{\"id\":1,\"name\":\"Ada\",\"active\":true,\"payload\":{\"rank\":1}}\n{\"id\":2,\"name\":\"Grace, Hopper\",\"active\":false,\"payload\":null}\n{\"id\":3,\"name\":\"quote \\\"inside\\\"\",\"active\":true,\"payload\":[1,2]}\n"
        );
        assert_eq!(artifact.receipt.row_count, Some(3));
        assert!(
            artifact
                .receipt
                .content_address
                .verify(&artifact.bytes)
                .is_ok()
        );
    }

    #[test]
    fn jsonl_variant_cells_preserve_key_order_and_large_integers() -> Result<(), String> {
        // Compact VARIANT/OBJECT/ARRAY cells retain their exact tokens. Round-tripping
        // through `serde_json::Value` (no `arbitrary_precision`/`preserve_order`)
        // would reorder the keys and collapse the `NUMBER(38,0)` `big` value
        // (> u64) to `1e20`. Whitespace compaction must keep these tokens intact.
        let raw = "{\"z\":1,\"a\":2,\"big\":99999999999999999999,\"dec\":12345678901234567.89}";
        let input = LocalExportInput::new(
            vec![ExportColumn::new("v", "VARIANT")],
            vec![ResultPartition::new(0, vec![vec![Some(raw.to_owned())]])],
        );
        let artifact =
            export_jsonl(&input, "artifacts/variant.jsonl", 1).map_err(|e| e.to_string())?;
        let line = String::from_utf8(artifact.bytes).map_err(|e| e.to_string())?;
        assert_eq!(line, format!("{{\"v\":{raw}}}\n"));
        Ok(())
    }

    /// Reality-check bead C1: temporal cells leave as the typed.v1 text forms in
    /// both CSV and JSONL; a malformed one is a typed error naming the column,
    /// never the value.
    #[test]
    fn temporal_cells_export_as_typed_text() -> Result<(), String> {
        let columns = vec![
            ExportColumn::new("d", "DATE"),
            ExportColumn::new("t", "TIME").precision_scale(None, Some(9)),
            ExportColumn::new("ntz", "TIMESTAMP_NTZ").precision_scale(None, Some(9)),
            ExportColumn::new("ltz", "TIMESTAMP_LTZ").precision_scale(None, Some(9)),
            ExportColumn::new("tz", "TIMESTAMP_TZ").precision_scale(None, Some(9)),
            ExportColumn::new("n", "FIXED").precision_scale(Some(38), Some(2)),
        ];
        let row = |cells: [Option<&str>; 6]| cells.map(|cell| cell.map(str::to_owned)).to_vec();
        let input = LocalExportInput::new(
            columns.clone(),
            vec![ResultPartition::new(
                0,
                vec![
                    row([
                        Some("18262"),
                        Some("82919.000000000"),
                        Some("1611871777.123456789"),
                        Some("1611871777.123456789"),
                        Some("1616173619.000000000 1500"),
                        Some("12.50"),
                    ]),
                    row([None, None, None, None, None, None]),
                ],
            )],
        );
        let csv = export_csv(&input, "artifacts/t.csv", 1).map_err(|e| e.to_string())?;
        assert_eq!(
            String::from_utf8_lossy(&csv.bytes),
            "d,t,ntz,ltz,tz,n\n2020-01-01,23:01:59.000000000,2021-01-28T22:09:37.123456789,\
             2021-01-28T22:09:37.123456789Z,2021-03-19T18:06:59.000000000+01:00,12.50\n,,,,,\n"
        );
        let jsonl = export_jsonl(&input, "artifacts/t.jsonl", 1).map_err(|e| e.to_string())?;
        let first = String::from_utf8_lossy(&jsonl.bytes)
            .lines()
            .next()
            .unwrap_or_default()
            .to_owned();
        assert_eq!(
            first,
            r#"{"d":"2020-01-01","t":"23:01:59.000000000","ntz":"2021-01-28T22:09:37.123456789","ltz":"2021-01-28T22:09:37.123456789Z","tz":"2021-03-19T18:06:59.000000000+01:00","n":12.50}"#
        );

        let bad = LocalExportInput::new(
            vec![ExportColumn::new("d", "DATE")],
            vec![ResultPartition::new(
                0,
                vec![vec![Some("secret-looking-value".to_owned())]],
            )],
        );
        for error in [
            export_csv(&bad, "artifacts/bad.csv", 1).err(),
            export_jsonl(&bad, "artifacts/bad.jsonl", 1).err(),
        ] {
            let message = error.map(|error| error.to_string()).unwrap_or_default();
            assert!(message.contains("column `d`"), "{message}");
            assert!(!message.contains("secret-looking-value"), "{message}");
        }
        Ok(())
    }

    /// Reality-check bead E5: the streaming writer produces the same bytes and
    /// content address as the in-memory export, however the rows are batched,
    /// and refuses a row of the wrong width.
    #[test]
    fn streaming_text_export_matches_the_in_memory_bytes() -> Result<(), String> {
        let input = fixture_input();
        let rows: Vec<Vec<Option<String>>> = input
            .partitions
            .iter()
            .flat_map(|partition| partition.rows.clone())
            .collect();
        for (format, reference) in [
            (
                TextFormat::Csv,
                export_csv(&input, "a", 7).map_err(|e| e.to_string())?,
            ),
            (
                TextFormat::Jsonl,
                export_jsonl(&input, "a", 7).map_err(|e| e.to_string())?,
            ),
        ] {
            let mut streaming = StreamingTextExport::new(format, input.columns.clone(), Vec::new())
                .map_err(|e| e.to_string())?;
            // One row per batch: batching must not change the bytes.
            for row in &rows {
                streaming
                    .write_rows(std::slice::from_ref(row))
                    .map_err(|e| e.to_string())?;
            }
            assert_eq!(streaming.rows_written(), 3);
            let (bytes, receipt, log_line) = streaming.finish("a", 7).map_err(|e| e.to_string())?;
            assert_eq!(bytes, reference.bytes, "{format:?}");
            assert_eq!(receipt.content_address, reference.receipt.content_address);
            assert_eq!(receipt.row_count, Some(3));
            assert!(log_line.ends_with('\n'));
        }
        let mut narrow =
            StreamingTextExport::new(TextFormat::Csv, input.columns.clone(), Vec::new())
                .map_err(|e| e.to_string())?;
        assert!(matches!(
            narrow.write_rows(&[vec![Some("1".to_owned())]]),
            Err(ExportError::RowWidthMismatch { .. })
        ));
        Ok(())
    }

    #[test]
    fn jsonl_variant_cell_rejects_malformed_json() {
        let input = LocalExportInput::new(
            vec![ExportColumn::new("v", "VARIANT")],
            vec![ResultPartition::new(
                0,
                vec![vec![Some("{not valid json".to_owned())]],
            )],
        );
        assert!(export_jsonl(&input, "artifacts/bad.jsonl", 1).is_err());
    }

    #[test]
    fn streaming_writer_does_not_buffer_full_result() {
        let input = fixture_input();
        let mut sink = AddressingSink::new(Vec::new());
        let row_count = write_csv_stream(&input.columns, input.partitions.iter(), &mut sink);
        assert_eq!(row_count, Ok(3));
        assert!(sink.write_count() >= 4);
        assert!(sink.max_chunk_len() < 64);
        let (bytes, address) = sink.finish();
        assert!(address.verify(&bytes).is_ok());
    }

    #[test]
    fn content_address_verifies_length_and_digest() {
        let payload = b"id\n1\n";
        let address = ContentAddress::blake3(payload);
        assert!(address.verify(payload).is_ok());
        assert!(matches!(
            address.verify(b"id\n2\n"),
            Err(ExportError::HashMismatch { .. })
        ));
        let mut wrong_len = address.clone();
        wrong_len.byte_len = 99;
        assert!(matches!(
            wrong_len.verify(payload),
            Err(ExportError::ByteLengthMismatch { .. })
        ));
    }

    #[test]
    fn export_feature_gate_reports_backend_availability() {
        assert_eq!(LOCAL_BACKENDS_ENABLED, cfg!(feature = "export"));
    }

    #[test]
    fn json_line_log_contains_record_hash() {
        let receipt = ExportReceipt::new(
            ExportReceiptKind::CopyIntoPlan,
            Some(ExportFormat::Csv),
            "@exports/run_001".to_owned(),
            ContentAddress::blake3(b"copy into"),
            None,
            None,
            Some(blake3_hex(b"copy into")),
            9,
            Vec::new(),
        );
        let line = ExportLogEvent::from_receipt(&receipt).and_then(|event| event.to_json_line());
        assert!(line.is_ok());
        let line = match line {
            Ok(value) => value,
            Err(error) => {
                assert_eq!(error.to_string(), "");
                return;
            }
        };
        assert!(line.ends_with('\n'));
        assert!(line.contains("\"record_hash\""));
        assert!(line.contains("\"content_hash\""));
    }

    #[test]
    fn snowflake_type_family_handles_fixed_and_parameterized_types() {
        assert_eq!(snowflake_type_family("FIXED"), SnowflakeTypeFamily::Number);
        assert_eq!(snowflake_type_family("fixed"), SnowflakeTypeFamily::Number);
        assert_eq!(
            snowflake_type_family("NUMBER(38,0)"),
            SnowflakeTypeFamily::Number
        );
        assert_eq!(
            snowflake_type_family("DECIMAL(10, 2)"),
            SnowflakeTypeFamily::Number
        );
        assert_eq!(
            snowflake_type_family("VARCHAR(255)"),
            SnowflakeTypeFamily::Other
        );
        assert_eq!(
            snowflake_type_family("BOOLEAN"),
            SnowflakeTypeFamily::Boolean
        );
    }

    #[test]
    fn copy_into_plan_renders_deterministic_jsonl_gzip_sql() -> Result<(), String> {
        let options = CopyIntoOptions {
            format: ExportFormat::Jsonl,
            compression: CopyCompression::Gzip,
            header: false,
            overwrite: true,
            single: true,
            max_file_size: None,
        };
        let plan = CopyIntoPlan::new(
            "@exports/run_jsonl",
            CopySource::ResultScan {
                query_id: "01bcaafe-0000-0000-0000-000000000001".to_owned(),
            },
        )
        .with_options(options)
        .with_profile_ref_redacted("secret_profile_123");

        let sql = plan.to_sql().map_err(|e| e.to_string())?;
        assert_eq!(
            sql,
            "COPY INTO @exports/run_jsonl FROM (SELECT OBJECT_CONSTRUCT_KEEP_NULL(*) FROM (SELECT * FROM TABLE(RESULT_SCAN('01bcaafe-0000-0000-0000-000000000001')))) FILE_FORMAT = (TYPE = JSON COMPRESSION = GZIP) OVERWRITE = TRUE SINGLE = TRUE"
        );
        let address = plan.plan_address().map_err(|e| e.to_string())?;
        assert_eq!(address.algorithm, "blake3");
        assert!(address.verify(sql.as_bytes()).is_ok());

        let receipt = plan.plan_receipt(555).map_err(|e| e.to_string())?;
        assert_eq!(receipt.kind, ExportReceiptKind::CopyIntoPlan);
        assert_eq!(receipt.format, Some(ExportFormat::Jsonl));
        assert_eq!(receipt.created_at_ms, 555);
        assert_eq!(
            receipt.plan_hash,
            Some(plan.plan_hash().map_err(|e| e.to_string())?)
        );
        Ok(())
    }

    #[test]
    fn local_export_refuses_empty_schema() {
        let empty_input = LocalExportInput::new(Vec::new(), Vec::new());
        assert_eq!(
            export_csv(&empty_input, "artifacts/empty.csv", 100),
            Err(ExportError::EmptySchema)
        );
        assert_eq!(
            export_jsonl(&empty_input, "artifacts/empty.jsonl", 100),
            Err(ExportError::EmptySchema)
        );
    }

    #[test]
    fn local_export_refuses_duplicate_columns() {
        let dup_input = LocalExportInput::new(
            vec![
                ExportColumn::new("user_id", "NUMBER"),
                ExportColumn::new("user_id", "TEXT"),
            ],
            Vec::new(),
        );
        let expected_err = ExportError::DuplicateColumn {
            name: "user_id".to_owned(),
        };
        assert_eq!(
            export_csv(&dup_input, "artifacts/dup.csv", 100),
            Err(expected_err.clone())
        );
        assert_eq!(
            export_jsonl(&dup_input, "artifacts/dup.jsonl", 100),
            Err(expected_err)
        );
    }

    #[test]
    fn local_export_refuses_out_of_order_partitions() {
        let out_of_order = LocalExportInput::new(
            vec![ExportColumn::new("col", "TEXT")],
            vec![
                ResultPartition::new(1, vec![vec![Some("val1".to_owned())]]),
                ResultPartition::new(0, vec![vec![Some("val0".to_owned())]]),
            ],
        );
        assert_eq!(
            export_csv(&out_of_order, "artifacts/order.csv", 100),
            Err(ExportError::PartitionOrder {
                previous: 1,
                next: 0,
            })
        );

        let duplicate_partition = LocalExportInput::new(
            vec![ExportColumn::new("col", "TEXT")],
            vec![
                ResultPartition::new(1, vec![vec![Some("val1".to_owned())]]),
                ResultPartition::new(1, vec![vec![Some("val2".to_owned())]]),
            ],
        );
        assert_eq!(
            export_jsonl(&duplicate_partition, "artifacts/dup_part.jsonl", 100),
            Err(ExportError::PartitionOrder {
                previous: 1,
                next: 1,
            })
        );
    }

    #[test]
    fn local_export_refuses_row_width_mismatch() {
        let cols = vec![
            ExportColumn::new("c1", "TEXT"),
            ExportColumn::new("c2", "TEXT"),
        ];
        let too_short = LocalExportInput::new(
            cols.clone(),
            vec![ResultPartition::new(
                0,
                vec![vec![Some("only_one".to_owned())]],
            )],
        );
        assert_eq!(
            export_csv(&too_short, "artifacts/short.csv", 100),
            Err(ExportError::RowWidthMismatch {
                partition_index: 0,
                row_index: 0,
                expected: 2,
                actual: 1,
            })
        );

        let too_wide = LocalExportInput::new(
            cols,
            vec![ResultPartition::new(
                0,
                vec![vec![
                    Some("one".to_owned()),
                    Some("two".to_owned()),
                    Some("three".to_owned()),
                ]],
            )],
        );
        assert_eq!(
            export_jsonl(&too_wide, "artifacts/wide.jsonl", 100),
            Err(ExportError::RowWidthMismatch {
                partition_index: 0,
                row_index: 0,
                expected: 2,
                actual: 3,
            })
        );
    }

    struct FailingSink;
    impl ExportByteSink for FailingSink {
        fn write_chunk(&mut self, _chunk: &[u8]) -> ExportResult<()> {
            Err(ExportError::Sink {
                message: "disk full".to_owned(),
            })
        }
    }

    #[test]
    fn failing_sink_propagates_sink_error() {
        let input = fixture_input();
        let mut sink = FailingSink;
        let res = write_csv_stream(&input.columns, input.partitions.iter(), &mut sink);
        assert_eq!(
            res,
            Err(ExportError::Sink {
                message: "disk full".to_owned()
            })
        );
    }

    #[test]
    fn content_address_unsupported_algorithm() {
        let addr = ContentAddress {
            algorithm: "sha256".to_owned(),
            digest_hex: "abcd".to_owned(),
            byte_len: 4,
        };
        assert_eq!(
            addr.verify(b"test"),
            Err(ExportError::UnsupportedAddressAlgorithm {
                algorithm: "sha256".to_owned(),
            })
        );
    }

    #[test]
    fn export_error_display_formatting() {
        assert_eq!(
            ExportError::EmptySchema.to_string(),
            "local export requires at least one column"
        );
        assert_eq!(
            ExportError::DuplicateColumn {
                name: "col".to_owned()
            }
            .to_string(),
            "local export column name is duplicated: col"
        );
        assert_eq!(
            ExportError::PartitionOrder {
                previous: 1,
                next: 0
            }
            .to_string(),
            "result partitions must be streamed in increasing order: 0 followed 1"
        );
        assert_eq!(
            ExportError::RowWidthMismatch {
                partition_index: 1,
                row_index: 2,
                expected: 3,
                actual: 4,
            }
            .to_string(),
            "row width mismatch in partition 1, row 2: expected 3, got 4"
        );
        assert_eq!(
            ExportError::InvalidCopyLocation {
                location: "@loc".to_owned(),
                reason: "bad".to_owned(),
            }
            .to_string(),
            "invalid COPY INTO location \"@loc\": bad"
        );
        assert_eq!(
            ExportError::UnsafeCopySource {
                reason: "semicolon".to_owned()
            }
            .to_string(),
            "unsafe COPY INTO source: semicolon"
        );
        assert_eq!(
            ExportError::ByteLengthMismatch {
                expected: 10,
                actual: 20
            }
            .to_string(),
            "content byte length mismatch: expected 10, got 20"
        );
        assert_eq!(
            ExportError::HashMismatch {
                expected: "a".to_owned(),
                actual: "b".to_owned()
            }
            .to_string(),
            "content hash mismatch: expected a, got b"
        );
        assert_eq!(
            ExportError::UnsupportedAddressAlgorithm {
                algorithm: "md5".to_owned()
            }
            .to_string(),
            "unsupported content-address algorithm \"md5\"; only blake3 is verifiable"
        );
        assert_eq!(
            ExportError::Sink {
                message: "io failure".to_owned()
            }
            .to_string(),
            "export sink rejected bytes: io failure"
        );
        assert_eq!(
            ExportError::Json {
                message: "syntax error".to_owned()
            }
            .to_string(),
            "export JSON serialization failed: syntax error"
        );
    }
}
