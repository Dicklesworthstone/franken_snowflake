//! Stream an existing SQL API result to a local artifact using only GETs.
//! The observation never adopts the remote statement's cancellation obligation.

use super::observation_source::{self, ObservationSource};
use super::*;
use crate::export_fetch::ExportFetchSpec;
use crate::query_options::{parse_wait_timeout, validate_statement_handle};
use franken_snowflake_sqlapi::driver::fetch_statement_hooked;
use handle_query::ObservationContext;

const COMMAND: &str = "export.fetch";
const CONTRACT: &str = "fsnow.export.fetch.v1";

pub(crate) fn export_fetch_outcome(
    format: OutputFormat,
    request_id: String,
    spec: ExportFetchSpec,
) -> crate::Outcome {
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
    if let Err(error) = crate::export_fetch::validate_spec(&spec) {
        return fail(&error);
    }
    let usage = |message: &str| SnowflakeError::new(SnowflakeErrorCode::UsageError, message);
    if profile.is_empty() {
        return fail(&usage(
            "Missing --profile for `export fetch`. Pass --profile <profile> or set FRANKEN_SNOWFLAKE_DEFAULT_PROFILE.",
        ));
    }
    if let Err(error) = validate_statement_handle(&spec.statement_handle) {
        return fail(&error);
    }
    let source = match spec
        .source_receipt
        .as_deref()
        .map(|receipt| observation_source::load(receipt, &profile, &spec.statement_handle))
        .transpose()
    {
        Ok(source) => source,
        Err(error) => return fail(&error),
    };
    let wait_seconds = match parse_wait_timeout(spec.wait_timeout.as_deref()) {
        Ok(seconds) => seconds,
        Err(error) => return fail(&error),
    };
    let max_rows = match export_max_rows(spec.max_rows.as_deref(), &profile) {
        Ok(cap) => cap,
        Err(error) => return fail(&error),
    };
    let result_byte_cap = match crate::query_options::result_byte_cap(&profile, true) {
        Ok(cap) => cap,
        Err(error) => return fail(&error),
    };
    let export_format = match spec
        .format
        .as_deref()
        .map(str::to_ascii_lowercase)
        .as_deref()
    {
        None | Some("csv") => "csv",
        Some("jsonl") | Some("json") => "jsonl",
        Some("parquet") => "parquet",
        Some(_) => return fail(&usage("export fetch supports csv, jsonl, or parquet.")),
    };
    let compression = spec.compression.as_deref().map(str::to_ascii_lowercase);
    let text_compression = if export_format == "parquet" {
        TextCompression::None
    } else {
        match compression.as_deref() {
            None | Some("none") | Some("uncompressed") => TextCompression::None,
            Some("gzip") => TextCompression::Gzip,
            Some(_) => return fail(&usage("CSV/JSONL compression must be none or gzip.")),
        }
    };
    let parquet_options = if export_format == "parquet" {
        let compression = match compression.as_deref() {
            None | Some("snappy") => franken_snowflake_export::ParquetCompression::Snappy,
            Some("gzip") => franken_snowflake_export::ParquetCompression::Gzip,
            Some("none") | Some("uncompressed") => {
                franken_snowflake_export::ParquetCompression::Uncompressed
            }
            Some(_) => return fail(&usage("Parquet compression must be snappy, gzip, or none.")),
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
    let Some(out_path) = spec.out.as_deref() else {
        return fail(&usage("Missing --out <path> for `export fetch`."));
    };
    let sandbox_root = if spec.sandbox_out {
        match local_store::data_dir() {
            Some(dir) => Some(dir.join("exports")),
            None => {
                return fail(&usage(
                    "export fetch --sandbox-out needs FRANKEN_SNOWFLAKE_DATA_DIR.",
                ));
            }
        }
    } else {
        None
    };
    let target =
        match crate::export_path::resolve_out(out_path, sandbox_root.as_deref(), spec.overwrite) {
            Ok(target) => target,
            Err(message) => return fail(&usage(&format!("export fetch refused: {message}"))),
        };
    let conn = match LiveConn::resolve_for_export_handle(&profile, result_byte_cap) {
        Ok(conn) => conn.with_progress(spec.progress),
        Err(error) => return fail(&error),
    };
    if let Some(source) = &source
        && let Err(error) = source.require_authority(&profile, &conn.account, &conn.user)
    {
        return fail(&error);
    }
    let known_output_formats = source.as_ref().is_some_and(ObservationSource::known_jsonv2);
    if let Err(error) = enforce_require_live(spec.require_live, DataSource::Live) {
        return fail(&error);
    }
    // All bytes must reach the sink. A row limit is a refusal boundary, never
    // a permission to publish a successful prefix as a complete export.
    let poll_plan = PollPlan::with_max_polls(conn.max_polls)
        .with_partition_concurrency(conn.partition_concurrency)
        .with_row_cap(None)
        .with_result_byte_cap(Some(result_byte_cap))
        .with_execution_timeout(Some(Duration::from_secs(u64::from(wait_seconds))))
        .with_cost_quota(None);
    let mut stats = DriverStats {
        poll_quota: poll_plan.max_polls,
        result_byte_cap: poll_plan.result_byte_cap,
        execution_timeout: poll_plan.execution_timeout,
        ..DriverStats::default()
    };
    // Keep signal handling active until the atomic artifact publication ends.
    let _in_flight = InFlight::enter();
    let file = match crate::export_path::open_artifact(&target) {
        Ok(file) => file,
        Err(message) => {
            return fail(&SnowflakeError::new(
                SnowflakeErrorCode::Internal,
                format!("could not open export artifact: {message}"),
            ));
        }
    };
    let created_at_ms = local_store::now_unix_ms();
    let target_label = redact(out_path).into_owned();
    let query = ExportQuery::Existing {
        statement_handle: &spec.statement_handle,
        poll_plan,
        stats: &mut stats,
        known_output_formats,
    };
    let result = if let Some(options) = parquet_options {
        parquet_export::stream_parquet_export(
            &conn,
            query,
            file,
            options,
            max_rows,
            &target_label,
            created_at_ms,
        )
    } else {
        stream_text_export(
            &conn,
            query,
            file,
            TextExportOptions {
                format: if export_format == "csv" {
                    TextFormat::Csv
                } else {
                    TextFormat::Jsonl
                },
                compression: text_compression,
            },
            max_rows,
            &target_label,
            created_at_ms,
        )
    };
    let context = ObservationContext {
        conn: &conn,
        request_id: &request_id,
        command_id: COMMAND,
        statement_handle: &spec.statement_handle,
        wait_seconds,
        stats,
        source: source.as_ref(),
    };
    let (rows, receipt, log_line) = match result {
        Ok(done) => done,
        Err(error) => {
            let mut outcome = fail(&error);
            let (receipt, warnings) = context.record(
                None,
                None,
                false,
                Some(&error),
                serde_json::json!({
                    "artifact_published": false,
                    "remote_cancel_attempted": false,
                    "format": export_format,
                    "out": target_label,
                }),
            );
            let status = context.failure_status(&error);
            context.stamp(&mut outcome, status, receipt, warnings, 0);
            if let Body::Envelope { envelope, .. } = &mut outcome.body {
                if let Json::Object(data) = &mut envelope.data {
                    data.push(("artifact_published".to_owned(), Json::Bool(false)));
                    data.push(("format".to_owned(), json_string(export_format)));
                    data.push(("out".to_owned(), json_string(target_label)));
                }
                if status == "unknown" {
                    envelope.warnings.push(json_string("No export artifact was published. This observation did not cancel the remote statement; inspect its handle or retry the export."));
                }
            }
            return outcome;
        }
    };
    // Streaming intentionally leaves rows.rows empty. The writer's verified
    // count, not that metadata-only buffer, is the actual number exported.
    let row_count = receipt.row_count.unwrap_or(0);
    let completeness = ResultCompleteness {
        returned_rows: row_count,
        fetched_rows: row_count,
        partitions_fetched: u64::from(rows.fetched_partitions),
        partition_count: u64::try_from(rows.partition_count).unwrap_or(u64::MAX),
        row_emit_cap: None,
        truncated: false,
    };
    let export_columns: Vec<serde_json::Value> = rows
        .columns
        .iter()
        .map(|column| {
            let wire = !known_output_formats
                && passive_export_uses_wire(
                    &column.type_name,
                    column.precision.map(i64::from),
                    column.scale.map(i64::from),
                );
            serde_json::json!({
                "name": column.name,
                "snowflake_type": column.type_name,
                "export_type": if wire { "TEXT" } else { &column.type_name },
                "wire_preserved": wire,
                "nullable": column.nullable,
                "precision": if wire { None } else { column.precision },
                "scale": if wire { None } else { column.scale },
            })
        })
        .collect();
    let (receipt_hash, mut warnings) = context.record(
        Some(&rows),
        Some(completeness),
        false,
        None,
        serde_json::json!({
            "artifact_published": true,
            "format": export_format,
            "compression": compression_label,
            "export_id": receipt.export_id,
            "content_hash": receipt.content_address.digest_hex,
            "byte_len": receipt.content_address.byte_len,
            "streamed": true,
            "export_columns": export_columns,
        }),
    );
    if export_columns
        .iter()
        .any(|column| column["wire_preserved"] == true)
    {
        warnings.push(json_string("The original statement's temporal and binary output formats are unknown. Those columns retain their exact wire strings (UTF8 in Parquet); export_columns reports their original Snowflake types."));
    }
    if let (Some(receipt_id), Ok(store)) = (receipt_hash.as_ref(), local_store::open_store()) {
        let export_kind = match (export_format, text_compression) {
            ("csv", TextCompression::Gzip) => ExportKind::LocalCsvGzip,
            ("jsonl", TextCompression::Gzip) => ExportKind::LocalJsonlGzip,
            ("csv", _) => ExportKind::LocalCsv,
            ("parquet", _) => ExportKind::LocalParquet,
            _ => ExportKind::LocalJsonl,
        };
        let record = ExportRecord {
            export_id: receipt.export_id.clone(),
            receipt_id: receipt_id.clone(),
            export_kind,
            target_uri_redacted: target_label.clone(),
            content_address: CacheAddress {
                algorithm: receipt.content_address.algorithm.clone(),
                digest_hex: receipt.content_address.digest_hex.clone(),
                byte_len: receipt.content_address.byte_len,
            },
            row_count: Some(row_count),
            created_at_ms,
        };
        if let Err(error) = store.cache.append_export(record) {
            warnings.push(json_string(format!("export record not persisted: {error}")));
        }
    }
    let mut envelope = base_envelope(
        true,
        "success",
        COMMAND,
        CONTRACT,
        request_id.clone(),
        json_object(vec![
            ("profile_id", json_string(&profile)),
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
                Json::from_value(&receipt.content_address.byte_len),
            ),
            ("row_count", Json::from_value(&row_count)),
            ("streamed", Json::Bool(true)),
            ("max_rows", Json::from_value(&max_rows)),
            ("artifact_published", Json::Bool(true)),
            ("result_completeness", Json::from_value(&completeness)),
            ("export_columns", Json::from_value(&export_columns)),
            ("export_receipt", Json::from_value(&receipt)),
            ("export_log_line", json_string(log_line.trim_end())),
        ]),
    );
    envelope.data_source = "live";
    let mut outcome = crate::Outcome {
        status: CoreExitCode::Success,
        body: Body::Envelope { envelope, format },
    };
    context.stamp(
        &mut outcome,
        "completed",
        receipt_hash,
        warnings,
        i64::try_from(row_count).unwrap_or(i64::MAX),
    );
    outcome
}

/// Drive the same bounded writer used by an owned execution, but attach to a
/// validated existing handle. No SQL, request ID, session tag, or warehouse
/// credit probe is constructed on this path.
pub(super) fn fetch_streaming<S: RowSink + 'static>(
    conn: &LiveConn,
    statement_handle: &str,
    poll_plan: PollPlan,
    stats: &mut DriverStats,
    sink: S,
) -> Result<(LiveRows, S), SnowflakeError> {
    LAST_RUN.with(RefCell::take);
    #[cfg(test)]
    if let Some(script) = &conn.script {
        let (result, observed_stats) = script.observe(statement_handle, poll_plan);
        *stats = observed_stats;
        let mut done = result?;
        if done.statement_handle.as_str() != statement_handle {
            return Err(SnowflakeError::new(
                SnowflakeErrorCode::UpstreamError,
                "the observed handle did not match the requested statement",
            ));
        }
        let mut sink = sink;
        let raw_partitions = std::mem::take(&mut done.raw_partitions);
        let rows = std::mem::take(&mut done.rows);
        let delivered = if !raw_partitions.is_empty() {
            sink.accept_raw_partitions(&done.result_set, &raw_partitions, rows.len())
        } else {
            None
        };
        delivered.unwrap_or_else(|| sink.accept(&done.result_set, rows))?;
        return Ok((into_rows(done, *stats, String::new()), sink));
    }
    let handle = StatementHandle::new(statement_handle.to_owned());
    let progress = conn.progress;
    let (outcome, observed_stats, sink) =
        with_runtime(conn, poll_plan.result_byte_cap, move |cx, client, auth| {
            Box::pin(async move {
                let mut sink = sink;
                let mut observer = RunObserver::new(progress);
                let (outcome, stats) = fetch_statement_hooked(
                    cx,
                    client,
                    auth,
                    handle,
                    poll_plan,
                    StatementHooks {
                        sink: Some(&mut sink),
                        observer: Some(&mut observer),
                    },
                )
                .await;
                Ok((outcome, stats, sink))
            })
        })?;
    *stats = observed_stats;
    let completed = outcome_into_result(outcome, "the export result retrieval", false)?;
    Ok((into_rows(completed, observed_stats, String::new()), sink))
}

/// Publication is the local side effect for owned and passive exports. Check
/// cancellation and any remaining wait budget before the atomic publication.
/// A cancellation after this point must not erase a successful artifact receipt.
pub(super) fn publication_checkpoint(deadline: Option<Instant>) -> Result<(), SnowflakeError> {
    let external = EXTERNAL_CANCEL.with(|slot| slot.borrow().clone());
    let signal = signal_exit_status();
    let kind = if signal == Some(130) || external.as_ref().is_some_and(|probe| probe()) {
        Some(CancelKind::User)
    } else if signal == Some(143) {
        Some(CancelKind::Shutdown)
    } else if let Some(cx) = Cx::current()
        && cx.checkpoint().is_err()
    {
        Some(
            cx.cancel_reason()
                .map_or(CancelKind::ParentCancelled, |reason| reason.kind),
        )
    } else if deadline.is_some_and(|deadline| Instant::now() >= deadline) {
        Some(CancelKind::Deadline)
    } else {
        None
    };
    match kind {
        Some(kind) => Err(SnowflakeError::cancelled(
            kind,
            "export cancelled before artifact publication; no artifact was published",
        )),
        None => Ok(()),
    }
}

/// Keep the typed cancellation even though the artifact layer deliberately
/// exposes only filesystem-shaped string errors.
pub(super) fn commit_artifact(
    file: crate::export_path::ArtifactFile,
    deadline: Option<Instant>,
    target_label: &str,
) -> Result<(), SnowflakeError> {
    let mut interrupted = None;
    let committed = file.commit_with_checkpoint(|| {
        publication_checkpoint(deadline).map_err(|error| {
            let message = error.message.clone();
            interrupted = Some(error);
            message
        })
    });
    committed.map_err(|message| {
        interrupted.unwrap_or_else(|| {
            SnowflakeError::new(
                SnowflakeErrorCode::Internal,
                format!("could not write {target_label}: {message}"),
            )
        })
    })
}

/// Materialized frame exports use the same cancellation boundary as streaming
/// writers, including a final check after the complete file reaches disk.
pub(super) fn write_artifact(
    target: &crate::export_path::ExportTarget,
    bytes: &[u8],
    target_label: &str,
) -> Result<(), SnowflakeError> {
    publication_checkpoint(None)?;
    let io_error = |message: String| {
        SnowflakeError::new(
            SnowflakeErrorCode::Internal,
            format!("could not write {target_label}: {message}"),
        )
    };
    let mut file = crate::export_path::open_artifact(target).map_err(io_error)?;
    franken_snowflake_export::ExportByteSink::write_chunk(&mut file, bytes)
        .map_err(|error| io_error(error.to_string()))?;
    commit_artifact(file, None, target_label)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic)]
mod tests {
    use super::*;
    use crate::live::test_support::{completed, install};

    struct ExportDir(PathBuf);

    impl ExportDir {
        fn new() -> Self {
            static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
            let sequence = NEXT.fetch_add(1, Ordering::Relaxed);
            let stamp = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let dir = std::env::temp_dir().join(format!(
                "fsnow-fetch-export-{}-{stamp}-{sequence}",
                std::process::id()
            ));
            std::fs::create_dir(&dir).unwrap();
            Self(dir)
        }
    }

    impl Drop for ExportDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn spec(directory: &ExportDir, format: &str, handle: &str) -> ExportFetchSpec {
        ExportFetchSpec {
            profile: Some("fetch_export".to_owned()),
            statement_handle: handle.to_owned(),
            format: Some(format.to_owned()),
            compression: None,
            out: Some(
                directory
                    .0
                    .join(format!("result.{format}"))
                    .display()
                    .to_string(),
            ),
            overwrite: false,
            sandbox_out: false,
            max_rows: Some("10".to_owned()),
            wait_timeout: Some("17".to_owned()),
            require_live: true,
            progress: false,
            source_receipt: None,
        }
    }

    fn envelope(outcome: crate::Outcome) -> serde_json::Value {
        let Body::Envelope { envelope, .. } = outcome.body else {
            panic!("expected an export envelope");
        };
        serde_json::from_str(&crate::render_json(&crate::envelope_json(&envelope))).unwrap()
    }

    #[test]
    fn fetch_export_writes_each_format_without_submitting_and_records_observation() {
        for format in ["csv", "jsonl", "parquet"] {
            let directory = ExportDir::new();
            let spec = spec(&directory, format, "accepted-read");
            let out = spec.out.clone().unwrap();
            let script = install(
                "fetch_export",
                Some("NOT_THE_ORIGINAL_DATABASE"),
                Some("NOT_THE_ORIGINAL_SCHEMA"),
                vec![Ok(completed(
                    "accepted-read",
                    &[("ID", "INTEGER"), ("NAME", "TEXT")],
                    &[vec![Some("1"), Some("alpha")], vec![Some("2"), None]],
                ))],
            );
            let env = envelope(export_fetch_outcome(
                OutputFormat::Json,
                format!("fetch-export-{format}"),
                spec,
            ));
            assert_eq!(env["ok"], true, "{env}");
            assert_eq!(env["data"]["row_count"], 2);
            assert_eq!(env["data"]["passive"], true);
            assert_eq!(env["data"]["artifact_published"], true);
            assert_eq!(env["data"]["statements_submitted"], 0);
            assert_eq!(env["data"]["remote_cancel_attempted"], false);
            assert!(env["data"]["sql_api_request_id"].is_null());
            assert!(env["data"]["original_session"].is_null());
            assert_eq!(env["data"]["result_completeness"]["returned_rows"], 2);
            assert_eq!(env["data"]["result_completeness"]["truncated"], false);
            assert!(script.submitted().is_empty());
            assert!(script.request_ids().is_empty());
            let observed = script.observations();
            assert_eq!(observed.len(), 1);
            assert_eq!(observed[0].0, "accepted-read");
            assert_eq!(observed[0].1.row_cap, None);
            assert_eq!(observed[0].1.cost_quota, None);
            assert_eq!(
                observed[0].1.execution_timeout,
                Some(Duration::from_secs(17))
            );
            let bytes = std::fs::read(&out).unwrap();
            let receipt: ExportReceipt =
                serde_json::from_value(env["data"]["export_receipt"].clone()).unwrap();
            receipt.content_address.verify(&bytes).unwrap();
            if format == "csv" {
                assert_eq!(String::from_utf8(bytes).unwrap(), "ID,NAME\n1,alpha\n2,\n");
            } else if format == "jsonl" {
                let text = String::from_utf8(bytes).unwrap();
                let rows: Vec<serde_json::Value> = text
                    .lines()
                    .map(|line| serde_json::from_str(line).unwrap())
                    .collect();
                assert_eq!(
                    rows,
                    vec![
                        serde_json::json!({"ID": 1, "NAME": "alpha"}),
                        serde_json::json!({"ID": 2, "NAME": null})
                    ]
                );
            } else {
                let input =
                    franken_snowflake_export::parquet::read_parquet_records(&bytes).unwrap();
                assert_eq!(
                    input.partitions[0].rows,
                    vec![
                        vec![Some("1".to_owned()), Some("alpha".to_owned())],
                        vec![Some("2".to_owned()), None]
                    ]
                );
            }
            let store = local_store::open_store().unwrap();
            let record = store
                .cache
                .query_receipt(env["receipt_hash"].as_str().unwrap())
                .unwrap()
                .unwrap();
            assert_eq!(record.receipt_state, "observed_completed");
            assert_eq!(record.row_count, Some(2));
            assert!(!record.is_successful_result_scan_candidate());
            let body: serde_json::Value = serde_json::from_str(&record.receipt.canonical).unwrap();
            assert_eq!(body["identity_basis"], "existing_statement.v1");
            assert_eq!(body["result_completeness"]["returned_rows"], 2);
            assert!(body["sql_api_request_id"].is_null());
            assert!(body["session"]["database"].is_null());
            assert!(!body.to_string().contains("NOT_THE_ORIGINAL_DATABASE"));
        }
    }

    /// Use real discovery, semantic planning, async handoff and receipt
    /// persistence; only the provider exchange is scripted.
    fn submit_export_dataset(script: &test_support::Script, handle: &str) -> serde_json::Value {
        let profile = "fetch_export";
        let conn = LiveConn::resolve(profile, &SessionOverrides::default()).unwrap();
        let input = CatalogDiscoveryInput {
            profile_id: profile.to_owned(),
            profile_fingerprint: conn.catalog_profile_fingerprint(),
            database: Some("DB".to_owned()),
            schema: Some("PUBLIC".to_owned()),
            object: None,
            snapshot_id: format!("observation-source-{handle}"),
            discovered_at: "2026-12-14T00:00:00Z".to_owned(),
            data_source: DataSourceClass::Live,
            command_id: "catalog.scan".to_owned(),
            trace_id: format!("observation-source-catalog-{handle}"),
            redactions_applied: Vec::new(),
        };
        let tables = CatalogDiscoveryTables {
            databases: None,
            schemas: None,
            tables: completed(
                "source-table",
                &[
                    ("TABLE_CATALOG", "TEXT"),
                    ("TABLE_SCHEMA", "TEXT"),
                    ("TABLE_NAME", "TEXT"),
                    ("TABLE_TYPE", "TEXT"),
                ],
                &[vec![
                    Some("DB"),
                    Some("PUBLIC"),
                    Some("EVENTS"),
                    Some("BASE TABLE"),
                ]],
            ),
            columns: completed(
                "source-columns",
                &[
                    ("TABLE_CATALOG", "TEXT"),
                    ("TABLE_SCHEMA", "TEXT"),
                    ("TABLE_NAME", "TEXT"),
                    ("COLUMN_NAME", "TEXT"),
                    ("ORDINAL_POSITION", "FIXED"),
                    ("DATA_TYPE", "TEXT"),
                    ("IS_NULLABLE", "TEXT"),
                ],
                &[
                    vec![
                        Some("DB"),
                        Some("PUBLIC"),
                        Some("EVENTS"),
                        Some("D"),
                        Some("1"),
                        Some("DATE"),
                        Some("YES"),
                    ],
                    vec![
                        Some("DB"),
                        Some("PUBLIC"),
                        Some("EVENTS"),
                        Some("B"),
                        Some("2"),
                        Some("BINARY"),
                        Some("YES"),
                    ],
                ],
            ),
        };
        let snapshot = build_snapshot_from_information_schema(&input, &tables);
        let id = snapshot.datasets[0].id.clone();
        let store = local_store::open_store().unwrap();
        persist_snapshot(&*store.cache, &input, &snapshot, 1).unwrap();
        let spec = crate::dataset_mode::DatasetQuerySpec {
            dataset_id: id,
            select: vec!["D".to_owned(), "B".to_owned()],
            limit: Some("1".to_owned()),
            ..Default::default()
        };
        let options = QueryRunOptions::default();
        let planned = crate::dataset_mode::plan_dataset_submission(
            OutputFormat::Json,
            "source-dataset-handoff",
            &spec,
            &options,
        )
        .unwrap_or_else(|error| panic!("dataset refused: {}", envelope(error)));
        script.set_submissions(vec![Ok(
            franken_snowflake_sqlapi::driver::StatementSubmission::Running(StatementHandle::new(
                handle,
            )),
        )]);
        let submitted = envelope(submit_query::submit_dataset_query_outcome(
            OutputFormat::Json,
            "source-dataset-handoff".to_owned(),
            planned,
            &options,
        ));
        assert_eq!(submitted["ok"], true, "{submitted}");
        submitted
    }

    #[test]
    fn source_receipt_restores_dataset_and_typed_exports_without_resubmitting() {
        for format in ["csv", "jsonl", "parquet"] {
            let directory = ExportDir::new();
            let handle = format!("source-dataset-{format}");
            let script = install(
                "fetch_export",
                None,
                None,
                vec![Ok(completed(
                    &handle,
                    &[("D", "DATE"), ("B", "BINARY")],
                    &[vec![Some("18262"), Some("0A")]],
                ))],
            );
            let submitted = submit_export_dataset(&script, &handle);
            let source_hash = submitted["receipt_hash"].as_str().unwrap();
            // GETs do not apply or require the original role/database/schema.
            test_support::set_catalog_target("xy12345.us-east-1", "SVC_TEST", Some("ANOTHER_ROLE"));
            let mut spec = spec(&directory, format, &handle);
            spec.source_receipt = Some(source_hash.to_owned());
            let out = spec.out.clone().unwrap();
            let observed = envelope(export_fetch_outcome(
                OutputFormat::Json,
                format!("typed-observe-{format}"),
                spec,
            ));
            assert_eq!(observed["ok"], true, "{observed}");
            assert_eq!(
                script.submitted().len(),
                1,
                "only the original async submission"
            );
            assert_eq!(script.observations().len(), 1);
            assert_eq!(observed["data"]["passive"], true);
            assert_eq!(observed["data"]["statements_submitted"], 0);
            assert_eq!(observed["data"]["source_receipt_id"], source_hash);
            let evidence = &observed["data"]["source_submission"];
            assert_eq!(
                evidence["dataset"]["dataset_id"],
                submitted["data"]["dataset_id"]
            );
            assert_eq!(evidence["dataset"]["plan_id"], submitted["data"]["plan_id"]);
            assert_eq!(
                evidence["sql_api_request_id"],
                submitted["data"]["sql_api_request_id"]
            );
            assert_eq!(evidence["known_output_formats"], true);
            assert_eq!(evidence["session"]["database"], "DB");
            assert!(observed["data"]["sql_api_request_id"].is_null());
            assert!(observed["data"]["original_session"].is_null());
            assert!(
                observed["data"]["export_columns"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .all(|column| column["wire_preserved"] == false)
            );
            let bytes = std::fs::read(&out).unwrap();
            let receipt: ExportReceipt =
                serde_json::from_value(observed["data"]["export_receipt"].clone()).unwrap();
            receipt.content_address.verify(&bytes).unwrap();
            match format {
                "csv" => assert_eq!(String::from_utf8(bytes).unwrap(), "D,B\n2020-01-01,0A\n"),
                "jsonl" => assert_eq!(
                    serde_json::from_slice::<serde_json::Value>(&bytes).unwrap(),
                    serde_json::json!({"D":"2020-01-01","B":"0A"})
                ),
                _ => {
                    let decoded =
                        franken_snowflake_export::parquet::read_parquet_records(&bytes).unwrap();
                    assert_eq!(decoded.columns[0].snowflake_type, "DATE");
                    assert_eq!(decoded.columns[1].snowflake_type, "BINARY");
                    assert_eq!(
                        decoded.partitions[0].rows,
                        vec![vec![Some("2020-01-01".to_owned()), Some("0A".to_owned())]]
                    );
                }
            }
            let store = local_store::open_store().unwrap();
            let record = store
                .cache
                .query_receipt(observed["receipt_hash"].as_str().unwrap())
                .unwrap()
                .unwrap();
            let body: serde_json::Value = serde_json::from_str(&record.receipt.canonical).unwrap();
            assert_eq!(body["identity_basis"], "existing_statement.v1");
            assert_eq!(body["extra"]["source_submission"], *evidence);
            assert!(!record.is_successful_result_scan_candidate());
        }
    }

    #[test]
    fn source_mismatch_refuses_before_download_or_destination_creation() {
        let directory = ExportDir::new();
        let handle = "source-mismatch";
        let script = install("fetch_export", None, None, Vec::new());
        let submitted = submit_export_dataset(&script, handle);
        let source_hash = submitted["receipt_hash"].as_str().unwrap();
        for (account, user, requested_handle) in [
            ("xy12345.us-east-1", "SVC_TEST", "another-handle"),
            ("another-account", "SVC_TEST", handle),
            ("xy12345.us-east-1", "ANOTHER_USER", handle),
        ] {
            test_support::set_catalog_target(account, user, None);
            let mut spec = spec(&directory, "csv", requested_handle);
            spec.source_receipt = Some(source_hash.to_owned());
            let out = PathBuf::from(spec.out.as_ref().unwrap());
            let refused = envelope(export_fetch_outcome(
                OutputFormat::Json,
                "source-mismatch-observe".to_owned(),
                spec,
            ));
            assert_eq!(refused["ok"], false, "{refused}");
            assert!(script.observations().is_empty());
            assert_eq!(script.submitted().len(), 1);
            assert!(!out.exists());
        }
    }

    #[test]
    fn passive_export_keeps_unknown_temporal_and_binary_formats_exact() {
        for format in ["csv", "jsonl", "parquet"] {
            let directory = ExportDir::new();
            let spec = spec(&directory, format, "custom-format-read");
            let out = spec.out.clone().unwrap();
            install(
                "fetch_export",
                None,
                None,
                vec![Ok(completed(
                    "custom-format-read",
                    &[
                        ("D", "DATE"),
                        ("T", "TIMESTAMP(9)"),
                        ("DT", "DATETIME"),
                        ("B", "VARBINARY(32)"),
                    ],
                    &[vec![
                        Some("20261201"),
                        Some("20261201"),
                        Some("20261201"),
                        Some("FACE"),
                    ]],
                ))],
            );
            let env = envelope(export_fetch_outcome(
                OutputFormat::Json,
                format!("fetch-wire-{format}"),
                spec,
            ));
            assert_eq!(env["ok"], true, "{env}");
            for column in env["data"]["export_columns"].as_array().unwrap() {
                assert_eq!(column["export_type"], "TEXT");
                assert_eq!(column["wire_preserved"], true);
                assert!(column["precision"].is_null());
                assert!(column["scale"].is_null());
            }
            assert!(!env["warnings"].as_array().unwrap().is_empty());
            let bytes = std::fs::read(&out).unwrap();
            if format == "parquet" {
                let input =
                    franken_snowflake_export::parquet::read_parquet_records(&bytes).unwrap();
                assert_eq!(input.columns.len(), 4);
                assert_eq!(
                    input.partitions[0].rows[0],
                    vec![
                        Some("20261201".to_owned()),
                        Some("20261201".to_owned()),
                        Some("20261201".to_owned()),
                        Some("FACE".to_owned())
                    ]
                );
            } else if format == "jsonl" {
                let row: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
                assert_eq!(
                    row,
                    serde_json::json!({"D":"20261201", "T":"20261201", "DT":"20261201", "B":"FACE"})
                );
            } else {
                assert_eq!(
                    String::from_utf8(bytes).unwrap(),
                    "D,T,DT,B\n20261201,20261201,20261201,FACE\n"
                );
            }
        }
    }

    #[test]
    fn failed_or_incomplete_observation_never_replaces_an_existing_export() {
        for format in ["csv", "jsonl", "parquet"] {
            for failure in ["row-cap", "partial", "count", "batch", "provider", "cancel"] {
                let directory = ExportDir::new();
                let mut spec = spec(&directory, format, "existing-read");
                spec.overwrite = true;
                if failure == "row-cap" {
                    spec.max_rows = Some("1".to_owned());
                }
                let out = spec.out.clone().unwrap();
                std::fs::write(&out, b"prior complete artifact").unwrap();
                let mut done = completed(
                    "existing-read",
                    &[("ID", "INTEGER")],
                    &[vec![Some("1")], vec![Some("2")]],
                );
                if failure == "partial" {
                    done.total_partitions = 2;
                }
                if failure == "count" {
                    done.result_set.result_set_meta_data.num_rows = 3;
                }
                if failure == "batch" {
                    done.result_set.statement_handles = Some(vec![
                        StatementHandle::new("child-a"),
                        StatementHandle::new("child-b"),
                    ]);
                }
                let response = match failure {
                    "provider" => Err(SnowflakeError::new(
                        SnowflakeErrorCode::UpstreamError,
                        "provider retrieval failed",
                    )),
                    "cancel" => Err(SnowflakeError::cancelled(
                        CancelKind::User,
                        "caller stopped retrieval",
                    )),
                    _ => Ok(done),
                };
                let script = install("fetch_export", None, None, vec![response]);
                let env = envelope(export_fetch_outcome(
                    OutputFormat::Json,
                    format!("fetch-refused-{format}-{failure}"),
                    spec,
                ));
                assert_eq!(env["ok"], false, "{env}");
                assert_eq!(env["data"]["passive"], true);
                assert_eq!(env["data"]["remote_cancel_attempted"], false);
                assert!(script.submitted().is_empty());
                assert_eq!(std::fs::read(&out).unwrap(), b"prior complete artifact");
                assert_eq!(std::fs::read_dir(&directory.0).unwrap().count(), 1);
                if failure == "batch" {
                    assert!(env.to_string().contains("child-a"));
                }
                let store = local_store::open_store().unwrap();
                let record = store
                    .cache
                    .query_receipt(env["receipt_hash"].as_str().unwrap())
                    .unwrap()
                    .unwrap();
                assert_eq!(record.receipt_state, "observation_failed");
                assert_eq!(record.row_count, None);
                assert!(!record.is_successful_result_scan_candidate());
            }
        }
    }

    #[test]
    fn cancellation_at_publication_preserves_destination_for_every_writer() {
        for format in ["csv", "jsonl", "parquet"] {
            let directory = ExportDir::new();
            let mut spec = spec(&directory, format, "ready-read");
            spec.overwrite = true;
            let out = spec.out.clone().unwrap();
            std::fs::write(&out, b"previous artifact").unwrap();
            let script = install(
                "fetch_export",
                None,
                None,
                vec![Ok(completed(
                    "ready-read",
                    &[("ID", "INTEGER")],
                    &[vec![Some("1")]],
                ))],
            );
            // The scripted seam returns completed rows; cancellation is sampled
            // by the second checkpoint, after writer finalization and disk sync
            // but immediately before the atomic rename.
            let checks = Arc::new(AtomicUsize::new(0));
            let counted = Arc::clone(&checks);
            let env = envelope(with_external_cancel(
                Arc::new(move || counted.fetch_add(1, Ordering::SeqCst) > 0),
                || {
                    export_fetch_outcome(
                        OutputFormat::Json,
                        format!("cancel-publish-{format}"),
                        spec,
                    )
                },
            ));
            assert_eq!(checks.load(Ordering::SeqCst), 2);
            assert_eq!(env["outcome_kind"], "cancelled", "{env}");
            assert_eq!(script.observations().len(), 1);
            assert!(script.submitted().is_empty());
            assert_eq!(std::fs::read(&out).unwrap(), b"previous artifact");
            assert_eq!(std::fs::read_dir(&directory.0).unwrap().count(), 1);
        }
    }

    fn owned_export_cases() -> &'static [(&'static str, &'static str)] {
        &[
            ("csv", "none"),
            ("jsonl", "none"),
            ("csv", "gzip"),
            ("jsonl", "gzip"),
            ("parquet", "snappy"),
            ("parquet", "gzip"),
            #[cfg(feature = "frankenpandas")]
            ("frame", "none"),
        ]
    }

    fn owned_spec(format: &str, compression: &str) -> ExportPlanSpec {
        ExportPlanSpec {
            profile: Some("owned_export".to_owned()),
            sql: Some("SELECT id, name FROM events".to_owned()),
            format: Some(format.to_owned()),
            compression: Some(compression.to_owned()),
            overwrite: true,
            ..Default::default()
        }
    }

    #[test]
    fn owned_export_cancellation_preserves_destination_before_and_after_finalization() {
        for &(format, compression) in owned_export_cases() {
            for cancel_after in [0, 1] {
                let directory = ExportDir::new();
                let out = directory.0.join(format!("result.{format}"));
                std::fs::write(&out, b"previous artifact").unwrap();
                let script = install(
                    "owned_export",
                    None,
                    None,
                    vec![Ok(completed(
                        "owned-ready",
                        &[("ID", "INTEGER"), ("NAME", "TEXT")],
                        &[vec![Some("1"), Some("alpha")], vec![Some("2"), None]],
                    ))],
                );
                // Cancel once after downloading, then once only after writer
                // finalization and disk sync, immediately before publication.
                let checks = Arc::new(AtomicUsize::new(0));
                let counted = Arc::clone(&checks);
                let env = envelope(with_external_cancel(
                    Arc::new(move || counted.fetch_add(1, Ordering::SeqCst) >= cancel_after),
                    || {
                        export_run_outcome(
                            OutputFormat::Json,
                            format!("owned-cancel-{format}-{compression}-{cancel_after}"),
                            owned_spec(format, compression),
                            Some(out.display().to_string()),
                            false,
                        )
                    },
                ));
                assert_eq!(checks.load(Ordering::SeqCst), cancel_after + 1);
                assert_eq!(env["ok"], false, "{format}/{compression}: {env}");
                assert_eq!(env["outcome_kind"], "cancelled", "{env}");
                assert_eq!(env["data"]["artifact_published"], false, "{env}");
                assert!(env["data"]["export_receipt"].is_null(), "{env}");
                assert_eq!(script.submitted().len(), 1);
                assert_eq!(script.request_ids().len(), 1);
                assert!(script.observations().is_empty());
                assert_eq!(std::fs::read(&out).unwrap(), b"previous artifact");
                assert_eq!(std::fs::read_dir(&directory.0).unwrap().count(), 1);
            }
        }
    }

    #[test]
    fn owned_exports_retain_verified_receipts_when_cancellation_follows_publication() {
        for &(format, compression) in owned_export_cases() {
            let directory = ExportDir::new();
            let out = directory.0.join(format!("result.{format}"));
            std::fs::write(&out, b"previous artifact").unwrap();
            let script = install(
                "owned_export",
                None,
                None,
                vec![Ok(completed(
                    "owned-published",
                    &[("ID", "INTEGER"), ("NAME", "TEXT")],
                    &[vec![Some("1"), Some("alpha")], vec![Some("2"), None]],
                ))],
            );
            let cancelled = Arc::new(AtomicBool::new(false));
            let cancel_probe = Arc::clone(&cancelled);
            let env = envelope(with_external_cancel(
                Arc::new(move || cancel_probe.load(Ordering::SeqCst)),
                || {
                    let outcome = export_run_outcome(
                        OutputFormat::Json,
                        format!("owned-published-{format}-{compression}"),
                        owned_spec(format, compression),
                        Some(out.display().to_string()),
                        false,
                    );
                    // The boundary has already committed the complete artifact.
                    // A caller still needs its receipt when cancellation follows.
                    cancelled.store(true, Ordering::SeqCst);
                    outcome
                },
            ));
            assert_eq!(env["ok"], true, "{format}/{compression}: {env}");
            assert_eq!(env["outcome_kind"], "success", "{env}");
            assert_eq!(env["data"]["artifact_published"], true, "{env}");
            assert_eq!(env["data"]["overwrote"], true, "{env}");
            assert_eq!(env["statement_handle"], "owned-published");
            assert_eq!(script.submitted().len(), 1);
            assert!(script.observations().is_empty());
            let bytes = std::fs::read(&out).unwrap();
            let receipt: ExportReceipt =
                serde_json::from_value(env["data"]["export_receipt"].clone()).unwrap();
            receipt.content_address.verify(&bytes).unwrap();
            assert_eq!(receipt.row_count, Some(2));
            assert_eq!(env["data"]["bytes_written"], bytes.len());
            assert_ne!(bytes.as_slice(), b"previous artifact");
            assert_eq!(std::fs::read_dir(&directory.0).unwrap().count(), 1);
        }
    }

    #[test]
    fn empty_existing_result_is_a_complete_successful_artifact() {
        for format in ["csv", "jsonl", "parquet"] {
            let directory = ExportDir::new();
            let spec = spec(&directory, format, "empty-read");
            let out = spec.out.clone().unwrap();
            install(
                "fetch_export",
                None,
                None,
                vec![Ok(completed("empty-read", &[("ID", "INTEGER")], &[]))],
            );
            let env = envelope(export_fetch_outcome(
                OutputFormat::Json,
                format!("empty-export-{format}"),
                spec,
            ));
            assert_eq!(env["ok"], true, "{env}");
            assert_eq!(env["data"]["row_count"], 0);
            assert_eq!(env["data"]["result_completeness"]["truncated"], false);
            let bytes = std::fs::read(out).unwrap();
            if format == "csv" {
                assert_eq!(bytes, b"ID\n");
            }
            if format == "jsonl" {
                assert!(bytes.is_empty());
            }
            if format == "parquet" {
                assert!(franken_snowflake_export::parquet::read_parquet_records(&bytes).is_ok());
            }
        }
    }
}
