//! Bounded Parquet export from SQL API fetch windows to an atomic local artifact.

use franken_snowflake_export::{ParquetWriterOptions, StreamingParquetExport};

use super::{
    ExportQuery, ExportReceipt, LiveConn, LiveRows, ResultSet, RowSink, SnowflakeError,
    SnowflakeErrorCode, execute_export_streaming, export_column, max_rows_error,
    validate_export_result,
};
use crate::export_path::ArtifactFile;

fn export_error(error: franken_snowflake_export::ExportError) -> SnowflakeError {
    SnowflakeError::new(
        SnowflakeErrorCode::UsageError,
        format!("local Parquet export failed: {error}"),
    )
}

struct ParquetSink {
    passive: bool,
    file: Option<ArtifactFile>,
    writer: Option<StreamingParquetExport<ArtifactFile>>,
    options: ParquetWriterOptions,
    max_rows: usize,
}

impl ParquetSink {
    fn ensure_writer(
        &mut self,
        result_set: &ResultSet,
    ) -> Result<&mut StreamingParquetExport<ArtifactFile>, SnowflakeError> {
        validate_export_result(result_set, self.passive)?;
        let total_rows = u64::try_from(result_set.result_set_meta_data.num_rows).map_err(|_| {
            SnowflakeError::new(
                SnowflakeErrorCode::UpstreamError,
                "the Parquet result reported a negative row count",
            )
        })?;
        if total_rows > u64::try_from(self.max_rows).unwrap_or(u64::MAX) {
            return Err(max_rows_error(self.max_rows));
        }
        if self.writer.is_none() {
            let columns = result_set
                .result_set_meta_data
                .row_type
                .iter()
                .map(|column| export_column(column, self.passive))
                .collect();
            let file = self.file.take().ok_or_else(|| {
                SnowflakeError::new(
                    SnowflakeErrorCode::Internal,
                    "the Parquet export file is already in use",
                )
            })?;
            self.writer = Some(
                StreamingParquetExport::new(columns, file, self.options.clone())
                    .map_err(export_error)?,
            );
        }
        self.writer.as_mut().ok_or_else(|| {
            SnowflakeError::new(
                SnowflakeErrorCode::Internal,
                "the Parquet export writer is missing",
            )
        })
    }
}

impl RowSink for ParquetSink {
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
        writer.write_rows(&rows).map_err(export_error)
    }

    fn accept_raw_partitions(
        &mut self,
        result_set: &ResultSet,
        raw_partitions: &[Vec<u8>],
        row_count: usize,
    ) -> Option<Result<(), SnowflakeError>> {
        Some((|| {
            let max_rows = self.max_rows;
            let writer = self.ensure_writer(result_set)?;
            let before = writer.rows_written();
            let written = usize::try_from(before).unwrap_or(usize::MAX);
            if written.saturating_add(row_count) > max_rows {
                return Err(max_rows_error(max_rows));
            }
            for bytes in raw_partitions {
                writer.write_raw_partition(bytes).map_err(export_error)?;
            }
            if writer.rows_written().checked_sub(before)
                != Some(u64::try_from(row_count).unwrap_or(u64::MAX))
            {
                return Err(SnowflakeError::new(
                    SnowflakeErrorCode::UpstreamError,
                    "the Parquet partition row count disagrees with the delivered result",
                ));
            }
            Ok(())
        })())
    }
}

pub(super) fn stream_parquet_export(
    conn: &LiveConn,
    query: ExportQuery<'_>,
    file: ArtifactFile,
    options: ParquetWriterOptions,
    max_rows: usize,
    target_label: &str,
    created_at_ms: u64,
) -> Result<(LiveRows, ExportReceipt, String), SnowflakeError> {
    let passive = query.is_passive();
    let deadline = query.publication_deadline();
    let sink = ParquetSink {
        passive,
        file: Some(file),
        writer: None,
        options,
        max_rows,
    };
    let (rows, sink) = execute_export_streaming(conn, query, sink)?;
    let writer = sink.writer.ok_or_else(|| {
        SnowflakeError::new(
            SnowflakeErrorCode::Internal,
            "the statement completed without Parquet result metadata",
        )
    })?;
    if rows.completed.is_partial()
        || u64::try_from(rows.total_rows).ok() != Some(writer.rows_written())
    {
        return Err(SnowflakeError::new(
            SnowflakeErrorCode::UpstreamError,
            "the Parquet export did not receive the complete result; no artifact was published",
        ));
    }
    if passive {
        super::export_fetch::publication_checkpoint(deadline)?;
    }
    let (file, receipt, log_line) = writer
        .finish(target_label.to_owned(), created_at_ms)
        .map_err(export_error)?;
    if passive {
        super::export_fetch::commit_artifact(file, deadline, target_label)?;
    } else {
        file.commit().map_err(|message| {
            SnowflakeError::new(
                SnowflakeErrorCode::Internal,
                format!("could not write {target_label}: {message}"),
            )
        })?;
    }
    Ok((rows, receipt, log_line))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::catalog_surface::ExportPlanSpec;
    use crate::live::test_support::{completed, install};
    use crate::live::{QueryRequestOptions, SessionOverrides, export_run_outcome};
    use crate::{Body, OutputFormat};

    struct ExportTestDir(std::path::PathBuf);

    impl ExportTestDir {
        fn new() -> Result<Self, String> {
            static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
            let sequence = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let stamp = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_err(|error| error.to_string())?
                .as_nanos();
            let dir = std::env::temp_dir().join(format!(
                "fsnow-parquet-export-{}-{stamp}-{sequence}",
                std::process::id(),
            ));
            std::fs::create_dir(&dir).map_err(|error| error.to_string())?;
            Ok(Self(dir))
        }

        fn path(&self) -> &std::path::Path {
            &self.0
        }
    }

    impl Drop for ExportTestDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn envelope(outcome: crate::Outcome) -> serde_json::Value {
        match outcome.body {
            Body::Envelope { envelope, .. } => {
                serde_json::from_str(&crate::render_json(&crate::envelope_json(&envelope)))
                    .expect("JSON envelope")
            }
            Body::Raw { data } => panic!("unexpected raw outcome: {data}"),
        }
    }

    fn spec() -> ExportPlanSpec {
        ExportPlanSpec {
            profile: Some("parquet_stream".to_owned()),
            sql: Some("select id, name from events".to_owned()),
            format: Some("parquet".to_owned()),
            ..Default::default()
        }
    }

    #[test]
    fn parquet_export_streams_raw_rows_and_records_a_verified_artifact() -> Result<(), String> {
        let directory = ExportTestDir::new()?;
        let out = directory.path().join("result.parquet");
        let script = install(
            "parquet_stream",
            None,
            None,
            vec![Ok(completed(
                "01b2c3d4-0000-0000-0000-00000000ab01",
                &[("ID", "INTEGER"), ("NAME", "TEXT")],
                &[vec![Some("1"), Some("alpha")], vec![Some("2"), None]],
            ))],
        );
        let result = envelope(export_run_outcome(
            OutputFormat::Json,
            "req-parquet-stream".to_owned(),
            spec(),
            Some(out.display().to_string()),
            false,
        ));
        assert_eq!(result["ok"], true, "{result}");
        assert_eq!(result["data"]["streamed"], true, "{result}");
        assert_eq!(result["data"]["row_count"], 2, "{result}");
        assert_eq!(script.row_caps(), vec![None]);
        let bytes = std::fs::read(&out).map_err(|e| e.to_string())?;
        let receipt: ExportReceipt =
            serde_json::from_value(result["data"]["export_receipt"].clone())
                .map_err(|e| e.to_string())?;
        receipt
            .content_address
            .verify(&bytes)
            .map_err(|e| e.to_string())?;
        let input = franken_snowflake_export::parquet::read_parquet_records(&bytes)
            .map_err(|e| e.to_string())?;
        assert_eq!(input.partitions[0].rows.len(), 2);
        assert_eq!(input.partitions[0].rows[1], vec![Some("2".into()), None]);
        Ok(())
    }

    #[test]
    fn parquet_export_preserves_destination_when_cap_or_completeness_fails() -> Result<(), String> {
        for partial in [false, true] {
            let directory = ExportTestDir::new()?;
            let out = directory.path().join("existing.parquet");
            std::fs::write(&out, b"previous complete artifact").map_err(|e| e.to_string())?;
            let mut done = completed(
                "01b2c3d4-0000-0000-0000-00000000ab02",
                &[("ID", "INTEGER"), ("NAME", "TEXT")],
                &[vec![Some("1"), None], vec![Some("2"), None]],
            );
            if partial {
                done.total_partitions = 2;
            }
            install("parquet_stream", None, None, vec![Ok(done)]);
            let result = envelope(export_run_outcome(
                OutputFormat::Json,
                "req-parquet-refusal".to_owned(),
                ExportPlanSpec {
                    overwrite: true,
                    max_rows: Some(if partial { "10" } else { "1" }.to_owned()),
                    ..spec()
                },
                Some(out.display().to_string()),
                false,
            ));
            assert_eq!(result["ok"], false, "{result}");
            assert_eq!(
                std::fs::read(&out).map_err(|e| e.to_string())?,
                b"previous complete artifact"
            );
            assert_eq!(
                std::fs::read_dir(directory.path())
                    .map_err(|e| e.to_string())?
                    .count(),
                1
            );
        }
        Ok(())
    }

    #[test]
    fn parquet_export_refuses_invalid_codec_before_submitting() -> Result<(), String> {
        let directory = ExportTestDir::new()?;
        let out = directory.path().join("invalid.parquet");
        let script = install("parquet_stream", None, None, Vec::new());
        let result = envelope(export_run_outcome(
            OutputFormat::Json,
            "req-parquet-codec".to_owned(),
            ExportPlanSpec {
                compression: Some("invalid".to_owned()),
                ..spec()
            },
            Some(out.display().to_string()),
            false,
        ));
        assert_eq!(result["ok"], false, "{result}");
        assert!(script.submitted().is_empty());
        assert!(!out.exists());
        Ok(())
    }

    #[test]
    fn parquet_stream_refuses_mismatched_total_before_publication() -> Result<(), String> {
        let directory = ExportTestDir::new()?;
        let out = directory.path().join("incomplete.parquet");
        let mut done = completed(
            "01b2c3d4-0000-0000-0000-00000000ab03",
            &[("ID", "INTEGER")],
            &[vec![Some("1")]],
        );
        done.result_set.result_set_meta_data.num_rows = 2;
        install("parquet_stream", None, None, vec![Ok(done)]);
        let conn = crate::live::test_support::scripted_conn(
            "parquet_stream",
            &SessionOverrides::default(),
        )
        .ok_or("missing scripted profile")?;
        let target = crate::export_path::resolve_out(&out.display().to_string(), None, false)?;
        let result = stream_parquet_export(
            &conn,
            ExportQuery::Sql {
                sql: "select id from events",
                options: QueryRequestOptions::default(),
            },
            crate::export_path::open_artifact(&target)?,
            ParquetWriterOptions::default(),
            10,
            "incomplete.parquet",
            0,
        );
        assert!(matches!(result, Err(error) if error.code == SnowflakeErrorCode::UpstreamError));
        assert!(!out.exists());
        assert_eq!(
            std::fs::read_dir(directory.path())
                .map_err(|e| e.to_string())?
                .count(),
            0
        );
        Ok(())
    }
}
