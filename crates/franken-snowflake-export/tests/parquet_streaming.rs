#![forbid(unsafe_code)]
#![cfg(feature = "parquet")]

use std::cell::RefCell;
use std::error::Error;
use std::rc::Rc;

use franken_snowflake_export::{
    ExportByteSink, ExportColumn, ExportError, ExportResult, ParquetCompression,
    ParquetStreamLimits, ParquetWriterOptions, RawResultPartition, ResultPartition,
    StreamingParquetExport, read_parquet_records, snappy_compress, snappy_decompress,
    validate_parquet, write_parquet_raw_stream, write_parquet_stream,
};

type TestResult = Result<(), Box<dyn Error>>;

fn limits(rows: usize, target: usize, max_row: usize) -> ParquetStreamLimits {
    ParquetStreamLimits {
        max_rows_per_group: rows,
        target_row_group_bytes: target,
        max_row_bytes: max_row,
    }
}

fn options(compression: ParquetCompression) -> ParquetWriterOptions {
    ParquetWriterOptions {
        compression,
        created_by: "streaming-regression".to_owned(),
    }
}

fn schema() -> Vec<ExportColumn> {
    vec![
        ExportColumn::new("id", "INTEGER").nullable(false),
        ExportColumn::new("text", "TEXT"),
        ExportColumn::new("flag", "BOOLEAN"),
    ]
}

fn rows() -> Vec<Vec<Option<String>>> {
    vec![
        vec![Some("1".into()), Some("one".into()), Some("true".into())],
        vec![
            Some("2".into()),
            Some("two\n\"雪".into()),
            Some("false".into()),
        ],
        vec![Some("3".into()), None, None],
        vec![Some("4".into()), Some(String::new()), Some("true".into())],
        vec![Some("5".into()), Some("five".into()), None],
    ]
}

#[test]
fn typed_batches_flush_before_finish_and_round_trip_all_codecs() -> TestResult {
    for codec in [
        ParquetCompression::Uncompressed,
        ParquetCompression::Snappy,
        ParquetCompression::Gzip,
    ] {
        let expected = rows();
        let mut writer = StreamingParquetExport::with_limits(
            schema(),
            Vec::new(),
            options(codec),
            limits(2, 1024, 4096),
        )?;
        writer.write_rows(&expected[..3])?;
        assert_eq!(writer.row_groups_written(), 1);
        assert_eq!(writer.buffered_rows(), 1);
        writer.write_rows(&[])?;
        writer.write_rows(&expected[3..])?;
        assert_eq!(writer.row_groups_written(), 2);
        assert_eq!(writer.rows_written(), 5);
        assert_eq!(writer.buffered_rows(), 1);
        let (bytes, receipt, log_line) = writer.finish("@tests/stream.parquet", 7)?;
        assert_eq!(receipt.row_count, Some(5));
        receipt.content_address.verify(&bytes)?;
        assert!(log_line.contains(&receipt.content_address.digest_hex));
        assert_eq!(validate_parquet(&bytes)?.row_count, 5);
        assert_eq!(read_parquet_records(&bytes)?.partitions[0].rows, expected);
    }
    Ok(())
}

#[test]
fn raw_and_typed_batches_have_identical_groups_bytes_and_receipts() -> TestResult {
    let expected = rows();
    let settings = limits(2, 1024, 4096);
    let mut typed = StreamingParquetExport::with_limits(
        schema(),
        Vec::new(),
        options(ParquetCompression::Snappy),
        settings,
    )?;
    for row in &expected {
        typed.write_rows(std::slice::from_ref(row))?;
    }
    let mut raw = StreamingParquetExport::with_limits(
        schema(),
        Vec::new(),
        options(ParquetCompression::Snappy),
        settings,
    )?;
    let first = serde_json::to_vec(&expected[..4])?;
    raw.write_raw_partition(&first)?;
    let last = serde_json::to_vec(&serde_json::json!({"data": &expected[4..]}))?;
    raw.write_raw_partition(&last)?;
    let typed = typed.finish("@tests/same.parquet", 7)?;
    let raw = raw.finish("@tests/same.parquet", 7)?;
    assert_eq!(typed.0, raw.0);
    assert_eq!(typed.1, raw.1);
    assert_eq!(typed.2, raw.2);
    Ok(())
}

#[test]
fn byte_budget_flushes_small_groups_and_isolates_a_larger_row() -> TestResult {
    let mut writer = StreamingParquetExport::with_limits(
        vec![ExportColumn::new("text", "TEXT")],
        Vec::new(),
        options(ParquetCompression::Uncompressed),
        limits(100, 100, 512),
    )?;
    let small = vec![Some("s".repeat(40))];
    let large = vec![Some("L".repeat(250))];
    writer.write_rows(&[small.clone(), small.clone(), small.clone()])?;
    assert_eq!(writer.row_groups_written(), 1);
    assert_eq!(writer.buffered_rows(), 1);
    assert_eq!(writer.buffered_value_bytes(), 50);
    writer.write_rows(std::slice::from_ref(&large))?;
    assert_eq!(writer.row_groups_written(), 3);
    assert_eq!(writer.buffered_rows(), 0);
    assert_eq!(writer.buffered_value_bytes(), 0);
    writer.write_rows(std::slice::from_ref(&small))?;
    let (bytes, _, _) = writer.finish("@tests/bytes.parquet", 7)?;
    assert_eq!(
        read_parquet_records(&bytes)?.partitions[0].rows,
        vec![small.clone(), small.clone(), small.clone(), large, small],
    );
    Ok(())
}

#[derive(Default)]
struct SinkState {
    bytes: Vec<u8>,
    calls: usize,
    reject_call: Option<usize>,
}

#[derive(Clone)]
struct ObservedSink(Rc<RefCell<SinkState>>);

impl ExportByteSink for ObservedSink {
    fn write_chunk(&mut self, bytes: &[u8]) -> ExportResult<()> {
        let mut state = self.0.borrow_mut();
        state.calls += 1;
        if state.reject_call == Some(state.calls) {
            return Err(ExportError::Sink {
                message: "injected sink failure".to_owned(),
            });
        }
        state.bytes.extend_from_slice(bytes);
        Ok(())
    }
}

#[test]
fn oversized_row_is_redacted_and_poisoned_writer_cannot_publish() -> TestResult {
    let state = Rc::new(RefCell::new(SinkState::default()));
    let mut writer = StreamingParquetExport::with_limits(
        vec![ExportColumn::new("text", "TEXT")],
        ObservedSink(state.clone()),
        options(ParquetCompression::Snappy),
        limits(2, 32, 64),
    )?;
    let row = vec![Some("confidential-value-".repeat(10))];
    let error = match writer.write_rows(&[row]) {
        Ok(()) => return Err("oversized row unexpectedly accepted".into()),
        Err(error) => error,
    };
    assert!(error.to_string().contains("maximum row byte budget"));
    assert!(!error.to_string().contains("confidential"));
    assert_eq!(writer.rows_written(), 0);
    assert_eq!(state.borrow().bytes, b"PAR1");
    assert!(writer.write_rows(&[vec![Some("safe".into())]]).is_err());
    assert!(writer.finish("@tests/refused.parquet", 7).is_err());
    assert_eq!(state.borrow().bytes, b"PAR1");
    Ok(())
}

#[test]
fn malformed_raw_after_flushing_cannot_finish_or_resume() -> TestResult {
    for malformed in [
        &br#"[["ok"],["too","wide"]]"#[..],
        &br#"[["ok"],["unterminated"]"#[..],
        &br#"[["ok"],[null]] trailing"#[..],
    ] {
        let state = Rc::new(RefCell::new(SinkState::default()));
        let mut writer = StreamingParquetExport::with_limits(
            vec![ExportColumn::new("text", "TEXT")],
            ObservedSink(state.clone()),
            options(ParquetCompression::Uncompressed),
            limits(1, 32, 64),
        )?;
        assert!(writer.write_raw_partition(malformed).is_err());
        assert!(state.borrow().bytes.len() > 4);
        let before = state.borrow().bytes.len();
        assert!(writer.write_raw_partition(br#"[["later"]]"#).is_err());
        assert!(writer.finish("@tests/broken.parquet", 7).is_err());
        assert_eq!(state.borrow().bytes.len(), before);
        assert!(validate_parquet(&state.borrow().bytes).is_err());
    }
    Ok(())
}

#[test]
fn sink_failure_never_yields_success_receipt() -> TestResult {
    let state = Rc::new(RefCell::new(SinkState {
        reject_call: Some(3),
        ..SinkState::default()
    }));
    let mut writer = StreamingParquetExport::with_limits(
        vec![ExportColumn::new("id", "INTEGER")],
        ObservedSink(state.clone()),
        options(ParquetCompression::Uncompressed),
        limits(1, 32, 64),
    )?;
    assert!(writer.write_rows(&[vec![Some("1".into())]]).is_err());
    let calls = state.borrow().calls;
    assert!(writer.write_rows(&[vec![Some("2".into())]]).is_err());
    assert!(writer.finish("@tests/failure.parquet", 7).is_err());
    assert_eq!(state.borrow().calls, calls);
    Ok(())
}

#[test]
fn required_null_is_refused_in_both_input_paths() -> TestResult {
    for raw in [false, true] {
        let mut writer = StreamingParquetExport::new(
            vec![ExportColumn::new("required", "INTEGER").nullable(false)],
            Vec::new(),
            ParquetWriterOptions::default(),
        )?;
        let result = if raw {
            writer.write_raw_partition(b"[[null]]")
        } else {
            writer.write_rows(&[vec![None]])
        };
        assert!(result.is_err());
        assert!(writer.finish("@tests/required.parquet", 7).is_err());
    }
    Ok(())
}

#[test]
fn empty_export_has_schema_and_no_invented_rows() -> TestResult {
    let mut writer =
        StreamingParquetExport::new(schema(), Vec::new(), ParquetWriterOptions::default())?;
    writer.write_rows(&[])?;
    writer.write_raw_partition(b"[]")?;
    assert_eq!(writer.row_groups_written(), 0);
    let (bytes, receipt, _) = writer.finish("@tests/empty.parquet", 7)?;
    assert_eq!(receipt.row_count, Some(0));
    assert_eq!(validate_parquet(&bytes)?.column_count, 3);
    let decoded = read_parquet_records(&bytes)?;
    assert_eq!(decoded.columns.len(), 3);
    assert!(decoded.partitions[0].rows.is_empty());
    Ok(())
}

#[test]
fn convenience_streams_also_flush_default_row_groups() -> TestResult {
    let columns = vec![ExportColumn::new("id", "INTEGER").nullable(false)];
    let expected: Vec<Vec<Option<String>>> =
        (0..17_000).map(|id| vec![Some(id.to_string())]).collect();
    let partitions = vec![
        ResultPartition::new(0, expected[..9000].to_vec()),
        ResultPartition::new(1, expected[9000..].to_vec()),
    ];
    let settings = options(ParquetCompression::Snappy);
    let mut typed = Vec::new();
    assert_eq!(
        write_parquet_stream(&columns, &partitions, &mut typed, &settings)?,
        17_000
    );
    let raw_first = serde_json::to_vec(&expected[..2000])?;
    let raw_last = serde_json::to_vec(&expected[2000..])?;
    let raw_partitions = [
        RawResultPartition::new(0, &raw_first),
        RawResultPartition::new(1, &raw_last),
    ];
    let mut raw = Vec::new();
    assert_eq!(
        write_parquet_raw_stream(&columns, raw_partitions, &mut raw, &settings)?,
        17_000
    );
    assert_eq!(raw, typed);
    assert_eq!(read_parquet_records(&typed)?.partitions[0].rows, expected);
    Ok(())
}

#[test]
fn invalid_limits_are_refused_before_any_bytes_are_written() {
    for settings in [limits(0, 1, 1), limits(1, 0, 1), limits(1, 2, 1)] {
        let state = Rc::new(RefCell::new(SinkState::default()));
        assert!(
            StreamingParquetExport::with_limits(
                schema(),
                ObservedSink(state.clone()),
                ParquetWriterOptions::default(),
                settings,
            )
            .is_err()
        );
        assert!(state.borrow().bytes.is_empty());
    }
}

#[test]
fn footer_does_not_retain_large_text_values_as_statistics() -> TestResult {
    let value = "x".repeat(4000);
    let mut writer = StreamingParquetExport::with_limits(
        vec![ExportColumn::new("text", "TEXT")],
        Vec::new(),
        options(ParquetCompression::Uncompressed),
        limits(1, 8192, 8192),
    )?;
    for _ in 0..10 {
        writer.write_rows(&[vec![Some(value.clone())]])?;
    }
    let (bytes, _, _) = writer.finish("@tests/stats.parquet", 7)?;
    let footer = &bytes[bytes.len() - 8..bytes.len() - 4];
    let footer_len = u32::from_le_bytes([footer[0], footer[1], footer[2], footer[3]]);
    assert!(
        footer_len < 4000,
        "large values leaked into footer: {footer_len}"
    );
    let decoded = read_parquet_records(&bytes)?;
    assert_eq!(decoded.row_count(), 10);
    assert!(
        decoded.partitions[0]
            .rows
            .iter()
            .all(|row| row[0].as_deref() == Some(value.as_str()))
    );
    Ok(())
}

fn incompressible_bytes(len: usize) -> Vec<u8> {
    let mut state = 0xDEAD_BEEF_u32;
    (0..len)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            (state & 255) as u8
        })
        .collect()
}

#[test]
fn snappy_supports_incompressible_literals_larger_than_64kib() -> TestResult {
    let bytes = incompressible_bytes(256 * 1024);
    let compressed = snappy_compress(&bytes);
    assert!(compressed.len() > 128 * 1024);
    assert_eq!(snappy_decompress(&compressed)?, bytes);
    assert!(snappy_decompress(&compressed[..compressed.len() - 1]).is_err());
    Ok(())
}

#[test]
fn multiple_groups_decode_in_pyarrow_when_available() -> TestResult {
    let python = std::env::var("FSNOW_PARQUET_PYTHON").unwrap_or_else(|_| "python3".to_owned());
    let available = std::process::Command::new(&python)
        .args(["-c", "import pyarrow.parquet"])
        .output()
        .is_ok_and(|output| output.status.success());
    if !available {
        if std::env::var("FSNOW_REQUIRE_EXTERNAL_PARQUET").as_deref() == Ok("1") {
            return Err("PyArrow is required but unavailable for streaming conformance".into());
        }
        eprintln!(
            "SKIPPED (not a pass): PyArrow unavailable; multiple-row-group external validation did not run"
        );
        return Ok(());
    }

    let directory = tempfile::tempdir()?;
    let columns = vec![
        ExportColumn::new("id", "INTEGER").nullable(false),
        ExportColumn::new("amount", "NUMBER").precision_scale(Some(10), Some(2)),
        ExportColumn::new("stamp", "TIMESTAMP_TZ").precision_scale(None, Some(9)),
        ExportColumn::new("binary", "BINARY"),
        ExportColumn::new("text", "TEXT"),
        ExportColumn::new("flag", "BOOLEAN"),
    ];
    let random_hex: String = incompressible_bytes(256 * 1024)
        .iter()
        .map(|byte| format!("{byte:02X}"))
        .collect();
    let expected: Vec<Vec<Option<String>>> = (0..7)
        .map(|id| {
            if id == 3 {
                vec![Some(id.to_string()), None, None, None, None, None]
            } else {
                vec![
                    Some(id.to_string()),
                    Some(format!("{id}.50")),
                    Some("1700000000.123456789 1770".into()),
                    Some(if id == 6 {
                        random_hex.clone()
                    } else {
                        "00FF".into()
                    }),
                    Some(format!("line {id}\n雪")),
                    Some(if id % 2 == 0 {
                        "true".into()
                    } else {
                        "false".into()
                    }),
                ]
            }
        })
        .collect();
    for (name, codec) in [
        ("none", ParquetCompression::Uncompressed),
        ("snappy", ParquetCompression::Snappy),
        ("gzip", ParquetCompression::Gzip),
    ] {
        let mut writer = StreamingParquetExport::with_limits(
            columns.clone(),
            Vec::new(),
            options(codec),
            limits(2, 1024 * 1024, 2 * 1024 * 1024),
        )?;
        for batch in expected.chunks(3) {
            writer.write_raw_partition(&serde_json::to_vec(batch)?)?;
        }
        let (bytes, receipt, _) = writer.finish("@tests/external.parquet", 7)?;
        receipt.content_address.verify(&bytes)?;
        std::fs::write(directory.path().join(format!("{name}.parquet")), bytes)?;
    }
    let script = r#"
import pathlib, sys
from decimal import Decimal
import pyarrow.parquet as pq
files = sorted(pathlib.Path(sys.argv[1]).glob('*.parquet'))
assert len(files) == 3, files
for path in files:
    file = pq.ParquetFile(path)
    assert file.metadata.num_row_groups == 4, file.metadata
    assert [file.metadata.row_group(i).num_rows for i in range(4)] == [2,2,2,1]
    table = file.read()
    assert table['id'].to_pylist() == list(range(7))
    assert table['amount'].to_pylist() == [None if i==3 else Decimal(f'{i}.50') for i in range(7)]
    assert str(table.schema.field('amount').type) == 'decimal128(10, 2)'
    assert table['stamp'].cast('int64').to_pylist() == [None if i==3 else 1700000000123456789 for i in range(7)]
    assert table['stamp__tz_offset_minutes'].to_pylist() == [None if i==3 else 330 for i in range(7)]
    assert table['text'].to_pylist() == [None if i==3 else f'line {i}\n雪' for i in range(7)]
    assert table['flag'].to_pylist() == [None if i==3 else i%2==0 for i in range(7)]
    binary = table['binary'].to_pylist()
    assert binary[:6] == [None if i==3 else b'\x00\xff' for i in range(6)]
    state = 0xDEADBEEF
    expected = bytearray()
    for _ in range(256 * 1024):
        state ^= (state << 13) & 0xFFFFFFFF
        state ^= state >> 17
        state ^= (state << 5) & 0xFFFFFFFF
        expected.append(state & 255)
    assert binary[6] == bytes(expected)
print('PyArrow streaming validation PASSED: all codecs, four groups, exact values')
"#;
    let output = std::process::Command::new(&python)
        .args(["-c", script])
        .arg(directory.path())
        .output()?;
    if !output.status.success() {
        return Err(format!(
            "PyArrow streaming validation failed:\n{}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr),
        )
        .into());
    }
    assert!(
        String::from_utf8_lossy(&output.stdout).contains("PyArrow streaming validation PASSED")
    );
    Ok(())
}
