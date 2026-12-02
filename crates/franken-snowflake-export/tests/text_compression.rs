#![cfg(feature = "export")]

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use franken_snowflake_export::{
    ExportByteSink, ExportColumn, ExportError, ExportLogEvent, ExportReceipt, ExportResult,
    LocalExportInput, RawResultPartition, ResultPartition, StreamingTextExport, TextCompression,
    TextFormat, export_csv, export_csv_raw, export_jsonl, export_jsonl_raw, gzip_decompress,
};

fn fixture() -> LocalExportInput {
    LocalExportInput::new(
        vec![
            ExportColumn::new("DATE", "DATE"),
            ExportColumn::new("TEXT", "TEXT"),
            ExportColumn::new("NUMBER", "FIXED").precision_scale(Some(38), Some(9)),
            ExportColumn::new("VARIANT", "VARIANT"),
        ],
        vec![ResultPartition::new(
            0,
            vec![
                vec![
                    Some("18262".to_owned()),
                    Some("quoted \"text\", newline\n雪".to_owned()),
                    Some("12345678901234567890123456789.123456789".to_owned()),
                    Some(r#"{"id":123456789012345678901234567890,"flag":true}"#.to_owned()),
                ],
                vec![None, Some(String::new()), None, Some("null".to_owned())],
            ],
        )],
    )
}

#[test]
fn gzip_text_exports_preserve_cells_and_hash_the_complete_encoded_file() -> Result<(), String> {
    let input = fixture();
    for (format, reference) in [
        (TextFormat::Csv, export_csv(&input, "out", 7)),
        (TextFormat::Jsonl, export_jsonl(&input, "out", 7)),
    ] {
        let reference = reference.map_err(|error| error.to_string())?;
        let mut encoded_files = Vec::new();
        for raw in [false, true] {
            let mut writer = StreamingTextExport::with_compression(
                format,
                input.columns.clone(),
                Vec::new(),
                TextCompression::Gzip,
            )
            .map_err(|error| error.to_string())?;
            for row in &input.partitions[0].rows {
                if raw {
                    let bytes = serde_json::to_vec(&serde_json::json!({ "data": [row] }))
                        .map_err(|error| error.to_string())?;
                    writer
                        .write_raw_partition(&bytes)
                        .map_err(|error| error.to_string())?;
                } else {
                    writer
                        .write_rows(std::slice::from_ref(row))
                        .map_err(|error| error.to_string())?;
                }
            }
            let (bytes, receipt, log) =
                writer.finish("out", 7).map_err(|error| error.to_string())?;
            assert_eq!(
                &bytes[..3],
                &[0x1f, 0x8b, 8],
                "gzip magic and deflate method"
            );
            assert_eq!(&bytes[4..8], &[0, 0, 0, 0], "no wall-clock timestamp");
            assert_eq!(
                gzip_decompress(&bytes).map_err(|error| error.to_string())?,
                reference.bytes,
                "{format:?} raw={raw} must preserve exact decimals, Unicode, temporal and null cells"
            );
            receipt
                .content_address
                .verify(&bytes)
                .map_err(|error| error.to_string())?;
            assert_ne!(receipt.content_address, reference.receipt.content_address);
            assert_eq!(receipt.content_encoding.as_deref(), Some("gzip"));
            assert_eq!(receipt.row_count, Some(2));
            let event: ExportLogEvent = serde_json::from_str(&log).map_err(|e| e.to_string())?;
            assert_eq!(event.byte_len, bytes.len() as u64);
            assert_eq!(event.content_hash, receipt.content_address.digest_hex);
            assert_eq!(
                event.record_hash,
                receipt.record_hash().map_err(|e| e.to_string())?
            );
            encoded_files.push(bytes);
        }
        assert_eq!(
            encoded_files[0], encoded_files[1],
            "batch representation must not change gzip bytes"
        );
    }
    Ok(())
}

fn assert_text_export_paths(
    input: &LocalExportInput,
    format: TextFormat,
    expected: &[u8],
) -> Result<(), String> {
    let owned = match format {
        TextFormat::Csv => export_csv(input, "out", 7),
        TextFormat::Jsonl => export_jsonl(input, "out", 7),
    }
    .map_err(|error| error.to_string())?;
    assert_eq!(owned.bytes, expected);
    let partition_bytes = input
        .partitions
        .iter()
        .map(|partition| serde_json::to_vec(&partition.rows))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|error| error.to_string())?;
    let raw: Vec<_> = input
        .partitions
        .iter()
        .zip(&partition_bytes)
        .map(|(partition, bytes)| RawResultPartition::new(partition.index, bytes))
        .collect();
    let raw_artifact = match format {
        TextFormat::Csv => export_csv_raw(&input.columns, raw.iter().copied(), "out", 7),
        TextFormat::Jsonl => export_jsonl_raw(&input.columns, raw.iter().copied(), "out", 7),
    }
    .map_err(|error| error.to_string())?;
    assert_eq!(raw_artifact.bytes, expected);
    assert_eq!(
        raw_artifact.receipt.content_address,
        owned.receipt.content_address
    );

    for compression in [TextCompression::None, TextCompression::Gzip] {
        for raw in [false, true] {
            let mut writer = StreamingTextExport::with_compression(
                format,
                input.columns.clone(),
                Vec::new(),
                compression,
            )
            .map_err(|error| error.to_string())?;
            for (partition, bytes) in input.partitions.iter().zip(&partition_bytes) {
                if raw {
                    writer.write_raw_partition(bytes)
                } else {
                    writer.write_rows(&partition.rows)
                }
                .map_err(|error| error.to_string())?;
            }
            let (bytes, receipt, _) = writer.finish("out", 7).map_err(|error| error.to_string())?;
            receipt
                .content_address
                .verify(&bytes)
                .map_err(|error| error.to_string())?;
            assert_eq!(receipt.row_count, owned.receipt.row_count);
            let decoded = match compression {
                TextCompression::None => bytes,
                TextCompression::Gzip => {
                    gzip_decompress(&bytes).map_err(|error| error.to_string())?
                }
            };
            assert_eq!(decoded, expected, "{format:?} {compression:?} raw={raw}");
        }
    }
    Ok(())
}

#[test]
fn jsonl_pretty_cells_keep_one_record_and_exact_tokens_in_every_text_path() -> Result<(), String> {
    let variant = r#"{
        "z": 99999999999999999999999999999999999999,
        "a": 12345678901234567890.1200,
        "e": 1.234567890123456789e+20,
        "text": " keep  spaces\tand\nline 雪 ",
        "slash": "\\",
        "quote": "\"",
        "both": "\\\""
    }"#;
    let object = "\r\n{ \t\"b\": 2,\r\n \"a\": -0.00 }\t";
    let array = "[\n 1,\r\n true, { \"text\": \" space  \\u0020\" }\n]";
    let input = LocalExportInput::new(
        vec![
            ExportColumn::new("v", "VARIANT"),
            ExportColumn::new("o", "OBJECT"),
            ExportColumn::new("a", "ARRAY"),
        ],
        vec![
            ResultPartition::new(
                0,
                vec![vec![
                    Some(variant.into()),
                    Some(object.into()),
                    Some(array.into()),
                ]],
            ),
            ResultPartition::new(
                1,
                vec![
                    vec![
                        Some(" \r\n null \t".into()),
                        Some("{\n}".into()),
                        Some("[\r\n]".into()),
                    ],
                    vec![None, None, None],
                ],
            ),
        ],
    );
    let expected = concat!(
        r#"{"v":{"z":99999999999999999999999999999999999999,"a":12345678901234567890.1200,"e":1.234567890123456789e+20,"text":" keep  spaces\tand\nline 雪 ","slash":"\\","quote":"\"","both":"\\\""},"o":{"b":2,"a":-0.00},"a":[1,true,{"text":" space  \u0020"}]}"#,
        "\n",
        "{\"v\":null,\"o\":{},\"a\":[]}\n",
        "{\"v\":null,\"o\":null,\"a\":null}\n",
    );
    assert_text_export_paths(&input, TextFormat::Jsonl, expected.as_bytes())?;
    assert_eq!(expected.lines().count(), 3);
    for line in expected.lines() {
        serde_json::from_str::<serde::de::IgnoredAny>(line).map_err(|error| error.to_string())?;
    }
    Ok(())
}

#[test]
fn csv_empty_strings_remain_distinct_from_null_in_every_text_path() -> Result<(), String> {
    let input = LocalExportInput::new(
        vec![
            ExportColumn::new("a", "TEXT"),
            ExportColumn::new("b", "TEXT"),
            ExportColumn::new("c", "TEXT"),
        ],
        vec![
            ResultPartition::new(
                0,
                vec![
                    vec![None, Some(String::new()), Some(" ".into())],
                    vec![Some(String::new()), None, Some("\\N".into())],
                ],
            ),
            ResultPartition::new(
                1,
                vec![
                    vec![
                        Some(",".into()),
                        Some("\"".into()),
                        Some("line\r\nbreak".into()),
                    ],
                    vec![
                        Some(String::new()),
                        Some(String::new()),
                        Some(String::new()),
                    ],
                ],
            ),
        ],
    );
    let expected = b"a,b,c\n,\"\", \n\"\",,\\N\n\",\",\"\"\"\",\"line\r\nbreak\"\n\"\",\"\",\"\"\n";
    assert_text_export_paths(&input, TextFormat::Csv, expected)
}

#[test]
fn jsonl_compaction_refuses_invalid_cells_before_removing_whitespace() -> Result<(), String> {
    for invalid in [
        "1 2",
        "null\ntrue",
        "{\"a\":1 2}",
        "[1,]",
        "\"bad\nstring\"",
    ] {
        let columns = vec![ExportColumn::new("v", "VARIANT")];
        let rows = vec![vec![Some(invalid.to_owned())]];
        let input =
            LocalExportInput::new(columns.clone(), vec![ResultPartition::new(0, rows.clone())]);
        assert!(export_jsonl(&input, "invalid", 7).is_err(), "{invalid:?}");
        let bytes = serde_json::to_vec(&rows).map_err(|error| error.to_string())?;
        assert!(
            export_jsonl_raw(&columns, [RawResultPartition::new(0, &bytes)], "invalid", 7).is_err(),
            "{invalid:?}"
        );
    }
    Ok(())
}

#[test]
fn empty_gzip_exports_are_complete_and_legacy_receipts_remain_readable() -> Result<(), String> {
    for (format, expected) in [
        (TextFormat::Csv, b"ID\n".as_slice()),
        (TextFormat::Jsonl, b""),
    ] {
        let writer = StreamingTextExport::with_compression(
            format,
            vec![ExportColumn::new("ID", "FIXED")],
            Vec::new(),
            TextCompression::Gzip,
        )
        .map_err(|error| error.to_string())?;
        let (bytes, receipt, _) = writer.finish("empty.gz", 1).map_err(|e| e.to_string())?;
        assert_eq!(
            gzip_decompress(&bytes).map_err(|e| e.to_string())?,
            expected
        );
        assert_eq!(receipt.row_count, Some(0));
        receipt
            .content_address
            .verify(&bytes)
            .map_err(|e| e.to_string())?;
    }
    let plain = export_jsonl(&fixture(), "plain.jsonl", 1).map_err(|e| e.to_string())?;
    let json = plain.receipt.canonical_json().map_err(|e| e.to_string())?;
    assert!(
        !json.contains("content_encoding"),
        "plain receipt bytes stay compatible"
    );
    let legacy: ExportReceipt = serde_json::from_str(&json).map_err(|e| e.to_string())?;
    assert_eq!(legacy, plain.receipt);
    Ok(())
}

struct ObservedSink {
    bytes: Vec<u8>,
    writes: Arc<AtomicUsize>,
    max_chunk: Arc<AtomicUsize>,
    fail: Arc<AtomicBool>,
}

impl ExportByteSink for ObservedSink {
    fn write_chunk(&mut self, bytes: &[u8]) -> ExportResult<()> {
        if self.fail.load(Ordering::Relaxed) {
            return Err(ExportError::Sink {
                message: "simulated full disk".to_owned(),
            });
        }
        self.writes.fetch_add(1, Ordering::Relaxed);
        self.max_chunk.fetch_max(bytes.len(), Ordering::Relaxed);
        self.bytes.extend_from_slice(bytes);
        Ok(())
    }
}

#[test]
fn gzip_drains_bounded_chunks_before_finish_and_propagates_trailer_write_failure()
-> Result<(), String> {
    let writes = Arc::new(AtomicUsize::new(0));
    let max_chunk = Arc::new(AtomicUsize::new(0));
    let fail = Arc::new(AtomicBool::new(false));
    let sink = || ObservedSink {
        bytes: Vec::new(),
        writes: Arc::clone(&writes),
        max_chunk: Arc::clone(&max_chunk),
        fail: Arc::clone(&fail),
    };
    let mut writer = StreamingTextExport::with_compression(
        TextFormat::Jsonl,
        vec![ExportColumn::new("TEXT", "TEXT")],
        sink(),
        TextCompression::Gzip,
    )
    .map_err(|e| e.to_string())?;
    let mut state = 0x1234_5678_u32;
    let text: String = (0..2 * 1024 * 1024)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            char::from(b'0' + (state % 75) as u8)
        })
        .collect();
    writer
        .write_rows(&[vec![Some(text)]])
        .map_err(|e| e.to_string())?;
    assert!(
        writes.load(Ordering::Relaxed) > 10,
        "the result must stream before finalization"
    );
    assert!(
        max_chunk.load(Ordering::Relaxed) <= 128 * 1024,
        "encoded buffers are bounded even for a large incompressible cell"
    );
    fail.store(true, Ordering::Relaxed);
    assert!(
        matches!(
            writer.finish("failed.jsonl.gz", 1),
            Err(ExportError::Sink { .. })
        ),
        "a failed gzip trailer cannot yield a successful receipt"
    );
    Ok(())
}

#[test]
fn partial_text_batches_cannot_be_retried_or_receipted() -> ExportResult<()> {
    for format in [TextFormat::Csv, TextFormat::Jsonl] {
        for compression in [TextCompression::None, TextCompression::Gzip] {
            for raw in [true, false] {
                let mut writer = StreamingTextExport::with_compression(
                    format,
                    vec![ExportColumn::new("ID", "FIXED")],
                    Vec::new(),
                    compression,
                )?;
                let result = if raw {
                    writer.write_raw_partition(br#"[["1"],["2"],["3","4"]]"#)
                } else {
                    writer.write_rows(&[vec![Some("1".into())], vec![]])
                };
                let Err(error @ ExportError::RowWidthMismatch { .. }) = result else {
                    return Err(ExportError::Sink {
                        message: format!("expected invalid row width, got {result:?}"),
                    });
                };
                assert_eq!(writer.write_rows(&[]), Err(error.clone()));
                assert_eq!(writer.write_raw_partition(b"[]"), Err(error.clone()));
                assert_eq!(writer.finish("partial", 7), Err(error));
            }
        }
    }
    Ok(())
}

#[test]
fn transient_sink_failure_blocks_later_receipt_even_after_sink_recovers() -> ExportResult<()> {
    let writes = Arc::new(AtomicUsize::new(0));
    let fail = Arc::new(AtomicBool::new(false));
    let mut writer = StreamingTextExport::new(
        TextFormat::Jsonl,
        vec![ExportColumn::new("ID", "FIXED")],
        ObservedSink {
            bytes: Vec::new(),
            writes: Arc::clone(&writes),
            max_chunk: Arc::new(AtomicUsize::new(0)),
            fail: Arc::clone(&fail),
        },
    )?;
    writer.write_rows(&[vec![Some("1".into())]])?;
    fail.store(true, Ordering::Relaxed);
    assert!(matches!(
        writer.write_rows(&[vec![Some("2".into())]]),
        Err(ExportError::Sink { .. })
    ));
    fail.store(false, Ordering::Relaxed);
    assert!(writer.write_raw_partition(br#"[["3"]]"#).is_err());
    assert!(writer.finish("failed", 7).is_err());
    assert_eq!(writes.load(Ordering::Relaxed), 1);
    Ok(())
}
