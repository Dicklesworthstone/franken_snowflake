#![cfg(feature = "frankenpandas")]

use fp_types::{DType, NullKind, Scalar};
use franken_snowflake_frame::{
    FrameMissingKind, FrameStorageKind, FrankenPandasFrame, ResultPartition, SnowflakeColumn,
    SnowflakeLogicalType, materialize_partition_bytes, materialize_partitions,
    materialize_raw_partitions,
};

#[test]
fn decfloat_exact_values_survive_both_materializers_and_frame_json() -> Result<(), String> {
    let values = [
        Some("9007199254740993"),
        Some("9007199254740993.01"),
        Some("12345678901234567890123456789012345678"),
        Some("1.2345678901234567890123456789012345678E+39"),
        None,
        Some("1.23e7002"),
        Some("-4.2e-5432"),
        Some("1e-16383"),
        Some("1e16384"),
        Some("-0.0000"),
        Some("+0.12500e+0007"),
    ];
    let rows: Vec<Vec<Option<String>>> = values
        .iter()
        .map(|value| vec![value.map(str::to_owned)])
        .collect();
    let split = 5;
    let first = serde_json::to_vec(&rows[..split]).map_err(|error| error.to_string())?;
    let second = serde_json::to_string(&serde_json::json!({"data": &rows[split..]}))
        .map_err(|error| error.to_string())?
        // Exercise the scanner's unescaped scratch-buffer path as well as its
        // borrowed strings. The decoded wire value remains exactly 1.23e7002.
        .replace("\"1.23e7002\"", r#""\u0031.23\u00657002""#);

    for snowflake_type in ["DECFLOAT", "decfloat", " DecFloat(38) "] {
        for scale in [None, Some(0), Some(2)] {
            let column = SnowflakeColumn {
                name: "EXACT".to_owned(),
                snowflake_type: snowflake_type.to_owned(),
                scale,
                precision: Some(38),
                nullable: true,
            };
            let owned = materialize_partitions(
                std::slice::from_ref(&column),
                [
                    ResultPartition::new(0, rows[..split].to_vec()),
                    ResultPartition::new(1, rows[split..].to_vec()),
                ],
            )
            .map_err(|error| error.to_string())?;
            let raw = materialize_raw_partitions(
                std::slice::from_ref(&column),
                [(0, first.as_slice()), (1, second.as_bytes())],
            )
            .map_err(|error| error.to_string())?;
            assert_eq!(owned, raw);
            assert_eq!(raw.row_count, values.len());
            let result = &raw.columns[0];
            assert_eq!(result.metadata.snowflake_type, snowflake_type);
            assert_eq!(result.metadata.logical_type, SnowflakeLogicalType::Decfloat);
            assert_eq!(
                result.metadata.storage_kind,
                FrameStorageKind::DecimalString
            );
            assert_eq!(result.metadata.fp_dtype, DType::Utf8);
            assert_eq!(result.metadata.precision, Some(38));
            assert_eq!(result.metadata.scale, scale);
            assert!(result.metadata.nullable);
            assert!(result.timestamp_tz_offsets_minutes.is_none());

            for (index, value) in values.iter().enumerate() {
                match value {
                    Some(value) => {
                        assert_eq!(
                            result.column.value(index),
                            Some(&Scalar::Utf8((*value).to_owned()))
                        );
                        assert_eq!(result.missing_kinds[index], None);
                    }
                    None => {
                        assert_eq!(
                            result.column.value(index),
                            Some(&Scalar::Null(NullKind::Null))
                        );
                        assert_eq!(result.missing_kinds[index], Some(FrameMissingKind::SqlNull));
                    }
                }
            }

            // `export run --format frame` uses this serialization. Values must
            // remain JSON strings through serialization and frame readback.
            let owned_json =
                serde_json::to_vec_pretty(&owned).map_err(|error| error.to_string())?;
            let raw_json = serde_json::to_vec_pretty(&raw).map_err(|error| error.to_string())?;
            assert_eq!(owned_json, raw_json);
            let json: serde_json::Value =
                serde_json::from_slice(&raw_json).map_err(|error| error.to_string())?;
            assert_eq!(json["columns"][0]["metadata"]["logical_type"], "decfloat");
            assert_eq!(
                json["columns"][0]["metadata"]["storage_kind"],
                "decimal_string"
            );
            for (index, value) in values.iter().enumerate() {
                if let Some(value) = value {
                    assert_eq!(
                        json["columns"][0]["column"]["values"][index]["kind"],
                        "utf8"
                    );
                    assert_eq!(
                        json["columns"][0]["column"]["values"][index]["value"],
                        *value
                    );
                }
            }
            let restored: FrankenPandasFrame =
                serde_json::from_slice(&raw_json).map_err(|error| error.to_string())?;
            assert_eq!(restored, raw);
        }
    }
    Ok(())
}

#[test]
fn decfloat_rejects_malformed_decimals_and_float_special_values() -> Result<(), String> {
    let columns = [SnowflakeColumn::new("EXACT", "DECFLOAT").with_precision(38)];
    for invalid in [
        "",
        "+",
        "-",
        ".",
        ".5",
        "1.",
        "+.5",
        "1e",
        "1e+",
        "1e-",
        "e2",
        "1e2e3",
        "1.2.3",
        "1e2.3",
        "++1",
        "--1",
        "1 2",
        " 1",
        "1\n",
        "NaN",
        "nan",
        "inf",
        "+inf",
        "-inf",
        "Infinity",
        "-Infinity",
        "null",
        "１.２",
        "private-decimal-payload",
    ] {
        let rows = vec![vec![Some(invalid.to_owned())]];
        let raw = serde_json::to_vec(&rows).map_err(|error| error.to_string())?;
        let owned_error = materialize_partitions(&columns, [ResultPartition::new(0, rows)])
            .err()
            .ok_or("invalid DECFLOAT must fail before storage")?;
        let raw_error = materialize_partition_bytes(&columns, &raw)
            .err()
            .ok_or("raw DECFLOAT must enforce the same decimal grammar")?;
        assert_eq!(owned_error, raw_error, "{invalid:?}");
        assert!(!raw_error.to_string().contains("private-decimal-payload"));
    }
    Ok(())
}

#[test]
fn decfloat_empty_and_null_columns_keep_decimal_metadata() -> Result<(), String> {
    for nullable in [false, true] {
        let columns = [SnowflakeColumn::new("EXACT", "DECFLOAT").nullable(nullable)];
        let owned = materialize_partitions(&columns, [ResultPartition::new(0, Vec::new())])
            .map_err(|error| error.to_string())?;
        let raw =
            materialize_partition_bytes(&columns, b"[]").map_err(|error| error.to_string())?;
        assert_eq!(owned, raw);
        assert_eq!(raw.row_count, 0);
        assert_eq!(
            raw.columns[0].metadata.logical_type,
            SnowflakeLogicalType::Decfloat
        );
        assert_eq!(
            raw.columns[0].metadata.storage_kind,
            FrameStorageKind::DecimalString
        );
        assert_eq!(raw.columns[0].column.dtype(), DType::Utf8);
        assert_eq!(raw.columns[0].metadata.nullable, nullable);
    }
    let columns = [SnowflakeColumn::new("EXACT", "DECFLOAT")];
    let owned = materialize_partitions(&columns, [ResultPartition::new(0, vec![vec![None]])])
        .map_err(|error| error.to_string())?;
    let raw =
        materialize_partition_bytes(&columns, b"[[null]]").map_err(|error| error.to_string())?;
    assert_eq!(owned, raw);
    assert_eq!(
        raw.columns[0].column.value(0),
        Some(&Scalar::Null(NullKind::Null))
    );
    assert_eq!(
        raw.columns[0].missing_kinds,
        [Some(FrameMissingKind::SqlNull)]
    );
    Ok(())
}

#[test]
fn real_special_values_remain_distinct_from_sql_null() -> Result<(), String> {
    let columns = [SnowflakeColumn::new("APPROXIMATE", "REAL")];
    let rows = vec![
        vec![Some("NaN".to_owned())],
        vec![Some("inf".to_owned())],
        vec![Some("-inf".to_owned())],
        vec![Some("1.25".to_owned())],
        vec![None],
    ];
    let wire = serde_json::to_vec(&rows).map_err(|error| error.to_string())?;
    let owned = materialize_partitions(&columns, [ResultPartition::new(0, rows)])
        .map_err(|error| error.to_string())?;
    let raw = materialize_partition_bytes(&columns, &wire).map_err(|error| error.to_string())?;
    for frame in [owned, raw] {
        let column = &frame.columns[0];
        assert_eq!(column.metadata.logical_type, SnowflakeLogicalType::Real);
        assert_eq!(column.metadata.storage_kind, FrameStorageKind::Float64);
        assert!(matches!(column.column.value(0), Some(Scalar::Float64(value)) if value.is_nan()));
        assert_eq!(
            column.column.value(1),
            Some(&Scalar::Float64(f64::INFINITY))
        );
        assert_eq!(
            column.column.value(2),
            Some(&Scalar::Float64(f64::NEG_INFINITY))
        );
        assert_eq!(column.column.value(3), Some(&Scalar::Float64(1.25)));
        assert_eq!(
            column.missing_kinds,
            [
                Some(FrameMissingKind::NaN),
                None,
                None,
                None,
                Some(FrameMissingKind::SqlNull)
            ]
        );
    }
    Ok(())
}
