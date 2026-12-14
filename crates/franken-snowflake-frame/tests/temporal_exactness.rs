#![cfg(feature = "frankenpandas")]

use fp_types::Scalar;
use franken_snowflake_frame::{
    FrameError, FrameMissingKind, FrameResult, FrankenPandasFrame, ResultPartition,
    SnowflakeColumn, materialize_partition_bytes, materialize_partitions,
};

fn materialize_both(
    type_name: &str,
    wire: Option<&str>,
) -> Result<[FrameResult<FrankenPandasFrame>; 2], String> {
    let columns = [SnowflakeColumn::new("VALUE", type_name).with_scale(9)];
    let rows = vec![vec![wire.map(str::to_owned)]];
    let raw = serde_json::to_vec(&rows).map_err(|error| error.to_string())?;
    Ok([
        materialize_partitions(&columns, [ResultPartition::new(0, rows)]),
        materialize_partition_bytes(&columns, &raw),
    ])
}

fn assert_value(
    type_name: &str,
    wire: &str,
    expected_nanos: i64,
    expected_offset: Option<i32>,
) -> Result<(), String> {
    let [owned, raw] = materialize_both(type_name, Some(wire))?;
    assert_eq!(owned, raw, "owned/raw disagreement for {type_name} {wire}");
    let frame = owned.map_err(|error| format!("{type_name} {wire}: {error}"))?;
    assert_eq!(frame.row_count, 1);
    let column = frame.column("VALUE").ok_or("missing VALUE column")?;
    assert_eq!(
        column.column.value(0),
        Some(&Scalar::Datetime64(expected_nanos))
    );
    assert_eq!(column.missing_kinds, vec![None]);
    assert_eq!(
        column.timestamp_tz_offsets_minutes,
        expected_offset.map(|offset| vec![Some(offset)])
    );
    Ok(())
}

#[test]
fn timestamps_keep_exact_nanoseconds_and_negative_fractional_instants() -> Result<(), String> {
    for type_name in ["TIMESTAMP_NTZ", "TIMESTAMP_LTZ", "TIMESTAMP_TZ"] {
        for (wire, expected_nanos) in [
            ("-1.000000001", -1_000_000_001),
            ("-0.000000001", -1),
            ("-0.123456789000", -123_456_789),
            ("-0.000000000000", 0),
            ("0.0000000010", 1),
            ("1234567890.1234567890", 1_234_567_890_123_456_789),
            ("9223372036.8547758070", i64::MAX),
            ("-9223372036.8547758070", i64::MIN + 1),
        ] {
            let offset = (type_name == "TIMESTAMP_TZ").then_some(-60);
            let cell = if offset.is_some() {
                format!("{wire} 1380")
            } else {
                wire.to_owned()
            };
            assert_value(type_name, &cell, expected_nanos, offset)?;
        }
    }
    Ok(())
}

#[test]
fn temporal_cells_refuse_lossy_precision_and_malformed_fraction_suffixes() -> Result<(), String> {
    for type_name in ["TIME", "TIMESTAMP_NTZ", "TIMESTAMP_LTZ", "TIMESTAMP_TZ"] {
        for wire in [
            "0.0000000001",
            "-0.0000000001",
            "1.1234567891",
            "1.1234567890001",
            "1.123456789oops",
            "1.1234567890x",
            "1.123456789.0",
            "1.123456789雪",
            "1.12345678x",
            "1.",
            "NaN",
            "inf",
            "1e3",
        ] {
            let cell = if type_name == "TIMESTAMP_TZ" {
                format!("{wire} 1440")
            } else {
                wire.to_owned()
            };
            let [owned, raw] = materialize_both(type_name, Some(&cell))?;
            assert_eq!(owned, raw, "owned/raw disagreement for {type_name} {cell}");
            assert!(
                matches!(&owned, Err(FrameError::Decode { .. })),
                "{type_name} accepted malformed or lossy seconds {cell}: {owned:?}"
            );
        }
    }
    Ok(())
}

#[test]
fn time_values_stay_within_one_day_without_losing_boundary_precision() -> Result<(), String> {
    for (wire, nanos) in [
        ("0", 0),
        ("-0.0000000000", 0),
        ("0.000000001000", 1),
        ("43200.125000000000", 43_200_125_000_000),
        ("86399.9999999990", 86_399_999_999_999),
    ] {
        assert_value("TIME", wire, nanos, None)?;
    }
    for wire in [
        "-0.000000001",
        "-1",
        "86400",
        "86400.0000000000",
        "86400.000000001",
        "9223372036854775807",
    ] {
        let [owned, raw] = materialize_both("TIME", Some(wire))?;
        assert_eq!(owned, raw, "owned/raw disagreement for TIME {wire}");
        assert!(
            matches!(&owned, Err(FrameError::Decode { .. })),
            "TIME accepted an out-of-day value {wire}: {owned:?}"
        );
    }
    Ok(())
}

#[test]
fn timestamps_refuse_out_of_range_values_and_the_nat_sentinel() -> Result<(), String> {
    for type_name in ["TIMESTAMP_NTZ", "TIMESTAMP_LTZ", "TIMESTAMP_TZ"] {
        for wire in [
            "9223372036.854775808",
            "-9223372036.854775808",
            "-9223372036.8547758090",
        ] {
            let cell = if type_name == "TIMESTAMP_TZ" {
                format!("{wire} 1440")
            } else {
                wire.to_owned()
            };
            let [owned, raw] = materialize_both(type_name, Some(&cell))?;
            assert_eq!(owned, raw, "owned/raw disagreement for {type_name} {cell}");
            assert!(
                matches!(&owned, Err(FrameError::TimestampOutOfRange { .. })),
                "{type_name} accepted an unrepresentable instant {cell}: {owned:?}"
            );
        }
    }
    Ok(())
}

#[test]
fn temporal_sql_nulls_preserve_their_missing_sidecars() -> Result<(), String> {
    for type_name in ["TIME", "TIMESTAMP_NTZ", "TIMESTAMP_LTZ", "TIMESTAMP_TZ"] {
        let [owned, raw] = materialize_both(type_name, None)?;
        assert_eq!(owned, raw, "owned/raw disagreement for {type_name} NULL");
        let frame = owned.map_err(|error| error.to_string())?;
        let column = frame.column("VALUE").ok_or("missing VALUE column")?;
        assert_eq!(column.column.value(0), Some(&Scalar::Datetime64(i64::MIN)));
        assert_eq!(column.missing_kinds, vec![Some(FrameMissingKind::SqlNull)]);
        assert_eq!(
            column.timestamp_tz_offsets_minutes,
            (type_name == "TIMESTAMP_TZ").then(|| vec![None])
        );
    }
    Ok(())
}
