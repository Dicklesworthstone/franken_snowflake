#![forbid(unsafe_code)]

//! Zero-copy SWAR (SIMD Within A Register) byte scanner for Snowflake SQL API
//! `jsonv2` result partitions.
//!
//! Operates directly on uncompressed `&[u8]` partition slices (`[[...]]` or
//! `{"data": [[...]]}` envelopes) without intermediate `serde_json::Value` ASTs
//! or per-cell `String` allocations when cells contain no JSON escape sequences.

use std::fmt;

/// A raw result partition referencing uncompressed `jsonv2` bytes directly.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RawResultPartition<'a> {
    /// Partition index. Partition 0 is the inline `ResultSet.data` payload.
    pub index: u32,
    /// Raw uncompressed JSON 2D-array or envelope byte slice.
    pub bytes: &'a [u8],
}

impl<'a> RawResultPartition<'a> {
    /// Construct a raw partition reference.
    #[must_use]
    pub const fn new(index: u32, bytes: &'a [u8]) -> Self {
        Self { index, bytes }
    }
}

/// A borrowed or unescaped cell slice scanned directly from the wire.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CellSlice<'a> {
    /// JSON `null`.
    Null,
    /// JSON string without escapes, pointing directly into the input byte buffer (100% zero copy).
    Borrowed(&'a str),
    /// JSON string containing escape sequences (`\"`, `\n`, etc.), unescaped into scanner scratch.
    Unescaped(&'a str),
}

impl<'a> CellSlice<'a> {
    /// Return the string slice if non-null.
    #[must_use]
    pub const fn as_str(&self) -> Option<&'a str> {
        match *self {
            Self::Null => None,
            Self::Borrowed(s) | Self::Unescaped(s) => Some(s),
        }
    }
}

/// Structural or lexical error while scanning a raw `jsonv2` partition.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Jsonv2ScanError {
    /// A row's cell count differed from the expected schema width.
    RowWidthMismatch {
        partition_index: u32,
        row_index: usize,
        expected: usize,
        actual: usize,
    },
    /// Row count overflowed `usize`.
    RowCountOverflow,
    /// Malformed JSON structure or invalid UTF-8/escape sequence.
    Decode { reason: &'static str },
}

impl fmt::Display for Jsonv2ScanError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::RowWidthMismatch {
                partition_index,
                row_index,
                expected,
                actual,
            } => write!(
                f,
                "row width mismatch in partition {partition_index}, row {row_index}: expected {expected} columns, got {actual}"
            ),
            Self::RowCountOverflow => write!(f, "row count overflowed usize"),
            Self::Decode { reason } => write!(f, "failed to decode jsonv2 partition: {reason}"),
        }
    }
}

impl std::error::Error for Jsonv2ScanError {}

/// Extract the raw row array from a bare array or a complete SQL API envelope.
///
/// The array remains borrowed from the input. Parsing the envelope also checks
/// fields following the rows, so a truncated response cannot publish a prefix.
pub fn extract_jsonv2_data_array(bytes: &[u8]) -> Result<&[u8], Jsonv2ScanError> {
    let pos = skip_whitespace(bytes, 0);
    match bytes.get(pos) {
        Some(b'[') => Ok(&bytes[pos..]),
        Some(b'{') => {
            #[derive(serde::Deserialize)]
            struct Envelope<'a> {
                #[serde(borrow)]
                data: &'a serde_json::value::RawValue,
            }
            let envelope: Envelope<'_> =
                serde_json::from_slice(bytes).map_err(|_| Jsonv2ScanError::Decode {
                    reason: "invalid jsonv2 response envelope or missing or duplicate data field",
                })?;
            let data = envelope.data.get().as_bytes();
            if data.first() != Some(&b'[') {
                return Err(Jsonv2ScanError::Decode {
                    reason: "expected '[' at start of 'data' array in envelope",
                });
            }
            Ok(data)
        }
        _ => Err(Jsonv2ScanError::Decode {
            reason: "expected '[' or '{' at start of jsonv2 payload",
        }),
    }
}

/// Fast streaming byte scanner for Snowflake SQL API `jsonv2` 2D arrays.
///
/// Operates directly on `&[u8]` without intermediate `serde_json::Value` or
/// per-cell `String` allocations. Uses SWAR (SIMD Within A Register) chunk
/// scanning to locate string delimiters and escapes at multiple gigabytes per second.
#[derive(Debug, Default)]
pub struct ZeroCopyJsonv2Scanner {
    scratch: Vec<u8>,
}

impl ZeroCopyJsonv2Scanner {
    /// Create a new scanner with preallocated scratch buffer.
    #[must_use]
    pub fn new() -> Self {
        Self {
            scratch: Vec::with_capacity(256),
        }
    }

    /// Stream all rows from a `jsonv2` byte slice, calling `visit_cell` with each
    /// `(row_index, col_index, cell)` and mapping structural errors via `map_err`.
    pub fn scan_rows_with<E, M, F>(
        &mut self,
        bytes: &[u8],
        partition_index: u32,
        expected_columns: usize,
        mut map_err: M,
        mut visit_cell: F,
    ) -> Result<usize, E>
    where
        M: FnMut(Jsonv2ScanError) -> E,
        F: FnMut(usize, usize, CellSlice<'_>) -> Result<(), E>,
    {
        let bytes = extract_jsonv2_data_array(bytes).map_err(&mut map_err)?;
        let len = bytes.len();
        let mut pos = skip_whitespace(bytes, 0);
        if pos >= len {
            return Err(map_err(Jsonv2ScanError::Decode {
                reason: "unexpected EOF: expected '[' at start of jsonv2 array",
            }));
        }

        if bytes[pos] != b'[' {
            return Err(map_err(Jsonv2ScanError::Decode {
                reason: "expected '[' at start of jsonv2 array",
            }));
        }
        pos += 1;
        pos = skip_whitespace(bytes, pos);
        if pos >= len {
            return Err(map_err(Jsonv2ScanError::Decode {
                reason: "unexpected EOF: unclosed '[' at start of jsonv2 array",
            }));
        }
        if bytes[pos] == b']' {
            pos += 1;
            pos = skip_whitespace(bytes, pos);
            if pos < len {
                return Err(map_err(Jsonv2ScanError::Decode {
                    reason: "trailing bytes after jsonv2 array closure",
                }));
            }
            return Ok(0);
        }

        let mut row_index = 0usize;
        let mut closed = false;

        while pos < len {
            if bytes[pos] != b'[' {
                return Err(map_err(Jsonv2ScanError::Decode {
                    reason: "expected '[' at start of jsonv2 row",
                }));
            }
            pos += 1;
            pos = skip_whitespace(bytes, pos);

            let mut col_index = 0usize;
            if pos < len && bytes[pos] == b']' {
                if expected_columns != 0 {
                    return Err(map_err(Jsonv2ScanError::RowWidthMismatch {
                        partition_index,
                        row_index,
                        expected: expected_columns,
                        actual: 0,
                    }));
                }
                pos += 1;
            } else {
                loop {
                    if pos >= len {
                        return Err(map_err(Jsonv2ScanError::Decode {
                            reason: "unexpected EOF in jsonv2 row",
                        }));
                    }

                    let cell = match bytes[pos] {
                        b'n' => {
                            if pos + 4 <= len && match_null(&bytes[pos..pos + 4]) {
                                pos += 4;
                                CellSlice::Null
                            } else {
                                return Err(map_err(Jsonv2ScanError::Decode {
                                    reason: "invalid null literal in cell",
                                }));
                            }
                        }
                        b'"' => {
                            pos += 1;
                            let start = pos;
                            let hit = find_string_boundary(&bytes[pos..]).map_err(&mut map_err)?;
                            let Some(rel_hit) = hit else {
                                return Err(map_err(Jsonv2ScanError::Decode {
                                    reason: "unterminated string quote in cell",
                                }));
                            };

                            if bytes[pos + rel_hit] == b'"' {
                                let cell_bytes = &bytes[start..pos + rel_hit];
                                pos += rel_hit + 1;
                                let cell_str = core::str::from_utf8(cell_bytes).map_err(|_| {
                                    map_err(Jsonv2ScanError::Decode {
                                        reason: "invalid UTF-8 in cell string",
                                    })
                                })?;
                                CellSlice::Borrowed(cell_str)
                            } else {
                                self.scratch.clear();
                                self.scratch.extend_from_slice(&bytes[start..pos + rel_hit]);
                                pos += rel_hit;
                                pos = decode_escapes_into(bytes, pos, &mut self.scratch)
                                    .map_err(&mut map_err)?;
                                let cell_str =
                                    core::str::from_utf8(&self.scratch).map_err(|_| {
                                        map_err(Jsonv2ScanError::Decode {
                                            reason: "invalid UTF-8 after unescaping cell string",
                                        })
                                    })?;
                                CellSlice::Unescaped(cell_str)
                            }
                        }
                        _ => {
                            return Err(map_err(Jsonv2ScanError::Decode {
                                reason: "unexpected token in jsonv2 cell: expected '\"' or 'null'",
                            }));
                        }
                    };

                    if col_index < expected_columns {
                        visit_cell(row_index, col_index, cell)?;
                    }
                    col_index += 1;

                    pos = skip_whitespace(bytes, pos);
                    if pos >= len {
                        return Err(map_err(Jsonv2ScanError::Decode {
                            reason: "unexpected EOF after cell",
                        }));
                    }

                    match bytes[pos] {
                        b',' => {
                            pos += 1;
                            pos = skip_whitespace(bytes, pos);
                        }
                        b']' => {
                            pos += 1;
                            break;
                        }
                        _ => {
                            return Err(map_err(Jsonv2ScanError::Decode {
                                reason: "expected ',' or ']' after cell",
                            }));
                        }
                    }
                }

                if col_index != expected_columns {
                    return Err(map_err(Jsonv2ScanError::RowWidthMismatch {
                        partition_index,
                        row_index,
                        expected: expected_columns,
                        actual: col_index,
                    }));
                }
            }

            row_index = row_index
                .checked_add(1)
                .ok_or_else(|| map_err(Jsonv2ScanError::RowCountOverflow))?;

            pos = skip_whitespace(bytes, pos);
            if pos >= len {
                return Err(map_err(Jsonv2ScanError::Decode {
                    reason: "unexpected EOF after row",
                }));
            }

            match bytes[pos] {
                b',' => {
                    pos += 1;
                    pos = skip_whitespace(bytes, pos);
                }
                b']' => {
                    pos += 1;
                    closed = true;
                    break;
                }
                _ => {
                    return Err(map_err(Jsonv2ScanError::Decode {
                        reason: "expected ',' or ']' after row",
                    }));
                }
            }
        }

        if !closed {
            return Err(map_err(Jsonv2ScanError::Decode {
                reason: "unexpected EOF: unclosed jsonv2 outer array",
            }));
        }

        pos = skip_whitespace(bytes, pos);
        if pos < len {
            return Err(map_err(Jsonv2ScanError::Decode {
                reason: "trailing bytes after jsonv2 array closure",
            }));
        }

        Ok(row_index)
    }

    /// Decode a raw `jsonv2` partition (`[[...]]` or `{"data": [[...]]}`) into
    /// `Vec<Vec<Option<String>>>` in a single SWAR-accelerated pass without
    /// requiring a fixed column count up front.
    pub fn decode_partition_rows(
        &mut self,
        bytes: &[u8],
    ) -> Result<Vec<Vec<Option<String>>>, Jsonv2ScanError> {
        let bytes = extract_jsonv2_data_array(bytes)?;
        let len = bytes.len();
        let mut pos = skip_whitespace(bytes, 0);
        if pos >= len || bytes[pos] != b'[' {
            return Err(Jsonv2ScanError::Decode {
                reason: "expected '[' at start of jsonv2 array",
            });
        }
        pos += 1;
        pos = skip_whitespace(bytes, pos);
        if pos >= len {
            return Err(Jsonv2ScanError::Decode {
                reason: "unexpected EOF: unclosed '[' at start of jsonv2 array",
            });
        }
        if bytes[pos] == b']' {
            pos += 1;
            pos = skip_whitespace(bytes, pos);
            if pos < len {
                return Err(Jsonv2ScanError::Decode {
                    reason: "trailing bytes after jsonv2 array closure",
                });
            }
            return Ok(Vec::new());
        }

        let mut rows = Vec::new();
        let mut expected_width: Option<usize> = None;
        let mut closed = false;

        while pos < len {
            if bytes[pos] != b'[' {
                return Err(Jsonv2ScanError::Decode {
                    reason: "expected '[' at start of jsonv2 row",
                });
            }
            pos += 1;
            pos = skip_whitespace(bytes, pos);

            let mut row = Vec::with_capacity(expected_width.unwrap_or(8));
            if pos < len && bytes[pos] == b']' {
                pos += 1;
            } else {
                loop {
                    if pos >= len {
                        return Err(Jsonv2ScanError::Decode {
                            reason: "unexpected EOF in jsonv2 row",
                        });
                    }
                    let cell = match bytes[pos] {
                        b'n' => {
                            if pos + 4 <= len && match_null(&bytes[pos..pos + 4]) {
                                pos += 4;
                                None
                            } else {
                                return Err(Jsonv2ScanError::Decode {
                                    reason: "invalid null literal in cell",
                                });
                            }
                        }
                        b'"' => {
                            pos += 1;
                            let start = pos;
                            let hit = find_string_boundary(&bytes[pos..])?.ok_or(
                                Jsonv2ScanError::Decode {
                                    reason: "unterminated string quote in cell",
                                },
                            )?;
                            if bytes[pos + hit] == b'"' {
                                let cell_bytes = &bytes[start..pos + hit];
                                pos += hit + 1;
                                let s = core::str::from_utf8(cell_bytes).map_err(|_| {
                                    Jsonv2ScanError::Decode {
                                        reason: "invalid UTF-8 in cell string",
                                    }
                                })?;
                                Some(s.to_owned())
                            } else {
                                self.scratch.clear();
                                self.scratch.extend_from_slice(&bytes[start..pos + hit]);
                                pos += hit;
                                pos = decode_escapes_into(bytes, pos, &mut self.scratch)?;
                                let s = core::str::from_utf8(&self.scratch).map_err(|_| {
                                    Jsonv2ScanError::Decode {
                                        reason: "invalid UTF-8 after unescaping cell string",
                                    }
                                })?;
                                Some(s.to_owned())
                            }
                        }
                        _ => {
                            return Err(Jsonv2ScanError::Decode {
                                reason: "unexpected token in jsonv2 cell: expected '\"' or 'null'",
                            });
                        }
                    };
                    row.push(cell);

                    pos = skip_whitespace(bytes, pos);
                    if pos >= len {
                        return Err(Jsonv2ScanError::Decode {
                            reason: "unexpected EOF after cell",
                        });
                    }
                    match bytes[pos] {
                        b',' => {
                            pos += 1;
                            pos = skip_whitespace(bytes, pos);
                        }
                        b']' => {
                            pos += 1;
                            break;
                        }
                        _ => {
                            return Err(Jsonv2ScanError::Decode {
                                reason: "expected ',' or ']' after cell",
                            });
                        }
                    }
                }
            }

            if expected_width.is_none() {
                expected_width = Some(row.len());
            }
            rows.push(row);

            pos = skip_whitespace(bytes, pos);
            if pos >= len {
                return Err(Jsonv2ScanError::Decode {
                    reason: "unexpected EOF after row",
                });
            }
            match bytes[pos] {
                b',' => {
                    pos += 1;
                    pos = skip_whitespace(bytes, pos);
                }
                b']' => {
                    pos += 1;
                    closed = true;
                    break;
                }
                _ => {
                    return Err(Jsonv2ScanError::Decode {
                        reason: "expected ',' or ']' after row",
                    });
                }
            }
        }

        if !closed {
            return Err(Jsonv2ScanError::Decode {
                reason: "unexpected EOF: unclosed jsonv2 outer array",
            });
        }
        pos = skip_whitespace(bytes, pos);
        if pos < len {
            return Err(Jsonv2ScanError::Decode {
                reason: "trailing bytes after jsonv2 array closure",
            });
        }
        Ok(rows)
    }
}

#[inline(always)]
fn skip_whitespace(bytes: &[u8], mut pos: usize) -> usize {
    while pos < bytes.len() {
        let b = bytes[pos];
        if b == b' ' || b == b'\t' || b == b'\n' || b == b'\r' {
            pos += 1;
        } else {
            break;
        }
    }
    pos
}

#[inline(always)]
fn match_null(bytes: &[u8]) -> bool {
    bytes == b"null"
}

/// SWAR (SIMD Within A Register) fast byte scanner.
///
/// Stop at a quote or backslash, rejecting unescaped JSON control bytes in the same pass.
#[inline(always)]
fn find_string_boundary(bytes: &[u8]) -> Result<Option<usize>, Jsonv2ScanError> {
    let mut i = 0usize;
    while i + 8 <= bytes.len() {
        let chunk_slice = match bytes.get(i..i + 8) {
            Some(s) => s,
            None => break,
        };
        let mut arr = [0u8; 8];
        arr.copy_from_slice(chunk_slice);
        let chunk = u64::from_ne_bytes(arr);

        let m1 = chunk ^ 0x2222_2222_2222_2222_u64;
        let m2 = chunk ^ 0x5c5c_5c5c_5c5c_5c5c_u64;
        let r1 = m1.wrapping_sub(0x0101_0101_0101_0101_u64) & !m1;
        let r2 = m2.wrapping_sub(0x0101_0101_0101_0101_u64) & !m2;
        // The high bit detects a byte below 0x20. A borrow between lanes can
        // produce an extra candidate, so confirm individual bytes below.
        let controls = chunk.wrapping_sub(0x2020_2020_2020_2020_u64) & !chunk;
        if (r1 | r2 | controls) & 0x8080_8080_8080_8080_u64 != 0 {
            for j in 0..8 {
                let b = bytes[i + j];
                if b < 0x20 {
                    return Err(Jsonv2ScanError::Decode {
                        reason: "unescaped control character in cell string",
                    });
                }
                if b == b'"' || b == b'\\' {
                    return Ok(Some(i + j));
                }
            }
        }
        i += 8;
    }

    while i < bytes.len() {
        let b = bytes[i];
        if b < 0x20 {
            return Err(Jsonv2ScanError::Decode {
                reason: "unescaped control character in cell string",
            });
        }
        if b == b'"' || b == b'\\' {
            return Ok(Some(i));
        }
        i += 1;
    }

    Ok(None)
}

// The caller has checked that exactly four bytes are available. Parsing a
// signed-looking sequence with from_str_radix would accept a leading '+'.
fn hex_quad(digits: &[u8]) -> Result<u16, Jsonv2ScanError> {
    let mut value = 0_u16;
    for &byte in digits {
        let digit = match byte {
            b'0'..=b'9' => byte - b'0',
            b'a'..=b'f' => byte - b'a' + 10,
            b'A'..=b'F' => byte - b'A' + 10,
            _ => {
                return Err(Jsonv2ScanError::Decode {
                    reason: "invalid hex digits in unicode escape",
                });
            }
        };
        value = (value << 4) | u16::from(digit);
    }
    Ok(value)
}

fn decode_escapes_into(
    bytes: &[u8],
    mut pos: usize,
    scratch: &mut Vec<u8>,
) -> Result<usize, Jsonv2ScanError> {
    let len = bytes.len();
    loop {
        if pos >= len {
            return Err(Jsonv2ScanError::Decode {
                reason: "unexpected EOF in escaped string",
            });
        }

        if bytes[pos] != b'\\' {
            return Err(Jsonv2ScanError::Decode {
                reason: "expected '\\' in escape decoder",
            });
        }
        pos += 1;

        if pos >= len {
            return Err(Jsonv2ScanError::Decode {
                reason: "unexpected EOF after '\\'",
            });
        }

        match bytes[pos] {
            b'"' => scratch.push(b'"'),
            b'\\' => scratch.push(b'\\'),
            b'/' => scratch.push(b'/'),
            b'b' => scratch.push(0x08),
            b'f' => scratch.push(0x0c),
            b'n' => scratch.push(b'\n'),
            b'r' => scratch.push(b'\r'),
            b't' => scratch.push(b'\t'),
            b'u' => {
                if pos + 4 >= len {
                    return Err(Jsonv2ScanError::Decode {
                        reason: "unterminated unicode escape",
                    });
                }
                let code = hex_quad(&bytes[pos + 1..pos + 5])?;
                pos += 4;

                if (0xd800..=0xdbff).contains(&code) {
                    if pos + 6 < len && bytes[pos + 1] == b'\\' && bytes[pos + 2] == b'u' {
                        let low_code = hex_quad(&bytes[pos + 3..pos + 7])?;
                        if (0xdc00..=0xdfff).contains(&low_code) {
                            pos += 6;
                            let scalar = 0x10000
                                + (((u32::from(code) - 0xd800) << 10)
                                    | (u32::from(low_code) - 0xdc00));
                            if let Some(ch) = char::from_u32(scalar) {
                                let mut buf = [0u8; 4];
                                let enc = ch.encode_utf8(&mut buf);
                                scratch.extend_from_slice(enc.as_bytes());
                            } else {
                                return Err(Jsonv2ScanError::Decode {
                                    reason: "invalid surrogate scalar codepoint",
                                });
                            }
                        } else {
                            return Err(Jsonv2ScanError::Decode {
                                reason: "expected low surrogate after high surrogate",
                            });
                        }
                    } else {
                        return Err(Jsonv2ScanError::Decode {
                            reason: "lone high surrogate without low surrogate",
                        });
                    }
                } else if let Some(ch) = char::from_u32(u32::from(code)) {
                    let mut buf = [0u8; 4];
                    let enc = ch.encode_utf8(&mut buf);
                    scratch.extend_from_slice(enc.as_bytes());
                } else {
                    return Err(Jsonv2ScanError::Decode {
                        reason: "invalid unicode codepoint",
                    });
                }
            }
            _ => {
                return Err(Jsonv2ScanError::Decode {
                    reason: "unknown escape sequence",
                });
            }
        }
        pos += 1;

        let rel_hit = find_string_boundary(&bytes[pos..])?.ok_or(Jsonv2ScanError::Decode {
            reason: "unterminated string after escape",
        })?;

        scratch.extend_from_slice(&bytes[pos..pos + rel_hit]);
        pos += rel_hit;
        if bytes[pos] == b'"' {
            pos += 1;
            break;
        }
    }

    Ok(pos)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bare_arrays_reject_malformed_strings_on_both_row_paths() {
        let mut scanner = ZeroCopyJsonv2Scanner::new();
        let mut reject = |bytes: &[u8]| {
            assert!(scanner.decode_partition_rows(bytes).is_err());
            let mut visits = 0;
            let result = scanner.scan_rows_with(
                bytes,
                0,
                1,
                |e| e,
                |_, _, _| {
                    visits += 1;
                    Ok(())
                },
            );
            assert!(result.is_err());
            assert_eq!(visits, 0);
        };
        // Exercise every byte lane, the scalar tail, and segments that follow
        // a valid escape, which itself may decode to a control character.
        for control in 0..0x20_u8 {
            for length in 0..16 {
                for prefix in ["", r"\t"] {
                    let mut wire = format!("[[\"{prefix}{}", "x".repeat(length)).into_bytes();
                    wire.push(control);
                    wire.extend_from_slice(b"\"]]");
                    reject(&wire);
                }
            }
        }
        for invalid in [
            br#"[["\u+abc"]]"#.as_slice(),
            br#"[["\uD800\u+fff"]]"#,
            br#"[["\uDC00"]]"#,
            br#"[["\x41"]]"#,
            b"[[\"\xff\"]]",
            b"[[\"ab\xff\\n\"]]",
            b"[[\"\\n\xffab\"]]",
        ] {
            reject(invalid);
        }
    }

    #[test]
    fn large_valid_strings_remain_borrowed_and_escapes_round_trip() {
        let plain = "éSnow雪 ".repeat(16_384);
        let expected = format!("{plain}\n\0💡");
        let wire = format!(r#"[["{plain}","{plain}\n\u0000\uD83D\uDCA1"]]"#);
        let mut scanner = ZeroCopyJsonv2Scanner::new();
        let count = scanner.scan_rows_with(
            wire.as_bytes(),
            0,
            2,
            |e| e,
            |_, column, cell| {
                if column == 0 {
                    assert_eq!(cell, CellSlice::Borrowed(&plain));
                    assert_eq!(
                        cell.as_str().map(str::as_ptr),
                        Some(wire.as_bytes()[3..].as_ptr())
                    );
                } else {
                    assert_eq!(cell, CellSlice::Unescaped(&expected));
                }
                Ok(())
            },
        );
        assert_eq!(count, Ok(1));
        assert_eq!(
            scanner.decode_partition_rows(wire.as_bytes()),
            Ok(vec![vec![Some(plain), Some(expected)]])
        );
    }

    #[test]
    fn malformed_or_ambiguous_envelopes_fail_before_rows_escape() {
        let invalid: &[&[u8]] = &[
            br#"{"data":[["ok"]],"metadata":"unfinished"#,
            br#"{"data":[["ok"]]} {}"#,
            br#"{"data":[["ok"]],"data":[["other"]]}"#,
            br#"{"d\u0061ta":[["ok"]],"data":[]}"#,
            br#"{"metadata":[{"data":[["nested"]]}]}"#,
            br#"{"data":null}"#,
            br#"{junk,"data":[]}"#,
        ];
        let mut scanner = ZeroCopyJsonv2Scanner::new();
        for bytes in invalid {
            assert!(scanner.decode_partition_rows(bytes).is_err());
            let mut visited = 0;
            let result = scanner.scan_rows_with(
                bytes,
                1,
                1,
                |e| e,
                |_, _, _| {
                    visited += 1;
                    Ok(())
                },
            );
            assert!(result.is_err());
            assert_eq!(visited, 0);
        }
    }

    #[test]
    fn escaped_top_level_key_still_borrows_the_original_array() {
        let envelope = br#"{"meta":[{"data":[]}],"d\u0061ta":[["ok"]],"tail":true}"#;
        let expected = br#"[["ok"]]"#;
        let array = extract_jsonv2_data_array(envelope);
        assert_eq!(array, Ok(expected.as_slice()));
        let position = envelope.windows(expected.len()).position(|s| s == expected);
        assert_eq!(
            array.ok().map(|slice| slice.as_ptr()),
            position.map(|start| envelope[start..].as_ptr())
        );
    }

    #[test]
    fn extracts_data_array_when_earlier_field_value_is_data() {
        let envelope =
            br#"{"message": "data", "data": [["1", null, "hello\nworld"]], "code": "090001"}"#;
        let arr = extract_jsonv2_data_array(envelope).expect("extract data array");
        assert_eq!(arr, br#"[["1", null, "hello\nworld"]]"#);

        let mut scanner = ZeroCopyJsonv2Scanner::new();
        let rows = scanner
            .decode_partition_rows(envelope)
            .expect("decode rows");
        assert_eq!(
            rows,
            vec![vec![
                Some("1".to_owned()),
                None,
                Some("hello\nworld".to_owned())
            ]]
        );
    }
}
