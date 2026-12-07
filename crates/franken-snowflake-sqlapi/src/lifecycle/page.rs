//! Map a logical row page onto Snowflake's validated partition counts.

use super::{ResultSet, partition_total};
use std::ops::Range;

/// A zero-based page within one completed statement's ordered result.
#[derive(Clone, Copy, Debug)]
pub struct RowPage {
    /// Number of result rows preceding the requested page.
    pub offset: u64,
    /// Maximum number of rows to return.
    pub limit: std::num::NonZeroUsize,
}

pub(super) struct PageWindow {
    /// GETs to issue. Partition zero is always in the metadata response.
    pub external: Range<u32>,
    /// Number of rows to discard from the inline plus fetched buffers.
    pub skip: usize,
}

impl RowPage {
    pub(super) fn window(self, result: &ResultSet) -> PageWindow {
        let meta = &result.result_set_meta_data;
        let end = self.offset.saturating_add(self.limit.get() as u64);
        let mut first = None;
        let mut last = 1;
        let mut row_start = 0_u64;
        let mut skipped_rows = 0_u64;
        for (index, part) in meta.partition_info.iter().enumerate() {
            // Counts and their sum have already passed validate_result_metadata.
            let row_end = row_start + part.row_count as u64;
            if index > 0 {
                if row_end <= self.offset {
                    skipped_rows += part.row_count as u64;
                } else if row_start < end && row_start < row_end {
                    first.get_or_insert(index as u32);
                    last = index as u32 + 1;
                }
            }
            if row_end >= end {
                break;
            }
            row_start = row_end;
        }
        PageWindow {
            external: first.map_or(1..1, |first| first..last),
            skip: usize::try_from(self.offset - skipped_rows).unwrap_or(usize::MAX),
        }
    }
}

/// Rows returned by a page fetch. Metadata retains the original total and schema.
#[derive(Clone, Debug)]
pub struct StatementPage {
    /// The result metadata, with the inline row buffer removed.
    pub result_set: ResultSet,
    /// Requested rows in Snowflake result order.
    pub rows: Vec<Vec<Option<String>>>,
    /// Actual rows received before slicing the two page boundaries.
    pub fetched_rows: usize,
    /// Distinct partitions received, including the inline partition.
    pub fetched_partitions: u32,
}

impl RowPage {
    pub(crate) fn take(self, done: super::CompletedStatement) -> StatementPage {
        let window = self.window(&done.result_set);
        let fetched_rows = done.rows.len();
        let rows = done
            .rows
            .into_iter()
            .skip(window.skip)
            .take(self.limit.get())
            .collect();
        let mut result_set = done.result_set;
        result_set.data = Vec::new();
        StatementPage {
            result_set,
            rows,
            fetched_rows,
            fetched_partitions: done.fetched_partitions,
        }
    }
}

pub(super) fn assembly_range(result: &ResultSet, page: Option<RowPage>) -> Range<u32> {
    page.map_or_else(
        || 1..partition_total(result),
        |page| page.window(result).external,
    )
}
