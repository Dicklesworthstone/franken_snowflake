//! Snowflake-side grouping and aggregation for catalog-backed reads.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use super::{ColumnCatalogEntry, DtypeClass, PlanRefusal, find_column_in_refs, quote_identifier};

/// Summary projection. Group columns appear first, followed by named metrics
/// in the order supplied. Omit `group_by` for a single whole-selection summary.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DatasetSummary {
    /// Catalog columns that partition the filtered input.
    #[serde(default)]
    pub group_by: Vec<String>,
    /// One or more measures to compute for each group.
    pub metrics: Vec<DatasetMetric>,
}

/// An aggregate over one catalog column, or all rows for a columnless count.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DatasetMetric {
    /// Aggregate function from a closed set.
    pub op: AggregateOp,
    /// Output column label, quoted as one identifier.
    #[serde(rename = "as")]
    pub alias: String,
    /// Input catalog column. Only `count` permits omission (COUNT(*)).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub column: Option<String>,
}

/// Supported aggregate functions.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AggregateOp {
    /// Count all rows, or non-NULL values of a column.
    Count,
    /// Count distinct non-NULL values.
    CountDistinct,
    /// Sum a numeric column.
    Sum,
    /// Average a numeric column.
    Avg,
    /// Minimum of an ordered scalar.
    Min,
    /// Maximum of an ordered scalar.
    Max,
}

impl AggregateOp {
    fn expression(self, column: Option<&ColumnCatalogEntry>) -> Result<String, PlanRefusal> {
        let Some(column) = column else {
            return if self == Self::Count {
                Ok("COUNT(*)".to_owned())
            } else {
                Err(summary_refusal(format!("{self:?} requires an input column")))
            };
        };
        let dtype = column.dtype_class;
        let identifier = quote_identifier(&column.column);
        match self {
            Self::Count => Ok(format!("COUNT({identifier})")),
            Self::CountDistinct if dtype.is_known_scalar() => {
                Ok(format!("COUNT(DISTINCT {identifier})"))
            }
            Self::Sum if dtype == DtypeClass::Number => Ok(format!("SUM({identifier})")),
            Self::Avg if dtype == DtypeClass::Number => Ok(format!("AVG({identifier})")),
            Self::Min | Self::Max if matches!(dtype, DtypeClass::Number | DtypeClass::String | DtypeClass::Date | DtypeClass::Time | DtypeClass::Timestamp) => {
                let function = if self == Self::Min { "MIN" } else { "MAX" };
                Ok(format!("{function}({identifier})"))
            }
            _ => Err(summary_refusal(format!("{self:?} does not accept catalog column {:?} of type {dtype:?}", column.column))),
        }
    }
}

pub(super) fn summary_refusal(message: impl Into<String>) -> PlanRefusal {
    PlanRefusal {
        code: "FSNOW_DATASET_SUMMARY_INVALID".to_owned(),
        message: message.into(),
        did_you_mean: Vec::new(),
    }
}

pub(super) struct CompiledSummary {
    pub projection: Vec<String>,
    pub groups: Vec<String>,
    /// Quoted aliases can also name input columns. ORDER BY output positions
    /// unambiguously orders the selected measure or group key in either case.
    pub outputs: Vec<String>,
}

impl DatasetSummary {
    pub(super) fn compile(&self, columns: &[&ColumnCatalogEntry]) -> Result<CompiledSummary, PlanRefusal> {
        if self.metrics.is_empty() {
            return Err(summary_refusal("summarize requires at least one metric"));
        }
        let mut seen = BTreeSet::new();
        let mut groups = Vec::new();
        let mut outputs = Vec::new();
        for name in &self.group_by {
            let column = find_column_in_refs(name, columns)?;
            if !column.dtype_class.is_known_scalar() {
                return Err(summary_refusal(format!("group_by requires a scalar catalog column: {:?}", column.column)));
            }
            if !seen.insert(column.column.as_str()) {
                return Err(summary_refusal(format!("group_by repeats catalog column {:?}", column.column)));
            }
            groups.push(quote_identifier(&column.column));
            outputs.push(column.column.clone());
        }
        let mut projection = groups.clone();
        for metric in &self.metrics {
            let alias = metric.alias.as_str();
            if alias.trim().is_empty() || alias.chars().count() > 255 || alias.chars().any(char::is_control) {
                return Err(summary_refusal("a metric alias must contain 1..=255 characters and no control characters"));
            }
            if !seen.insert(alias) {
                return Err(summary_refusal(format!("duplicate summary output {alias:?}")));
            }
            let column = metric.column.as_deref().map(|name| find_column_in_refs(name, columns)).transpose()?;
            let expression = metric.op.expression(column)?;
            projection.push(format!("{expression} AS {}", quote_identifier(alias)));
            outputs.push(alias.to_owned());
        }
        Ok(CompiledSummary { projection, groups, outputs })
    }
}
