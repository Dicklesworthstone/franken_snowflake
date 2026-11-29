//! Structural predicate AST and validation against catalog artifacts.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize, Serializer};
use serde_json::Value;

use crate::model::{ColumnCatalogEntry, normalize_identifier};
use crate::operator::OperatorCatalogEntry;

/// Structural predicate expression. Values are data, never SQL.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum PredicateAst {
    /// `and` / `or` / `not` compound expression.
    Compound(CompoundPredicate),
    /// Column/operator/value leaf predicate.
    Leaf(LeafPredicate),
}

/// Compound predicate expression.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CompoundPredicate {
    /// Conjunction.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub and: Vec<PredicateAst>,
    /// Disjunction.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub or: Vec<PredicateAst>,
    /// Negation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub not: Option<Box<PredicateAst>>,
}

/// Leaf predicate expression.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LeafPredicate {
    /// User-supplied column identifier. Validation resolves it to a catalog row.
    pub column: String,
    /// Operator ID.
    pub op: String,
    /// Value or values. Zero-arity operators omit this.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<Value>,
}

impl LeafPredicate {
    /// Build a one-value leaf predicate.
    #[must_use]
    pub fn new(column: impl Into<String>, op: impl Into<String>, value: Value) -> Self {
        Self {
            column: column.into(),
            op: op.into(),
            value: Some(value),
        }
    }

    /// Build a zero-value leaf predicate.
    #[must_use]
    pub fn without_value(column: impl Into<String>, op: impl Into<String>) -> Self {
        Self {
            column: column.into(),
            op: op.into(),
            value: None,
        }
    }
}

/// Validate a predicate tree against the column and operator catalogs.
pub fn validate_predicate(
    predicate: &PredicateAst,
    columns: &[ColumnCatalogEntry],
    operators: &[OperatorCatalogEntry],
) -> Result<(), Vec<PredicateRefusal>> {
    let mut refusals = Vec::new();
    validate_node(predicate, columns, operators, &mut refusals);
    if refusals.is_empty() {
        Ok(())
    } else {
        Err(refusals)
    }
}

fn validate_node(
    predicate: &PredicateAst,
    columns: &[ColumnCatalogEntry],
    operators: &[OperatorCatalogEntry],
    refusals: &mut Vec<PredicateRefusal>,
) {
    match predicate {
        PredicateAst::Compound(compound) => {
            if compound.and.is_empty() && compound.or.is_empty() && compound.not.is_none() {
                refusals.push(PredicateRefusal {
                    code: PredicateRefusalCode::FilterStructure,
                    message:
                        "compound predicate must contain at least one child in and, or, or not"
                            .to_owned(),
                    column: None,
                    operator: None,
                    did_you_mean: Vec::new(),
                });
                return;
            }
            for child in &compound.and {
                validate_node(child, columns, operators, refusals);
            }
            for child in &compound.or {
                validate_node(child, columns, operators, refusals);
            }
            if let Some(child) = &compound.not {
                validate_node(child, columns, operators, refusals);
            }
        }
        PredicateAst::Leaf(leaf) => validate_leaf(leaf, columns, operators, refusals),
    }
}

fn validate_leaf(
    leaf: &LeafPredicate,
    columns: &[ColumnCatalogEntry],
    operators: &[OperatorCatalogEntry],
    refusals: &mut Vec<PredicateRefusal>,
) {
    let column = match resolve_column(&leaf.column, columns) {
        Ok(column) => Some(column),
        Err(mut refusal) => {
            refusal.operator = Some(leaf.op.clone());
            refusals.push(refusal);
            None
        }
    };
    let operator = find_operator(&leaf.op, operators);

    if operator.is_none() {
        refusals.push(PredicateRefusal {
            code: PredicateRefusalCode::OperatorUnknown,
            message: format!("unknown operator {:?}", leaf.op),
            column: Some(leaf.column.clone()),
            operator: Some(leaf.op.clone()),
            did_you_mean: did_you_mean_operators(&leaf.op, operators),
        });
    }

    let (Some(column), Some(operator)) = (column, operator) else {
        return;
    };

    if !operator.arity.accepts(value_count(&leaf.value)) {
        refusals.push(PredicateRefusal {
            code: PredicateRefusalCode::FilterArity,
            message: format!(
                "operator {:?} expects {} value(s)",
                operator.id,
                operator.arity.label()
            ),
            column: Some(column.column.clone()),
            operator: Some(operator.id.clone()),
            did_you_mean: Vec::new(),
        });
    }

    if !operator.accepts_dtype(column.dtype_class) {
        refusals.push(PredicateRefusal {
            code: PredicateRefusalCode::FilterOperatorDtype,
            message: format!(
                "operator {:?} does not accept dtype {:?}",
                operator.id, column.dtype_class
            ),
            column: Some(column.column.clone()),
            operator: Some(operator.id.clone()),
            did_you_mean: Vec::new(),
        });
    }
}

/// Resolve an exact column name first, then an unambiguous normalized name.
///
/// Normalization is an input convenience, not Snowflake identifier equality:
/// `ACCOUNT_ID`, `ACCOUNTID`, and quoted mixed-case names can all be distinct
/// columns. Neither their order in the catalog nor their dtype may choose one
/// on the caller's behalf. Aliases remain suggestions only.
///
/// # Errors
/// Returns [`PredicateRefusalCode::ColumnUnknown`] when no column matches, or
/// [`PredicateRefusalCode::ColumnAmbiguous`] with exact candidate names when
/// more than one column matches.
pub fn resolve_column<'a>(
    column: &str,
    columns: impl IntoIterator<Item = &'a ColumnCatalogEntry> + Clone,
) -> Result<&'a ColumnCatalogEntry, PredicateRefusal> {
    let exact = columns
        .clone()
        .into_iter()
        .filter(|candidate| candidate.column == column)
        .collect::<Vec<_>>();
    if let [candidate] = exact.as_slice() {
        return Ok(*candidate);
    }
    let matches = if exact.is_empty() {
        let normalized = normalize_identifier(column);
        columns
            .clone()
            .into_iter()
            .filter(|candidate| {
                !normalized.is_empty() && normalize_identifier(&candidate.column) == normalized
            })
            .collect::<Vec<_>>()
    } else {
        // Duplicate exact entries are inconsistent metadata, not a reason to
        // pick whichever dtype or ordinal happened to arrive first.
        exact
    };
    match matches.as_slice() {
        [candidate] => Ok(*candidate),
        [] => Err(PredicateRefusal {
            code: PredicateRefusalCode::ColumnUnknown,
            message: format!("unknown column {column:?}"),
            column: Some(column.to_owned()),
            operator: None,
            did_you_mean: did_you_mean_column_refs(column, columns),
        }),
        _ => {
            let mut candidates = matches
                .iter()
                .map(|candidate| candidate.column.clone())
                .collect::<Vec<_>>();
            candidates.sort();
            candidates.dedup();
            Err(PredicateRefusal {
                code: PredicateRefusalCode::ColumnAmbiguous,
                message: format!(
                    "ambiguous column {column:?}; use an exact catalog column name or refresh inconsistent metadata"
                ),
                column: Some(column.to_owned()),
                operator: None,
                did_you_mean: candidates,
            })
        }
    }
}

/// Find an exact or unambiguous normalized column name. Missing and ambiguous
/// names both return `None`; use [`resolve_column`] for the typed refusal.
#[must_use]
pub fn find_column<'a>(
    column: &str,
    columns: &'a [ColumnCatalogEntry],
) -> Option<&'a ColumnCatalogEntry> {
    resolve_column(column, columns).ok()
}

/// Find an operator by exact ID.
#[must_use]
pub fn find_operator<'a>(
    operator: &str,
    operators: &'a [OperatorCatalogEntry],
) -> Option<&'a OperatorCatalogEntry> {
    operators.iter().find(|candidate| candidate.id == operator)
}

/// Count supplied predicate values.
#[must_use]
pub fn value_count(value: &Option<Value>) -> usize {
    match value {
        None => 0,
        Some(Value::Array(values)) => values.len(),
        Some(_) => 1,
    }
}

/// A validation refusal.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct PredicateRefusal {
    /// Stable refusal code.
    pub code: PredicateRefusalCode,
    /// Redacted message.
    pub message: String,
    /// Related column, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub column: Option<String>,
    /// Related operator, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operator: Option<String>,
    /// Suggestions for unknown columns.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub did_you_mean: Vec<String>,
}

/// Predicate validation refusal code.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PredicateRefusalCode {
    /// Projection or filter column is absent from the column catalog.
    ColumnUnknown,
    /// A column name matches multiple catalog entries.
    ColumnAmbiguous,
    /// Predicate operator is absent from the operator catalog.
    OperatorUnknown,
    /// Operator does not accept the column dtype class.
    FilterOperatorDtype,
    /// Operator value count does not match arity.
    FilterArity,
    /// An empty compound would otherwise silently discard a requested filter.
    FilterStructure,
}

impl PredicateRefusalCode {
    /// Stable code string from `docs/catalog_graph_design.md`.
    #[must_use]
    pub const fn stable_code(self) -> &'static str {
        match self {
            Self::ColumnUnknown => "FSNOW_COLUMN_UNKNOWN",
            Self::ColumnAmbiguous => "FSNOW_COLUMN_AMBIGUOUS",
            Self::OperatorUnknown => "FSNOW_OPERATOR_UNKNOWN",
            Self::FilterOperatorDtype => "FSNOW_FILTER_OPERATOR_DTYPE",
            Self::FilterArity => "FSNOW_FILTER_ARITY",
            Self::FilterStructure => "FSNOW_FILTER_STRUCTURE",
        }
    }
}

impl Serialize for PredicateRefusalCode {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.stable_code())
    }
}

/// Suggest exact catalog columns based on aliases and edit distance.
#[must_use]
pub fn did_you_mean_columns(input: &str, columns: &[ColumnCatalogEntry]) -> Vec<String> {
    did_you_mean_column_refs(input, columns)
}

fn did_you_mean_column_refs<'a>(
    input: &str,
    columns: impl IntoIterator<Item = &'a ColumnCatalogEntry>,
) -> Vec<String> {
    let needle = normalize_identifier(input);
    let mut candidates = BTreeMap::<String, usize>::new();

    for column in columns {
        score_candidate(&needle, &column.column, &column.column, &mut candidates);
        for alias in &column.aliases {
            score_candidate(&needle, alias, &column.column, &mut candidates);
        }
    }

    let mut ranked = candidates.into_iter().collect::<Vec<_>>();
    ranked.sort_by(|left, right| {
        left.1.cmp(&right.1).then_with(|| {
            left.0
                .to_ascii_lowercase()
                .cmp(&right.0.to_ascii_lowercase())
        })
    });
    ranked
        .into_iter()
        .take(3)
        .map(|(column, _)| column)
        .collect()
}

fn score_candidate(
    needle: &str,
    candidate: &str,
    column: &str,
    candidates: &mut BTreeMap<String, usize>,
) {
    let candidate_normalized = normalize_identifier(candidate);
    let distance = levenshtein(needle, &candidate_normalized);
    let plausible = candidate_normalized.contains(needle)
        || needle.contains(&candidate_normalized)
        || distance <= 3;
    if !plausible {
        return;
    }

    let entry = candidates.entry(column.to_owned()).or_insert(distance);
    if distance < *entry {
        *entry = distance;
    }
}

fn levenshtein(left: &str, right: &str) -> usize {
    let right_chars = right.chars().collect::<Vec<_>>();
    let mut previous = (0..=right_chars.len()).collect::<Vec<_>>();
    let mut current = vec![0; right_chars.len() + 1];

    for (left_index, left_char) in left.chars().enumerate() {
        current[0] = left_index + 1;
        for (right_index, right_char) in right_chars.iter().enumerate() {
            let substitution_cost = if left_char == *right_char { 0 } else { 1 };
            let delete = previous[right_index + 1] + 1;
            let insert = current[right_index] + 1;
            let substitute = previous[right_index] + substitution_cost;
            current[right_index + 1] = delete.min(insert).min(substitute);
        }
        core::mem::swap(&mut previous, &mut current);
    }

    previous[right_chars.len()]
}

/// Suggest exact catalog operators based on edit distance.
#[must_use]
pub fn did_you_mean_operators(input: &str, operators: &[OperatorCatalogEntry]) -> Vec<String> {
    let needle = input.trim().to_ascii_lowercase();
    if needle.is_empty() {
        return Vec::new();
    }
    let mut candidates = BTreeMap::<String, usize>::new();
    for operator in operators {
        let op_id = operator.id.to_ascii_lowercase();
        let distance = levenshtein(&needle, &op_id);
        if op_id.starts_with(&needle) {
            candidates.insert(
                operator.id.clone(),
                op_id.len().saturating_sub(needle.len()),
            );
        } else if distance <= 2 {
            candidates.insert(operator.id.clone(), distance);
        }
    }
    let mut ranked = candidates.into_iter().collect::<Vec<_>>();
    ranked.sort_by(|left, right| left.1.cmp(&right.1).then_with(|| left.0.cmp(&right.0)));
    ranked.into_iter().take(3).map(|(op, _)| op).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::operator::built_in_operator_catalog;

    #[test]
    fn json_leaf_is_not_deserialized_as_an_empty_compound() -> Result<(), serde_json::Error> {
        let expected = PredicateAst::Leaf(LeafPredicate::new("VALUE", "gt", serde_json::json!(42)));
        let parsed: PredicateAst =
            serde_json::from_str(r#"{"column":"VALUE","op":"gt","value":42}"#)?;
        assert_eq!(parsed, expected);
        assert_eq!(
            serde_json::from_str::<PredicateAst>(&serde_json::to_string(&parsed)?)?,
            expected
        );
        Ok(())
    }

    #[test]
    fn json_predicates_reject_unknown_or_mixed_fields_at_every_depth() {
        for raw in [
            r#"{"colum":"VALUE","op":"gt","value":42}"#,
            r#"{"column":"VALUE","op":"gt","value":42,"typo":true}"#,
            r#"{"and":[],"column":"VALUE","op":"gt","value":42}"#,
            r#"{"and":[{"column":"VALUE","op":"gt","value":42,"typo":true}]}"#,
            r#"{"not":{"column":"VALUE","op":"is_null"},"orr":[]}"#,
        ] {
            assert!(serde_json::from_str::<PredicateAst>(raw).is_err(), "{raw}");
        }
    }

    #[test]
    fn empty_compounds_are_refused_including_nested_nodes() -> Result<(), serde_json::Error> {
        for raw in [
            r#"{}"#,
            r#"{"and":[]}"#,
            r#"{"or":[]}"#,
            r#"{"not":{}}"#,
            r#"{"and":[{"or":[]}]}"#,
        ] {
            let parsed: PredicateAst = serde_json::from_str(raw)?;
            assert!(
                matches!(
                    validate_predicate(&parsed, &[], &built_in_operator_catalog()),
                    Err(refusals)
                        if refusals.iter().any(|refusal| refusal.code == PredicateRefusalCode::FilterStructure)
                ),
                "{raw}"
            );
        }
        Ok(())
    }

    #[test]
    fn did_you_mean_operators_suggests_close_matches() {
        let operators = built_in_operator_catalog();
        let suggestions = did_you_mean_operators("betwen", &operators);
        assert_eq!(suggestions, vec!["between"]);

        let suggestions = did_you_mean_operators("cont", &operators);
        assert!(suggestions.contains(&"contains".to_string()));
    }

    #[test]
    fn validate_predicate_suggests_operators_on_unknown_op() {
        let operators = built_in_operator_catalog();
        let leaf = LeafPredicate::new("id", "betwen", serde_json::json!([1, 10]));
        let mut refusals = Vec::new();
        validate_leaf(&leaf, &[], &operators, &mut refusals);
        let op_refusal = refusals
            .iter()
            .find(|r| r.code == PredicateRefusalCode::OperatorUnknown);
        assert_eq!(
            op_refusal.map(|r| r.did_you_mean.as_slice()),
            Some(&["between".to_string()][..])
        );
    }
}
