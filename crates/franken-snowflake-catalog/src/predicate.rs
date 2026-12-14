//! Structural predicate AST and validation against catalog artifacts.

use std::collections::BTreeMap;

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::Value;

use crate::model::{ColumnCatalogEntry, DtypeClass, normalize_identifier};
use crate::operator::{OperatorArity, OperatorCatalogEntry};

/// Structural predicate expression. Values are data, never SQL.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum PredicateAst {
    /// `and` / `or` / `not` compound expression.
    Compound(CompoundPredicate),
    /// Column/operator/value leaf predicate.
    Leaf(LeafPredicate),
}

/// Compound predicate expression.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CompoundPredicate {
    /// Conjunction.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub and: Vec<PredicateAst>,
    /// Disjunction.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub or: Vec<PredicateAst>,
    /// Negation.
    #[serde(
        default,
        deserialize_with = "deserialize_negated_predicate",
        skip_serializing_if = "Option::is_none"
    )]
    pub not: Option<Box<PredicateAst>>,
}

fn deserialize_negated_predicate<'de, D>(
    deserializer: D,
) -> Result<Option<Box<PredicateAst>>, D::Error>
where
    D: Deserializer<'de>,
{
    // A present `not` must contain a predicate. Deserializing through Option
    // would silently discard `"not": null` beside other valid conditions.
    PredicateAst::deserialize(deserializer).map(|predicate| Some(Box::new(predicate)))
}

/// Leaf predicate expression.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LeafPredicate {
    /// User-supplied column identifier. Validation resolves it to a catalog row.
    pub column: String,
    /// Operator ID.
    pub op: String,
    /// Value or values. Zero-arity operators omit this. An explicit JSON null
    /// stays present so validation cannot mistake it for an omitted value.
    #[serde(
        default,
        deserialize_with = "deserialize_predicate_value",
        skip_serializing_if = "Option::is_none"
    )]
    pub value: Option<Value>,
}

fn deserialize_predicate_value<'de, D>(deserializer: D) -> Result<Option<Value>, D::Error>
where
    D: Deserializer<'de>,
{
    Value::deserialize(deserializer).map(Some)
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
    validate_predicate_with(predicate, operators, &|name| {
        resolve_column(name, columns).map(|column| (column.column.as_str(), column.dtype_class))
    })
}

/// Share all predicate checks between source rows and grouped results. Only
/// name resolution changes, so an ungrouped column cannot leak into HAVING.
pub(crate) fn validate_predicate_with<'a>(
    predicate: &PredicateAst,
    operators: &[OperatorCatalogEntry],
    resolve: &impl Fn(&str) -> Result<(&'a str, DtypeClass), PredicateRefusal>,
) -> Result<(), Vec<PredicateRefusal>> {
    let mut refusals = Vec::new();
    validate_node(predicate, resolve, operators, &mut refusals);
    if refusals.is_empty() {
        Ok(())
    } else {
        Err(refusals)
    }
}

fn validate_node<'a>(
    predicate: &PredicateAst,
    resolve: &impl Fn(&str) -> Result<(&'a str, DtypeClass), PredicateRefusal>,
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
            for child in compound.and.iter().chain(&compound.or) {
                validate_node(child, resolve, operators, refusals);
            }
            if let Some(child) = &compound.not {
                validate_node(child, resolve, operators, refusals);
            }
        }
        PredicateAst::Leaf(leaf) => validate_leaf(leaf, resolve, operators, refusals),
    }
}

fn validate_leaf<'a>(
    leaf: &LeafPredicate,
    resolve: &impl Fn(&str) -> Result<(&'a str, DtypeClass), PredicateRefusal>,
    operators: &[OperatorCatalogEntry],
    refusals: &mut Vec<PredicateRefusal>,
) {
    let column = match resolve(&leaf.column) {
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

    let (Some((column, dtype)), Some(operator)) = (column, operator) else {
        return;
    };

    let valid_shape = if !operator.arity.accepts(value_count(&leaf.value)) {
        refusals.push(PredicateRefusal {
            code: PredicateRefusalCode::FilterArity,
            message: format!(
                "operator {:?} expects {} value(s)",
                operator.id,
                operator.arity.label()
            ),
            column: Some(column.to_owned()),
            operator: Some(operator.id.clone()),
            did_you_mean: Vec::new(),
        });
        false
    } else if !value_shape_matches_arity(operator.arity, leaf.value.as_ref()) {
        let required_shape = match operator.arity {
            OperatorArity::Exact { count: 0 } => "requires the value property to be omitted",
            OperatorArity::Exact { count: 1 } => {
                "requires a string, number, or boolean, or a single-element array of those values"
            }
            _ => "requires a flat array of strings, numbers, or booleans",
        };
        refusals.push(PredicateRefusal {
            code: PredicateRefusalCode::FilterValue,
            message: format!(
                "operator {:?} {required_shape}; use is_null or is_not_null to test SQL NULL",
                operator.id
            ),
            column: Some(column.to_owned()),
            operator: Some(operator.id.clone()),
            did_you_mean: Vec::new(),
        });
        false
    } else {
        true
    };

    if !operator.accepts_dtype(dtype) {
        refusals.push(PredicateRefusal {
            code: PredicateRefusalCode::FilterOperatorDtype,
            message: format!("operator {:?} does not accept dtype {dtype:?}", operator.id),
            column: Some(column.to_owned()),
            operator: Some(operator.id.clone()),
            did_you_mean: Vec::new(),
        });
    } else if valid_shape {
        let values: &[Value] = match &leaf.value {
            Some(Value::Array(values)) => values,
            Some(value) => std::slice::from_ref(value),
            None => &[],
        };
        if let Some(expected) = values
            .iter()
            .find_map(|value| validate_scalar_operand(dtype, value).err())
        {
            refusals.push(PredicateRefusal {
                code: PredicateRefusalCode::FilterValue,
                message: format!(
                    "operator {:?} requires {expected} for dtype {dtype:?}",
                    operator.id
                ),
                column: Some(column.to_owned()),
                operator: Some(operator.id.clone()),
                did_you_mean: Vec::new(),
            });
        }
    }
}

/// Validate the value that will become a SQL API binding, without parsing an
/// exact number through floating point or echoing potentially private input.
/// The same contract applies to source predicates, HAVING and axis shortcuts.
///
/// TEXT intentionally retains scalar-to-string coercion. Temporal strings keep
/// Snowflake's AUTO input formats; calendar validity, numeric range/scale and
/// the concrete logical type remain server checks. `Number` includes FLOAT, so
/// its documented special values must remain usable alongside exact decimals.
/// Official sources consulted 2026-12-14:
/// <https://docs.snowflake.com/en/developer-guide/sql-api/submitting-requests>
/// <https://docs.snowflake.com/en/sql-reference/data-types-numeric>
/// <https://docs.snowflake.com/en/sql-reference/functions/to_decimal>
/// <https://docs.snowflake.com/en/sql-reference/binary-input-output>
pub(crate) fn validate_scalar_operand(
    dtype: DtypeClass,
    value: &Value,
) -> Result<(), &'static str> {
    let (valid, expected) = match dtype {
        DtypeClass::String => (
            matches!(value, Value::String(_) | Value::Number(_) | Value::Bool(_)),
            "a string, number, or boolean",
        ),
        DtypeClass::Number => (
            match value {
                Value::Number(_) => true,
                Value::String(text) => numeric_operand(text),
                _ => false,
            },
            "a number or a numeric string",
        ),
        DtypeClass::Boolean => (
            matches!(value, Value::Bool(_))
                || value.as_str().is_some_and(|text| {
                    text.eq_ignore_ascii_case("true") || text.eq_ignore_ascii_case("false")
                }),
            "a boolean or a true/false string",
        ),
        DtypeClass::Date | DtypeClass::Time | DtypeClass::Timestamp => (
            value.as_str().is_some_and(|text| !text.trim().is_empty()),
            "a nonempty date/time string in a Snowflake-supported input format",
        ),
        DtypeClass::Binary => (
            value.as_str().is_some_and(|text| {
                text.len().is_multiple_of(2) && text.bytes().all(|byte| byte.is_ascii_hexdigit())
            }),
            "a hexadecimal string with two characters per byte (or an empty string)",
        ),
        DtypeClass::Variant | DtypeClass::Unknown => (false, "a known scalar column type"),
    };
    if valid { Ok(()) } else { Err(expected) }
}

fn numeric_operand(text: &str) -> bool {
    let text = text.trim();
    if ["nan", "inf", "-inf"]
        .iter()
        .any(|special| text.eq_ignore_ascii_case(special))
    {
        return true;
    }
    fn unsigned(part: &str) -> &str {
        part.strip_prefix('+')
            .or_else(|| part.strip_prefix('-'))
            .unwrap_or(part)
            .trim_start()
    }
    let decimal = |part: &str| {
        let part = unsigned(part);
        let mut digits = 0usize;
        let mut point = false;
        for byte in part.bytes() {
            match byte {
                b'0'..=b'9' => digits += 1,
                b'.' if !point => point = true,
                _ => return false,
            }
        }
        digits > 0
    };
    match text.split_once(['e', 'E']) {
        // Snowflake permits omitted mantissa or exponent, interpreting either
        // as zero. Accept those documented TEXT coercions without normalizing
        // the original value or computing an exponent in a bounded integer.
        Some((mantissa, exponent)) => {
            (mantissa.is_empty() || decimal(mantissa))
                && unsigned(exponent).bytes().all(|byte| byte.is_ascii_digit())
        }
        None => decimal(text),
    }
}

/// Match the value shape published by `describe_operator_json_schema` before
/// the SQL compiler stringifies scalar bindings. Objects, nested arrays and
/// JSON null are not scalar comparisons and must never become TEXT bindings.
/// Cardinality is checked separately so existing arity refusals stay precise.
fn value_shape_matches_arity(arity: OperatorArity, value: Option<&Value>) -> bool {
    let is_scalar =
        |value: &Value| matches!(value, Value::String(_) | Value::Number(_) | Value::Bool(_));
    match (arity, value) {
        (OperatorArity::Exact { count: 0 }, value) => value.is_none(),
        (OperatorArity::Exact { count: 1 }, Some(value)) if is_scalar(value) => true,
        (_, Some(Value::Array(values))) => values.iter().all(is_scalar),
        _ => false,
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
    /// Predicate values do not match the operator's scalar/list input schema.
    FilterValue,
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
            Self::FilterValue => "FSNOW_FILTER_VALUE",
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
    use crate::model::{
        DataSourceClass, DatasetField, DatasetKind, DatasetManifest, DtypeClass, FieldRole,
        Provenance, ProvenanceSource, RightsClass, RoleConfidence,
    };
    use crate::operator::built_in_operator_catalog;
    use crate::planner::{DatasetQueryRequest, plan_dataset_query};

    fn value_column(dtype: DtypeClass) -> ColumnCatalogEntry {
        ColumnCatalogEntry {
            dataset_id: "filter-values".to_owned(),
            database: "ANALYTICS".to_owned(),
            schema: "PUBLIC".to_owned(),
            object: "FILTER_VALUES".to_owned(),
            column: "VALUE".to_owned(),
            ordinal: 1,
            snowflake_type: match dtype {
                DtypeClass::Number => "NUMBER",
                DtypeClass::Boolean => "BOOLEAN",
                DtypeClass::Date => "DATE",
                _ => "TEXT",
            }
            .to_owned(),
            dtype_class: dtype,
            nullable: true,
            precision: None,
            scale: None,
            length: None,
            aliases: Vec::new(),
            comment: None,
            tags: Vec::new(),
            provenance: None,
        }
    }

    fn value_manifest(dtype: DtypeClass) -> DatasetManifest {
        DatasetManifest {
            id: "filter-values".to_owned(),
            profile: "fixture".to_owned(),
            database: "ANALYTICS".to_owned(),
            schema: "PUBLIC".to_owned(),
            object: "FILTER_VALUES".to_owned(),
            kind: DatasetKind::Table,
            rights_class: RightsClass::Private,
            default_limit: 10,
            max_rows_without_export: 100,
            approx_row_count: None,
            bytes: None,
            description: None,
            provenance: Provenance {
                source: ProvenanceSource::Fixture,
                data_source: DataSourceClass::Fixture,
                snapshot_id: "filter-values-fixture".to_owned(),
                discovered_at: "2026-12-01T00:00:00Z".to_owned(),
                profile_fingerprint: "fixture-profile".to_owned(),
                object_fingerprint: "fixture-object".to_owned(),
                command_id: "catalog.fixture".to_owned(),
                trace_id: "fixture".to_owned(),
                redactions_applied: Vec::new(),
            },
            fields: vec![DatasetField {
                column: "VALUE".to_owned(),
                role: FieldRole::Feature,
                dtype,
                required: false,
                role_confidence: RoleConfidence::Confirmed,
            }],
        }
    }

    #[test]
    fn explicit_json_null_is_distinct_from_an_omitted_value() -> Result<(), serde_json::Error> {
        let omitted = r#"{"column":"VALUE","op":"is_null"}"#;
        let explicit = r#"{"column":"VALUE","op":"is_null","value":null}"#;
        let omitted_leaf: LeafPredicate = serde_json::from_str(omitted)?;
        let explicit_leaf: LeafPredicate = serde_json::from_str(explicit)?;
        assert_eq!(omitted_leaf.value, None);
        assert_eq!(explicit_leaf.value, Some(Value::Null));
        assert!(serde_json::to_value(omitted_leaf)?.get("value").is_none());
        assert_eq!(
            serde_json::to_value(&explicit_leaf)?,
            serde_json::from_str::<Value>(explicit)?
        );
        assert_eq!(
            serde_json::from_str::<PredicateAst>(explicit)?,
            PredicateAst::Leaf(explicit_leaf)
        );
        Ok(())
    }

    #[test]
    fn malformed_predicate_values_are_refused_without_echoing_them() -> Result<(), serde_json::Error>
    {
        use serde_json::json;
        const PRIVATE_VALUE: &str = "private-filter-value-never-print";
        for (op, value) in [
            ("eq", Value::Null),
            ("eq", json!({"private": PRIVATE_VALUE})),
            ("neq", json!([[PRIVATE_VALUE]])),
            ("lt", json!([null])),
            ("lte", json!({"private": PRIVATE_VALUE})),
            ("gt", json!([{"private": PRIVATE_VALUE}])),
            ("gte", json!([[]])),
            ("contains", json!([[PRIVATE_VALUE]])),
            ("between", json!([1, {"private": PRIVATE_VALUE}])),
            ("between", json!([[], 2])),
            ("between", json!([null, 2])),
            ("in", json!(PRIVATE_VALUE)),
            ("in", json!(42)),
            ("in", json!(true)),
            ("in", json!([null])),
            ("in", json!([1, [PRIVATE_VALUE]])),
            ("in", json!([{ "private": PRIVATE_VALUE }])),
            ("is_null", json!([])),
            ("is_not_null", json!([])),
        ] {
            let dtype = if op == "contains" {
                DtypeClass::String
            } else {
                DtypeClass::Number
            };
            let predicate: PredicateAst =
                serde_json::from_value(json!({"column": "VALUE", "op": op, "value": value}))?;
            let result = validate_predicate(
                &predicate,
                &[value_column(dtype)],
                &built_in_operator_catalog(),
            );
            assert!(result.is_err(), "{op} accepted a malformed value");
            if let Err(refusals) = result {
                assert_eq!(refusals.len(), 1);
                assert_eq!(refusals[0].code, PredicateRefusalCode::FilterValue);
                let serialized = serde_json::to_string(&refusals)?;
                assert!(serialized.contains("FSNOW_FILTER_VALUE"));
                assert!(!serialized.contains(PRIVATE_VALUE));
            }
        }
        Ok(())
    }

    #[test]
    fn null_operators_never_ignore_an_explicit_value() {
        for op in ["is_null", "is_not_null"] {
            let columns = [value_column(DtypeClass::String)];
            let operators = built_in_operator_catalog();
            assert!(
                validate_predicate(
                    &PredicateAst::Leaf(LeafPredicate::without_value("VALUE", op)),
                    &columns,
                    &operators,
                )
                .is_ok()
            );
            for value in [
                Value::Null,
                serde_json::json!([]),
                serde_json::json!({}),
                serde_json::json!(false),
                serde_json::json!(["null"]),
            ] {
                assert!(
                    validate_predicate(
                        &PredicateAst::Leaf(LeafPredicate::new("VALUE", op, value)),
                        &columns,
                        &operators,
                    )
                    .is_err(),
                    "{op} discarded an explicitly supplied value"
                );
            }
        }
    }

    #[test]
    fn scalar_list_cardinality_keeps_existing_arity_refusals() {
        use serde_json::json;
        for (op, value) in [
            ("eq", None),
            ("eq", Some(json!([]))),
            ("eq", Some(json!([1, 2]))),
            ("between", Some(json!([1]))),
            ("between", Some(json!([1, 2, 3]))),
            ("in", None),
            ("in", Some(json!([]))),
            ("in", Some(Value::Array(vec![json!(1); 101]))),
        ] {
            let result = validate_predicate(
                &PredicateAst::Leaf(LeafPredicate {
                    column: "VALUE".to_owned(),
                    op: op.to_owned(),
                    value,
                }),
                &[value_column(DtypeClass::Number)],
                &built_in_operator_catalog(),
            );
            assert!(
                matches!(result, Err(refusals) if refusals.len() == 1 && refusals[0].code == PredicateRefusalCode::FilterArity),
                "{op} must retain its cardinality refusal"
            );
        }
    }

    #[test]
    fn scalar_dtype_mismatches_never_reach_dataset_sql_or_echo_values()
    -> Result<(), serde_json::Error> {
        use serde_json::json;
        const PRIVATE_VALUE: &str = "private-operand-never-print";
        for (dtype, op, value) in [
            (DtypeClass::Number, "eq", json!(true)),
            (DtypeClass::Number, "neq", json!(false)),
            (DtypeClass::Number, "gt", json!(PRIVATE_VALUE)),
            (DtypeClass::Number, "lt", json!("1.2.3")),
            (DtypeClass::Number, "gte", json!("1_000")),
            (DtypeClass::Number, "lte", json!("1e2e3")),
            (DtypeClass::Number, "between", json!(["1.0", PRIVATE_VALUE])),
            (DtypeClass::Number, "in", json!([1, true])),
            (DtypeClass::Number, "eq", json!("")),
            (DtypeClass::Number, "eq", json!("   ")),
            (DtypeClass::Number, "eq", json!(".")),
            (DtypeClass::Number, "eq", json!("+")),
            (DtypeClass::Number, "eq", json!("--1")),
            (DtypeClass::Number, "eq", json!("1 2")),
            (DtypeClass::Boolean, "eq", json!(17)),
            (DtypeClass::Boolean, "neq", json!(PRIVATE_VALUE)),
            (DtypeClass::Boolean, "in", json!([true, 0])),
            (DtypeClass::Date, "eq", json!(false)),
            (DtypeClass::Date, "eq", json!("")),
            (DtypeClass::Time, "between", json!(["12:00:00", 13])),
            (DtypeClass::Timestamp, "in", json!(["2024-01-01", true])),
            (DtypeClass::Binary, "eq", json!(42)),
            (DtypeClass::Binary, "eq", json!("abc")),
            (DtypeClass::Binary, "eq", json!("0x00")),
            (DtypeClass::Binary, "in", json!(["00", PRIVATE_VALUE])),
        ] {
            // Nest the leaf so AND/OR/NOT cannot bypass the same preflight.
            let request = DatasetQueryRequest {
                dataset_id: "filter-values".to_owned(),
                filter: Some(serde_json::from_value(json!({
                    "not": {"or": [{"column":"VALUE", "op":op, "value":value}]}
                }))?),
                limit: Some(10),
                ..DatasetQueryRequest::default()
            };
            let result = plan_dataset_query(
                &value_manifest(dtype),
                &[value_column(dtype)],
                &built_in_operator_catalog(),
                &request,
            );
            assert!(
                result.is_err(),
                "{dtype:?} {op} accepted an invalid operand"
            );
            if let Err(refusals) = result {
                assert_eq!(refusals.len(), 1, "{refusals:?}");
                assert_eq!(refusals[0].code, "FSNOW_FILTER_VALUE");
                assert!(!serde_json::to_string(&refusals)?.contains(PRIVATE_VALUE));
            }
        }
        Ok(())
    }

    #[test]
    fn axis_shortcuts_validate_values_against_the_resolved_catalog_type() -> Result<(), String> {
        for (dtype, axis, invalid, valid, binding_type, expected) in [
            (
                DtypeClass::Number,
                "entity",
                "private-axis-never-print",
                "9007199254740993.125",
                "TEXT",
                "9007199254740993.125",
            ),
            (
                DtypeClass::Boolean,
                "entity",
                "17",
                "FALSE",
                "BOOLEAN",
                "false",
            ),
            (
                DtypeClass::Binary,
                "entity",
                "xyz",
                "00aAFF",
                "TEXT",
                "00aAFF",
            ),
            (
                DtypeClass::Number,
                "from",
                "private-axis-never-print",
                "1.234567890123456789e-12",
                "TEXT",
                "1.234567890123456789e-12",
            ),
            (
                DtypeClass::Date,
                "from",
                "",
                "2024-01-01",
                "TEXT",
                "2024-01-01",
            ),
            (
                DtypeClass::Timestamp,
                "to",
                "   ",
                "2024-12-31T23:59:59Z",
                "TEXT",
                "2024-12-31T23:59:59Z",
            ),
        ] {
            let mut manifest = value_manifest(dtype);
            manifest.fields[0].role = if axis == "entity" {
                FieldRole::EntityKey
            } else {
                FieldRole::TimeIndex
            };
            let plan = |value: &str| {
                let mut request = DatasetQueryRequest {
                    dataset_id: manifest.id.clone(),
                    limit: Some(10),
                    ..DatasetQueryRequest::default()
                };
                match axis {
                    "entity" => request.entity = Some(value.to_owned()),
                    "from" => request.from = Some(value.to_owned()),
                    _ => request.to = Some(value.to_owned()),
                }
                plan_dataset_query(
                    &manifest,
                    &[value_column(dtype)],
                    &built_in_operator_catalog(),
                    &request,
                )
            };
            let refusals = plan(invalid)
                .err()
                .ok_or("invalid axis value reached SQL")?;
            assert_eq!(refusals.len(), 1);
            assert_eq!(refusals[0].code, "FSNOW_FILTER_VALUE");
            assert!(refusals[0].message.contains(axis));
            assert!(!refusals[0].message.contains("private-axis-never-print"));
            let accepted = plan(valid).map_err(|errors| format!("{errors:?}"))?;
            let binding = accepted.bindings.get("1").ok_or("axis binding missing")?;
            assert_eq!(binding.binding_type, binding_type);
            assert_eq!(binding.value, expected);
            assert_eq!(accepted.pushdown.axis_filters, 1);
        }
        Ok(())
    }

    #[test]
    fn valid_scalar_shapes_preserve_exact_planner_bindings() -> Result<(), String> {
        use serde_json::json;
        for (dtype, op, value, expected) in [
            (
                DtypeClass::Number,
                "eq",
                json!("12345678901234567890123456789012345678"),
                vec![("FIXED", "12345678901234567890123456789012345678")],
            ),
            (
                DtypeClass::Number,
                "gt",
                json!(["123456789012345678901234567890.12345678"]),
                vec![("TEXT", "123456789012345678901234567890.12345678")],
            ),
            (
                DtypeClass::Number,
                "in",
                json!([
                    "  +1.234567890123456789e-12  ",
                    ".125",
                    "1.",
                    "1e",
                    "E",
                    "NaN",
                    "-INF"
                ]),
                vec![
                    ("TEXT", "  +1.234567890123456789e-12  "),
                    ("TEXT", ".125"),
                    ("TEXT", "1."),
                    ("TEXT", "1e"),
                    ("TEXT", "E"),
                    ("TEXT", "NaN"),
                    ("TEXT", "-INF"),
                ],
            ),
            (
                DtypeClass::Boolean,
                "eq",
                json!(true),
                vec![("BOOLEAN", "true")],
            ),
            (
                DtypeClass::Boolean,
                "neq",
                json!(["FALSE"]),
                vec![("BOOLEAN", "false")],
            ),
            (
                DtypeClass::Date,
                "between",
                json!(["2024-01-01", "2024-12-31"]),
                vec![("TEXT", "2024-01-01"), ("TEXT", "2024-12-31")],
            ),
            (
                DtypeClass::Time,
                "eq",
                json!("12:34:56.123456789"),
                vec![("TEXT", "12:34:56.123456789")],
            ),
            (
                DtypeClass::Timestamp,
                "eq",
                json!("2024-01-01 12:34:56 +02:00"),
                vec![("TEXT", "2024-01-01 12:34:56 +02:00")],
            ),
            (
                DtypeClass::Binary,
                "in",
                json!(["00aAFF", ""]),
                vec![("TEXT", "00aAFF"), ("TEXT", "")],
            ),
            (
                DtypeClass::String,
                "in",
                json!(["null", 42, true]),
                vec![("TEXT", "null"), ("TEXT", "42"), ("TEXT", "true")],
            ),
            (
                DtypeClass::String,
                "contains",
                json!("x'; DROP TABLE x; --"),
                vec![("TEXT", "x'; DROP TABLE x; --")],
            ),
        ] {
            let request = DatasetQueryRequest {
                dataset_id: "filter-values".to_owned(),
                filter: Some(PredicateAst::Leaf(LeafPredicate::new("VALUE", op, value))),
                limit: Some(10),
                ..DatasetQueryRequest::default()
            };
            let plan = plan_dataset_query(
                &value_manifest(dtype),
                &[value_column(dtype)],
                &built_in_operator_catalog(),
                &request,
            )
            .map_err(|refusals| format!("{op}: {refusals:?}"))?;
            assert!(plan.pushdown.all_predicates_pushed_down);
            assert_eq!(plan.pushdown.predicate_filters, 1);
            assert_eq!(plan.bindings.len(), expected.len() + 1);
            for (position, (kind, value)) in expected.iter().enumerate() {
                let binding = plan.bindings.get(&(position + 1).to_string());
                assert_eq!(
                    binding.map(|binding| (binding.binding_type.as_str(), binding.value.as_str())),
                    Some((*kind, *value))
                );
                // Empty binary and the documented numeric spelling "E" also
                // occur in SQL syntax itself; every other value stays absent.
                if !value.is_empty() && *value != "E" {
                    assert!(!plan.sql.contains(value), "values must remain bound");
                }
            }
        }
        Ok(())
    }

    #[test]
    fn malformed_nested_values_never_reach_dataset_sql() -> Result<(), serde_json::Error> {
        let predicate: PredicateAst = serde_json::from_str(
            r#"{"and":[{"column":"VALUE","op":"eq","value":"visible"},{"not":{"column":"VALUE","op":"in","value":["visible",{"private":"private-filter-value-never-print"}]}}]}"#,
        )?;
        let request = DatasetQueryRequest {
            dataset_id: "filter-values".to_owned(),
            filter: Some(predicate),
            limit: Some(10),
            export_mode: true,
            ..DatasetQueryRequest::default()
        };
        let planned = plan_dataset_query(
            &value_manifest(DtypeClass::String),
            &[value_column(DtypeClass::String)],
            &built_in_operator_catalog(),
            &request,
        );
        assert!(planned.is_err(), "a malformed filter must never become SQL");
        if let Err(refusals) = planned {
            assert!(
                refusals
                    .iter()
                    .any(|refusal| refusal.code == "FSNOW_FILTER_VALUE")
            );
            assert!(
                !serde_json::to_string(&refusals)?.contains("private-filter-value-never-print")
            );
        }
        Ok(())
    }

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
            r#"{"not":null}"#,
            r#"{"and":[{"column":"VALUE","op":"eq","value":42}],"not":null}"#,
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
        let refusals = validate_predicate(&PredicateAst::Leaf(leaf), &[], &operators)
            .err()
            .unwrap_or_default();
        let op_refusal = refusals
            .iter()
            .find(|r| r.code == PredicateRefusalCode::OperatorUnknown);
        assert_eq!(
            op_refusal.map(|r| r.did_you_mean.as_slice()),
            Some(&["between".to_string()][..])
        );
    }
}
