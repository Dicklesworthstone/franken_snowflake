//! Offline resolution of the options shared by raw query planning and execution.
//!
//! A raw query keeps its SQL. Its row limit controls emission and subsequent
//! partition fetches; the SQL API timeout is the server-side execution bound.
//! Plans describe those actual controls without resolving an auth mechanism.

use std::collections::BTreeMap;

use franken_snowflake_core::error::{SnowflakeError, SnowflakeErrorCode};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::QueryRunOptions;

pub(crate) const DEFAULT_STATEMENT_TIMEOUT_SECONDS: u32 = 60;
pub(crate) const MAX_STATEMENT_TIMEOUT_SECONDS: u32 = 86_400;
pub(crate) const ROW_EMIT_CAP: usize = 1_000;
pub(crate) const MAX_ROW_EMIT_CAP: usize = 100_000;
pub(crate) const DEFAULT_EXPORT_MAX_ROWS: usize = 1_000_000;

/// A handle is a path component, never a URL, SQL fragment, or query string.
pub(crate) fn validate_statement_handle(handle: &str) -> Result<(), SnowflakeError> {
    if handle.is_empty()
        || handle.len() > 128
        || !handle
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
    {
        return Err(SnowflakeError::new(
            SnowflakeErrorCode::UsageError,
            "statement handle must be 1-128 ASCII letters, digits, dashes, or underscores",
        ));
    }
    Ok(())
}

/// Check the public receipt reference before any live-only or file work.
/// Content, submission identity and authority are verified when it is loaded.
pub(crate) fn validate_source_receipt_hash(hash: &str) -> Result<(), SnowflakeError> {
    let hash = hash.trim();
    let hash = hash.strip_prefix("blake3:").unwrap_or(hash);
    if hash.len() == 64 && hash.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        Ok(())
    } else {
        Err(SnowflakeError::new(
            SnowflakeErrorCode::MetadataError,
            "--source-receipt must be a BLAKE3 receipt hash",
        ))
    }
}

/// An explicit offset enables paging within one existing statement result.
/// The signed bound matches Snowflake's row-count metadata and JSON contracts.
pub(crate) fn parse_fetch_offset(raw: Option<&str>) -> Result<Option<u64>, SnowflakeError> {
    let Some(raw) = raw else {
        return Ok(None);
    };
    if !raw.is_empty()
        && raw.bytes().all(|byte| byte.is_ascii_digit())
        && let Ok(offset) = raw.parse::<u64>()
        && offset <= i64::MAX as u64
    {
        return Ok(Some(offset));
    }
    Err(SnowflakeError::new(
        SnowflakeErrorCode::UsageError,
        "--offset must be a non-negative integer from 0 to 9223372036854775807",
    ))
}

/// A fresh observation deadline; it never changes the submitted SQL timeout.
pub(crate) fn parse_wait_timeout(raw: Option<&str>) -> Result<u32, SnowflakeError> {
    match raw {
        None => Ok(DEFAULT_STATEMENT_TIMEOUT_SECONDS),
        Some(raw) => raw
            .parse::<u32>()
            .ok()
            .filter(|seconds| (1..=MAX_STATEMENT_TIMEOUT_SECONDS).contains(seconds))
            .ok_or_else(|| {
                SnowflakeError::new(
                    SnowflakeErrorCode::UsageError,
                    "--wait-timeout must be 1..=86400 seconds",
                )
            }),
    }
}

/// Aggregate decompressed SQL API result bytes, including JSON metadata.
/// Export bounds may be raised independently without widening interactive reads.
pub(crate) fn result_byte_cap(profile: &str, export: bool) -> Result<u64, SnowflakeError> {
    result_byte_cap_with(profile, export, &|name| std::env::var(name).ok())
}

/// An accepted embedded plan cannot widen the profile's query allowance.
pub(crate) fn planned_result_byte_cap(
    configured: u64,
    planned: Option<u64>,
) -> Result<u64, SnowflakeError> {
    match planned {
        Some(0) => Err(SnowflakeError::new(
            SnowflakeErrorCode::UsageError,
            "the planned result byte cap must be positive",
        )),
        Some(cap) => Ok(configured.min(cap)),
        None => Ok(configured),
    }
}

fn result_byte_cap_with(
    profile: &str,
    export: bool,
    lookup: &impl Fn(&str) -> Option<String>,
) -> Result<u64, SnowflakeError> {
    let prefix = crate::profile_env_prefix(profile);
    let export_key = format!("{prefix}_EXPORT_MAX_BYTES");
    let query_key = format!("{prefix}_MAX_RESULT_BYTES");
    let setting = |key: &str| {
        lookup(key)
            .map(|value| value.trim().to_owned())
            .filter(|value| !value.is_empty())
    };
    let (key, raw) = match export.then(|| setting(&export_key)).flatten() {
        Some(value) => (export_key, Some(value)),
        None => (query_key.clone(), setting(&query_key)),
    };
    match raw {
        None => Ok(franken_snowflake_core::guardrails::DEFAULT_MAX_RESULT_BYTES),
        Some(value) => value
            .parse::<u64>()
            .ok()
            .filter(|value| *value > 0)
            .ok_or_else(|| {
                SnowflakeError::new(
                    SnowflakeErrorCode::ProfileInvalid,
                    format!("{key} must be a positive integer byte count"),
                )
            }),
    }
}
const MAX_BINDINGS_JSON_BYTES: usize = 1_048_576;
const MAX_BINDING_COUNT: usize = 1_000;
const MAX_QUERY_TAG_BYTES: usize = 2_000;

/// Validated per-command overrides, before profile defaults are resolved.
#[derive(Clone, Debug, Default)]
pub(crate) struct SessionOverrides {
    pub(crate) database: Option<String>,
    pub(crate) schema: Option<String>,
    pub(crate) role: Option<String>,
    pub(crate) warehouse: Option<String>,
    pub(crate) statement_timeout: Option<u32>,
}

/// The non-live build can validate typed bindings without depending on the
/// SQL API transport crate. Values are never included in a plan's output.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct QueryBinding {
    #[serde(rename = "type")]
    pub(crate) value_type: String,
    pub(crate) value: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum QueryTagPolicy {
    Generated,
    Fixed(String),
    Off,
}

impl QueryTagPolicy {
    pub(crate) fn for_request(&self, command_id: &str, request_id: &str) -> Option<String> {
        match self {
            Self::Generated => Some(format!("fsnow:{command_id}:{request_id}")),
            Self::Fixed(tag) => Some(tag.clone()),
            Self::Off => None,
        }
    }
}

pub(crate) fn query_tag_policy(raw: Option<&str>) -> Result<QueryTagPolicy, SnowflakeError> {
    match raw.map(str::trim) {
        None | Some("") => Ok(QueryTagPolicy::Generated),
        Some(value) if value.eq_ignore_ascii_case("off") => Ok(QueryTagPolicy::Off),
        Some(value) => validate_query_tag(value)
            .map(QueryTagPolicy::Fixed)
            .map_err(|_| {
                SnowflakeError::new(
                    SnowflakeErrorCode::ProfileInvalid,
                    format!(
                        "_QUERY_TAG must be `off` or 1..={MAX_QUERY_TAG_BYTES} bytes without control characters"
                    ),
                )
            }),
    }
}

/// Match live execution's override > profile > default precedence and bounds.
pub(crate) fn resolve_statement_timeout(override_value: Option<u32>, profile: Option<&str>) -> u32 {
    override_value
        .or_else(|| profile.and_then(|value| value.trim().parse::<u32>().ok()))
        .unwrap_or(DEFAULT_STATEMENT_TIMEOUT_SECONDS)
        .clamp(1, MAX_STATEMENT_TIMEOUT_SECONDS)
}

pub(crate) fn session_overrides(
    options: &QueryRunOptions,
    database: Option<&str>,
    schema: Option<&str>,
) -> Result<SessionOverrides, SnowflakeError> {
    if let Some(role) = &options.role {
        validate_identifier("--role", role)?;
    }
    if let Some(warehouse) = &options.warehouse {
        validate_identifier("--warehouse", warehouse)?;
    }
    let statement_timeout = match options.statement_timeout.as_deref() {
        None => None,
        Some(raw) => match raw.parse::<u32>() {
            Ok(value) if (1..=MAX_STATEMENT_TIMEOUT_SECONDS).contains(&value) => Some(value),
            _ => {
                return Err(SnowflakeError::new(
                    SnowflakeErrorCode::UsageError,
                    format!(
                        "--statement-timeout must be 1..={MAX_STATEMENT_TIMEOUT_SECONDS} seconds (got `{raw}`)"
                    ),
                ));
            }
        },
    };
    Ok(SessionOverrides {
        database: database.map(str::to_owned),
        schema: schema.map(str::to_owned),
        role: options.role.clone(),
        warehouse: options.warehouse.clone(),
        statement_timeout,
    })
}

/// Credential-free settings shared by dataset preflight and execution.
/// Invocation-specific tags are generated separately from semantic identity.
#[derive(Clone, Debug)]
pub(crate) struct ResolvedDatasetSettings {
    pub(crate) session: SessionOverrides,
    pub(crate) statement_timeout_seconds: u32,
    pub(crate) statement_timeout_source: &'static str,
    pub(crate) query_tag_policy: QueryTagPolicy,
    query_tag_source: &'static str,
}

impl ResolvedDatasetSettings {
    pub(crate) fn session_json(&self) -> Value {
        json!({
            "database": self.session.database,
            "schema": self.session.schema,
            "warehouse": self.session.warehouse,
            "role": self.session.role,
        })
    }

    pub(crate) fn query_tag_json(&self, command_id: &str) -> Value {
        match &self.query_tag_policy {
            QueryTagPolicy::Generated => json!({
                "mode": "generated",
                "template": self.query_tag_policy.for_request(command_id, "<request_id>"),
                "source": self.query_tag_source,
            }),
            QueryTagPolicy::Fixed(value) => json!({
                "mode": "fixed", "value": value, "source": self.query_tag_source,
            }),
            QueryTagPolicy::Off => json!({
                "mode": "off", "value": null, "source": self.query_tag_source,
            }),
        }
    }
}

/// Dataset SQL owns its bindings and statement count. Reject incompatible
/// options before opening the catalog or inspecting a binding environment.
pub(crate) fn validate_dataset_options(options: &QueryRunOptions) -> Result<(), SnowflakeError> {
    if options.bindings_env.is_some() || options.bindings_json.is_some() {
        return Err(SnowflakeError::new(
            SnowflakeErrorCode::UsageError,
            "typed binding options require raw --sql mode; dataset bindings come from --entity, --from, --to and --filter",
        ));
    }
    if options.allow_multiple_statements {
        return Err(SnowflakeError::new(
            SnowflakeErrorCode::UsageError,
            "batch options require raw --sql mode; --allow-multiple-statements cannot be applied to a dataset plan",
        ));
    }
    Ok(())
}

pub(crate) fn resolve_dataset_settings(
    profile: &str,
    database: &str,
    schema: &str,
    options: &QueryRunOptions,
    lookup: &impl Fn(&str) -> Option<String>,
) -> Result<ResolvedDatasetSettings, SnowflakeError> {
    validate_dataset_options(options)?;
    if !crate::is_valid_profile_id(profile) {
        return Err(SnowflakeError::new(
            SnowflakeErrorCode::ProfileInvalid,
            "profile id must be 1-128 ASCII letters, digits, dot, dash, or underscore",
        ));
    }
    let mut session = session_overrides(options, Some(database), Some(schema))?;
    let explicit_tag = options
        .query_tag
        .as_deref()
        .map(validate_query_tag)
        .transpose()?;
    let prefix = crate::profile_env_prefix(profile);
    let setting = |key: &str| {
        lookup(&format!("{prefix}_{key}"))
            .map(|value| value.trim().to_owned())
            .filter(|value| !value.is_empty())
    };
    let timeout_raw = setting("STATEMENT_TIMEOUT_SECONDS");
    let statement_timeout_seconds =
        resolve_statement_timeout(session.statement_timeout, timeout_raw.as_deref());
    let statement_timeout_source = if session.statement_timeout.is_some() {
        "flag"
    } else if timeout_raw
        .as_deref()
        .is_some_and(|value| value.parse::<u32>().is_ok())
    {
        "profile"
    } else {
        "default"
    };
    // LiveConn validates the profile policy even with a per-statement override.
    let profile_tag = query_tag_policy(setting("QUERY_TAG").as_deref())?;
    let (query_tag_policy, query_tag_source) = match explicit_tag {
        Some(value) => (QueryTagPolicy::Fixed(value), "flag"),
        None => {
            let source = if profile_tag == QueryTagPolicy::Generated {
                "default"
            } else {
                "profile"
            };
            (profile_tag, source)
        }
    };
    session.warehouse = session.warehouse.or_else(|| setting("WAREHOUSE"));
    session.role = session.role.or_else(|| setting("ROLE"));
    session.statement_timeout = Some(statement_timeout_seconds);
    Ok(ResolvedDatasetSettings {
        session,
        statement_timeout_seconds,
        statement_timeout_source,
        query_tag_policy,
        query_tag_source,
    })
}

pub(crate) fn parse_limit(raw: Option<&str>) -> Result<usize, SnowflakeError> {
    match raw {
        None => Ok(ROW_EMIT_CAP),
        Some(raw) => match raw.parse::<usize>() {
            Ok(value) if (1..=MAX_ROW_EMIT_CAP).contains(&value) => Ok(value),
            _ => Err(SnowflakeError::new(
                SnowflakeErrorCode::UsageError,
                format!("--limit must be 1..={MAX_ROW_EMIT_CAP} rows (got `{raw}`)"),
            )),
        },
    }
}

/// Local exports share the same explicit flag > source profile > default bound,
/// including when the source profile comes from a dataset's cached manifest.
pub(crate) fn export_max_rows(flag: Option<&str>, profile: &str) -> Result<usize, SnowflakeError> {
    let env_name = format!("{}_EXPORT_MAX_ROWS", crate::profile_env_prefix(profile));
    let (raw, source) = match flag {
        Some(value) => (Some(value.to_owned()), "--max-rows".to_owned()),
        None => (
            std::env::var(&env_name)
                .ok()
                .map(|value| value.trim().to_owned())
                .filter(|value| !value.is_empty()),
            env_name,
        ),
    };
    let Some(raw) = raw else {
        return Ok(DEFAULT_EXPORT_MAX_ROWS);
    };
    match raw.trim().parse::<usize>() {
        Ok(value) if value > 0 => Ok(value),
        _ => Err(SnowflakeError::new(
            SnowflakeErrorCode::UsageError,
            format!("{source} must be a positive row count (got `{raw}`)"),
        )),
    }
}

pub(crate) fn validate_identifier(flag: &str, value: &str) -> Result<(), SnowflakeError> {
    if is_safe_sql_identifier(value) {
        Ok(())
    } else {
        Err(SnowflakeError::new(
            SnowflakeErrorCode::UsageError,
            format!("{flag} must be a plain SQL identifier (letters, digits, _ or $)"),
        ))
    }
}

pub(crate) fn is_safe_sql_identifier(value: &str) -> bool {
    let mut chars = value.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    (first.is_ascii_alphabetic() || first == '_')
        && value.len() <= 255
        && chars.all(|ch| ch.is_ascii_alphanumeric() || ch == '_' || ch == '$')
}

pub(crate) fn validate_query_tag(query_tag: &str) -> Result<String, SnowflakeError> {
    if query_tag.is_empty()
        || query_tag.len() > MAX_QUERY_TAG_BYTES
        || query_tag.chars().any(char::is_control)
    {
        return Err(SnowflakeError::new(
            SnowflakeErrorCode::UsageError,
            format!(
                "--query-tag must be 1..={MAX_QUERY_TAG_BYTES} bytes without control characters"
            ),
        ));
    }
    Ok(query_tag.to_owned())
}

pub(crate) fn is_safe_env_name(value: &str) -> bool {
    let mut chars = value.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    value.len() <= 128
        && (first.is_ascii_alphabetic() || first == '_')
        && chars.all(|ch| ch.is_ascii_alphanumeric() || ch == '_')
}

pub(crate) fn parse_bindings_payload(
    encoded: &str,
) -> Result<BTreeMap<String, QueryBinding>, SnowflakeError> {
    if encoded.len() > MAX_BINDINGS_JSON_BYTES {
        return Err(SnowflakeError::new(
            SnowflakeErrorCode::UsageError,
            format!("bindings payload exceeds {MAX_BINDINGS_JSON_BYTES} bytes"),
        ));
    }
    let bindings = serde_json::from_str::<BTreeMap<String, QueryBinding>>(encoded).map_err(|error| {
        // A serde error can quote a malformed value. Bindings often come from
        // sensitive env vars: report only its location, never its contents.
        SnowflakeError::new(
            SnowflakeErrorCode::UsageError,
            format!(
                "bindings payload is not a typed positional binding object (line {}, column {}); each binding needs string `type` and `value` fields",
                error.line(), error.column()
            ),
        )
    })?;
    validate_bindings(&bindings)?;
    Ok(bindings)
}

/// Match the validated values to the actual SQL before resolving credentials,
/// submitting a read, or authorizing a write.
pub(crate) fn resolve_statement_bindings(
    sql: &str,
    env_name: Option<&str>,
    inline: Option<&str>,
    lookup: &impl Fn(&str) -> Option<String>,
) -> Result<Option<BTreeMap<String, QueryBinding>>, SnowflakeError> {
    let bindings = resolve_bindings(env_name, inline, lookup)?;
    let provided = bindings.as_ref().map_or(0, BTreeMap::len);
    // Most statements have no bind values or question marks.
    if (provided != 0 || sql.contains('?'))
        && let Some(expected) = franken_snowflake_core::sql_lexer::lex(sql).positional_bind_count()
        && expected != provided
    {
        return Err(SnowflakeError::new(
            SnowflakeErrorCode::UsageError,
            format!(
                "SQL has {expected} positional bind placeholders but {provided} binding values were supplied"
            ),
        ));
    }
    Ok(bindings)
}

pub(crate) fn resolve_bindings(
    env_name: Option<&str>,
    inline: Option<&str>,
    lookup: &impl Fn(&str) -> Option<String>,
) -> Result<Option<BTreeMap<String, QueryBinding>>, SnowflakeError> {
    if let Some(encoded) = inline {
        return parse_bindings_payload(encoded).map(Some);
    }
    let Some(env_name) = env_name else {
        return Ok(None);
    };
    if !is_safe_env_name(env_name) {
        return Err(SnowflakeError::new(
            SnowflakeErrorCode::UsageError,
            "--bindings-env must name a 1-128 byte ASCII environment variable",
        ));
    }
    let encoded = lookup(env_name).ok_or_else(|| {
        SnowflakeError::new(
            SnowflakeErrorCode::UsageError,
            format!("bindings environment variable `{env_name}` is unset or unreadable"),
        )
    })?;
    parse_bindings_payload(&encoded).map(Some)
}

pub(crate) fn validate_bindings(
    bindings: &BTreeMap<String, QueryBinding>,
) -> Result<(), SnowflakeError> {
    if bindings.is_empty() || bindings.len() > MAX_BINDING_COUNT {
        return Err(SnowflakeError::new(
            SnowflakeErrorCode::UsageError,
            format!("bindings must contain 1..={MAX_BINDING_COUNT} positional values"),
        ));
    }
    for position in 1..=bindings.len() {
        let Some(binding) = bindings.get(&position.to_string()) else {
            return Err(SnowflakeError::new(
                SnowflakeErrorCode::UsageError,
                "binding keys must be contiguous 1-based decimal positions",
            ));
        };
        if let Err(reason) = check_binding(&binding.value_type, &binding.value) {
            return Err(SnowflakeError::new(
                SnowflakeErrorCode::UsageError,
                format!("binding {position}: {reason}"),
            ));
        }
    }
    Ok(())
}

/// SQL API binding rules, consulted 2026-12-14:
/// <https://docs.snowflake.com/en/developer-guide/sql-api/submitting-requests>.
/// Numeric domains and special values:
/// <https://docs.snowflake.com/en/sql-reference/data-types-numeric>.
/// DECFLOAT supports exponents far outside binary64's range. Validate its
/// syntax without converting it to f64; Snowflake checks its range and applies
/// its documented precision/rounding rules. Only REAL permits NaN/infinity.
fn check_binding(binding_type: &str, value: &str) -> Result<(), String> {
    let integer = |text: &str| {
        let digits = text.strip_prefix('-').unwrap_or(text);
        !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit())
    };
    let ok = match binding_type {
        "TEXT" => true,
        "FIXED" => integer(value),
        "REAL" => {
            let number = value.trim();
            ["nan", "inf", "-inf"]
                .iter()
                .any(|special| number.eq_ignore_ascii_case(special))
                || number.parse::<f64>().is_ok_and(f64::is_finite)
        }
        "DECFLOAT" => decimal_binding_syntax(value.trim()),
        "BOOLEAN" => ["true", "false", "0", "1"]
            .iter()
            .any(|literal| value.eq_ignore_ascii_case(literal)),
        "DATE" | "TIME" | "TIMESTAMP_NTZ" | "TIMESTAMP_LTZ" => integer(value),
        "TIMESTAMP_TZ" => value
            .split_once(' ')
            .is_some_and(|(nanos, offset)| integer(nanos) && integer(offset)),
        "BINARY" => value.len().is_multiple_of(2) && value.bytes().all(|b| b.is_ascii_hexdigit()),
        _ => {
            return Err(
                "not a SQL API binding type (FIXED, REAL, DECFLOAT, TEXT, BINARY, BOOLEAN, DATE, TIME, TIMESTAMP_TZ, TIMESTAMP_LTZ, TIMESTAMP_NTZ)".to_owned(),
            );
        }
    };
    if ok {
        return Ok(());
    }
    Err(match binding_type {
        "FIXED" => "FIXED takes an integer; bind a decimal as REAL or TEXT".to_owned(),
        "REAL" => "REAL takes a finite number or NaN, inf, -inf".to_owned(),
        "DECFLOAT" => "DECFLOAT takes a decimal or scientific-notation number; NaN and infinity are not supported".to_owned(),
        "BOOLEAN" => "BOOLEAN takes true, false, 0 or 1".to_owned(),
        "DATE" => "DATE takes epoch milliseconds (e.g. 1704067200000); bind a date string like 2024-01-01 as TEXT".to_owned(),
        "TIMESTAMP_TZ" => "TIMESTAMP_TZ takes epoch nanoseconds, a space and an offset in minutes; bind a timestamp string as TEXT".to_owned(),
        "BINARY" => "BINARY takes hex digits".to_owned(),
        other => format!("{other} takes epoch nanoseconds; bind a time or timestamp string as TEXT"),
    })
}

/// Check a finite decimal's grammar without narrowing its exponent or
/// significand. This only validates: the original binding is never rewritten.
fn decimal_binding_syntax(value: &str) -> bool {
    let unsigned = value.strip_prefix(['-', '+']).unwrap_or(value);
    let (mantissa, exponent) = match unsigned.split_once(['e', 'E']) {
        Some((mantissa, exponent)) => (mantissa, Some(exponent)),
        None => (unsigned, None),
    };
    if let Some(exponent) = exponent {
        let digits = exponent.strip_prefix(['-', '+']).unwrap_or(exponent);
        if digits.is_empty() || !digits.bytes().all(|byte| byte.is_ascii_digit()) {
            return false;
        }
    }
    let (integer, fraction) = mantissa.split_once('.').unwrap_or((mantissa, ""));
    !(integer.is_empty() && fraction.is_empty())
        && integer.bytes().all(|byte| byte.is_ascii_digit())
        && fraction.bytes().all(|byte| byte.is_ascii_digit())
}

/// Describe exactly what a subsequent raw `query run` will do. `lookup` is
/// injected so no-account tests can exercise profile precedence and prove that
/// planning never reads a credential. It returns raw environment strings.
pub(crate) fn raw_execution_plan(
    profile: &str,
    sql: &str,
    options: &QueryRunOptions,
    lookup: &impl Fn(&str) -> Option<String>,
) -> Result<Value, SnowflakeError> {
    if !crate::is_valid_profile_id(profile) {
        return Err(SnowflakeError::new(
            SnowflakeErrorCode::ProfileInvalid,
            "profile id must be 1-128 ASCII letters, digits, dot, dash, or underscore",
        ));
    }
    // The caller has applied the shared read/batch safety guard. Use the same
    // lexer as execution so semicolons inside strings, quoted identifiers,
    // comments and dollar-quoted bodies never inflate MULTI_STATEMENT_COUNT.
    let statements = franken_snowflake_core::sql_lexer::split_statements(sql);
    let statement_count = statements.len().max(1);
    let bindings = resolve_statement_bindings(
        sql,
        options.bindings_env.as_deref(),
        options.bindings_json.as_deref(),
        lookup,
    )?;
    let explicit_tag = options
        .query_tag
        .as_deref()
        .map(validate_query_tag)
        .transpose()?;
    let row_cap = parse_limit(options.limit.as_deref())?;
    let byte_cap = planned_result_byte_cap(
        result_byte_cap_with(profile, false, lookup)?,
        options.result_byte_cap,
    )?;
    let overrides = session_overrides(options, None, None)?;
    let prefix = crate::profile_env_prefix(profile);
    let setting = |key: &str| {
        lookup(&format!("{prefix}_{key}"))
            .map(|value| value.trim().to_owned())
            .filter(|value| !value.is_empty())
    };
    let timeout_raw = setting("STATEMENT_TIMEOUT_SECONDS");
    let timeout = resolve_statement_timeout(overrides.statement_timeout, timeout_raw.as_deref());
    // The live connection validates the profile policy even with an explicit
    // per-statement tag, so the plan must apply that same validation.
    let profile_tag = query_tag_policy(setting("QUERY_TAG").as_deref())?;
    let query_tag = match explicit_tag {
        Some(value) => json!({"mode": "fixed", "value": value, "source": "flag"}),
        None => match profile_tag {
            QueryTagPolicy::Generated => json!({
                "mode": "generated",
                "template": QueryTagPolicy::Generated.for_request("query.run", "<request_id>"),
                "source": "default"
            }),
            QueryTagPolicy::Fixed(value) => {
                json!({"mode": "fixed", "value": value, "source": "profile"})
            }
            QueryTagPolicy::Off => json!({"mode": "off", "value": null, "source": "profile"}),
        },
    };
    let session = json!({
        "database": overrides.database.or_else(|| setting("DATABASE")),
        "schema": overrides.schema.or_else(|| setting("SCHEMA")),
        "warehouse": overrides.warehouse.or_else(|| setting("WAREHOUSE")),
        "role": overrides.role.or_else(|| setting("ROLE")),
    });
    let guardrails = json!({
        "statement_timeout_seconds": timeout,
        "statement_timeout_source": if overrides.statement_timeout.is_some() { "flag" } else if timeout_raw.as_deref().is_some_and(|value| value.parse::<u32>().is_ok()) { "profile" } else { "default" },
        "multi_statement_count": statement_count,
        "row_emit_cap": row_cap,
        "row_limit_scope": "per_statement",
        "result_byte_cap": byte_cap,
        "result_byte_limit_scope": "entire_request",
        "result_byte_unit": "decompressed_sql_api_response_bytes",
        "partition_fetch_target_rows": row_cap,
        "partition_fetch_may_exceed_target": true,
        "row_limit_pushed_down": false,
    });
    // Length-delimited canonical JSON preserves literal/comment whitespace and
    // bind identity. A generated invocation tag is represented by its policy,
    // so identical requests have the same plan id across CLI and MCP calls.
    let identity = json!({
        "schema_version": "fsnow.raw_query_plan.v1",
        "profile": profile,
        "sql": sql,
        "bindings": &bindings,
        "session": &session,
        "multi_statement_count": statement_count,
        "statement_timeout_seconds": timeout,
        "row_emit_cap": row_cap,
        "result_byte_cap": byte_cap,
        "query_tag": &query_tag,
    });
    let plan_id = format!(
        "plan:{}",
        crate::local_store::blake3_hex(&identity.to_string())
    );
    let binding_shapes: BTreeMap<_, _> = bindings
        .iter()
        .flat_map(|bindings| bindings.iter())
        .map(|(position, binding)| {
            (
                position.clone(),
                json!({"type": binding.value_type, "value_redacted": true}),
            )
        })
        .collect();
    Ok(json!({
        "schema_version": "fsnow.raw_query_plan.v1",
        "plan_id": plan_id,
        "mode": "raw_sql",
        "sql": sql,
        "sql_rewritten": false,
        "statement_count": statement_count,
        "statements": statements.iter().enumerate().map(|(index, statement)| json!({
            "index": index + 1,
            "sql": statement,
        })).collect::<Vec<_>>(),
        "bindings": binding_shapes,
        "binding_count": bindings.as_ref().map_or(0, BTreeMap::len),
        "binding_values_included": false,
        "session": session,
        "guardrails": guardrails,
        "query_tag": query_tag,
        "credentials_checked": false,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    #[test]
    fn dataset_settings_resolve_profile_and_flag_precedence_without_credentials()
    -> Result<(), String> {
        let read = RefCell::new(Vec::new());
        let lookup = |name: &str| {
            read.borrow_mut().push(name.to_owned());
            match name {
                "FRANKEN_SNOWFLAKE_DEMO_WAREHOUSE" => Some(" PROFILE_WH ".to_owned()),
                "FRANKEN_SNOWFLAKE_DEMO_ROLE" => Some("ANALYST".to_owned()),
                "FRANKEN_SNOWFLAKE_DEMO_STATEMENT_TIMEOUT_SECONDS" => Some("17".to_owned()),
                "FRANKEN_SNOWFLAKE_DEMO_QUERY_TAG" => Some("off".to_owned()),
                _ => panic!(
                    "dataset planning must not inspect credential or unrelated handle {name}"
                ),
            }
        };
        let profile =
            resolve_dataset_settings("demo", "DB", "PUBLIC", &QueryRunOptions::default(), &lookup)
                .map_err(|error| error.message)?;
        assert_eq!(profile.session.warehouse.as_deref(), Some("PROFILE_WH"));
        assert_eq!(profile.session.role.as_deref(), Some("ANALYST"));
        assert_eq!(profile.session.database.as_deref(), Some("DB"));
        assert_eq!(profile.session.schema.as_deref(), Some("PUBLIC"));
        assert_eq!(profile.statement_timeout_seconds, 17);
        assert_eq!(profile.session.statement_timeout, Some(17));
        assert_eq!(profile.query_tag_policy, QueryTagPolicy::Off);
        assert_eq!(profile.query_tag_json("query.run")["mode"], "off");
        assert_eq!(read.borrow().len(), 4);

        let options = QueryRunOptions {
            warehouse: Some("RUN_WH".to_owned()),
            role: Some("RUN_ROLE".to_owned()),
            statement_timeout: Some("5".to_owned()),
            query_tag: Some("dataset workload".to_owned()),
            ..Default::default()
        };
        let overridden = resolve_dataset_settings("demo", "DB", "PUBLIC", &options, &lookup)
            .map_err(|error| error.message)?;
        assert_eq!(overridden.session.warehouse.as_deref(), Some("RUN_WH"));
        assert_eq!(overridden.session.role.as_deref(), Some("RUN_ROLE"));
        assert_eq!(overridden.statement_timeout_seconds, 5);
        assert_eq!(overridden.statement_timeout_source, "flag");
        assert_eq!(
            overridden.query_tag_policy,
            QueryTagPolicy::Fixed("dataset workload".to_owned())
        );
        assert_eq!(overridden.query_tag_json("query.run")["source"], "flag");
        assert!(
            resolve_dataset_settings("demo", "DB", "PUBLIC", &options, &|name| {
                name.ends_with("_QUERY_TAG")
                    .then(|| "invalid\nprofile tag".to_owned())
            })
            .is_err(),
            "live profile validation also applies when a flag overrides its tag"
        );
        Ok(())
    }

    #[test]
    fn dataset_raw_only_options_fail_before_any_environment_lookup() {
        for options in [
            QueryRunOptions {
                bindings_env: Some("NEVER_READ_DATASET_BINDINGS".to_owned()),
                ..Default::default()
            },
            QueryRunOptions {
                bindings_json: Some("private-bind-value".to_owned()),
                ..Default::default()
            },
            QueryRunOptions {
                allow_multiple_statements: true,
                ..Default::default()
            },
        ] {
            let error = resolve_dataset_settings("demo", "DB", "PUBLIC", &options, &|_| {
                panic!("incompatible dataset options must fail before environment reads")
            })
            .expect_err("raw-only dataset options must fail");
            assert_eq!(error.code, SnowflakeErrorCode::UsageError);
            assert!(error.message.contains("require raw --sql mode"));
            assert!(!error.message.contains("private-bind-value"));
        }
    }

    #[test]
    fn result_byte_limits_are_explicit_validated_and_part_of_raw_plan_identity()
    -> Result<(), String> {
        let settings = |key: &str| match key {
            "FRANKEN_SNOWFLAKE_DEMO_MAX_RESULT_BYTES" => Some("4096".to_owned()),
            "FRANKEN_SNOWFLAKE_DEMO_EXPORT_MAX_BYTES" => Some("1048576000".to_owned()),
            _ => None,
        };
        assert_eq!(
            result_byte_cap_with("demo", false, &settings).map_err(|e| e.message)?,
            4096
        );
        assert_eq!(
            result_byte_cap_with("demo", true, &settings).map_err(|e| e.message)?,
            1_048_576_000
        );
        assert_eq!(
            result_byte_cap_with("demo", true, &|key| {
                (key == "FRANKEN_SNOWFLAKE_DEMO_MAX_RESULT_BYTES").then(|| "8192".to_owned())
            })
            .map_err(|e| e.message)?,
            8192
        );
        for invalid in ["0", "-1", "1.5", "unbounded", "18446744073709551616"] {
            let error = result_byte_cap_with("demo", false, &|_| Some(invalid.to_owned()))
                .expect_err("invalid byte budget");
            assert_eq!(error.code, SnowflakeErrorCode::ProfileInvalid);
            assert!(
                !error.message.contains(invalid),
                "do not echo configured values"
            );
        }
        let bounded =
            raw_execution_plan("demo", "SELECT 1", &QueryRunOptions::default(), &settings)
                .map_err(|e| e.message)?;
        let default =
            raw_execution_plan("demo", "SELECT 1", &QueryRunOptions::default(), &|_| None)
                .map_err(|e| e.message)?;
        assert_eq!(bounded["guardrails"]["result_byte_cap"], 4096);
        assert_ne!(bounded["plan_id"], default["plan_id"]);
        for (planned, expected) in [(2048, 2048), (8192, 4096)] {
            let options = QueryRunOptions {
                result_byte_cap: Some(planned),
                ..Default::default()
            };
            let plan = raw_execution_plan("demo", "SELECT 1", &options, &settings)
                .map_err(|e| e.message)?;
            assert_eq!(plan["guardrails"]["result_byte_cap"], expected);
            assert_eq!(plan["plan_id"] == bounded["plan_id"], expected == 4096);
        }
        assert!(planned_result_byte_cap(4096, Some(0)).is_err());
        Ok(())
    }

    #[test]
    fn raw_plan_resolves_options_without_reading_credentials_or_disclosing_binds()
    -> Result<(), String> {
        let read_keys = RefCell::new(Vec::new());
        let lookup = |name: &str| {
            read_keys.borrow_mut().push(name.to_owned());
            match name {
                "PLAN_BINDS" => {
                    Some(r#"{"1":{"type":"TEXT","value":"private filter value"}}"#.to_owned())
                }
                "FRANKEN_SNOWFLAKE_DEMO_DATABASE" => Some("DB".to_owned()),
                "FRANKEN_SNOWFLAKE_DEMO_SCHEMA" => Some("PUBLIC".to_owned()),
                "FRANKEN_SNOWFLAKE_DEMO_WAREHOUSE" => Some("PROFILE_WH".to_owned()),
                "FRANKEN_SNOWFLAKE_DEMO_ROLE" => Some("PROFILE_ROLE".to_owned()),
                "FRANKEN_SNOWFLAKE_DEMO_STATEMENT_TIMEOUT_SECONDS" => Some("120".to_owned()),
                "FRANKEN_SNOWFLAKE_DEMO_QUERY_TAG" => Some("profile-tag".to_owned()),
                _ => None,
            }
        };
        let options = QueryRunOptions {
            limit: Some("3".to_owned()),
            role: Some("RUN_ROLE".to_owned()),
            warehouse: Some("RUN_WH".to_owned()),
            statement_timeout: Some("25".to_owned()),
            bindings_env: Some("PLAN_BINDS".to_owned()),
            query_tag: Some("planned-tag".to_owned()),
            ..QueryRunOptions::default()
        };
        let sql = "SELECT 'a  b', ? -- preserve newline\nFROM \"Some Table\"";
        let plan = raw_execution_plan("demo", sql, &options, &lookup).map_err(|e| e.message)?;
        assert_eq!(plan["sql"], sql);
        assert_eq!(plan["session"]["warehouse"], "RUN_WH");
        assert_eq!(plan["session"]["role"], "RUN_ROLE");
        assert_eq!(plan["session"]["database"], "DB");
        assert_eq!(plan["guardrails"]["statement_timeout_seconds"], 25);
        assert_eq!(plan["guardrails"]["row_emit_cap"], 3);
        assert_eq!(plan["guardrails"]["row_limit_pushed_down"], false);
        assert_eq!(plan["query_tag"]["value"], "planned-tag");
        assert_eq!(
            plan["bindings"],
            json!({"1":{"type":"TEXT","value_redacted":true}})
        );
        assert!(!plan.to_string().contains("private filter value"));
        assert_eq!(plan["credentials_checked"], false);
        assert!(read_keys.borrow().iter().all(|key| {
            ![
                "ACCOUNT",
                "USER",
                "AUTH",
                "PAT",
                "PRIVATE_KEY_PEM",
                "OAUTH_BEARER",
            ]
            .iter()
            .any(|suffix| key.ends_with(suffix))
        }));

        let defaults = raw_execution_plan("demo", "SELECT 1", &QueryRunOptions::default(), &lookup)
            .map_err(|e| e.message)?;
        assert_eq!(defaults["guardrails"]["statement_timeout_seconds"], 120);
        assert_eq!(defaults["guardrails"]["row_emit_cap"], 1_000);
        assert_eq!(defaults["session"]["warehouse"], "PROFILE_WH");
        assert_eq!(defaults["query_tag"]["value"], "profile-tag");
        Ok(())
    }

    #[test]
    fn raw_plan_refuses_missing_or_surplus_bindings_without_disclosing_sql_or_values() {
        let secret = "private binding canary";
        let one = Some(json!({"1":{"type":"TEXT","value":secret}}).to_string());
        for (sql, bindings, expected, supplied) in [
            ("SELECT ? + ?", one.clone(), 2, 1),
            ("SELECT 'private SQL canary ?'", one.clone(), 0, 1),
            ("SELECT ?", None, 1, 0),
        ] {
            let options = QueryRunOptions {
                bindings_json: bindings,
                ..QueryRunOptions::default()
            };
            let err = raw_execution_plan("demo", sql, &options, &|_| panic!("provider access"))
                .expect_err("mismatched bindings");
            assert_eq!(err.code, SnowflakeErrorCode::UsageError);
            assert!(
                err.message
                    .contains(&format!("{expected} positional bind placeholders"))
            );
            assert!(err.message.contains(&format!("{supplied} binding values")));
            assert!(!err.message.contains(secret));
            assert!(!err.message.contains("private SQL canary"));
        }
        let options = QueryRunOptions {
            bindings_json: one,
            ..QueryRunOptions::default()
        };
        assert!(raw_execution_plan("demo", "SELECT $$?$$, ?", &options, &|_| None).is_ok());
    }

    #[test]
    fn raw_plan_identity_preserves_literal_whitespace_and_binding_values() -> Result<(), String> {
        let plan = |sql, value, limit| {
            let options = QueryRunOptions {
                limit: Some(limit),
                bindings_json: Some(json!({"1":{"type":"TEXT","value":value}}).to_string()),
                ..QueryRunOptions::default()
            };
            raw_execution_plan("demo", sql, &options, &|_| None).map_err(|e| e.message)
        };
        let original = plan("SELECT 'a  b', ?", "first", "5".to_owned())?;
        let repeated = plan("SELECT 'a  b', ?", "first", "5".to_owned())?;
        assert_eq!(original["plan_id"], repeated["plan_id"]);
        for different in [
            plan("SELECT 'a b', ?", "first", "5".to_owned())?,
            plan("SELECT 'a  b', ?", "second", "5".to_owned())?,
            plan("SELECT 'a  b', ?", "first", "6".to_owned())?,
        ] {
            assert_ne!(original["plan_id"], different["plan_id"]);
        }
        assert_eq!(
            original["query_tag"]["template"],
            "fsnow:query.run:<request_id>"
        );
        Ok(())
    }

    #[test]
    fn raw_plan_resolves_profile_timeout_and_tag_policies_like_execution() -> Result<(), String> {
        for (raw, timeout, source) in [
            (None, 60, "default"),
            (Some("invalid"), 60, "default"),
            (Some("4294967296"), 60, "default"),
            (Some("0"), 1, "profile"),
            (Some("999999"), 86_400, "profile"),
            (Some(" 5 "), 5, "profile"),
        ] {
            let plan = raw_execution_plan(
                "demo",
                "SELECT 1",
                &QueryRunOptions::default(),
                &|key| match key {
                    "FRANKEN_SNOWFLAKE_DEMO_STATEMENT_TIMEOUT_SECONDS" => raw.map(str::to_owned),
                    "FRANKEN_SNOWFLAKE_DEMO_QUERY_TAG" => Some(" off ".to_owned()),
                    _ => None,
                },
            )
            .map_err(|error| error.message)?;
            assert_eq!(plan["guardrails"]["statement_timeout_seconds"], timeout);
            assert_eq!(plan["guardrails"]["statement_timeout_source"], source);
            assert_eq!(plan["query_tag"]["mode"], "off");
        }
        let explicit = QueryRunOptions {
            query_tag: Some("off".to_owned()),
            ..Default::default()
        };
        let plan = raw_execution_plan("demo", "SELECT 1", &explicit, &|_| None)
            .map_err(|error| error.message)?;
        assert_eq!(plan["query_tag"]["mode"], "fixed");
        assert_eq!(plan["query_tag"]["value"], "off");
        let refused = raw_execution_plan("demo", "SELECT 1", &explicit, &|key| {
            (key == "FRANKEN_SNOWFLAKE_DEMO_QUERY_TAG").then(|| "invalid\ntag".to_owned())
        });
        assert!(matches!(refused, Err(error) if error.code == SnowflakeErrorCode::ProfileInvalid));
        Ok(())
    }

    #[test]
    fn raw_plan_rejects_invalid_values_before_any_provider_access() {
        let invalid_profile = raw_execution_plan(
            "demo $(printf changed)",
            "SELECT 1",
            &QueryRunOptions::default(),
            &|_| None,
        );
        assert!(
            matches!(invalid_profile, Err(error) if error.code == SnowflakeErrorCode::ProfileInvalid)
        );
        for options in [
            QueryRunOptions {
                limit: Some("0".to_owned()),
                ..Default::default()
            },
            QueryRunOptions {
                limit: Some("100001".to_owned()),
                ..Default::default()
            },
            QueryRunOptions {
                role: Some("ROLE; DROP".to_owned()),
                ..Default::default()
            },
            QueryRunOptions {
                warehouse: Some("bad warehouse".to_owned()),
                ..Default::default()
            },
            QueryRunOptions {
                statement_timeout: Some("0".to_owned()),
                ..Default::default()
            },
            QueryRunOptions {
                query_tag: Some("tag\nline".to_owned()),
                ..Default::default()
            },
            QueryRunOptions {
                bindings_env: Some("BAD-NAME".to_owned()),
                ..Default::default()
            },
            QueryRunOptions {
                bindings_env: Some("MISSING".to_owned()),
                ..Default::default()
            },
        ] {
            let result = raw_execution_plan("demo", "SELECT 1", &options, &|_| None);
            assert!(matches!(result, Err(error) if error.code == SnowflakeErrorCode::UsageError));
        }
    }

    #[test]
    fn statement_handle_validation_keeps_identifiers_out_of_url_syntax() {
        for valid in ["h1", "01b2c3d4-0000-abcd-0000-000000000001", "test_handle"] {
            assert!(validate_statement_handle(valid).is_ok());
        }
        assert!(validate_statement_handle(&"a".repeat(128)).is_ok());
        for invalid in [
            "",
            ".",
            "../h",
            "h/p",
            "h?p=1",
            "h#fragment",
            "h%2fp",
            "h\r\n",
            "h λ",
        ] {
            assert!(validate_statement_handle(invalid).is_err(), "{invalid:?}");
        }
        assert!(validate_statement_handle(&"a".repeat(129)).is_err());
    }

    #[test]
    fn fetch_offset_distinguishes_an_explicit_first_page_and_rejects_invalid_values()
    -> Result<(), String> {
        assert_eq!(
            parse_fetch_offset(None).map_err(|error| error.message)?,
            None
        );
        for (raw, expected) in [
            ("0", 0),
            ("100000", 100_000),
            ("9223372036854775807", i64::MAX as u64),
        ] {
            assert_eq!(
                parse_fetch_offset(Some(raw)).map_err(|error| error.message)?,
                Some(expected)
            );
        }
        for raw in [
            "",
            "-1",
            "+1",
            "1.5",
            "1e3",
            " 1",
            "1 ",
            "many",
            "9223372036854775808",
            "18446744073709551616",
        ] {
            assert!(
                matches!(parse_fetch_offset(Some(raw)), Err(error) if error.code == SnowflakeErrorCode::UsageError),
                "{raw:?}"
            );
        }
        Ok(())
    }

    #[test]
    fn observation_timeout_is_finite_and_separate_from_sql_timeout() -> Result<(), String> {
        assert_eq!(parse_wait_timeout(None).map_err(|error| error.message)?, 60);
        assert_eq!(
            parse_wait_timeout(Some("1")).map_err(|error| error.message)?,
            1
        );
        assert_eq!(
            parse_wait_timeout(Some("86400")).map_err(|error| error.message)?,
            86_400
        );
        for invalid in ["", "0", "86401", "-1", "4294967296", "1.5", "many"] {
            assert!(
                matches!(parse_wait_timeout(Some(invalid)), Err(error) if error.code == SnowflakeErrorCode::UsageError)
            );
        }
        Ok(())
    }

    #[test]
    fn numeric_bindings_preserve_wide_decimals_and_real_specials() -> Result<(), String> {
        for (kind, values) in [
            (
                "DECFLOAT",
                &[
                    "0",
                    "-0",
                    "+00123.4500",
                    ".5",
                    "5.",
                    "1.23e-40",
                    "1.2345678901234567890123456789012345678e1000",
                    "-1e-1000",
                    "1e-16383",
                    "1E+16384",
                    "  +0001.2300e+1000  ",
                ][..],
            ),
            (
                "REAL",
                &[
                    "1.7976931348623157e308",
                    "-1.25e-300",
                    "NaN",
                    "NAN",
                    "nan",
                    "inf",
                    "INF",
                    "-inf",
                    "-INF",
                ][..],
            ),
        ] {
            for value in values {
                let payload = json!({"1": {"type": kind, "value": value}}).to_string();
                let bindings = parse_bindings_payload(&payload).map_err(|error| error.message)?;
                let binding = bindings.get("1").ok_or("missing numeric binding")?;
                assert_eq!(binding.value_type, kind);
                assert_eq!(&binding.value, value, "preserve exact binding text");
            }
        }
        Ok(())
    }

    #[test]
    fn numeric_bindings_refuse_malformed_values_and_decfloat_specials() -> Result<(), String> {
        for kind in ["DECFLOAT", "REAL"] {
            for value in [
                "",
                " ",
                ".",
                "+",
                "-",
                "1e",
                "1e+",
                "1e-",
                "e12",
                "E",
                "--1",
                "+-1",
                "1e2e3",
                "1..2",
                "1_000",
                "0x10",
                "1,000",
                "1 2",
                "1e+private-numeric-binding",
            ] {
                let payload = json!({"1": {"type": kind, "value": value}}).to_string();
                let error = parse_bindings_payload(&payload)
                    .err()
                    .ok_or("malformed numeric binding accepted")?;
                assert_eq!(error.code, SnowflakeErrorCode::UsageError);
                assert!(!error.message.contains("private-numeric-binding"));
            }
        }
        for value in [
            "NaN", "NAN", "nan", "inf", "-inf", "INF", "-INF", "+inf", "Infinity",
        ] {
            let payload = json!({"1": {"type": "DECFLOAT", "value": value}}).to_string();
            let error = parse_bindings_payload(&payload)
                .err()
                .ok_or("DECFLOAT special accepted")?;
            assert!(
                error
                    .message
                    .contains("decimal or scientific-notation number")
            );
        }
        assert!(check_binding("REAL", "1e1000").is_err());
        assert!(check_binding("REAL", "-1e1000").is_err());
        Ok(())
    }

    #[test]
    fn wide_decimal_bindings_keep_distinct_raw_plan_identity() -> Result<(), String> {
        let plan = |value: &str| {
            let options = QueryRunOptions {
                bindings_json: Some(json!({"1": {"type": "DECFLOAT", "value": value}}).to_string()),
                ..Default::default()
            };
            raw_execution_plan("demo", "SELECT ?", &options, &|_| None)
                .map_err(|error| error.message)
        };
        let first_value = "1.2345678901234567890123456789012345678e1000";
        let second_value = "1.2345678901234567890123456789012345679e1000";
        let first = plan(first_value)?;
        let second = plan(second_value)?;
        assert_ne!(first["plan_id"], second["plan_id"]);
        assert_eq!(first["binding_count"], 1);
        assert_eq!(first["bindings"]["1"]["type"], "DECFLOAT");
        assert_eq!(first["bindings"]["1"]["value_redacted"], true);
        assert!(!first.to_string().contains(first_value));
        assert!(!second.to_string().contains(second_value));
        Ok(())
    }

    #[test]
    fn malformed_bindings_never_echo_values_or_accept_noncanonical_positions() {
        for payload in [
            r#"{"1":{"type":{"secret":"private filter value"},"value":"x"}}"#,
            r#"{"1":{"type":"TEXT","value":{"secret":"private filter value"}}}"#,
            r#"{"01":{"type":"TEXT","value":"private filter value"}}"#,
            r#"{"2":{"type":"TEXT","value":"private filter value"}}"#,
            r#"{"1":{"type":"private filter value","value":"x"}}"#,
        ] {
            let result = parse_bindings_payload(payload);
            assert!(result.is_err(), "malformed bindings must be refused");
            if let Err(error) = result {
                assert!(
                    !error.message.contains("private filter value"),
                    "{}",
                    error.message
                );
            }
        }
    }
}
