//! Shared, credential-free configuration for documented SQL API workload identity.
//!
//! Provider attestations are supplied by the workload through one environment
//! handle or a rotating token file. This module never reads token contents and
//! never configures an OAuth exchange endpoint.

use franken_snowflake_core::error::{SnowflakeError, SnowflakeErrorCode};

pub(crate) const TOKEN_SOURCES: &[&str] = &[
    "WIF_TOKEN",
    "WIF_TOKEN_FILE",
    "OIDC_TOKEN",
    "OIDC_TOKEN_FILE",
];

pub(crate) struct WifConfig {
    pub(crate) provider: String,
    pub(crate) source_handle: String,
    pub(crate) source_file: Option<String>,
    pub(crate) refresh_before_expiry_seconds: u64,
}

pub(crate) fn is_wif_lane(lane: &str) -> bool {
    matches!(
        lane,
        "workload_identity" | "workload_identity_federation" | "oidc"
    )
}

/// Read non-secret settings and inspect token-handle presence only. Keeping
/// these operations separate lets offline diagnostics prove that no token
/// contents were read while applying exactly the live configuration rules.
pub(crate) fn resolve(
    prefix: &str,
    setting: &impl Fn(&str) -> Option<String>,
    present: &impl Fn(&str) -> bool,
) -> Result<WifConfig, SnowflakeError> {
    let name = |suffix: &str| format!("{prefix}_{suffix}");
    let invalid = |message| SnowflakeError::new(SnowflakeErrorCode::ProfileInvalid, message);
    let missing = |message| SnowflakeError::new(SnowflakeErrorCode::CredentialMissing, message);
    for suffix in [
        "OIDC_TOKEN_URL",
        "TOKEN_URL",
        "OIDC_SCOPE",
        "OIDC_CLIENT_ID",
        "OIDC_REFRESH_BEFORE_EXPIRY_SECONDS",
    ] {
        if present(&name(suffix)) {
            return Err(invalid(format!(
                "{} is a legacy token-exchange setting; remove it. SQL API workload identity sends the provider token directly. Use {} for the refresh window.",
                name(suffix),
                name("WIF_REFRESH_BEFORE_EXPIRY_SECONDS"),
            )));
        }
    }
    let provider = setting(&name("WIF_PROVIDER"))
        .map(|value| value.trim().to_ascii_lowercase())
        .filter(|value| !value.is_empty())
        .ok_or_else(|| {
            invalid(format!(
                "{} is required (aws, azure, gcp, or oidc)",
                name("WIF_PROVIDER")
            ))
        })?;
    if !matches!(provider.as_str(), "aws" | "azure" | "gcp" | "oidc") {
        return Err(invalid(format!(
            "{} must be aws, azure, gcp, or oidc",
            name("WIF_PROVIDER")
        )));
    }
    let sources: Vec<_> = TOKEN_SOURCES
        .iter()
        .copied()
        .filter(|suffix| present(&name(suffix)))
        .collect();
    let suffix = match sources.as_slice() {
        [source] => *source,
        [] => {
            return Err(missing(format!(
                "set one provider-token source: {} or {} (the OIDC_TOKEN/OIDC_TOKEN_FILE aliases are also accepted)",
                name("WIF_TOKEN"),
                name("WIF_TOKEN_FILE"),
            )));
        }
        _ => {
            return Err(invalid(format!(
                "profile {prefix} sets multiple workload identity token sources; keep exactly one of WIF_TOKEN, WIF_TOKEN_FILE, OIDC_TOKEN, or OIDC_TOKEN_FILE"
            )));
        }
    };
    let source_handle = name(suffix);
    let source_file = if suffix.ends_with("_FILE") {
        Some(
            setting(&source_handle)
                .map(|value| value.trim().to_owned())
                .filter(|value| !value.is_empty())
                .ok_or_else(|| missing(format!("{source_handle} must name a token file")))?,
        )
    } else {
        None
    };
    let refresh_before_expiry_seconds = match setting(&name("WIF_REFRESH_BEFORE_EXPIRY_SECONDS"))
        .map(|value| value.trim().to_owned())
        .filter(|value| !value.is_empty())
    {
        None => 60,
        Some(value) => value
            .parse::<u64>()
            .ok()
            .filter(|seconds| *seconds <= 3_600)
            .ok_or_else(|| {
                invalid(format!(
                    "{} must be a whole number from 0 through 3600",
                    name("WIF_REFRESH_BEFORE_EXPIRY_SECONDS")
                ))
            })?,
    };
    Ok(WifConfig {
        provider,
        source_handle,
        source_file,
        refresh_before_expiry_seconds,
    })
}

pub(crate) fn from_env(prefix: &str) -> Result<WifConfig, SnowflakeError> {
    resolve(prefix, &|name| std::env::var(name).ok(), &|name| {
        std::env::var_os(name).is_some_and(|value| !value.is_empty())
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    fn config(entries: &[(&str, &str)]) -> Result<WifConfig, SnowflakeError> {
        let settings: BTreeMap<_, _> = entries.iter().copied().collect();
        resolve(
            "TEST",
            &|name| {
                settings
                    .get(name.strip_prefix("TEST_")?)
                    .map(|value| (*value).to_owned())
            },
            &|name| settings.contains_key(name.strip_prefix("TEST_").unwrap_or(name)),
        )
    }

    #[test]
    fn provider_sources_are_explicit_and_token_values_are_never_read() {
        for provider in ["aws", "azure", "gcp", "oidc"] {
            for source in ["WIF_TOKEN", "OIDC_TOKEN"] {
                let parsed = resolve(
                    "TEST",
                    &|name| match name {
                        "TEST_WIF_PROVIDER" => Some(provider.to_owned()),
                        "TEST_WIF_REFRESH_BEFORE_EXPIRY_SECONDS" => None,
                        _ => panic!("attempted to read credential contents from {name}"),
                    },
                    &|name| name == format!("TEST_{source}"),
                )
                .expect("valid direct attestation configuration");
                assert_eq!(parsed.provider, provider);
                assert_eq!(parsed.source_handle, format!("TEST_{source}"));
                assert!(parsed.source_file.is_none());
                assert_eq!(parsed.refresh_before_expiry_seconds, 60);
            }
        }
        for source in ["WIF_TOKEN_FILE", "OIDC_TOKEN_FILE"] {
            let parsed = config(&[
                ("WIF_PROVIDER", " OIDC "),
                (source, "/run/identity/token"),
                ("WIF_REFRESH_BEFORE_EXPIRY_SECONDS", "30"),
            ])
            .expect("projected token file");
            assert_eq!(parsed.provider, "oidc");
            assert_eq!(parsed.source_file.as_deref(), Some("/run/identity/token"));
            assert_eq!(parsed.refresh_before_expiry_seconds, 30);
        }
    }

    #[test]
    fn ambiguous_sources_and_legacy_exchange_configuration_are_refused() {
        for entries in [
            vec![("WIF_TOKEN", "secret")],
            vec![("WIF_PROVIDER", "oidc")],
            vec![("WIF_PROVIDER", "unknown"), ("WIF_TOKEN", "secret")],
            vec![
                ("WIF_PROVIDER", "oidc"),
                ("WIF_TOKEN", "secret"),
                ("WIF_TOKEN_FILE", "/token"),
            ],
            vec![
                ("WIF_PROVIDER", "oidc"),
                ("WIF_TOKEN", "secret"),
                ("OIDC_TOKEN", "other-secret"),
            ],
            vec![
                ("WIF_PROVIDER", "oidc"),
                ("WIF_TOKEN", "secret"),
                ("OIDC_TOKEN_URL", "https://untrusted.invalid"),
            ],
            vec![
                ("WIF_PROVIDER", "oidc"),
                ("WIF_TOKEN", "secret"),
                ("TOKEN_URL", "https://untrusted.invalid"),
            ],
            vec![
                ("WIF_PROVIDER", "oidc"),
                ("WIF_TOKEN", "secret"),
                ("OIDC_SCOPE", "scope"),
            ],
            vec![
                ("WIF_PROVIDER", "oidc"),
                ("WIF_TOKEN", "secret"),
                ("OIDC_CLIENT_ID", "client"),
            ],
            vec![
                ("WIF_PROVIDER", "oidc"),
                ("WIF_TOKEN", "secret"),
                ("WIF_REFRESH_BEFORE_EXPIRY_SECONDS", "3601"),
            ],
            vec![
                ("WIF_PROVIDER", "oidc"),
                ("WIF_TOKEN", "secret"),
                ("WIF_REFRESH_BEFORE_EXPIRY_SECONDS", "-1"),
            ],
        ] {
            let error = match config(&entries) {
                Ok(_) => panic!("invalid configuration accepted"),
                Err(error) => error,
            };
            assert!(!error.message.contains("secret"));
            assert!(!error.message.contains("https://untrusted.invalid"));
        }
    }
}
