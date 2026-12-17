//! Shared selection of a bearer credential handle for offline and live callers.
use franken_snowflake_core::error::{SnowflakeError, SnowflakeErrorCode};

pub(crate) struct BearerHandle {
    pub(crate) key: &'static str,
    #[cfg_attr(not(feature = "live"), allow(dead_code))]
    pub(crate) is_file: bool,
}

/// When neither source is set, retain the direct handle so the caller can
/// report it alongside other missing profile settings. Never read the token.
pub(crate) fn resolve(
    prefix: &str,
    lane: &str,
    present: impl Fn(&str) -> bool,
) -> Result<Option<BearerHandle>, SnowflakeError> {
    let (direct, file) = match lane {
        "pat" | "programmatic_access_token" => ("PAT", "PAT_FILE"),
        "oauth" | "oauth_bearer" | "oauth_bearer_token" => ("OAUTH_BEARER", "OAUTH_BEARER_FILE"),
        _ => return Ok(None),
    };
    let has_file = present(&format!("{prefix}_{file}"));
    if has_file && present(&format!("{prefix}_{direct}")) {
        return Err(SnowflakeError::new(
            SnowflakeErrorCode::ProfileInvalid,
            format!("set only one bearer credential source: {prefix}_{direct} or {prefix}_{file}"),
        ));
    }
    Ok(Some(BearerHandle {
        key: if has_file { file } else { direct },
        is_file: has_file,
    }))
}

pub(crate) fn from_env(prefix: &str, lane: &str) -> Result<Option<BearerHandle>, SnowflakeError> {
    resolve(prefix, lane, |key| {
        std::env::var_os(key).is_some_and(|v| !v.is_empty())
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn mounted_and_direct_handles_are_exclusive_for_each_bearer_lane() {
        for (lane, direct, file) in [
            ("pat", "PAT", "PAT_FILE"),
            ("oauth", "OAUTH_BEARER", "OAUTH_BEARER_FILE"),
        ] {
            for (configured, expected) in
                [(None, direct), (Some(direct), direct), (Some(file), file)]
            {
                let choice = resolve("TEST", lane, |name| {
                    configured == name.strip_prefix("TEST_")
                })
                .unwrap()
                .unwrap();
                assert_eq!(choice.key, expected);
                assert_eq!(choice.is_file, expected == file);
            }
            assert!(resolve("TEST", lane, |_| true).is_err());
        }
        assert!(resolve("TEST", "jwt", |_| panic!()).unwrap().is_none());
    }
}
