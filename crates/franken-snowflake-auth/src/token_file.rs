//! Bounded reads of rotating credentials mounted by the workload.
use std::io::Read;
use std::path::Path;

use crate::{AuthError, AuthLane, ReauthDecision, SecretValue, opaque_credential_handle};

pub(super) const MAX_BYTES: usize = 64 * 1024;

pub(super) enum ReadError {
    Io,
    NotRegular,
    TooLarge,
    InvalidUtf8,
}

impl ReadError {
    pub(super) fn reason(&self) -> &'static str {
        match self {
            Self::Io => "cannot open or read credential file",
            Self::NotRegular => "credential source is not a regular file",
            Self::TooLarge => "credential file exceeds the 64 KiB limit",
            Self::InvalidUtf8 => "credential file is not UTF-8",
        }
    }
}

pub(super) fn read(path: &Path) -> Result<String, ReadError> {
    // Follow the symlinks used by atomic secret mounts. Check both the path
    // and the opened file, and bound the read even if the file grows.
    if !path.metadata().map_err(|_| ReadError::Io)?.is_file() {
        return Err(ReadError::NotRegular);
    }
    let file = std::fs::File::open(path).map_err(|_| ReadError::Io)?;
    if !file.metadata().map_err(|_| ReadError::Io)?.is_file() {
        return Err(ReadError::NotRegular);
    }
    let mut bytes = Vec::new();
    file.take(MAX_BYTES as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| ReadError::Io)?;
    if bytes.len() > MAX_BYTES {
        return Err(ReadError::TooLarge);
    }
    String::from_utf8(bytes).map_err(|_| ReadError::InvalidUtf8)
}

pub(super) fn bearer(path: &str) -> Result<SecretValue, AuthError> {
    let invalid = |reason| AuthError::TokenFile {
        handle: opaque_credential_handle("file", path),
        reason,
    };
    let contents = read(Path::new(path)).map_err(|err| invalid(err.reason()))?;
    let trimmed = contents.trim_end_matches(['\r', '\n']);
    if trimmed.is_empty() || !trimmed.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(invalid("expected one nonempty bearer token"));
    }
    SecretValue::new(trimmed)
}

pub(super) fn reload(path: &str, current: &mut SecretValue, lane: AuthLane) -> ReauthDecision {
    let reason = match bearer(path) {
        Ok(next) if next != *current => {
            *current = next;
            return ReauthDecision::BearerRotated;
        }
        Ok(_) => "mounted token is unchanged".to_owned(),
        Err(err) => err.to_string(),
    };
    ReauthDecision::ReauthRequired {
        lane,
        credential_handle: Some(opaque_credential_handle("file", path)),
        reason,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{AuthProfile, ProcessSecretResolver, SecretSource, SnowflakeAuth};

    #[test]
    fn both_lanes_reload_changed_files_and_refuse_unchanged_or_bad_replacements() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("private-test-path");
        let source = SecretSource::token_file(path.to_str().unwrap()).unwrap();
        for profile in [
            AuthProfile::pat(source.clone()),
            AuthProfile::oauth_bearer(source.clone()),
        ] {
            std::fs::write(&path, "first-token\r\n").unwrap();
            let mut auth = profile
                .resolve(&ProcessSecretResolver, "account", "user")
                .unwrap();
            assert_eq!(
                auth.headers_at(0).unwrap().authorization_value(),
                "Bearer first-token"
            );
            assert!(matches!(
                auth.on_unauthorized_mid_poll(0),
                ReauthDecision::ReauthRequired { .. }
            ));
            let replacement = dir.path().join("replacement");
            std::fs::write(&replacement, "second-token\n").unwrap();
            #[cfg(windows)]
            std::fs::remove_file(&path).unwrap();
            std::fs::rename(replacement, &path).unwrap();
            assert_eq!(
                auth.on_unauthorized_mid_poll(1),
                ReauthDecision::BearerRotated
            );
            assert_eq!(
                auth.headers_at(1).unwrap().authorization_value(),
                "Bearer second-token"
            );
            for invalid in [
                Vec::new(),
                vec![0xff],
                b"private-test-secret\nnext".to_vec(),
                vec![b'x'; MAX_BYTES + 1],
            ] {
                std::fs::write(&path, invalid).unwrap();
                let error = source.resolve(&ProcessSecretResolver).unwrap_err();
                assert!(!error.to_string().contains("private-test"));
                assert_eq!(error.stable_code(), "FSNOW-2003");
                assert!(matches!(
                    auth.on_unauthorized_mid_poll(2),
                    ReauthDecision::ReauthRequired { .. }
                ));
            }
        }
        assert!(!format!("{source:?}").contains("private-test"));
        assert!(
            !serde_json::to_string(&source)
                .unwrap()
                .contains("private-test")
        );
    }

    #[cfg(unix)]
    #[test]
    fn rereads_the_target_of_a_rotated_projection_symlink() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("current");
        for (name, token) in [("version1", "first"), ("version2", "next")] {
            std::fs::write(dir.path().join(name), token).unwrap();
        }
        std::os::unix::fs::symlink("version1", &path).unwrap();
        let handle = path.to_str().unwrap();
        let mut current = bearer(handle).unwrap();
        let replacement = dir.path().join("new-link");
        std::os::unix::fs::symlink("version2", &replacement).unwrap();
        std::fs::rename(replacement, &path).unwrap();
        assert_eq!(
            reload(handle, &mut current, AuthLane::OAuthBearer),
            ReauthDecision::BearerRotated
        );
        assert_eq!(current.expose_secret(), "next");
    }
}
