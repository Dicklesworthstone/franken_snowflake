//! Read existing local artifacts through a directory handle. Sandboxed reads
//! open each component relative to its parent and never follow links.
use std::io::{self, Read};
use std::path::{Component, Path};

use cap_fs_ext::{DirExt, FollowSymlinks, OpenOptionsFollowExt, OpenOptionsSyncExt};
use cap_std::fs::{Dir, OpenOptions};
use franken_snowflake_export::ContentAddress;

#[derive(Debug, PartialEq, Eq)]
pub(super) enum Verification {
    Match,
    LengthMismatch,
    DigestMismatch,
}

pub(super) fn verify_file(
    path: &Path,
    data_dir: Option<&Path>,
    expected: &ContentAddress,
) -> io::Result<Verification> {
    let invalid = |message| io::Error::new(io::ErrorKind::InvalidInput, message);
    let name = path
        .file_name()
        .ok_or_else(|| invalid("expected an artifact filename"))?;
    let parent = path.parent().unwrap_or(Path::new(""));
    let dir = if let Some(data_dir) = data_dir {
        let mut dir = Dir::open_ambient_dir(data_dir, cap_std::ambient_authority())?
            .open_dir_nofollow("exports")?;
        for component in parent.components() {
            match component {
                Component::Normal(name) => dir = dir.open_dir_nofollow(name)?,
                Component::CurDir => {}
                _ => {
                    return Err(invalid(
                        "expected a relative path inside the exports directory",
                    ));
                }
            }
        }
        dir
    } else {
        Dir::open_ambient_dir(
            if parent.as_os_str().is_empty() {
                Path::new(".")
            } else {
                parent
            },
            cap_std::ambient_authority(),
        )?
    };
    let mut options = OpenOptions::new();
    options.read(true).follow(FollowSymlinks::No).nonblock(true);
    let file = dir.open_with(name, &options)?;
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(invalid("expected a regular export file"));
    }
    if meta.len() != expected.byte_len {
        return Ok(Verification::LengthMismatch);
    }

    // An artifact may grow after the metadata check. One extra byte detects
    // that change without chasing a continuously appended file.
    let actual = ContentAddress::blake3_reader(file.take(expected.byte_len.saturating_add(1)))?;
    if actual.byte_len != expected.byte_len {
        Ok(Verification::LengthMismatch)
    } else if actual.digest_hex != expected.digest_hex {
        Ok(Verification::DigestMismatch)
    } else {
        Ok(Verification::Match)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn verifies_encoded_bytes_and_limits_sandbox_reads() -> io::Result<()> {
        let data = std::env::temp_dir().join(format!(
            "fsnow-verify-{}-{:?}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let exports = data.join("exports");
        std::fs::create_dir_all(exports.join("nested"))?;
        let payload = b"\x1f\x8bencoded bytes";
        let address = ContentAddress::blake3(payload);
        let path = Path::new("nested/report.gz");
        let target = exports.join(path);
        std::fs::write(&target, payload)?;
        assert_eq!(
            verify_file(path, Some(&data), &address)?,
            Verification::Match
        );
        std::fs::write(&target, vec![0; payload.len()])?;
        assert_eq!(
            verify_file(path, Some(&data), &address)?,
            Verification::DigestMismatch
        );
        std::fs::write(&target, b"")?;
        assert_eq!(
            verify_file(path, Some(&data), &address)?,
            Verification::LengthMismatch
        );
        assert_eq!(
            verify_file(&target, None, &ContentAddress::blake3(b""))?,
            Verification::Match
        );
        assert!(verify_file(&target, Some(&data), &address).is_err());
        assert!(verify_file(Path::new("../report"), Some(&data), &address).is_err());
        assert!(verify_file(Path::new("nested"), Some(&data), &address).is_err());
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(exports.join("nested"), exports.join("linked"))?;
            std::os::unix::fs::symlink(&target, exports.join("linked-file"))?;
            assert!(verify_file(Path::new("linked/report.gz"), Some(&data), &address).is_err());
            assert!(verify_file(Path::new("linked-file"), Some(&data), &address).is_err());
        }
        std::fs::remove_dir_all(data)
    }
}
