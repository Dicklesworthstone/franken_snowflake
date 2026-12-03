//! Output-path safety for `export run` and the MCP `export_run` tool.
//!
//! Before 2026-09-24 the export wrote with `std::fs::write(out)`: any path,
//! silently overwriting existing files and following symlinks. Through MCP the
//! `out` argument is caller-controlled, so an agent (or, with the HTTP transport
//! unprotected, a web page) could write query-controlled bytes anywhere the user
//! can, e.g. append-shaped content to `~/.ssh/authorized_keys`.
//!
//! Rules:
//! - Never overwrite implicitly: completed new files are published with an
//!   atomic hard link that refuses an existing destination; `--overwrite`
//!   replaces only a regular, non-symlink file with an atomic rename.
//! - Each export writes to its own create-new temp file in the same directory.
//!   Aborting an export only removes that file, never the destination.
//! - Destination names beginning with `.fsnow-tmp-` are reserved for these temps.
//! - Never write through a symlink at the target.
//! - Sandbox mode (the MCP tool always requests it): `out` must be a relative
//!   path without `..` or a drive/root prefix, resolved under
//!   `<data_dir>/exports`, and no component of it may be a symlink.

use std::io::Write;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

/// A validated export destination.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ExportTarget {
    pub path: PathBuf,
    pub overwrite: bool,
}

/// Resolve and validate `out`. In sandbox mode `sandbox_root` is the directory
/// the path must stay inside (created if missing).
///
/// # Errors
/// A message naming the rule the path broke.
pub fn resolve_out(
    out: &str,
    sandbox_root: Option<&Path>,
    overwrite: bool,
) -> Result<ExportTarget, String> {
    let out = out.trim();
    if out.is_empty() {
        return Err("`--out` is empty".to_owned());
    }
    let path = match sandbox_root {
        None => PathBuf::from(out),
        Some(root) => confined_path(out, root)?,
    };
    let target = ExportTarget { path, overwrite };
    validate_target(&target)?;
    Ok(target)
}

/// Check again at open and publication: a previously validated destination may
/// have appeared or changed while another export was running.
fn validate_target(target: &ExportTarget) -> Result<(), String> {
    let path = &target.path;
    if path.file_name().is_some_and(|name| {
        name.to_string_lossy()
            .to_ascii_lowercase()
            .starts_with(".fsnow-tmp-")
    }) {
        return Err(format!(
            "`{}` uses the reserved temporary export prefix `.fsnow-tmp-`; choose another destination name",
            path.display()
        ));
    }
    match std::fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(format!(
                    "refusing to write through the symlink `{}`",
                    path.display()
                ));
            }
            if !meta.is_file() {
                return Err(format!(
                    "`{}` exists and is not a regular file",
                    path.display()
                ));
            }
            if !target.overwrite {
                return Err(format!(
                    "`{}` already exists; pass --overwrite to replace it",
                    path.display()
                ));
            }
            Ok(())
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(format!("cannot inspect `{}`: {error}", path.display())),
    }
}

fn confined_path(out: &str, root: &Path) -> Result<PathBuf, String> {
    let relative = Path::new(out);
    let mut parts = Vec::new();
    for component in relative.components() {
        match component {
            Component::Normal(part) => parts.push(part.to_owned()),
            Component::CurDir => {}
            Component::ParentDir => {
                return Err(
                    "`out` may not contain `..` (it is confined to the export directory)"
                        .to_owned(),
                );
            }
            Component::RootDir | Component::Prefix(_) => {
                return Err(format!(
                    "`out` must be a path relative to the export directory `{}`; absolute and drive paths are refused",
                    root.display()
                ));
            }
        }
    }
    let Some(file_name) = parts.pop() else {
        return Err("`out` names no file".to_owned());
    };
    std::fs::create_dir_all(root).map_err(|error| {
        format!(
            "cannot create the export directory `{}`: {error}",
            root.display()
        )
    })?;
    let canonical_root = root
        .canonicalize()
        .map_err(|error| format!("cannot resolve the export directory: {error}"))?;
    // Walk the parent components, refusing symlinks and creating directories.
    let mut current = canonical_root.clone();
    for part in parts {
        current.push(part);
        match std::fs::symlink_metadata(&current) {
            Ok(meta) if meta.file_type().is_symlink() => {
                return Err(format!(
                    "`out` passes through the symlink `{}`; symlinks are refused inside the export directory",
                    current.display()
                ));
            }
            Ok(meta) if !meta.is_dir() => {
                return Err(format!("`{}` is not a directory", current.display()));
            }
            Ok(_) => {}
            Err(_) => std::fs::create_dir(&current)
                .map_err(|error| format!("cannot create `{}`: {error}", current.display()))?,
        }
    }
    let parent = current
        .canonicalize()
        .map_err(|error| format!("cannot resolve `{}`: {error}", current.display()))?;
    if !parent.starts_with(&canonical_root) {
        return Err("`out` escapes the export directory".to_owned());
    }
    Ok(parent.join(file_name))
}

/// Write `bytes` using the same temporary-file ownership and atomic publication
/// as a streaming export.
///
/// # Errors
/// A destination validation, write, sync or publication failure.
#[cfg(test)]
pub fn write_artifact(target: &ExportTarget, bytes: &[u8]) -> Result<(), String> {
    let mut artifact = open_artifact(target)?;
    franken_snowflake_export::ExportByteSink::write_chunk(&mut artifact, bytes)
        .map_err(|error| error.to_string())?;
    artifact.commit()
}

/// A streaming export file (reality-check bead E5). Each attempt writes to a
/// private temporary file beside the destination. Only [`ArtifactFile::commit_with_checkpoint`]
/// publishes completed bytes; dropping an attempt removes only its own temp.
///
/// Without `--overwrite`, publication uses a hard link that atomically refuses
/// an existing destination, including one created while the export was running.
/// The destination filesystem must support hard links. With `--overwrite`,
/// concurrent exports publish complete files with the last successful rename
/// winning. No attempt reserves or removes the destination during rollback.
pub struct ArtifactFile {
    temp: Option<PathBuf>,
    target: ExportTarget,
    file: Option<std::io::BufWriter<std::fs::File>>,
}

static NEXT_TEMP_ID: AtomicU64 = AtomicU64::new(0);

fn create_temp_file(target: &Path) -> Result<(PathBuf, std::fs::File), String> {
    // A process-wide sequence separates overlapping attempts. create_new also
    // prevents ownership of a stale file after PID reuse; retry such collisions.
    // Keep the temp name short so a valid long destination name still works.
    for _ in 0..128 {
        let id = NEXT_TEMP_ID.fetch_add(1, Ordering::Relaxed);
        let temp = target.with_file_name(format!(".fsnow-tmp-{}-{id}", std::process::id()));
        if temp == target {
            continue;
        }
        match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temp)
        {
            Ok(file) => return Ok((temp, file)),
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(error) => {
                return Err(format!(
                    "cannot create a temporary export file beside `{}`: {error}",
                    target.display()
                ));
            }
        }
    }
    Err(format!(
        "cannot create a unique temporary export file beside `{}` after 128 attempts",
        target.display()
    ))
}

/// Open a streaming export for `target`.
///
/// # Errors
/// The target exists without `--overwrite`, is unsafe, or a temp cannot be created.
pub fn open_artifact(target: &ExportTarget) -> Result<ArtifactFile, String> {
    validate_target(target)?;
    let (temp, file) = create_temp_file(&target.path)?;
    // Construct the cleanup owner only after create_new succeeds. A failed
    // attempt must never remove a temp belonging to another writer.
    Ok(ArtifactFile {
        temp: Some(temp),
        target: target.clone(),
        file: Some(std::io::BufWriter::new(file)),
    })
}

impl ArtifactFile {
    /// Flush, sync and atomically publish the completed temporary file.
    ///
    /// # Errors
    /// A flush, sync, destination validation or publication failure. Only this
    /// attempt's temp is removed on failure; an existing destination is retained.
    #[cfg(test)]
    pub fn commit(self) -> Result<(), String> {
        self.commit_with_checkpoint(|| Ok(()))
    }

    /// Flush and sync the complete file, then let the caller check its local
    /// cancellation/deadline immediately before the atomic publication. A
    /// rejected checkpoint leaves the destination untouched and removes only
    /// this attempt's temporary artifact on drop.
    pub fn commit_with_checkpoint(
        mut self,
        checkpoint: impl FnOnce() -> Result<(), String>,
    ) -> Result<(), String> {
        let Some(writer) = self.file.take() else {
            return Err("the export file was already closed".to_owned());
        };
        let file = writer
            .into_inner()
            .map_err(|error| error.error().to_string())?;
        file.sync_all().map_err(|error| error.to_string())?;
        drop(file);
        validate_target(&self.target)?;
        let Some(temp) = self.temp.as_ref() else {
            return Err("the export temporary file was already published".to_owned());
        };
        checkpoint()?;
        if self.target.overwrite {
            std::fs::rename(temp, &self.target.path).map_err(|error| error.to_string())?;
            self.temp = None;
        } else {
            // Unlike rename, hard_link cannot replace a destination created
            // after validation. Both paths are on the same filesystem. Never
            // fall back to a copy that could expose a partial or overwritten file.
            std::fs::hard_link(temp, &self.target.path).map_err(|error| {
                format!(
                    "cannot publish export `{}` without overwriting it (the destination filesystem must support hard links): {error}",
                    self.target.path.display()
                )
            })?;
            // Drop removes our remaining temp link; the published link survives.
        }
        Ok(())
    }
}

impl Drop for ArtifactFile {
    /// Close the writer before unlinking for Windows, then remove only the temp
    /// this attempt successfully created. The destination is never a rollback target.
    fn drop(&mut self) {
        drop(self.file.take());
        if let Some(temp) = self.temp.take() {
            let _ = std::fs::remove_file(temp);
        }
    }
}

impl franken_snowflake_export::ExportByteSink for ArtifactFile {
    fn write_chunk(&mut self, chunk: &[u8]) -> franken_snowflake_export::ExportResult<()> {
        let Some(writer) = self.file.as_mut() else {
            return Err(franken_snowflake_export::ExportError::Sink {
                message: "the export file is closed".to_owned(),
            });
        };
        writer
            .write_all(chunk)
            .map_err(|error| franken_snowflake_export::ExportError::Sink {
                message: error.to_string(),
            })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cancelled_publication_checks_the_flushed_file_and_preserves_destination()
    -> Result<(), String> {
        use franken_snowflake_export::ExportByteSink as _;
        let dir = scratch("cancel-publication");
        let path = dir.join("result.csv");
        std::fs::write(&path, b"previous artifact").map_err(|error| error.to_string())?;
        let target = resolve_out(&path.to_string_lossy(), None, true)?;
        let mut file = open_artifact(&target)?;
        file.write_chunk(b"complete new artifact")
            .map_err(|error| error.to_string())?;
        let mut checkpoint_called = false;
        let result = file.commit_with_checkpoint(|| {
            checkpoint_called = true;
            assert_eq!(
                std::fs::read(&path).map_err(|error| error.to_string())?,
                b"previous artifact"
            );
            let temp = std::fs::read_dir(&dir)
                .map_err(|error| error.to_string())?
                .filter_map(Result::ok)
                .find(|entry| entry.file_name().to_string_lossy().contains("fsnow-tmp"))
                .ok_or("pending artifact missing at publication checkpoint")?;
            // This small buffered write is visible only after commit flushes it.
            assert_eq!(
                std::fs::read(temp.path()).map_err(|error| error.to_string())?,
                b"complete new artifact"
            );
            Err("cancelled at publication boundary".to_owned())
        });
        assert!(checkpoint_called);
        assert_eq!(result, Err("cancelled at publication boundary".to_owned()));
        assert_eq!(
            std::fs::read(&path).map_err(|error| error.to_string())?,
            b"previous artifact"
        );
        assert_eq!(
            std::fs::read_dir(&dir)
                .map_err(|error| error.to_string())?
                .count(),
            1
        );
        Ok(())
    }

    /// Reality-check bead E5: a committed streaming export becomes the target;
    /// an uncommitted one leaves neither the target nor a temporary file, and
    /// an existing target still needs --overwrite.
    #[test]
    fn streaming_artifacts_commit_or_leave_nothing() -> Result<(), String> {
        use franken_snowflake_export::ExportByteSink as _;
        let dir = scratch("stream");
        let path = dir.join("s.csv");
        let target = resolve_out(&path.to_string_lossy(), None, false)?;
        let mut file = open_artifact(&target)?;
        file.write_chunk(b"a\n").map_err(|e| e.to_string())?;
        file.commit()?;
        assert_eq!(std::fs::read(&path).map_err(|e| e.to_string())?, b"a\n");
        // Without --overwrite the existing target is refused up front.
        assert!(open_artifact(&target).is_err());

        let other = dir.join("t.csv");
        let target = resolve_out(&other.to_string_lossy(), None, false)?;
        let mut file = open_artifact(&target)?;
        file.write_chunk(b"partial\n").map_err(|e| e.to_string())?;
        drop(file);
        assert!(!other.exists(), "an uncommitted export leaves no target");
        let leftovers: Vec<_> = std::fs::read_dir(&dir)
            .map_err(|e| e.to_string())?
            .flatten()
            .filter(|entry| entry.file_name().to_string_lossy().contains("fsnow-tmp"))
            .collect();
        assert!(leftovers.is_empty(), "no temporary file is left behind");

        // With --overwrite a failed export keeps the old contents.
        let target = resolve_out(&path.to_string_lossy(), None, true)?;
        let mut file = open_artifact(&target)?;
        file.write_chunk(b"new\n").map_err(|e| e.to_string())?;
        drop(file);
        assert_eq!(std::fs::read(&path).map_err(|e| e.to_string())?, b"a\n");
        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    fn assert_no_temps(dir: &Path) -> Result<(), String> {
        let entries = std::fs::read_dir(dir).map_err(|error| error.to_string())?;
        for entry in entries {
            let entry = entry.map_err(|error| error.to_string())?;
            assert!(
                !entry.file_name().to_string_lossy().contains("fsnow-tmp"),
                "an export left a temporary file: {}",
                entry.path().display()
            );
        }
        Ok(())
    }

    #[test]
    fn overlapping_overwrite_attempts_cannot_remove_each_others_temp() -> Result<(), String> {
        use franken_snowflake_export::ExportByteSink as _;
        let dir = scratch("overlap-abort");
        let path = dir.join("result.csv");
        std::fs::write(&path, b"old\n").map_err(|error| error.to_string())?;
        let target = resolve_out(&path.to_string_lossy(), None, true)?;
        let mut first = open_artifact(&target)?;
        first
            .write_chunk(b"first\n")
            .map_err(|error| error.to_string())?;
        let mut abandoned = open_artifact(&target)?;
        abandoned
            .write_chunk(b"abandoned\n")
            .map_err(|error| error.to_string())?;
        drop(abandoned);
        assert_eq!(
            std::fs::read(&path).map_err(|error| error.to_string())?,
            b"old\n"
        );
        first.commit()?;
        assert_eq!(
            std::fs::read(&path).map_err(|error| error.to_string())?,
            b"first\n"
        );
        assert_no_temps(&dir)
    }

    #[test]
    fn overlapping_overwrites_publish_in_commit_order() -> Result<(), String> {
        use franken_snowflake_export::ExportByteSink as _;
        let dir = scratch("overlap-commit");
        let path = dir.join("result.csv");
        let target = resolve_out(&path.to_string_lossy(), None, true)?;
        let mut first = open_artifact(&target)?;
        let mut second = open_artifact(&target)?;
        first
            .write_chunk(b"first\n")
            .map_err(|error| error.to_string())?;
        second
            .write_chunk(b"second\n")
            .map_err(|error| error.to_string())?;
        second.commit()?;
        assert_eq!(
            std::fs::read(&path).map_err(|error| error.to_string())?,
            b"second\n"
        );
        first.commit()?;
        assert_eq!(
            std::fs::read(&path).map_err(|error| error.to_string())?,
            b"first\n"
        );
        assert_no_temps(&dir)
    }

    #[test]
    fn abandoning_a_new_export_preserves_another_completed_export() -> Result<(), String> {
        use franken_snowflake_export::ExportByteSink as _;
        let dir = scratch("abandoned-reservation");
        let path = dir.join("result.csv");
        let new_target = resolve_out(&path.to_string_lossy(), None, false)?;
        let mut abandoned = open_artifact(&new_target)?;
        abandoned
            .write_chunk(b"partial\n")
            .map_err(|error| error.to_string())?;
        assert!(
            !path.exists(),
            "uncommitted rows must not create a destination"
        );

        let replacement = resolve_out(&path.to_string_lossy(), None, true)?;
        write_artifact(&replacement, b"completed\n")?;
        drop(abandoned);
        assert_eq!(
            std::fs::read(&path).map_err(|error| error.to_string())?,
            b"completed\n"
        );
        assert_no_temps(&dir)
    }

    #[test]
    fn competing_new_exports_publish_exactly_one_complete_file() -> Result<(), String> {
        use franken_snowflake_export::ExportByteSink as _;
        let dir = scratch("concurrent-new");
        let path = dir.join("result.csv");
        let target = resolve_out(&path.to_string_lossy(), None, false)?;
        let mut first = open_artifact(&target)?;
        let mut second = open_artifact(&target)?;
        let first_bytes = vec![b'a'; 32_769];
        let second_bytes = vec![b'b'; 65_537];
        first
            .write_chunk(&first_bytes)
            .map_err(|error| error.to_string())?;
        second
            .write_chunk(&second_bytes)
            .map_err(|error| error.to_string())?;
        assert!(!path.exists());

        let barrier = std::sync::Barrier::new(2);
        let start = &barrier;
        let (first_result, second_result) = std::thread::scope(|scope| {
            let first_thread = scope.spawn(move || {
                start.wait();
                first.commit()
            });
            let second_thread = scope.spawn(move || {
                start.wait();
                second.commit()
            });
            (first_thread.join(), second_thread.join())
        });
        let first_result = first_result.map_err(|_| "first export thread panicked".to_owned())?;
        let second_result =
            second_result.map_err(|_| "second export thread panicked".to_owned())?;
        assert_ne!(
            first_result.is_ok(),
            second_result.is_ok(),
            "exactly one concurrent export must publish"
        );
        let expected = if first_result.is_ok() {
            first_bytes
        } else {
            second_bytes
        };
        assert_eq!(
            std::fs::read(&path).map_err(|error| error.to_string())?,
            expected
        );
        assert_no_temps(&dir)
    }

    #[test]
    fn new_export_preserves_a_destination_created_during_streaming() -> Result<(), String> {
        use franken_snowflake_export::ExportByteSink as _;
        let dir = scratch("late-destination");
        let path = dir.join("result.csv");
        let target = resolve_out(&path.to_string_lossy(), None, false)?;
        let mut artifact = open_artifact(&target)?;
        artifact
            .write_chunk(b"our rows\n")
            .map_err(|error| error.to_string())?;
        std::fs::write(&path, b"another writer\n").map_err(|error| error.to_string())?;
        assert!(artifact.commit().is_err());
        assert_eq!(
            std::fs::read(&path).map_err(|error| error.to_string())?,
            b"another writer\n"
        );
        assert_no_temps(&dir)
    }

    #[test]
    fn existing_temp_files_are_never_owned_by_a_new_attempt() -> Result<(), String> {
        let dir = scratch("stale-temp");
        let path = dir.join("result.csv");
        // A stale temp from an earlier attempt used to collide with every
        // subsequent export in this process and could be deleted on open failure.
        let stale = dir.join(format!(".result.csv.fsnow-tmp-{}", std::process::id()));
        std::fs::write(&stale, b"owned by another attempt").map_err(|error| error.to_string())?;
        let target = resolve_out(&path.to_string_lossy(), None, true)?;
        write_artifact(&target, b"complete\n")?;
        assert_eq!(
            std::fs::read(&stale).map_err(|error| error.to_string())?,
            b"owned by another attempt"
        );
        assert_eq!(
            std::fs::read(&path).map_err(|error| error.to_string())?,
            b"complete\n"
        );
        let files = std::fs::read_dir(&dir)
            .map_err(|error| error.to_string())?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|error| error.to_string())?;
        assert_eq!(
            files.len(),
            2,
            "only the artifact and pre-existing temp remain"
        );
        Ok(())
    }

    #[test]
    fn temporary_export_destinations_are_reserved_and_preserved() -> Result<(), String> {
        let dir = scratch("reserved-temp-destination");
        for name in [".fsnow-tmp-lowercase", ".FSNOW-TMP-UPPERCASE"] {
            let path = dir.join(name);
            for overwrite in [false, true] {
                assert!(
                    resolve_out(&path.to_string_lossy(), None, overwrite)
                        .is_err_and(|error| error.contains("reserved"))
                );
                let direct = ExportTarget {
                    path: path.clone(),
                    overwrite,
                };
                assert!(open_artifact(&direct).is_err());
                assert!(write_artifact(&direct, b"must not publish").is_err());
            }
            assert!(!path.exists());

            std::fs::write(&path, b"another attempt's private temp")
                .map_err(|error| error.to_string())?;
            let direct = ExportTarget {
                path: path.clone(),
                overwrite: true,
            };
            assert!(open_artifact(&direct).is_err());
            assert!(write_artifact(&direct, b"must not replace").is_err());
            assert_eq!(
                std::fs::read(&path).map_err(|error| error.to_string())?,
                b"another attempt's private temp"
            );
        }
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn symlinks_introduced_after_validation_are_refused() -> Result<(), String> {
        use franken_snowflake_export::ExportByteSink as _;
        let dir = scratch("late-symlink");
        let victim = dir.join("victim");
        std::fs::write(&victim, b"keep").map_err(|error| error.to_string())?;

        let early = dir.join("before-open.csv");
        let target = resolve_out(&early.to_string_lossy(), None, true)?;
        std::os::unix::fs::symlink(&victim, &early).map_err(|error| error.to_string())?;
        assert!(open_artifact(&target).is_err());
        assert!(write_artifact(&target, b"must not publish").is_err());

        let late = dir.join("before-commit.csv");
        let target = resolve_out(&late.to_string_lossy(), None, true)?;
        let mut artifact = open_artifact(&target)?;
        artifact
            .write_chunk(b"must not publish")
            .map_err(|error| error.to_string())?;
        std::os::unix::fs::symlink(&victim, &late).map_err(|error| error.to_string())?;
        assert!(
            artifact
                .commit()
                .is_err_and(|error| error.contains("symlink"))
        );
        assert!(
            std::fs::symlink_metadata(&late)
                .map_err(|error| error.to_string())?
                .file_type()
                .is_symlink()
        );
        assert_eq!(
            std::fs::read(&victim).map_err(|error| error.to_string())?,
            b"keep"
        );
        assert_no_temps(&dir)
    }

    #[test]
    fn a_directory_created_before_commit_is_preserved() -> Result<(), String> {
        use franken_snowflake_export::ExportByteSink as _;
        let dir = scratch("late-directory");
        let path = dir.join("result.csv");
        let target = resolve_out(&path.to_string_lossy(), None, true)?;
        let mut artifact = open_artifact(&target)?;
        artifact
            .write_chunk(b"our rows\n")
            .map_err(|error| error.to_string())?;
        std::fs::create_dir(&path).map_err(|error| error.to_string())?;
        std::fs::write(path.join("keep"), b"keep").map_err(|error| error.to_string())?;
        assert!(artifact.commit().is_err());
        assert_eq!(
            std::fs::read(path.join("keep")).map_err(|error| error.to_string())?,
            b"keep"
        );
        assert_no_temps(&dir)
    }

    fn scratch(label: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("fsnow-export-path-{label}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir)
            .map(|()| dir.clone())
            .unwrap_or(dir)
    }

    #[test]
    fn new_files_are_created_and_existing_ones_need_overwrite() -> Result<(), String> {
        let dir = scratch("create");
        let path = dir.join("a.csv");
        let target = resolve_out(&path.to_string_lossy(), None, false)?;
        write_artifact(&target, b"x\n")?;
        let again = resolve_out(&path.to_string_lossy(), None, false);
        assert!(again.is_err_and(|e| e.contains("--overwrite")));
        let replace = resolve_out(&path.to_string_lossy(), None, true)?;
        write_artifact(&replace, b"y\n")?;
        assert_eq!(std::fs::read(&path).map_err(|e| e.to_string())?, b"y\n");
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn symlink_targets_are_refused_even_with_overwrite() -> Result<(), String> {
        let dir = scratch("symlink");
        let victim = dir.join("victim");
        std::fs::write(&victim, b"keep").map_err(|e| e.to_string())?;
        let link = dir.join("link");
        std::os::unix::fs::symlink(&victim, &link).map_err(|e| e.to_string())?;
        let refused = resolve_out(&link.to_string_lossy(), None, true);
        assert!(refused.is_err_and(|e| e.contains("symlink")));
        assert_eq!(std::fs::read(&victim).map_err(|e| e.to_string())?, b"keep");
        Ok(())
    }

    #[test]
    fn sandbox_refuses_absolute_parent_and_empty_paths() {
        let root = scratch("sandbox-refuse").join("exports");
        for bad in ["/etc/passwd", "../x.csv", "a/../../x.csv", "", "."] {
            assert!(resolve_out(bad, Some(&root), false).is_err(), "{bad:?}");
        }
    }

    /// UNC and drive forms are refused on Windows (a `Prefix` component); on
    /// Unix they are plain file names. Either way nothing lands outside the root.
    #[test]
    fn sandbox_never_resolves_unc_or_drive_paths_outside_the_root() -> Result<(), String> {
        let root = scratch("sandbox-unc").join("exports");
        for odd in [
            r"\\server\share\x.csv",
            "C:x.csv",
            r"C:\x.csv",
            "//server/share/x.csv",
        ] {
            if let Ok(target) = resolve_out(odd, Some(&root), false) {
                let canonical_root = root.canonicalize().map_err(|e| e.to_string())?;
                assert!(
                    target.path.starts_with(&canonical_root),
                    "{odd:?} -> {}",
                    target.path.display()
                );
            }
        }
        Ok(())
    }

    #[test]
    fn sandbox_resolves_relative_paths_inside_the_root() -> Result<(), String> {
        let root = scratch("sandbox-ok").join("exports");
        let target = resolve_out("runs/2026/a.csv", Some(&root), false)?;
        let canonical_root = root.canonicalize().map_err(|e| e.to_string())?;
        assert!(
            target.path.starts_with(&canonical_root),
            "{:?}",
            target.path
        );
        write_artifact(&target, b"ok")?;
        Ok(())
    }

    /// The naive fix (a string-prefix check without resolving symlinks) passes
    /// this case; the component walk must refuse it.
    #[cfg(unix)]
    #[test]
    fn sandbox_refuses_a_symlinked_directory_component() -> Result<(), String> {
        let base = scratch("sandbox-link");
        let root = base.join("exports");
        std::fs::create_dir_all(&root).map_err(|e| e.to_string())?;
        let outside = base.join("outside");
        std::fs::create_dir_all(&outside).map_err(|e| e.to_string())?;
        std::os::unix::fs::symlink(&outside, root.join("escape")).map_err(|e| e.to_string())?;
        let refused = resolve_out("escape/x.csv", Some(&root), false);
        assert!(refused.is_err_and(|e| e.contains("symlink")));
        Ok(())
    }
}
