//! Private, atomic file writes.

use std::io::{Read, Write};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

use crate::error::{Error, Result};

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

fn fs_err(context: String) -> Error {
    Error::Filesystem(context)
}

/// Reads `path` fully, refusing files larger than `max_bytes`.
///
/// The size is checked from metadata first, and the read itself is capped at
/// `max_bytes + 1`, so a file that grows after the check is still bounded.
///
/// # Errors
///
/// Returns [`Error::InvalidInput`] when the file exceeds `max_bytes` and
/// [`Error::Filesystem`] when it cannot be opened or read.
pub(crate) fn read_file_bounded(path: &Path, max_bytes: u64) -> Result<Vec<u8>> {
    let too_large = || {
        Error::InvalidInput(format!(
            "`{}` exceeds the {max_bytes}-byte limit",
            path.display()
        ))
    };
    let read_err = |err: std::io::Error| {
        Error::Filesystem(format!("failed to read `{}`: {err}", path.display()))
    };
    let file = std::fs::File::open(path).map_err(read_err)?;
    if file.metadata().map_err(read_err)?.len() > max_bytes {
        return Err(too_large());
    }
    let mut raw = Vec::new();
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut raw)
        .map_err(read_err)?;
    if u64::try_from(raw.len()).map_or(true, |len| len > max_bytes) {
        return Err(too_large());
    }
    Ok(raw)
}

/// Atomically writes `bytes` to `path` with owner-only permissions.
///
/// Creates parent directories, writes a unique sibling temp file opened with
/// `create_new` (mode `0600` on Unix), calls `sync_all`, then renames it over
/// `path`. The temp file is removed on any failure.
///
/// # Errors
///
/// Returns [`Error::Filesystem`] when `path` has no UTF-8 file name or any
/// filesystem step fails.
pub fn write_private_file_atomic(path: &Path, bytes: &[u8]) -> Result<()> {
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            fs_err(format!(
                "target path `{}` must include a valid UTF-8 file name",
                path.display()
            ))
        })?;

    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::create_dir_all(parent).map_err(|err| {
            fs_err(format!(
                "failed to create directory `{}`: {err}",
                parent.display()
            ))
        })?;
    }

    let seq = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let tmp_path = path.with_file_name(format!(".{file_name}.tmp.{}.{seq}", std::process::id()));

    let write_res = (|| -> Result<()> {
        let mut file = open_private_new_file(&tmp_path)?;
        file.write_all(bytes).map_err(|err| {
            fs_err(format!(
                "failed to write temp file `{}`: {err}",
                tmp_path.display()
            ))
        })?;
        file.sync_all().map_err(|err| {
            fs_err(format!(
                "failed to sync temp file `{}`: {err}",
                tmp_path.display()
            ))
        })?;
        Ok(())
    })();

    if let Err(err) = write_res {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(err);
    }

    std::fs::rename(&tmp_path, path).map_err(|err| {
        let _ = std::fs::remove_file(&tmp_path);
        fs_err(format!(
            "failed to rename `{}` to `{}`: {err}",
            tmp_path.display(),
            path.display()
        ))
    })
}

#[cfg(unix)]
fn open_private_new_file(path: &Path) -> Result<std::fs::File> {
    use std::os::unix::fs::OpenOptionsExt;
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .map_err(|err| {
            fs_err(format!(
                "failed to create private temp file `{}`: {err}",
                path.display()
            ))
        })
}

#[cfg(not(unix))]
fn open_private_new_file(path: &Path) -> Result<std::fs::File> {
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .map_err(|err| {
            fs_err(format!(
                "failed to create private temp file `{}`: {err}",
                path.display()
            ))
        })
}
