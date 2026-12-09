//! Symlink-safe confinement of capability file paths to read and write roots.

use std::ffi::OsStr;
use std::path::{Component, Path, PathBuf};

use axp_core::Error as AxpError;

/// Optional separate filesystem roots for read and write capabilities.
///
/// When a root is `None`, callers fall back to the active session's workspace root.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PathConfinement {
    /// Root directory confining read capabilities (imports, listings).
    pub read_root: Option<PathBuf>,
    /// Root directory confining write capabilities (exports, generated files).
    pub write_root: Option<PathBuf>,
}

impl PathConfinement {
    /// Returns the read root, or `fallback` when none is configured.
    #[must_use]
    pub fn read_root_or<'a>(&'a self, fallback: &'a Path) -> &'a Path {
        self.read_root.as_deref().unwrap_or(fallback)
    }

    /// Returns the write root, or `fallback` when none is configured.
    #[must_use]
    pub fn write_root_or<'a>(&'a self, fallback: &'a Path) -> &'a Path {
        self.write_root.as_deref().unwrap_or(fallback)
    }
}

fn violation(path: impl Into<PathBuf>) -> AxpError {
    AxpError::WorkspaceViolation { path: path.into() }
}

fn resolve_confined_path(root: &Path, raw: &str) -> Result<PathBuf, AxpError> {
    if raw.trim().is_empty()
        || raw.contains('\0')
        || raw.ends_with('/')
        || (cfg!(windows) && raw.ends_with('\\'))
    {
        return Err(violation(raw));
    }

    let candidate = Path::new(raw);
    if candidate
        .components()
        .any(|c| matches!(c, Component::ParentDir))
    {
        return Err(violation(candidate));
    }

    let canonical_root = std::fs::canonicalize(root).map_err(|_| violation(root))?;

    let resolved = if candidate.is_absolute() {
        let mut out = PathBuf::new();
        for comp in candidate.components() {
            match comp {
                Component::Prefix(prefix) => out.push(prefix.as_os_str()),
                Component::RootDir => out.push(Component::RootDir.as_os_str()),
                Component::CurDir => {}
                Component::Normal(part) => out.push(part),
                Component::ParentDir => return Err(violation(candidate)),
            }
        }
        out
    } else {
        let mut out = canonical_root.clone();
        for comp in candidate.components() {
            match comp {
                Component::CurDir => {}
                Component::Normal(part) => out.push(part),
                Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                    return Err(violation(root.join(candidate)));
                }
            }
        }
        out
    };

    // Walk up to the deepest existing ancestor, canonicalize it (resolving any
    // symlinks), then re-append the not-yet-existing tail.
    let mut ancestor = resolved.as_path();
    let mut tail: Vec<&OsStr> = Vec::new();
    loop {
        match std::fs::symlink_metadata(ancestor) {
            Ok(_) => break,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                let Some(name) = ancestor.file_name() else {
                    return Err(violation(resolved.clone()));
                };
                tail.push(name);
                match ancestor.parent() {
                    Some(parent) => ancestor = parent,
                    None => return Err(violation(resolved.clone())),
                }
            }
            Err(_) => return Err(violation(resolved.clone())),
        }
    }

    let mut canonical_resolved =
        std::fs::canonicalize(ancestor).map_err(|_| violation(resolved.clone()))?;
    for part in tail.into_iter().rev() {
        canonical_resolved.push(part);
    }

    if !canonical_resolved.starts_with(&canonical_root) || canonical_resolved == canonical_root {
        return Err(violation(candidate));
    }
    Ok(canonical_resolved)
}

/// Resolves a write target inside `write_root`.
///
/// Rejects empty paths, NUL bytes, trailing separators, `..` components,
/// absolute paths outside the root, the root itself, and symlink escapes,
/// including for files that do not exist yet.
///
/// # Errors
///
/// Returns [`axp_core::Error::WorkspaceViolation`] when the path is not confined.
pub fn resolve_workspace_output_path(write_root: &Path, raw: &str) -> Result<PathBuf, AxpError> {
    resolve_confined_path(write_root, raw)
}

/// Resolves a read target inside `read_root` with the same rules as
/// [`resolve_workspace_output_path`].
///
/// # Errors
///
/// Returns [`axp_core::Error::WorkspaceViolation`] when the path is not confined.
pub fn resolve_workspace_input_path(read_root: &Path, raw: &str) -> Result<PathBuf, AxpError> {
    resolve_confined_path(read_root, raw)
}
