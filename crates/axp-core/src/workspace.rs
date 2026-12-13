//! Runtime workspace type.
//!
//! A [`Workspace`] is a canonical, absolute directory path that serves as the
//! root of an agent's filesystem access scope.

use std::path::{Component, Path, PathBuf};

use crate::{Error, Result};

/// The root directory of an agent's isolated workspace.
///
/// The path stored inside is always absolute and canonical (symlinks resolved).
/// Construction via [`Workspace::new`] performs the canonicalization; all other
/// methods can be called infallibly.
#[derive(Debug, Clone)]
pub struct Workspace {
    root: PathBuf,
    #[cfg(unix)]
    dev_ino: (u64, u64),
    #[cfg(unix)]
    _pinned_dir: Option<std::sync::Arc<std::fs::File>>,
}

impl PartialEq for Workspace {
    fn eq(&self, other: &Self) -> bool {
        #[cfg(unix)]
        {
            self.root == other.root && self.dev_ino == other.dev_ino
        }
        #[cfg(not(unix))]
        {
            self.root == other.root
        }
    }
}

impl Eq for Workspace {}

impl Workspace {
    /// Create a new `Workspace` from `path`.
    ///
    /// The path is resolved with [`std::fs::canonicalize`] so that symlinks are
    /// expanded and the stored value is always absolute.  If the path does not
    /// exist or the calling process lacks the necessary permissions, an
    /// [`Error::InvalidWorkspace`] is returned rather than panicking.
    pub fn new(path: impl AsRef<Path>) -> Result<Self> {
        let original = path.as_ref().to_path_buf();
        let canonical = std::fs::canonicalize(&original).map_err(|e| Error::InvalidWorkspace {
            path: original.clone(),
            reason: e.to_string(),
        })?;
        #[cfg(target_os = "windows")]
        let canonical = {
            let stripped = axp_sandbox::windows::process::strip_verbatim_drive_prefix(&canonical);
            let s = stripped.to_string_lossy();
            if s.starts_with(r"\\?\UNC\") || s.starts_with(r"\\?\Volume{") {
                return Err(Error::InvalidWorkspace {
                    path: original,
                    reason: format!("unsupported Windows verbatim workspace path: {s}"),
                });
            }
            stripped
        };

        // Defensive check: canonicalize should always produce an absolute path,
        // but verify to catch hypothetical platform quirks.
        if !canonical.is_absolute() {
            return Err(Error::InvalidWorkspace {
                path: original,
                reason: "canonicalized path is not absolute".to_owned(),
            });
        }

        let meta = std::fs::metadata(&canonical).map_err(|e| Error::InvalidWorkspace {
            path: original.clone(),
            reason: e.to_string(),
        })?;

        if !meta.is_dir() {
            return Err(Error::InvalidWorkspace {
                path: original,
                reason: "workspace path must be a directory".to_owned(),
            });
        }

        #[cfg(unix)]
        let dev_ino = {
            use std::os::unix::fs::MetadataExt;
            (meta.dev(), meta.ino())
        };

        Ok(Self {
            #[cfg(unix)]
            _pinned_dir: std::fs::File::open(&canonical)
                .ok()
                .map(std::sync::Arc::new),
            root: canonical,
            #[cfg(unix)]
            dev_ino,
        })
    }

    /// The canonical, absolute path to the workspace root.
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Returns `true` if `path` is inside (or equal to) this workspace root.
    ///
    /// Rejects relative paths and paths containing `..` (`Component::ParentDir`)
    /// before checking [`Path::starts_with`] on full path components, so
    /// `/proj-extra` and `/proj/sub/../..` are NOT considered inside `/proj`.
    pub fn contains(&self, path: &Path) -> bool {
        #[cfg(target_os = "windows")]
        let stripped = axp_sandbox::windows::process::strip_verbatim_drive_prefix(path);
        #[cfg(target_os = "windows")]
        let path = stripped.as_path();
        if !path.is_absolute()
            || path
                .components()
                .any(|component| component == Component::ParentDir)
        {
            return false;
        }
        path.starts_with(&self.root)
    }

    /// Verify that the workspace directory still exists, is a directory, and
    /// (on Unix) retains the same filesystem `(dev, ino)` identity captured at
    /// construction time.
    pub fn verify_identity(&self) -> Result<()> {
        let meta = std::fs::metadata(&self.root).map_err(|e| Error::ResourceUnavailable {
            reason: format!("bound workspace is unavailable: {e}"),
        })?;
        if !meta.is_dir() {
            return Err(Error::ResourceUnavailable {
                reason: "bound workspace is no longer a directory".to_owned(),
            });
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let current = (meta.dev(), meta.ino());
            if current != self.dev_ino {
                return Err(Error::ResourceUnavailable {
                    reason: "bound workspace identity changed; rebinding is forbidden".to_owned(),
                });
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_dir() -> tempfile::TempDir {
        tempfile::tempdir().expect("tempdir")
    }

    #[test]
    fn new_succeeds_for_existing_dir() {
        let dir = make_dir();
        let ws = Workspace::new(dir.path()).expect("workspace from existing dir");
        assert!(ws.root().is_absolute());
    }

    #[test]
    fn root_matches_canonical_path() {
        let dir = make_dir();
        let ws = Workspace::new(dir.path()).unwrap();
        // tempfile may itself return a symlinked path on some systems; canonical
        // should match canonical.
        let expected = std::fs::canonicalize(dir.path()).unwrap();
        assert_eq!(ws.root(), expected);
    }

    #[test]
    fn contains_root_itself() {
        let dir = make_dir();
        let ws = Workspace::new(dir.path()).unwrap();
        assert!(ws.contains(ws.root()));
    }

    #[test]
    fn contains_subdirectory() {
        let dir = make_dir();
        let ws = Workspace::new(dir.path()).unwrap();
        let sub = ws.root().join("subdir").join("nested");
        assert!(ws.contains(&sub));
    }

    #[test]
    fn does_not_contain_unrelated_path() {
        let dir = make_dir();
        let ws = Workspace::new(dir.path()).unwrap();
        assert!(!ws.contains(Path::new("/etc/passwd")));
    }

    #[test]
    fn does_not_contain_sibling_with_shared_prefix() {
        // /tmp/axpXXX is the workspace root; /tmp/axpXXX-extra must NOT be
        // considered contained — the prefix-string trap.
        let dir = make_dir();
        let ws = Workspace::new(dir.path()).unwrap();
        // Build a sibling path that shares the directory name as a string prefix
        // but is a different component.
        let sibling_name = format!(
            "{}-extra",
            dir.path().file_name().unwrap().to_string_lossy()
        );
        let sibling = dir.path().parent().unwrap().join(sibling_name);
        assert!(!ws.contains(&sibling));
    }

    #[test]
    fn new_on_nonexistent_path_returns_err() {
        let result = Workspace::new("/this/path/does/not/exist/axp_test_12345");
        assert!(
            result.is_err(),
            "expected Err for non-existent path, got Ok"
        );
        match result {
            Err(Error::InvalidWorkspace { .. }) => {}
            other => panic!("expected InvalidWorkspace, got {other:?}"),
        }
    }

    #[test]
    fn new_on_regular_file_returns_err() {
        let dir = make_dir();
        let file = dir.path().join("file.txt");
        std::fs::write(&file, "not a directory").unwrap();

        let result = Workspace::new(&file);
        assert!(
            matches!(result, Err(Error::InvalidWorkspace { .. })),
            "expected InvalidWorkspace for regular file, got {result:?}"
        );
    }

    #[test]
    fn contains_rejects_relative_and_parent_dir_paths() {
        let dir = make_dir();
        let ws = Workspace::new(dir.path()).unwrap();
        assert!(!ws.contains(Path::new("subdir")));
        assert!(!ws.contains(&ws.root().join("..")));
        assert!(!ws.contains(&ws.root().join("sub").join("..")));
    }

    #[test]
    fn verify_identity_succeeds_on_intact_dir() {
        let dir = make_dir();
        let ws = Workspace::new(dir.path()).expect("workspace");
        ws.verify_identity().expect("intact workspace verifies");
    }

    #[test]
    fn verify_identity_fails_when_dir_removed() {
        let parent = make_dir();
        let target = parent.path().join("ws");
        std::fs::create_dir(&target).unwrap();
        let ws = Workspace::new(&target).expect("workspace");
        std::fs::remove_dir(&target).unwrap();
        assert!(matches!(
            ws.verify_identity(),
            Err(Error::ResourceUnavailable { .. })
        ));
    }

    #[cfg(unix)]
    #[test]
    fn verify_identity_fails_when_dir_replaced_at_same_path() {
        let parent = make_dir();
        let target = parent.path().join("ws");
        std::fs::create_dir(&target).unwrap();
        let ws = Workspace::new(&target).expect("workspace");

        // Create replacement while target still exists so it gets a distinct inode,
        // then remove target and rename replacement into place.
        let replacement = parent.path().join("ws-replacement");
        std::fs::create_dir(&replacement).unwrap();
        std::fs::remove_dir(&target).unwrap();
        std::fs::rename(&replacement, &target).unwrap();

        assert!(matches!(
            ws.verify_identity(),
            Err(Error::ResourceUnavailable { .. })
        ));
    }
}
