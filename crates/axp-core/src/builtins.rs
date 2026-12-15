//! Built-in capability providers wired into every runtime by default.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use crate::{
    CapabilityDescriptor, CapabilitySet, Error, NativeProvider, ProviderRegistry, Result,
    RuntimeCapability, Workspace,
    provider::{CapabilityArg, ExecutionSpec},
};

/// Build a [`ProviderRegistry`] pre-populated with the built-in providers.
///
/// Used by the server/CLI/tests so discovery returns a consistent default
/// catalog. Built-ins are validated at construction; a malformed built-in is a
/// programming error, so this panics rather than returning a `Result`.
pub fn builtin_registry() -> ProviderRegistry {
    let mut registry = ProviderRegistry::new();
    registry
        .register(Arc::new(native_provider()))
        .expect("built-in native provider must be valid");
    registry
}

/// Validate and canonicalize `raw_path` for the built-in `native:read_file` capability.
///
/// Relative paths are resolved against `cwd`. Returns [`Error::WorkspaceViolation`]
/// with `raw_path` when canonicalization fails, avoiding host-path leaks. Returns
/// [`Error::CapabilityDenied`] unless the canonical path is inside `workspace` or
/// explicitly covered by an `fs.read(...)` grant in `capabilities`.
pub(crate) fn validate_read_file_path(
    raw_path: &str,
    workspace: &Workspace,
    cwd: &Path,
    capabilities: &CapabilitySet,
    implicit_workspace_read: bool,
) -> Result<PathBuf> {
    let requested = Path::new(raw_path);
    let candidate = if requested.is_absolute() {
        requested.to_path_buf()
    } else {
        cwd.join(requested)
    };
    let Ok(canonical) = crate::workspace::canonicalize(&candidate) else {
        return Err(Error::WorkspaceViolation {
            path: PathBuf::from(raw_path),
        });
    };
    // A Windows grant can name a drive path with or without its `\\?\` prefix.
    let granted = |path: PathBuf| capabilities.permits(&RuntimeCapability::FsRead(path));
    if (implicit_workspace_read && workspace.contains(&canonical))
        || granted(canonical.clone())
        || (cfg!(windows) && std::fs::canonicalize(&canonical).is_ok_and(granted))
    {
        Ok(canonical)
    } else {
        Err(Error::CapabilityDenied {
            required: format!("fs.read({raw_path})"),
        })
    }
}

/// The default in-process "native" provider. Descriptors carry name/desc/signature/schema
/// and an [`ExecutionSpec`] used by the engine's capability resolver.
fn native_provider() -> NativeProvider {
    let descriptors = vec![
        CapabilityDescriptor {
            name: "git_diff".to_string(),
            desc: "Show uncommitted working-tree changes as a unified diff".to_string(),
            signature: "git_diff(): string".to_string(),
            schema: serde_json::json!({"type":"object","properties":{},"additionalProperties":false}),
            exec: ExecutionSpec {
                program: "git".into(),
                args_template: vec![
                    CapabilityArg::Literal("-c".into()),
                    CapabilityArg::Literal("core.pager=cat".into()),
                    CapabilityArg::Literal("-c".into()),
                    CapabilityArg::Literal("core.fsmonitor=false".into()),
                    CapabilityArg::Literal("diff".into()),
                    CapabilityArg::Literal("--no-ext-diff".into()),
                    CapabilityArg::Literal("--no-textconv".into()),
                ],
            },
        },
        CapabilityDescriptor {
            name: "git_log".to_string(),
            desc: "List recent commits in compact one-line summary form".to_string(),
            signature: "git_log(): string".to_string(),
            schema: serde_json::json!({"type":"object","properties":{},"additionalProperties":false}),
            exec: ExecutionSpec {
                program: "git".into(),
                args_template: vec![
                    CapabilityArg::Literal("-c".into()),
                    CapabilityArg::Literal("core.pager=cat".into()),
                    CapabilityArg::Literal("-c".into()),
                    CapabilityArg::Literal("core.fsmonitor=false".into()),
                    CapabilityArg::Literal("log".into()),
                    CapabilityArg::Literal("--no-ext-diff".into()),
                    CapabilityArg::Literal("--no-textconv".into()),
                    CapabilityArg::Literal("--oneline".into()),
                    CapabilityArg::Literal("-20".into()),
                ],
            },
        },
        CapabilityDescriptor {
            name: "read_file".to_string(),
            desc: "Read and output the contents of a file by path".to_string(),
            signature: "read_file(path: string): string".to_string(),
            schema: serde_json::json!({"type":"object","properties":{"path":{"type":"string"}},"additionalProperties":false}),
            exec: ExecutionSpec {
                program: "cat".into(),
                args_template: vec![
                    CapabilityArg::Literal("--".into()),
                    CapabilityArg::Param("path".into()),
                ],
            },
        },
    ];
    NativeProvider::new("native", descriptors).expect("built-in capability names are unique")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Error;

    #[test]
    fn builtin_registry_index_contains_git_diff_and_git_log() {
        let registry = builtin_registry();
        let resp = registry.index().unwrap();
        let mut names: Vec<&str> = resp.entries.iter().map(|e| e.name.as_str()).collect();
        names.sort();
        assert!(
            names.contains(&"git_diff"),
            "expected git_diff in index: {names:?}"
        );
        assert!(
            names.contains(&"git_log"),
            "expected git_log in index: {names:?}"
        );
    }

    #[test]
    fn builtin_registry_index_contains_read_file() {
        let registry = builtin_registry();
        let resp = registry.index().unwrap();
        let names: Vec<&str> = resp.entries.iter().map(|e| e.name.as_str()).collect();
        assert!(
            names.contains(&"read_file"),
            "expected read_file in index: {names:?}"
        );
    }

    #[test]
    fn builtin_registry_describe_read_file_returns_correct_signature() {
        let registry = builtin_registry();
        let detail = registry.describe("read_file").unwrap();
        assert_eq!(detail.signature, "read_file(path: string): string");
    }

    #[test]
    fn builtin_registry_describe_git_diff_returns_correct_signature() {
        let registry = builtin_registry();
        let detail = registry.describe("git_diff").unwrap();
        assert_eq!(detail.signature, "git_diff(): string");
    }

    #[test]
    fn builtin_registry_describe_nonexistent_returns_capability_not_found() {
        let registry = builtin_registry();
        let err = registry.describe("nonexistent").unwrap_err();
        assert!(
            matches!(err, Error::CapabilityNotFound { ref name } if name == "nonexistent"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn builtin_registry_hardens_git_and_read_file_args() {
        let registry = builtin_registry();
        let diff = registry
            .resolve("git_diff", &serde_json::json!({}))
            .unwrap();
        assert_eq!(diff.program, "git");
        assert_eq!(
            diff.args,
            vec![
                "-c",
                "core.pager=cat",
                "-c",
                "core.fsmonitor=false",
                "diff",
                "--no-ext-diff",
                "--no-textconv",
            ]
        );

        let log = registry.resolve("git_log", &serde_json::json!({})).unwrap();
        assert_eq!(log.program, "git");
        assert_eq!(
            log.args,
            vec![
                "-c",
                "core.pager=cat",
                "-c",
                "core.fsmonitor=false",
                "log",
                "--no-ext-diff",
                "--no-textconv",
                "--oneline",
                "-20",
            ]
        );

        let read = registry
            .resolve("read_file", &serde_json::json!({"path": "-n"}))
            .unwrap();
        assert_eq!(read.program, "cat");
        assert_eq!(read.args, vec!["--", "-n"]);
    }

    #[test]
    fn validate_read_file_path_allows_workspace_and_resolves_relative_against_cwd() {
        let dir = tempfile::tempdir().unwrap();
        let sub = dir.path().join("sub");
        std::fs::create_dir(&sub).unwrap();
        let file = sub.join("note.txt");
        std::fs::write(&file, "hello").unwrap();

        let ws = Workspace::new(dir.path()).unwrap();
        let cwd = std::fs::canonicalize(&sub).unwrap();
        let caps = CapabilitySet::default();

        let resolved = validate_read_file_path("note.txt", &ws, &cwd, &caps, true).unwrap();
        assert_eq!(resolved, crate::workspace::canonicalize(&file).unwrap());
    }

    #[test]
    fn validate_read_file_path_rejects_outside_without_fs_read_and_allows_with_fs_read() {
        let dir = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let secret = outside.path().join("secret.txt");
        std::fs::write(&secret, "secret").unwrap();
        let secret_canon = std::fs::canonicalize(&secret).unwrap();

        let ws = Workspace::new(dir.path()).unwrap();
        let cwd = ws.root().to_path_buf();
        let raw = secret_canon.to_string_lossy().into_owned();

        let denied =
            validate_read_file_path(&raw, &ws, &cwd, &CapabilitySet::default(), true).unwrap_err();
        assert!(
            matches!(denied, Error::CapabilityDenied { ref required } if required == &format!("fs.read({raw})")),
            "unexpected error: {denied:?}"
        );

        let with_grant = CapabilitySet::new(vec![RuntimeCapability::FsRead(
            std::fs::canonicalize(outside.path()).unwrap(),
        )]);
        let allowed = validate_read_file_path(&raw, &ws, &cwd, &with_grant, true).unwrap();
        assert_eq!(
            allowed,
            crate::workspace::canonicalize(&secret_canon).unwrap()
        );
    }

    #[cfg(unix)]
    #[test]
    fn validate_read_file_path_rejects_symlink_escape_without_leaking_target() {
        let dir = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let secret = outside.path().join("secret.txt");
        std::fs::write(&secret, "secret").unwrap();
        let secret_canon = std::fs::canonicalize(&secret).unwrap();

        let link = dir.path().join("escape_link");
        std::os::unix::fs::symlink(&secret_canon, &link).unwrap();

        let ws = Workspace::new(dir.path()).unwrap();
        let err = validate_read_file_path(
            "escape_link",
            &ws,
            ws.root(),
            &CapabilitySet::default(),
            true,
        )
        .unwrap_err();
        match err {
            Error::CapabilityDenied { required } => {
                assert_eq!(required, "fs.read(escape_link)");
                assert!(!required.contains(&secret_canon.to_string_lossy().into_owned()));
            }
            other => panic!("expected CapabilityDenied, got {other:?}"),
        }
    }

    #[test]
    fn validate_read_file_path_nonexistent_returns_workspace_violation_without_cwd_leak() {
        let dir = tempfile::tempdir().unwrap();
        let ws = Workspace::new(dir.path()).unwrap();
        let err = validate_read_file_path(
            "missing.txt",
            &ws,
            ws.root(),
            &CapabilitySet::default(),
            true,
        )
        .unwrap_err();
        match err {
            Error::WorkspaceViolation { path } => {
                assert_eq!(path, PathBuf::from("missing.txt"));
            }
            other => panic!("expected WorkspaceViolation, got {other:?}"),
        }
    }

    #[test]
    fn validate_read_file_path_rejects_workspace_without_implicit_read_unless_granted() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("note.txt");
        std::fs::write(&file, "hello").unwrap();
        let ws = Workspace::new(dir.path()).unwrap();

        let denied =
            validate_read_file_path("note.txt", &ws, ws.root(), &CapabilitySet::default(), false)
                .unwrap_err();
        assert!(
            matches!(denied, Error::CapabilityDenied { ref required } if required == "fs.read(note.txt)"),
            "unexpected error: {denied:?}"
        );

        let with_grant =
            CapabilitySet::new(vec![RuntimeCapability::FsRead(ws.root().to_path_buf())]);
        let allowed =
            validate_read_file_path("note.txt", &ws, ws.root(), &with_grant, false).unwrap();
        assert_eq!(allowed, crate::workspace::canonicalize(&file).unwrap());
    }
}
