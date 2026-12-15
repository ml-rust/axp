//! Paths inside an environment. Every guest runs Linux, so these paths use `/`
//! and start with `/`, also when the host is Windows.

use std::path::{Path, PathBuf};

/// Whether `raw` is absolute inside the guest and holds no `..` component.
pub(super) fn is_guest_directory(raw: &str) -> bool {
    raw.starts_with('/') && raw.split('/').all(|seg| seg != "..")
}

/// Append `rel`, a guest path as the client wrote it, to `base`.
pub(super) fn guest_join(base: &Path, rel: &str) -> PathBuf {
    if cfg!(windows) {
        PathBuf::from(join_with_slash(&base.to_string_lossy(), rel))
    } else {
        base.join(rel)
    }
}

/// Append `rel`, the part of a host path below a share, to `base`.
pub(super) fn guest_join_host(base: &Path, rel: &Path) -> PathBuf {
    if cfg!(windows) {
        guest_join(base, &rel.to_string_lossy().replace('\\', "/"))
    } else {
        base.join(rel)
    }
}

/// Where a share appears inside the guest. A share of a Windows path under its
/// own name appears at the mapped path: `C:\work\app` at `/c/work/app`
/// (RFC 0008 §8).
pub(super) fn guest_share_path(container_path: &Path) -> PathBuf {
    if cfg!(windows) {
        PathBuf::from(map_drive_path(&container_path.to_string_lossy()))
    } else {
        container_path.to_path_buf()
    }
}

fn join_with_slash(base: &str, rel: &str) -> String {
    if rel.is_empty() {
        return base.to_owned();
    }
    format!("{}/{rel}", base.trim_end_matches('/'))
}

fn map_drive_path(raw: &str) -> String {
    match raw.as_bytes() {
        [drive, b':', b'\\' | b'/', ..] if drive.is_ascii_alphabetic() => {
            let rest = raw[3..].replace('\\', "/");
            let drive = char::from(drive.to_ascii_lowercase());
            join_with_slash(&format!("/{drive}"), rest.trim_end_matches('/'))
        }
        _ => raw.to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn guest_directories_are_absolute_on_every_host() {
        for ok in ["/", "/workspace", "/work/a..b"] {
            assert!(is_guest_directory(ok), "{ok}");
        }
        for bad in ["", "work", "/work/../etc", r"C:\work"] {
            assert!(!is_guest_directory(bad), "{bad}");
        }
    }

    #[test]
    fn guest_paths_join_with_slashes_on_every_host() {
        let text = |p: PathBuf| p.to_str().expect("utf-8").to_owned();
        assert_eq!(text(guest_join(Path::new("/"), "sub")), "/sub");
        assert_eq!(text(guest_join(Path::new("/work"), "a/b")), "/work/a/b");
        let rel: PathBuf = ["a", "b"].iter().collect();
        assert_eq!(text(guest_join_host(Path::new("/work"), &rel)), "/work/a/b");
    }

    #[test]
    fn drive_paths_map_to_their_guest_mount() {
        assert_eq!(map_drive_path(r"C:\work\App"), "/c/work/App");
        assert_eq!(map_drive_path("D:/work/"), "/d/work");
        assert_eq!(map_drive_path("/workspace"), "/workspace");
    }
}
