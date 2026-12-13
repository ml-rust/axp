//! Symlink-free share directory resolution and filesystem identity pinning (RFC 0006 §5).

use std::path::Path;

/// Opaque device and inode identity of a resolved host share directory.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ShareIdentity {
    /// Backing filesystem device id (`st_dev` on Unix, `0` on Windows).
    pub dev: u64,
    /// Directory inode number (`st_ino` on Unix, `0` on Windows).
    pub ino: u64,
}

impl ShareIdentity {
    /// Format this identity as an opaque `"<dev>:<ino>"` token.
    pub fn token(&self) -> String {
        format!("{}:{}", self.dev, self.ino)
    }
}

/// Failure resolving a host share directory without following symlinks.
#[derive(Debug, thiserror::Error)]
pub enum ShareResolveError {
    /// A symlink was encountered in one of the path components.
    #[error("share path contains a symlink")]
    Symlink,
    /// The path does not exist or is not absolute.
    #[error("share path is missing")]
    Missing,
    /// The path (or an intermediate component) is not a directory.
    #[error("share path is not a directory")]
    NotDirectory,
    /// An unexpected OS I/O error occurred.
    #[error("share resolution I/O error: {0}")]
    Io(#[from] std::io::Error),
}

impl ShareResolveError {
    /// Machine-readable cause string used in AXP `environment_share_invalid` errors.
    pub fn cause(&self) -> String {
        match self {
            Self::Symlink => "symlink".to_owned(),
            Self::Missing => "missing".to_owned(),
            Self::NotDirectory => "not_directory".to_owned(),
            Self::Io(err) => err.to_string(),
        }
    }
}

/// Resolve an absolute directory `path` without following any symlink and
/// capture its filesystem identity.
pub fn resolve_share_dir(path: &Path) -> Result<ShareIdentity, ShareResolveError> {
    if !path.is_absolute() {
        return Err(ShareResolveError::Missing);
    }

    #[cfg(target_os = "linux")]
    {
        resolve_share_dir_linux(path)
    }

    #[cfg(not(target_os = "linux"))]
    {
        resolve_share_dir_fallback(path)
    }
}

#[cfg(target_os = "linux")]
fn resolve_share_dir_linux(path: &Path) -> Result<ShareIdentity, ShareResolveError> {
    use std::ffi::CString;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
    use std::os::unix::ffi::OsStrExt;

    #[repr(C)]
    struct OpenHow {
        flags: u64,
        mode: u64,
        resolve: u64,
    }

    const RESOLVE_NO_SYMLINKS: u64 = 0x04;

    let bytes = path.as_os_str().as_bytes();
    let trimmed = {
        let mut s = bytes;
        while let Some(rest) = s.strip_prefix(b"/") {
            s = rest;
        }
        s
    };
    let rel_bytes = if trimmed.is_empty() { b"." } else { trimmed };
    let rel_cstr = CString::new(rel_bytes).map_err(|_| {
        ShareResolveError::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "path contains interior NUL byte",
        ))
    })?;

    // SAFETY: `c"/"` is a valid NUL-terminated string; `open` returns either a
    // valid directory descriptor or `-1` with errno set.
    let root_raw = unsafe {
        libc::open(
            c"/".as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
        )
    };
    if root_raw < 0 {
        return Err(map_linux_errno(std::io::Error::last_os_error()));
    }
    // SAFETY: `root_raw >= 0` is a freshly opened owned file descriptor.
    let root_fd = unsafe { OwnedFd::from_raw_fd(root_raw) };

    let how = OpenHow {
        flags: (libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC) as u64,
        mode: 0,
        resolve: RESOLVE_NO_SYMLINKS,
    };

    // SAFETY: `root_fd` is an open directory fd, `rel_cstr` is NUL-terminated,
    // and `how` is a valid `OpenHow` struct whose size matches `size_of::<OpenHow>()`.
    let dir_raw = unsafe {
        libc::syscall(
            libc::SYS_openat2,
            root_fd.as_raw_fd(),
            rel_cstr.as_ptr(),
            &how as *const OpenHow,
            std::mem::size_of::<OpenHow>(),
        )
    };
    if dir_raw < 0 {
        return Err(map_linux_errno(std::io::Error::last_os_error()));
    }
    // SAFETY: `dir_raw >= 0` is a freshly opened owned file descriptor from `openat2`.
    let dir_fd = unsafe { OwnedFd::from_raw_fd(dir_raw as RawFd) };

    // SAFETY: `st` is plain C data zero-initialized before passing to `fstat`.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: `dir_fd` is an open file descriptor and `st` is writable.
    if unsafe { libc::fstat(dir_fd.as_raw_fd(), &mut st) } != 0 {
        return Err(ShareResolveError::Io(std::io::Error::last_os_error()));
    }

    Ok(ShareIdentity {
        dev: st.st_dev as u64,
        ino: st.st_ino as u64,
    })
}

#[cfg(target_os = "linux")]
fn map_linux_errno(err: std::io::Error) -> ShareResolveError {
    match err.raw_os_error() {
        Some(libc::ELOOP) => ShareResolveError::Symlink,
        Some(libc::ENOENT) => ShareResolveError::Missing,
        Some(libc::ENOTDIR) => ShareResolveError::NotDirectory,
        _ => ShareResolveError::Io(err),
    }
}

#[cfg(not(target_os = "linux"))]
fn resolve_share_dir_fallback(path: &Path) -> Result<ShareIdentity, ShareResolveError> {
    use std::io::ErrorKind;
    use std::path::{Component, PathBuf};

    let mut cur = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::Prefix(p) => cur.push(p.as_os_str()),
            Component::RootDir => cur.push(Component::RootDir.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                cur.push("..");
                check_dir_component(&cur)?;
            }
            Component::Normal(seg) => {
                cur.push(seg);
                check_dir_component(&cur)?;
            }
        }
    }

    let meta = match std::fs::symlink_metadata(&cur) {
        Ok(m) => m,
        Err(e) if e.kind() == ErrorKind::NotFound => return Err(ShareResolveError::Missing),
        Err(e) if e.kind() == ErrorKind::NotADirectory => {
            return Err(ShareResolveError::NotDirectory);
        }
        Err(e) => return Err(ShareResolveError::Io(e)),
    };
    if meta.file_type().is_symlink() {
        return Err(ShareResolveError::Symlink);
    }
    if !meta.file_type().is_dir() {
        return Err(ShareResolveError::NotDirectory);
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        Ok(ShareIdentity {
            dev: meta.dev(),
            ino: meta.ino(),
        })
    }
    #[cfg(not(unix))]
    {
        Ok(ShareIdentity { dev: 0, ino: 0 })
    }
}

#[cfg(not(target_os = "linux"))]
fn check_dir_component(cur: &Path) -> Result<(), ShareResolveError> {
    use std::io::ErrorKind;
    let meta = match std::fs::symlink_metadata(cur) {
        Ok(m) => m,
        Err(e) if e.kind() == ErrorKind::NotFound => return Err(ShareResolveError::Missing),
        Err(e) if e.kind() == ErrorKind::NotADirectory => {
            return Err(ShareResolveError::NotDirectory);
        }
        Err(e) => return Err(ShareResolveError::Io(e)),
    };
    if meta.file_type().is_symlink() {
        return Err(ShareResolveError::Symlink);
    }
    if !meta.file_type().is_dir() {
        return Err(ShareResolveError::NotDirectory);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_real_directory_and_formats_token() {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = std::fs::canonicalize(dir.path()).expect("canonicalize tempdir");
        let sub = root.join("project");
        std::fs::create_dir(&sub).expect("create_dir");

        let ident = resolve_share_dir(&sub).expect("real dir resolves");
        assert_eq!(ident.token(), format!("{}:{}", ident.dev, ident.ino));

        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let meta = std::fs::symlink_metadata(&sub).expect("metadata");
            assert_eq!(ident.dev, meta.dev());
            assert_eq!(ident.ino, meta.ino());
        }
    }

    #[cfg(unix)]
    #[test]
    fn rejects_symlink_leaf_and_intermediate_component() {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = std::fs::canonicalize(dir.path()).expect("canonicalize tempdir");
        let real_dir = root.join("real");
        let real_sub = real_dir.join("sub");
        std::fs::create_dir_all(&real_sub).expect("create_dir_all");

        let link = root.join("link");
        std::os::unix::fs::symlink(&real_dir, &link).expect("symlink");

        assert!(matches!(
            resolve_share_dir(&link),
            Err(ShareResolveError::Symlink)
        ));
        assert!(matches!(
            resolve_share_dir(&link.join("sub")),
            Err(ShareResolveError::Symlink)
        ));
    }

    #[test]
    fn rejects_missing_and_relative_paths() {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = std::fs::canonicalize(dir.path()).expect("canonicalize tempdir");
        let missing = root.join("does-not-exist");
        assert!(matches!(
            resolve_share_dir(&missing),
            Err(ShareResolveError::Missing)
        ));
        assert!(matches!(
            resolve_share_dir(Path::new("relative/dir")),
            Err(ShareResolveError::Missing)
        ));
    }

    #[test]
    fn rejects_regular_file_as_not_directory() {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = std::fs::canonicalize(dir.path()).expect("canonicalize tempdir");
        let file = root.join("file.txt");
        std::fs::write(&file, b"hello").expect("write");

        assert!(matches!(
            resolve_share_dir(&file),
            Err(ShareResolveError::NotDirectory)
        ));
        assert!(matches!(
            resolve_share_dir(&file.join("nested")),
            Err(ShareResolveError::NotDirectory)
        ));
    }
}
