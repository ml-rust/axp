//! macOS OS-level primitives for the `vz` provider (RFC 0008 §§2, 4, 5, 8).
//!
//! All `unsafe` OS syscall code in `axp-env-vz` outside Objective-C FFI lives here.

use std::ffi::{CStr, CString};
use std::fs::OpenOptions;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Component, Path};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, ready};

use tokio::io::unix::AsyncFd;
use tokio::io::{AsyncRead, ReadBuf};

/// Volume metadata inspected via `fstatfs` and `fpathconf` on a share directory fd.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShareVolumeInfo {
    /// Whether the share is on a supported local macOS volume (`apfs` or `hfs`).
    pub supported: bool,
    /// Whether the backing volume is APFS.
    pub is_apfs: bool,
    /// Whether filenames on this volume are compared case-sensitively.
    pub case_sensitive: bool,
    /// Filesystem type name reported by `f_fstypename`.
    pub fs_type: String,
}

/// Return `true` when `path` resides on an APFS filesystem (`statfs.f_fstypename == "apfs"`).
pub fn is_apfs(path: &Path) -> io::Result<bool> {
    let c_path = CString::new(path.as_os_str().as_bytes())
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    // SAFETY: `libc::statfs` is plain C data; zero-initialization is valid.
    let mut st: libc::statfs = unsafe { std::mem::zeroed() };
    // SAFETY: `c_path` is a NUL-terminated path and `st` is writable `statfs` storage.
    if unsafe { libc::statfs(c_path.as_ptr(), &raw mut st) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `f_fstypename` is a NUL-terminated fixed-size char array populated by `statfs`.
    let fs_type = unsafe { CStr::from_ptr(st.f_fstypename.as_ptr()) };
    Ok(fs_type.to_bytes() == b"apfs")
}

/// Inspect volume type, locality (`MNT_LOCAL`), and case-sensitivity for an open directory fd.
pub fn inspect_share_volume(fd: RawFd) -> io::Result<ShareVolumeInfo> {
    // SAFETY: `libc::statfs` is plain C data; zero-initialization is valid.
    let mut st: libc::statfs = unsafe { std::mem::zeroed() };
    // SAFETY: `fd` is a valid open descriptor and `st` is writable `statfs` storage.
    if unsafe { libc::fstatfs(fd, &raw mut st) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `f_fstypename` is a NUL-terminated fixed-size char array populated by `fstatfs`.
    let fs_bytes = unsafe { CStr::from_ptr(st.f_fstypename.as_ptr()) }.to_bytes();
    let fs_type = String::from_utf8_lossy(fs_bytes).into_owned();
    let is_local = (st.f_flags & (libc::MNT_LOCAL as u32)) != 0;
    let is_apfs = fs_bytes == b"apfs";
    let supported = is_local && (is_apfs || fs_bytes == b"hfs");

    // SAFETY: `fd` is an open directory descriptor; `_PC_CASE_SENSITIVE` queries volume behavior.
    let pc = unsafe { libc::fpathconf(fd, libc::_PC_CASE_SENSITIVE) };
    let case_sensitive = match pc {
        1 => true,
        0 => false,
        _ => !is_apfs,
    };

    Ok(ShareVolumeInfo {
        supported,
        is_apfs,
        case_sensitive,
        fs_type,
    })
}

/// Extract `(dev, ino)` from a `libc::stat` without negative `dev_t` sign extension.
pub fn stat_dev_ino(st: &libc::stat) -> (u64, u64) {
    (u64::from(st.st_dev as u32), st.st_ino)
}

/// Open an absolute directory path component-by-component with `O_NOFOLLOW_ANY` so any
/// symlink in any component fails with `ELOOP` (RFC 0008 §8).
pub fn open_no_follow_any(path: &Path) -> io::Result<(OwnedFd, libc::stat)> {
    if !path.is_absolute() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "share path must be absolute",
        ));
    }

    // SAFETY: static NUL-terminated root path opened read-only as a directory.
    let root_raw = unsafe {
        libc::open(
            c"/".as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
        )
    };
    if root_raw < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `root_raw >= 0` is a newly opened directory descriptor owned here.
    let mut cur = unsafe { OwnedFd::from_raw_fd(root_raw) };

    for comp in path.components() {
        match comp {
            Component::RootDir => {}
            Component::Normal(seg) => {
                let c_seg = CString::new(seg.as_bytes())
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
                // SAFETY: `cur` is an open directory fd and `c_seg` is NUL-terminated.
                let next_raw = unsafe {
                    libc::openat(
                        cur.as_raw_fd(),
                        c_seg.as_ptr(),
                        libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW_ANY | libc::O_CLOEXEC,
                    )
                };
                if next_raw < 0 {
                    return Err(io::Error::last_os_error());
                }
                // SAFETY: `next_raw >= 0` is a newly opened directory descriptor owned here.
                cur = unsafe { OwnedFd::from_raw_fd(next_raw) };
            }
            Component::CurDir | Component::ParentDir | Component::Prefix(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "share path contains non-normal component",
                ));
            }
        }
    }

    // SAFETY: `libc::stat` is plain C data; zero-initialization is valid.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: `cur` is an open directory descriptor and `st` is writable.
    if unsafe { libc::fstat(cur.as_raw_fd(), &raw mut st) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok((cur, st))
}

/// Check via `getfsstat(MNT_NOWAIT)` whether any mounted filesystem lies strictly
/// below the share root identified by `(share_dev, share_ino)` (RFC 0008 §8).
pub fn has_mount_below(share_dev: u64, share_ino: u64) -> io::Result<bool> {
    // SAFETY: passing NULL buffer with size 0 queries the active mount count.
    let count = unsafe { libc::getfsstat(std::ptr::null_mut(), 0, libc::MNT_NOWAIT) };
    if count < 0 {
        return Err(io::Error::last_os_error());
    }
    if count == 0 {
        return Ok(false);
    }

    let capacity = (count as usize).saturating_add(8);
    // SAFETY: `libc::statfs` is plain C data; zero-initialization is valid.
    let mut entries: Vec<libc::statfs> = vec![unsafe { std::mem::zeroed() }; capacity];
    let buf_bytes = (entries.len() * std::mem::size_of::<libc::statfs>()) as libc::c_int;
    // SAFETY: `entries` has room for `capacity` `statfs` structs matching `buf_bytes`.
    let actual = unsafe { libc::getfsstat(entries.as_mut_ptr(), buf_bytes, libc::MNT_NOWAIT) };
    if actual < 0 {
        return Err(io::Error::last_os_error());
    }

    for mnt in &entries[..(actual as usize).min(entries.len())] {
        // SAFETY: `f_mntonname` is a NUL-terminated fixed-size char array populated by `getfsstat`.
        let mnt_bytes = unsafe { CStr::from_ptr(mnt.f_mntonname.as_ptr()) }.to_bytes();
        let mnt_path = Path::new(std::ffi::OsStr::from_bytes(mnt_bytes));
        for ancestor in mnt_path.ancestors().skip(1) {
            let Ok(c_anc) = CString::new(ancestor.as_os_str().as_bytes()) else {
                continue;
            };
            // SAFETY: `libc::stat` is plain C data; zero-initialization is valid.
            let mut st: libc::stat = unsafe { std::mem::zeroed() };
            // SAFETY: `c_anc` is a NUL-terminated ancestor path and `st` is writable.
            if unsafe { libc::lstat(c_anc.as_ptr(), &raw mut st) } == 0
                && stat_dev_ino(&st) == (share_dev, share_ino)
            {
                return Ok(true);
            }
        }
    }

    Ok(false)
}

/// Format the volfs pinned path `/.vol/<dev>/<ino>` for macOS Virtualization.framework.
pub fn vol_pin_path(dev: u64, ino: u64) -> String {
    crate::provider::vol_pin_path(dev, ino)
}

/// Clone `src_fd` into `dst_path` using `fclonefileat(src_fd, dst_dir_fd, file_name, 0)`.
pub fn clone_from_fd(src_fd: RawFd, dst_path: &Path) -> io::Result<()> {
    let parent = dst_path.parent().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "clone destination has no parent",
        )
    })?;
    let file_name = dst_path.file_name().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "clone destination has no filename",
        )
    })?;

    let c_parent = CString::new(parent.as_os_str().as_bytes())
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    let c_name = CString::new(file_name.as_bytes())
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;

    // SAFETY: `c_parent` is a NUL-terminated directory path.
    let dir_raw = unsafe {
        libc::open(
            c_parent.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
        )
    };
    if dir_raw < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `dir_raw >= 0` is a newly opened directory descriptor owned here.
    let dir_fd = unsafe { OwnedFd::from_raw_fd(dir_raw) };

    // SAFETY: `src_fd` is an open file descriptor, `dir_fd` is an open directory fd,
    // and `c_name` is a NUL-terminated filename within `dir_fd`.
    if unsafe { libc::fclonefileat(src_fd, dir_fd.as_raw_fd(), c_name.as_ptr(), 0) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Create an owner-only (`0600`) sparse disk image of `size` bytes at `path`.
pub fn create_sparse_file(path: &Path, size: u64) -> io::Result<()> {
    if size == 0 || !size.is_multiple_of(512) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("disk size {size} must be a non-zero multiple of 512 bytes"),
        ));
    }
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    file.set_len(size)?;
    Ok(())
}

/// Enable `O_NONBLOCK` on `fd`.
pub fn set_nonblocking(fd: RawFd) -> io::Result<()> {
    // SAFETY: `F_GETFL` reads flags on a valid descriptor.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags < 0 {
        return Err(io::Error::last_os_error());
    }
    if (flags & libc::O_NONBLOCK) != 0 {
        return Ok(());
    }
    // SAFETY: `F_SETFL` applies `O_NONBLOCK` to a valid descriptor.
    if unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Create a `CLOEXEC` OS pipe `(read_fd, write_fd)` with `O_NONBLOCK` on `read_fd`.
pub fn create_pipe_cloexec() -> io::Result<(OwnedFd, OwnedFd)> {
    let mut fds = [0 as libc::c_int; 2];
    // SAFETY: `fds` is a writable 2-element `c_int` array.
    if unsafe { libc::pipe(fds.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `pipe` succeeded and initialized two valid fds.
    let read_fd = unsafe { OwnedFd::from_raw_fd(fds[0]) };
    // SAFETY: `pipe` succeeded and initialized two valid fds.
    let write_fd = unsafe { OwnedFd::from_raw_fd(fds[1]) };

    for fd in [read_fd.as_raw_fd(), write_fd.as_raw_fd()] {
        // SAFETY: `fd` is a valid pipe descriptor.
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
        if flags < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `fd` is a valid pipe descriptor; setting `FD_CLOEXEC`.
        if unsafe { libc::fcntl(fd, libc::F_SETFD, flags | libc::FD_CLOEXEC) } != 0 {
            return Err(io::Error::last_os_error());
        }
    }
    set_nonblocking(read_fd.as_raw_fd())?;
    Ok((read_fd, write_fd))
}

/// `AsyncRead` wrapper around an `AsyncFd<OwnedFd>` (used for the VM console pipe).
pub struct AsyncFdReader {
    inner: Arc<AsyncFd<OwnedFd>>,
}

impl AsyncFdReader {
    /// Wrap a non-blocking `OwnedFd` in an async reader.
    pub fn new(fd: OwnedFd) -> io::Result<Self> {
        set_nonblocking(fd.as_raw_fd())?;
        // SAFETY: the `AsyncFd` owns `fd`, and this type never replaces it.
        let inner = unsafe { AsyncFd::register(fd) }?;
        Ok(Self {
            inner: Arc::new(inner),
        })
    }
}

impl AsyncRead for AsyncFdReader {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        loop {
            let mut guard = ready!(self.inner.poll_read_ready(cx))?;
            match guard.try_io(|inner| {
                let fd = inner.get_ref().as_raw_fd();
                let unfilled = buf.initialize_unfilled();
                // SAFETY: `fd` is open and `unfilled` provides `unfilled.len()` writable bytes.
                let n = unsafe {
                    libc::read(
                        fd,
                        unfilled.as_mut_ptr().cast::<libc::c_void>(),
                        unfilled.len(),
                    )
                };
                if n >= 0 {
                    Ok(n as usize)
                } else {
                    Err(io::Error::last_os_error())
                }
            }) {
                Ok(Ok(n)) => {
                    buf.advance(n);
                    return Poll::Ready(Ok(()));
                }
                Ok(Err(err)) if err.kind() == io::ErrorKind::Interrupted => continue,
                Ok(Err(err)) => return Poll::Ready(Err(err)),
                Err(_would_block) => continue,
            }
        }
    }
}
