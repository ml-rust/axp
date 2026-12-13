//! Linux-specific syscalls, descriptor checks, `flock`, `SO_PEERCRED`, and `AsyncFd`
//! stream wrappers for `axp-env-oci`.

use std::fs::{File, OpenOptions};
use std::io;
use std::os::fd::{AsRawFd, OwnedFd, RawFd};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::Path;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, ready};
use std::time::Duration;

use tokio::io::unix::AsyncFd;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// Exclusive non-blocking advisory lock held on an environment state directory.
#[derive(Debug)]
pub struct DirLock {
    _file: File,
}

/// Acquire a non-blocking exclusive `flock(LOCK_EX | LOCK_NB)` on `lock_path`.
///
/// Returns `WouldBlock` with `"lock"` in the error message when another runtime
/// already holds the lock.
pub fn try_lock_dir(lock_path: &Path) -> io::Result<DirLock> {
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .open(lock_path)?;

    let fd = file.as_raw_fd();
    loop {
        // SAFETY: `fd` is a valid open file descriptor owned by `file`.
        let rc = unsafe { libc::flock(fd, libc::LOCK_EX | libc::LOCK_NB) };
        if rc == 0 {
            return Ok(DirLock { _file: file });
        }
        let err = io::Error::last_os_error();
        if err.kind() == io::ErrorKind::Interrupted {
            continue;
        }
        if err.kind() == io::ErrorKind::WouldBlock {
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                format!(
                    "environment state directory lock `{}` is already held",
                    lock_path.display()
                ),
            ));
        }
        return Err(err);
    }
}

/// Query the peer process PID on a connected `AF_UNIX` socket via `SO_PEERCRED`.
pub fn peer_pid(sock_fd: RawFd) -> io::Result<u32> {
    let mut cred = libc::ucred {
        pid: 0,
        uid: 0,
        gid: 0,
    };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    // SAFETY: `sock_fd` is a connected AF_UNIX socket and `cred` is writable `ucred` storage.
    let rc = unsafe {
        libc::getsockopt(
            sock_fd,
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&raw mut cred).cast::<libc::c_void>(),
            &raw mut len,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    if cred.pid <= 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("invalid SO_PEERCRED pid: {}", cred.pid),
        ));
    }
    Ok(cred.pid as u32)
}

/// Check whether `fd` refers to a FIFO (`S_ISFIFO`) via `fstat(2)`.
pub fn is_fifo(fd: RawFd) -> io::Result<bool> {
    // SAFETY: `libc::stat` is POD where zeroed bytes are valid.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: `st` is valid writable stat storage.
    if unsafe { libc::fstat(fd, &raw mut st) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok((st.st_mode & libc::S_IFMT) == libc::S_IFIFO)
}

/// Check whether `fd` refers to a terminal (`isatty(3)`).
pub fn is_tty(fd: RawFd) -> bool {
    // SAFETY: `isatty` validates `fd` and returns 1 only for a valid tty.
    unsafe { libc::isatty(fd) == 1 }
}

/// Enable `O_NONBLOCK` on `fd`.
pub fn set_nonblocking(fd: RawFd) -> io::Result<()> {
    // SAFETY: `F_GETFL` reads descriptor flags on `fd`.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags < 0 {
        return Err(io::Error::last_os_error());
    }
    if (flags & libc::O_NONBLOCK) != 0 {
        return Ok(());
    }
    // SAFETY: `F_SETFL` sets `O_NONBLOCK` on `fd`.
    if unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Disable `O_NONBLOCK` on `fd`.
pub fn set_blocking(fd: RawFd) -> io::Result<()> {
    // SAFETY: `F_GETFL` reads descriptor flags on `fd`.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags < 0 {
        return Err(io::Error::last_os_error());
    }
    if (flags & libc::O_NONBLOCK) == 0 {
        return Ok(());
    }
    // SAFETY: `F_SETFL` clears `O_NONBLOCK` on `fd`.
    if unsafe { libc::fcntl(fd, libc::F_SETFL, flags & !libc::O_NONBLOCK) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Set `SO_RCVTIMEO` and `SO_SNDTIMEO` on a blocking socket descriptor.
pub fn set_socket_timeouts(fd: RawFd, timeout: Duration) -> io::Result<()> {
    let secs = i64::try_from(timeout.as_secs()).unwrap_or(i64::MAX);
    let usecs = i64::from(timeout.subsec_micros());
    let tv = libc::timeval {
        tv_sec: secs as libc::time_t,
        tv_usec: usecs as libc::suseconds_t,
    };
    let tv_len = std::mem::size_of::<libc::timeval>() as libc::socklen_t;
    // SAFETY: `tv` is an initialized `timeval` passed to `setsockopt`.
    if unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_RCVTIMEO,
            (&raw const tv).cast::<libc::c_void>(),
            tv_len,
        )
    } != 0
    {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `tv` is an initialized `timeval` passed to `setsockopt`.
    if unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_SNDTIMEO,
            (&raw const tv).cast::<libc::c_void>(),
            tv_len,
        )
    } != 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Clear `SO_RCVTIMEO` and `SO_SNDTIMEO` (infinite blocking) on a socket descriptor.
pub fn clear_socket_timeouts(fd: RawFd) -> io::Result<()> {
    set_socket_timeouts(fd, Duration::ZERO)
}

/// Set POSIX permissions mode on `path`.
pub fn set_mode(path: &Path, mode: u32) -> io::Result<()> {
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
}

/// Read the runtime process's PID namespace symlink target (`/proc/self/ns/pid`).
pub fn host_pid_ns_inode() -> Option<String> {
    std::fs::read_link("/proc/self/ns/pid")
        .ok()
        .map(|p| p.to_string_lossy().into_owned())
}

/// Wrap an `OwnedFd` (pipe read end or PTY master) as an `AsyncFd` ready for async I/O.
pub fn wrap_async_fd(fd: OwnedFd) -> io::Result<Arc<AsyncFd<OwnedFd>>> {
    set_nonblocking(fd.as_raw_fd())?;
    Ok(Arc::new(AsyncFd::new(fd)?))
}

/// `AsyncRead` wrapper over an `AsyncFd<OwnedFd>`.
pub struct AsyncFdReader {
    inner: Arc<AsyncFd<OwnedFd>>,
    eof_on_eio: bool,
}

impl AsyncFdReader {
    /// Create a new reader. Set `eof_on_eio = true` for Linux PTY masters.
    pub fn new(inner: Arc<AsyncFd<OwnedFd>>, eof_on_eio: bool) -> Self {
        Self { inner, eof_on_eio }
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
                    let err = io::Error::last_os_error();
                    if self.eof_on_eio && err.raw_os_error() == Some(libc::EIO) {
                        Ok(0)
                    } else {
                        Err(err)
                    }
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

/// `AsyncWrite` wrapper over an `AsyncFd<OwnedFd>`.
pub struct AsyncFdWriter {
    inner: Option<Arc<AsyncFd<OwnedFd>>>,
    close_on_shutdown: bool,
}

impl AsyncFdWriter {
    /// Create a new writer. Set `close_on_shutdown = true` for stdin pipes so
    /// `shutdown()` closes the write descriptor and delivers EOF.
    pub fn new(inner: Arc<AsyncFd<OwnedFd>>, close_on_shutdown: bool) -> Self {
        Self {
            inner: Some(inner),
            close_on_shutdown,
        }
    }
}

impl AsyncWrite for AsyncFdWriter {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let Some(inner) = self.inner.as_ref() else {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "writer already closed",
            )));
        };
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        loop {
            let mut guard = ready!(inner.poll_write_ready(cx))?;
            match guard.try_io(|inner| {
                let fd = inner.get_ref().as_raw_fd();
                // SAFETY: `fd` is open and `buf` holds `buf.len()` readable bytes.
                let n = unsafe { libc::write(fd, buf.as_ptr().cast::<libc::c_void>(), buf.len()) };
                if n >= 0 {
                    Ok(n as usize)
                } else {
                    Err(io::Error::last_os_error())
                }
            }) {
                Ok(Ok(n)) => return Poll::Ready(Ok(n)),
                Ok(Err(err)) if err.kind() == io::ErrorKind::Interrupted => continue,
                Ok(Err(err)) => return Poll::Ready(Err(err)),
                Err(_would_block) => continue,
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.close_on_shutdown {
            self.inner.take();
        }
        Poll::Ready(Ok(()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::fd::FromRawFd;
    use std::os::unix::net::UnixStream;

    #[test]
    fn flock_rejects_second_holder_with_lock_message() {
        let dir = tempfile::tempdir().expect("tempdir");
        let lock_path = dir.path().join("lock");

        let lock1 = try_lock_dir(&lock_path).expect("first lock");
        let err = try_lock_dir(&lock_path).expect_err("second lock must fail");
        assert_eq!(err.kind(), io::ErrorKind::WouldBlock);
        assert!(err.to_string().to_ascii_lowercase().contains("lock"));

        drop(lock1);
        let _lock2 = try_lock_dir(&lock_path).expect("lock released");
    }

    #[test]
    fn peer_pid_and_is_fifo_work() {
        let (a, _b) = UnixStream::pair().expect("unix pair");
        let pid = peer_pid(a.as_raw_fd()).expect("peer pid");
        assert_eq!(pid, std::process::id());
        assert!(!is_fifo(a.as_raw_fd()).expect("fstat unix socket"));
        assert!(!is_tty(a.as_raw_fd()));

        let mut fds = [-1i32; 2];
        // SAFETY: stack 2-element fd array for `pipe2`.
        assert_eq!(unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) }, 0);
        // SAFETY: `pipe2` returned valid descriptors.
        let r = unsafe { OwnedFd::from_raw_fd(fds[0]) };
        // SAFETY: `pipe2` returned valid descriptors.
        let w = unsafe { OwnedFd::from_raw_fd(fds[1]) };
        assert!(is_fifo(r.as_raw_fd()).expect("pipe read is fifo"));
        assert!(is_fifo(w.as_raw_fd()).expect("pipe write is fifo"));
    }
}
