//! Unix PTY allocation and sandboxed child process management.
//!
//! Spawns a child process attached to a fresh pseudoterminal (PTY) with its own
//! session (`setsid`) and controlling terminal (`TIOCSCTTY`) before applying
//! [`SandboxPolicy`]. Master I/O is exposed via [`PtyIo`] so concurrent reader,
//! writer, and control tasks can operate without locking each other.
//!
//! # Safety
//! Uses `libc::openpty`, `libc::fcntl`, `libc::ioctl` (`TIOCSWINSZ`,
//! `TIOCSCTTY`), `libc::read`, `libc::write`, `libc::setsid`, and `libc::kill`
//! (on validated `pgid > 1`, negated to `<= -2`). All raw descriptors are
//! immediately wrapped in [`std::os::fd::OwnedFd`]. The `pre_exec` hook calls
//! only async-signal-safe `setsid` and `ioctl` with no locks or allocations.

use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::process::ExitStatusExt;
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;

use crate::{EgressHandoff, OwnedAsyncFd, SandboxError, SandboxPolicy};

/// Exit status of a PTY-hosted child process.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PtyExitStatus {
    /// Child exited normally with the given exit code.
    Code(i32),
    /// Child was terminated by the named signal (e.g. `"SIGTERM"`, `"SIGKILL"`).
    Signal(String),
}

fn signal_name(sig: libc::c_int) -> String {
    match sig {
        libc::SIGHUP => "SIGHUP".to_string(),
        libc::SIGINT => "SIGINT".to_string(),
        libc::SIGQUIT => "SIGQUIT".to_string(),
        libc::SIGILL => "SIGILL".to_string(),
        libc::SIGABRT => "SIGABRT".to_string(),
        libc::SIGFPE => "SIGFPE".to_string(),
        libc::SIGKILL => "SIGKILL".to_string(),
        libc::SIGSEGV => "SIGSEGV".to_string(),
        libc::SIGPIPE => "SIGPIPE".to_string(),
        libc::SIGALRM => "SIGALRM".to_string(),
        libc::SIGTERM => "SIGTERM".to_string(),
        libc::SIGUSR1 => "SIGUSR1".to_string(),
        libc::SIGUSR2 => "SIGUSR2".to_string(),
        libc::SIGSTOP => "SIGSTOP".to_string(),
        libc::SIGTSTP => "SIGTSTP".to_string(),
        libc::SIGCONT => "SIGCONT".to_string(),
        libc::SIGWINCH => "SIGWINCH".to_string(),
        other => format!("SIG({other})"),
    }
}

fn exit_status_from_std(status: std::process::ExitStatus) -> PtyExitStatus {
    if let Some(code) = status.code() {
        PtyExitStatus::Code(code)
    } else if let Some(sig) = status.signal() {
        PtyExitStatus::Signal(signal_name(sig))
    } else {
        PtyExitStatus::Code(-1)
    }
}

fn set_cloexec(fd: &OwnedFd) -> std::io::Result<()> {
    let raw = fd.as_raw_fd();
    // SAFETY: `raw` is a valid open file descriptor owned by `fd`.
    let flags = unsafe { libc::fcntl(raw, libc::F_GETFD) };
    if flags < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: `raw` is a valid open file descriptor and `F_SETFD` takes `c_int`.
    let rc = unsafe { libc::fcntl(raw, libc::F_SETFD, flags | libc::FD_CLOEXEC) };
    if rc < 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

fn set_nonblock(fd: &OwnedFd) -> std::io::Result<()> {
    let raw = fd.as_raw_fd();
    // SAFETY: `raw` is a valid open file descriptor owned by `fd`.
    let flags = unsafe { libc::fcntl(raw, libc::F_GETFL) };
    if flags < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: `raw` is a valid open file descriptor and `F_SETFL` takes `c_int`.
    let rc = unsafe { libc::fcntl(raw, libc::F_SETFL, flags | libc::O_NONBLOCK) };
    if rc < 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

/// Concurrent I/O and control handle for the master side of a PTY.
///
/// All methods take `&self` so a reader task, writer task, and resize/signal
/// controller can share an `Arc<PtyIo>` without mutual exclusion.
pub struct PtyIo {
    master: OwnedAsyncFd,
    /// `0` when the tree runs in another PID namespace.
    pgid: libc::pid_t,
}

impl std::fmt::Debug for PtyIo {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PtyIo")
            .field("master_fd", &self.master.as_raw_fd())
            .field("pgid", &self.pgid)
            .finish()
    }
}

impl PtyIo {
    /// Wrap the PTY master of a tree that runs in another PID namespace, such
    /// as an environment container. [`PtyIo::signal`] fails on it: whoever
    /// owns the namespace delivers signals.
    ///
    /// # Errors
    ///
    /// Returns an I/O error if `master` cannot be set nonblocking or
    /// registered with the tokio reactor.
    pub fn from_master(master: OwnedFd) -> std::io::Result<Self> {
        set_cloexec(&master)?;
        set_nonblock(&master)?;
        Ok(Self {
            master: OwnedAsyncFd::new(master)?,
            pgid: 0,
        })
    }

    /// Read available bytes from the PTY master.
    ///
    /// Returns `Ok(0)` on EOF, including Linux's `EIO` when all slave
    /// descriptors have closed.
    pub async fn read(&self, buf: &mut [u8]) -> std::io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        loop {
            let mut guard = self.master.readable().await?;
            match guard.try_io(|inner| {
                // SAFETY: `inner.as_raw_fd()` is an open PTY master fd and
                // `buf` provides `buf.len()` writable bytes.
                let n = unsafe {
                    libc::read(
                        inner.as_raw_fd(),
                        buf.as_mut_ptr().cast::<libc::c_void>(),
                        buf.len(),
                    )
                };
                if n >= 0 {
                    Ok(n as usize)
                } else {
                    let err = std::io::Error::last_os_error();
                    if err.raw_os_error() == Some(libc::EIO) {
                        // On Linux, reading the PTY master after the slave side
                        // closes yields EIO rather than 0.
                        Ok(0)
                    } else {
                        Err(err)
                    }
                }
            }) {
                Ok(Ok(n)) => return Ok(n),
                Ok(Err(err)) if err.kind() == std::io::ErrorKind::Interrupted => continue,
                Ok(Err(err)) => return Err(err),
                Err(_would_block) => continue,
            }
        }
    }

    /// Write up to `buf.len()` bytes to the PTY master.
    pub async fn write(&self, buf: &[u8]) -> std::io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        loop {
            let mut guard = self.master.writable().await?;
            match guard.try_io(|inner| {
                // SAFETY: `inner.as_raw_fd()` is an open PTY master fd and
                // `buf` provides `buf.len()` readable bytes.
                let n = unsafe {
                    libc::write(
                        inner.as_raw_fd(),
                        buf.as_ptr().cast::<libc::c_void>(),
                        buf.len(),
                    )
                };
                if n >= 0 {
                    Ok(n as usize)
                } else {
                    Err(std::io::Error::last_os_error())
                }
            }) {
                Ok(Ok(n)) => return Ok(n),
                Ok(Err(err)) if err.kind() == std::io::ErrorKind::Interrupted => continue,
                Ok(Err(err)) => return Err(err),
                Err(_would_block) => continue,
            }
        }
    }

    /// Write the entire `buf` to the PTY master, retrying on partial writes and
    /// `EINTR`.
    pub async fn write_all(&self, mut buf: &[u8]) -> std::io::Result<()> {
        while !buf.is_empty() {
            let n = self.write(buf).await?;
            if n == 0 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::WriteZero,
                    "failed to write whole buffer to PTY",
                ));
            }
            buf = &buf[n..];
        }
        Ok(())
    }

    /// Update the PTY window size (`TIOCSWINSZ`) and deliver `SIGWINCH` to the
    /// child's process group (ignoring `ESRCH` if the group has exited). For a
    /// tree in another PID namespace the kernel alone delivers `SIGWINCH`.
    pub fn resize(&self, cols: u16, rows: u16) -> std::io::Result<()> {
        let ws = libc::winsize {
            ws_row: rows,
            ws_col: cols,
            ws_xpixel: 0,
            ws_ypixel: 0,
        };
        // SAFETY: `self.master` is a valid open PTY master fd and `&ws` points
        // to an initialized `libc::winsize`.
        let rc = unsafe { libc::ioctl(self.master.as_raw_fd(), libc::TIOCSWINSZ as _, &ws) };
        if rc != 0 {
            return Err(std::io::Error::last_os_error());
        }
        if self.pgid == 0 {
            return Ok(());
        }
        self.signal(libc::SIGWINCH)
    }

    /// Send `sig` to the child's process group (`-pgid`).
    ///
    /// Returns `Ok(())` if the process group no longer exists (`ESRCH`).
    pub fn signal(&self, sig: libc::c_int) -> std::io::Result<()> {
        if self.pgid <= 1 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "invalid process group id",
            ));
        }
        let neg_pgid = -self.pgid;
        // SAFETY: `self.pgid > 1`, so `neg_pgid <= -2` (never `0` or `-1`) and
        // targets only the child's process group.
        let rc = unsafe { libc::kill(neg_pgid, sig) };
        if rc == 0 {
            return Ok(());
        }
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::ESRCH) {
            return Ok(());
        }
        Err(err)
    }

    /// Return the child's process group ID (equal to its session leader PID).
    pub fn pgid(&self) -> u32 {
        self.pgid as u32
    }
}

/// Handle to a sandboxed child process attached to a Unix PTY.
#[derive(Debug)]
pub struct PtyHandle {
    io: Arc<PtyIo>,
    child: tokio::process::Child,
}

impl PtyHandle {
    /// Allocate a PTY with initial dimensions `(cols, rows)`, attach the slave
    /// to `cmd`'s stdio, apply `policy`, and spawn the child in a new session.
    pub fn spawn(
        cmd: tokio::process::Command,
        policy: &SandboxPolicy,
        cols: u16,
        rows: u16,
    ) -> Result<(Self, EgressHandoff), SandboxError> {
        Self::spawn_with_handoff_env(cmd, policy, cols, rows, |_, _| {})
    }

    /// Like [`PtyHandle::spawn`], invoking `on_handoff` with the command and
    /// [`EgressHandoff`] after `policy.apply` and before `cmd.spawn()`.
    pub fn spawn_with_handoff_env<F>(
        cmd: tokio::process::Command,
        policy: &SandboxPolicy,
        cols: u16,
        rows: u16,
        on_handoff: F,
    ) -> Result<(Self, EgressHandoff), SandboxError>
    where
        F: FnOnce(&mut tokio::process::Command, &EgressHandoff),
    {
        Self::spawn_recorded(cmd, policy, cols, rows, None, on_handoff)
    }

    /// Like [`PtyHandle::spawn_with_handoff_env`]. With `spawn_log`, the child
    /// appends its process group's identity to it after `setsid` and before
    /// any sandbox hook, so a durable host can kill the group after a crash.
    pub fn spawn_recorded<F>(
        mut cmd: tokio::process::Command,
        policy: &SandboxPolicy,
        cols: u16,
        rows: u16,
        spawn_log: Option<&crate::SpawnLog>,
        on_handoff: F,
    ) -> Result<(Self, EgressHandoff), SandboxError>
    where
        F: FnOnce(&mut tokio::process::Command, &EgressHandoff),
    {
        let mut master_raw: libc::c_int = -1;
        let mut slave_raw: libc::c_int = -1;
        let ws = libc::winsize {
            ws_row: rows,
            ws_col: cols,
            ws_xpixel: 0,
            ws_ypixel: 0,
        };
        #[cfg(target_os = "macos")]
        let ws_ptr = std::ptr::from_ref(&ws).cast_mut();
        #[cfg(not(target_os = "macos"))]
        let ws_ptr = std::ptr::from_ref(&ws);
        // SAFETY: `openpty` writes two valid file descriptors on success; `name`
        // and `termp` are null as permitted by the API, and `ws_ptr` points to
        // an initialized `libc::winsize` (read-only by `openpty`).
        let rc = unsafe {
            libc::openpty(
                &mut master_raw,
                &mut slave_raw,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                ws_ptr,
            )
        };
        if rc != 0 {
            let err = std::io::Error::last_os_error();
            return Err(SandboxError::Apply {
                reason: format!("openpty failed: {err}"),
            });
        }

        // SAFETY: `openpty` returned 0, so both raw fds are freshly opened and
        // exclusively owned by this function.
        let master = unsafe { OwnedFd::from_raw_fd(master_raw) };
        // SAFETY: Same as above for `slave_raw`.
        let slave = unsafe { OwnedFd::from_raw_fd(slave_raw) };

        set_cloexec(&master).map_err(|e| SandboxError::Apply {
            reason: format!("failed to set FD_CLOEXEC on PTY master: {e}"),
        })?;
        set_cloexec(&slave).map_err(|e| SandboxError::Apply {
            reason: format!("failed to set FD_CLOEXEC on PTY slave: {e}"),
        })?;
        set_nonblock(&master).map_err(|e| SandboxError::Apply {
            reason: format!("failed to set O_NONBLOCK on PTY master: {e}"),
        })?;

        let stdin_fd = slave.try_clone().map_err(|e| SandboxError::Apply {
            reason: format!("failed to dup PTY slave for stdin: {e}"),
        })?;
        let stdout_fd = slave.try_clone().map_err(|e| SandboxError::Apply {
            reason: format!("failed to dup PTY slave for stdout: {e}"),
        })?;
        cmd.stdin(Stdio::from(stdin_fd));
        cmd.stdout(Stdio::from(stdout_fd));
        cmd.stderr(Stdio::from(slave));

        // Register session/controlling-TTY setup BEFORE `policy.apply` so
        // `setsid` + `TIOCSCTTY` run before Landlock/seccomp/Seatbelt engage.
        // SAFETY: The closure runs in the child between fork and exec and calls
        // only async-signal-safe `setsid(2)` and `ioctl(2)` with no locks or
        // Rust allocations.
        unsafe {
            cmd.pre_exec(|| {
                if libc::setsid() == -1 {
                    return Err(std::io::Error::last_os_error());
                }
                if libc::ioctl(0, libc::TIOCSCTTY as _, 0 as libc::c_int) == -1 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }

        #[cfg(any(target_os = "linux", target_os = "macos"))]
        if let Some(log) = spawn_log {
            log.install(cmd.as_std_mut());
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        let _ = spawn_log;

        let handoff = policy.apply(&mut cmd)?;
        on_handoff(&mut cmd, &handoff);

        let child = cmd.spawn().map_err(|e| SandboxError::Apply {
            reason: format!(
                "failed to spawn PTY child: {}",
                handoff.describe_spawn_error(&e)
            ),
        })?;
        // Drop `cmd` explicitly so the parent's `Stdio` slave fds are closed
        // immediately after spawn.
        drop(cmd);

        let raw_pid = child.id().ok_or_else(|| SandboxError::Apply {
            reason: "spawned PTY child has no pid".into(),
        })?;
        let pgid = libc::pid_t::try_from(raw_pid).map_err(|_| SandboxError::Apply {
            reason: format!("spawned PTY child pid out of range: {raw_pid}"),
        })?;
        if pgid <= 1 {
            return Err(SandboxError::Apply {
                reason: format!("unexpected PTY child pgid: {pgid}"),
            });
        }

        let master = OwnedAsyncFd::new(master).map_err(|e| SandboxError::Apply {
            reason: format!("failed to register PTY master with tokio reactor: {e}"),
        })?;

        Ok((
            Self {
                io: Arc::new(PtyIo { master, pgid }),
                child,
            },
            handoff,
        ))
    }

    /// Return a shared handle for concurrent I/O, resize, and signaling.
    pub fn io(&self) -> Arc<PtyIo> {
        Arc::clone(&self.io)
    }

    /// Read available bytes from the PTY master.
    pub async fn read(&self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.io.read(buf).await
    }

    /// Write up to `buf.len()` bytes to the PTY master.
    pub async fn write(&self, buf: &[u8]) -> std::io::Result<usize> {
        self.io.write(buf).await
    }

    /// Write the entire `buf` to the PTY master.
    pub async fn write_all(&self, buf: &[u8]) -> std::io::Result<()> {
        self.io.write_all(buf).await
    }

    /// Update the PTY window size and send `SIGWINCH` to the child's process group.
    pub fn resize(&self, cols: u16, rows: u16) -> std::io::Result<()> {
        self.io.resize(cols, rows)
    }

    /// Send `sig` to the child's process group.
    pub fn signal(&self, sig: libc::c_int) -> std::io::Result<()> {
        self.io.signal(sig)
    }

    /// Return the child's process group ID.
    pub fn pgid(&self) -> u32 {
        self.io.pgid()
    }

    /// Wait for the child process to exit.
    pub async fn wait(&mut self) -> std::io::Result<PtyExitStatus> {
        self.child.wait().await.map(exit_status_from_std)
    }

    /// Send `SIGHUP` to the child's process group, wait up to `grace` for exit,
    /// then escalate to `SIGKILL` and wait for termination.
    pub async fn close_with_grace(&mut self, grace: Duration) -> std::io::Result<PtyExitStatus> {
        let _ = self.io.signal(libc::SIGHUP);
        match tokio::time::timeout(grace, self.child.wait()).await {
            Ok(res) => res.map(exit_status_from_std),
            Err(_) => {
                let _ = self.io.signal(libc::SIGKILL);
                self.child.wait().await.map(exit_status_from_std)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(target_os = "linux")]
    use crate::EnforcementTier;

    async fn read_all_output(io: &PtyIo) -> String {
        let mut out = Vec::new();
        let mut buf = [0u8; 1024];
        loop {
            match tokio::time::timeout(Duration::from_secs(5), io.read(&mut buf)).await {
                Ok(Ok(0)) => break,
                Ok(Ok(n)) => out.extend_from_slice(&buf[..n]),
                Ok(Err(_)) | Err(_) => break,
            }
        }
        String::from_utf8_lossy(&out).into_owned()
    }

    #[tokio::test]
    async fn pty_echo_and_exit_code() {
        let mut cmd = tokio::process::Command::new("/bin/sh");
        cmd.args(["-c", "printf 'hello-pty\\n'; exit 0"]);
        let policy = SandboxPolicy::dev_none().with_tty(true);
        let (mut handle, _handoff) = PtyHandle::spawn(cmd, &policy, 80, 24).expect("spawn PTY");
        let io = handle.io();

        let output = read_all_output(&io).await;
        let status = handle.wait().await.expect("wait PTY");

        assert!(
            output.contains("hello-pty"),
            "expected 'hello-pty' in output: {output:?}"
        );
        assert_eq!(status, PtyExitStatus::Code(0));
    }

    #[tokio::test]
    async fn pty_resize_updates_stty_size() {
        let mut cmd = tokio::process::Command::new("/bin/sh");
        cmd.args(["-c", "read _line; stty size"]);
        let policy = SandboxPolicy::dev_none().with_tty(true);
        let (mut handle, _handoff) = PtyHandle::spawn(cmd, &policy, 80, 24).expect("spawn PTY");

        handle.resize(132, 42).expect("resize PTY");
        handle.write_all(b"go\n").await.expect("write_all");

        let io = handle.io();
        let output = read_all_output(&io).await;
        let status = handle.wait().await.expect("wait PTY");

        assert_eq!(status, PtyExitStatus::Code(0));
        assert!(
            output.contains("42 132"),
            "expected '42 132' from stty size, got: {output:?}"
        );
    }

    #[tokio::test]
    async fn pty_signal_and_close_with_grace() {
        let mut cmd = tokio::process::Command::new("/bin/sh");
        cmd.args(["-c", "sleep 60"]);
        let policy = SandboxPolicy::dev_none().with_tty(true);
        let (mut handle, _handoff) = PtyHandle::spawn(cmd, &policy, 80, 24).expect("spawn PTY");

        handle.signal(libc::SIGTERM).expect("send SIGTERM");
        let status = tokio::time::timeout(Duration::from_secs(5), handle.wait())
            .await
            .expect("wait timed out")
            .expect("wait failed");
        assert_eq!(status, PtyExitStatus::Signal("SIGTERM".to_string()));

        // Also exercise close_with_grace against a process ignoring SIGHUP.
        let mut cmd2 = tokio::process::Command::new("/bin/sh");
        cmd2.args(["-c", "trap '' HUP; sleep 60"]);
        let (mut handle2, _handoff2) =
            PtyHandle::spawn(cmd2, &policy, 80, 24).expect("spawn PTY 2");
        // Give the shell a moment to install the HUP trap.
        tokio::time::sleep(Duration::from_millis(100)).await;

        let status2 = handle2
            .close_with_grace(Duration::from_millis(150))
            .await
            .expect("close_with_grace");
        assert_eq!(status2, PtyExitStatus::Signal("SIGKILL".to_string()));
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn pty_linux_kernel_lsm_allows_tty_and_denies_outside_fs_read() {
        if !crate::probe_capabilities().supports(EnforcementTier::KernelLsm) {
            return;
        }
        let allowed_dir = tempfile::tempdir().expect("allowed tempdir");
        let denied_dir = tempfile::tempdir().expect("denied tempdir");
        let secret_file = denied_dir.path().join("secret.txt");
        std::fs::write(&secret_file, "top-secret").expect("write secret");

        let policy = SandboxPolicy::from_parts(
            EnforcementTier::KernelLsm,
            vec![allowed_dir.path().to_path_buf()],
            vec![],
            true,
            false,
        )
        .with_tty(true);

        let script = format!(
            "if [ -r /dev/tty ] && [ -w /dev/tty ]; then echo TTY_OK; else echo TTY_FAIL; fi; \
             if cat '{}' >/dev/null 2>&1; then echo READ_LEAK; else echo READ_DENIED; fi",
            secret_file.display()
        );
        let mut cmd = tokio::process::Command::new("/bin/sh");
        cmd.args(["-c", &script]);

        let (mut handle, _handoff) =
            PtyHandle::spawn(cmd, &policy, 80, 24).expect("spawn sandboxed PTY");
        let io = handle.io();
        let output = read_all_output(&io).await;
        let status = handle.wait().await.expect("wait sandboxed PTY");

        assert_eq!(status, PtyExitStatus::Code(0));
        assert!(
            output.contains("TTY_OK"),
            "expected /dev/tty to be accessible under KernelLsm with allow_tty=true; output: {output:?}"
        );
        assert!(
            output.contains("READ_DENIED") && !output.contains("READ_LEAK"),
            "expected read outside fs_read to be denied; output: {output:?}"
        );
    }
}
