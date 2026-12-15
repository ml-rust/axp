//! Single-threaded keeper job runner and server-side keeper spawn helper
//! (RFC 0009 §§4, 5, 7, 13).

use std::path::PathBuf;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axp_proto::{ErrorDetail, ErrorKind};

use super::protocol::KeeperSpawnSpec;
use super::records::{KeeperExitReason, KeeperExitRecord};
#[cfg(unix)]
use crate::error::Error;
use crate::error::Result;
use crate::job::JobStatus;

/// Wait budget on the inherited first control link for `KeeperControl::Spawn`
/// (RFC 0009 §5).
pub const SPAWN_SPEC_TIMEOUT: Duration = Duration::from_secs(10);

/// Maximum size of `<keeper_dir>/keeper.log` in bytes (64 KiB, RFC 0009 §4).
pub const KEEPER_LOG_MAX_BYTES: u64 = 64 * 1024;

/// Maximum sleep interval before re-checking wall-clock deadlines so clock jumps
/// are observed promptly.
const WALL_CLOCK_POLL_CAP: Duration = Duration::from_secs(5);

/// Map a verified [`KeeperExitRecord`] to [`JobStatus`] per RFC 0009 §7.
#[must_use]
pub fn exit_record_to_job_status(record: &KeeperExitRecord) -> JobStatus {
    match record.reason {
        KeeperExitReason::Exited => match record.exit_code {
            Some(code) => JobStatus::Exited { code },
            None => JobStatus::Killed,
        },
        KeeperExitReason::Killed | KeeperExitReason::SessionExpired => JobStatus::Killed,
        KeeperExitReason::TimedOut => JobStatus::Failed {
            reason: "job timed out".to_owned(),
            detail: Some(ErrorDetail {
                kind: ErrorKind::Timeout,
                retryable: true,
                retry_after_ms: None,
                field_path: None,
                details: None,
            }),
        },
        KeeperExitReason::LogOverflow => JobStatus::Failed {
            reason: "log buffer overflow".to_owned(),
            detail: None,
        },
        KeeperExitReason::Interrupted => JobStatus::Interrupted,
    }
}

/// Tracks the four RFC 0009 §13 stop deadlines across monotonic and wall clocks.
#[derive(Debug, Clone)]
pub struct StopDeadlines {
    reattach_window: Duration,
    reattach_deadline: Option<tokio::time::Instant>,
    job_deadline: Option<tokio::time::Instant>,
    session_expires_at_ms: Option<u64>,
    session_idle_deadline_ms: Option<u64>,
}

impl StopDeadlines {
    /// Construct deadline state at process tree spawn.
    #[must_use]
    pub fn new(
        reattach_window: Duration,
        job_timeout: Option<Duration>,
        session_expires_at_ms: Option<u64>,
        session_idle_deadline_ms: Option<u64>,
        mono_now: tokio::time::Instant,
    ) -> Self {
        Self {
            reattach_window,
            reattach_deadline: None,
            job_deadline: job_timeout.map(|d| mono_now + d),
            session_expires_at_ms,
            session_idle_deadline_ms,
        }
    }

    /// Start the monotonic reattach window when the controller link drops or
    /// detaches.
    pub fn on_disconnect(&mut self, mono_now: tokio::time::Instant) {
        if self.reattach_deadline.is_none() {
            self.reattach_deadline = Some(mono_now + self.reattach_window);
        }
    }

    /// Clear the monotonic reattach window once a new controller authenticates.
    pub fn on_authenticated(&mut self) {
        self.reattach_deadline = None;
    }

    /// Update wall-clock session expiry and idle deadlines from `Deadlines`.
    pub fn update_session_deadlines(
        &mut self,
        session_expires_at_ms: Option<u64>,
        session_idle_deadline_ms: Option<u64>,
    ) {
        self.session_expires_at_ms = session_expires_at_ms;
        self.session_idle_deadline_ms = session_idle_deadline_ms;
    }

    /// Return the earliest expired [`KeeperExitReason`] at `(mono_now, wall_now_ms)`.
    #[must_use]
    pub fn check_expired(
        &self,
        mono_now: tokio::time::Instant,
        wall_now_ms: u64,
    ) -> Option<KeeperExitReason> {
        let mut winner: Option<(Duration, KeeperExitReason)> = None;
        let mut consider = |overdue: Duration, reason: KeeperExitReason| {
            let replace = match winner {
                None => true,
                Some((best, _)) => overdue > best,
            };
            if replace {
                winner = Some((overdue, reason));
            }
        };

        if let Some(deadline) = self.job_deadline
            && mono_now >= deadline
        {
            consider(
                mono_now.saturating_duration_since(deadline),
                KeeperExitReason::TimedOut,
            );
        }
        if let Some(exp_ms) = self.session_expires_at_ms
            && wall_now_ms >= exp_ms
        {
            consider(
                Duration::from_millis(wall_now_ms.saturating_sub(exp_ms)),
                KeeperExitReason::SessionExpired,
            );
        }
        if let Some(idle_ms) = self.session_idle_deadline_ms
            && wall_now_ms >= idle_ms
        {
            consider(
                Duration::from_millis(wall_now_ms.saturating_sub(idle_ms)),
                KeeperExitReason::SessionExpired,
            );
        }
        if let Some(deadline) = self.reattach_deadline
            && mono_now >= deadline
        {
            consider(
                mono_now.saturating_duration_since(deadline),
                KeeperExitReason::Interrupted,
            );
        }

        winner.map(|(_, reason)| reason)
    }

    /// Return the duration until the next deadline check, capping wall-clock
    /// waits at [`WALL_CLOCK_POLL_CAP`].
    #[must_use]
    pub fn next_sleep_duration(
        &self,
        mono_now: tokio::time::Instant,
        wall_now_ms: u64,
    ) -> Option<Duration> {
        let mut best: Option<Duration> = None;
        let mut consider = |d: Duration| {
            best = Some(match best {
                Some(cur) => cur.min(d),
                None => d,
            });
        };

        if let Some(deadline) = self.job_deadline {
            consider(deadline.saturating_duration_since(mono_now));
        }
        if let Some(deadline) = self.reattach_deadline {
            consider(deadline.saturating_duration_since(mono_now));
        }
        for wall_ms in [self.session_expires_at_ms, self.session_idle_deadline_ms]
            .into_iter()
            .flatten()
        {
            let rem = Duration::from_millis(wall_ms.saturating_sub(wall_now_ms));
            consider(rem.min(WALL_CLOCK_POLL_CAP));
        }

        best
    }
}

/// Convert a [`SystemTime`] to Unix epoch milliseconds, saturating at `0`/`u64::MAX`.
#[allow(dead_code)]
#[must_use]
pub(crate) fn system_time_to_unix_ms(ts: SystemTime) -> u64 {
    ts.duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

/// Parameters for launching a keeper process and waiting for its initial spawn.
#[derive(Debug, Clone)]
pub struct KeeperSpawnRequest {
    /// Path to the staged keeper executable (`<state_dir>/bin/axp-<sha256>`).
    pub keeper_exe: PathBuf,
    /// Keeper state directory (`<state_dir>/keepers/<owner>`).
    pub keeper_dir: PathBuf,
    /// Owner identifier (`j_N`).
    pub owner: String,
    /// Process launch and sandbox specification.
    pub spec: KeeperSpawnSpec,
    /// First `net.connect(...)` grant wire label used when mapping egress errors.
    pub first_net_grant: String,
}

/// Active keeper subprocess and control link returned by [`spawn_keeper_job`].
#[derive(Debug)]
pub struct KeeperJobConnection {
    /// Spawned job process identifier.
    pub pid: u32,
    /// Spawned job process group identifier, if any.
    pub pgid: Option<u32>,
    /// Assigned loopback egress proxy port, if applicable.
    pub egress_port: Option<u16>,
    /// Egress listener sockets transferred from the keeper via `SCM_RIGHTS`.
    pub egress_listeners: Vec<std::net::TcpListener>,
    /// Inherited first control link connected to the keeper.
    #[cfg(unix)]
    pub link: tokio::net::UnixStream,
    /// Authenticated named-pipe control link connected to the keeper.
    #[cfg(windows)]
    pub link: super::link::AuthenticatedLink,
    /// Keeper child handle (never `kill_on_drop`; reaped only on normal exit).
    /// Named pipe path for Windows keeper reconnects.
    #[cfg(windows)]
    pub pipe_name: Option<String>,
    pub keeper_child: std::process::Child,
}

/// Entrypoint invoked by [`super::run_helper_if_requested`] when `argv[1]` equals
/// [`super::KEEPER_RUN_ARG`].
#[must_use]
pub fn run_keeper_main() -> i32 {
    run_keeper_with_args(std::env::args_os())
}

/// Run keeper mode from an explicit argument iterator (`argv[0]` included).
#[must_use]
pub fn run_keeper_with_args<I, S>(args: I) -> i32
where
    I: IntoIterator<Item = S>,
    S: Into<std::ffi::OsString>,
{
    #[cfg(unix)]
    {
        unix_runner::run_keeper(args)
    }
    #[cfg(windows)]
    {
        win_runner::run_keeper(args)
    }
    #[cfg(all(not(unix), not(windows)))]
    {
        let _ = args.into_iter().count();
        eprintln!("keeper mode is not yet implemented on this platform");
        1
    }
}

/// Spawn a keeper process for a job, send `KeeperControl::Spawn { spec }`, and
/// return the live [`KeeperJobConnection`] once the tree has started
/// (RFC 0009 §5).
///
/// # Errors
///
/// Returns [`Error::JobSpawn`], [`Error::SandboxUnavailable`],
/// [`Error::SandboxApply`], or [`Error::GrantUnenforced`] if starting the
/// keeper or spawning the supervised job fails.
pub async fn spawn_keeper_job(req: KeeperSpawnRequest) -> Result<KeeperJobConnection> {
    #[cfg(unix)]
    {
        unix_runner::spawn_keeper_process(req).await
    }
    #[cfg(windows)]
    {
        win_runner::spawn_keeper_process(req).await
    }
    #[cfg(all(not(unix), not(windows)))]
    {
        let _ = req;
        Err(Error::NotImplemented("keeper job runner"))
    }
}

#[cfg(any(unix, windows))]
pub(super) async fn spawn_keeper_process(req: KeeperSpawnRequest) -> Result<KeeperJobConnection> {
    #[cfg(unix)]
    {
        unix_runner::spawn_keeper_process(req).await
    }
    #[cfg(windows)]
    {
        win_runner::spawn_keeper_process(req).await
    }
}

#[cfg(unix)]
mod unix_runner {
    use std::ffi::{OsStr, OsString};
    use std::fs::{File, OpenOptions};
    use std::io::Write;
    use std::os::fd::{AsFd, AsRawFd, OwnedFd, RawFd};
    use std::os::unix::fs::OpenOptionsExt;
    use std::os::unix::net::UnixStream as StdUnixStream;
    use std::os::unix::process::ExitStatusExt;
    use std::path::Path;
    use std::process::Stdio;
    use std::time::{Duration, SystemTime};

    use axp_proto::EnforcementTier;
    use axp_sandbox::{SandboxError, kill_orphaned_process_group, read_spawn_log};
    use tokio::io::unix::AsyncFd;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::UnixStream;
    use tokio::signal::unix::{SignalKind, signal};
    use tokio::time::Instant;

    use super::*;
    use crate::job::log::{JobLogAppender, LogStream};
    use crate::keeper::KEEPER_RUN_ARG;
    use crate::keeper::link::{ChallengeStore, ControllerLink, PendingPool};
    use crate::keeper::protocol::{
        FRAME_HEADER_BYTES, FrameKind, KEEPER_PROTO_MAX, KEEPER_PROTO_MIN, KeeperControl,
        KeeperKind, MAX_AUTH_FRAME_BYTES, MAX_FRAME_BYTES, decode_control_frame,
        decode_frame_from_buf, encode_control_frame,
    };
    use crate::keeper::records::{
        KeeperIdentity, read_key_file, write_exit_atomic, write_identity_atomic,
    };

    const PIPE_READ_BUF_BYTES: usize = 8192;
    const MAX_PIPE_DRAIN_BYTES_PER_TURN: usize = 64 * 1024;
    const LOG_SYNC_INTERVAL: Duration = Duration::from_millis(250);
    const TEARDOWN_DRAIN_GRACE: Duration = Duration::from_millis(250);
    const TEARDOWN_WAIT_TIMEOUT: Duration = Duration::from_secs(2);
    const MAX_HANDSHAKE_EGRESS_FDS: usize = 4;
    const EXIT_NOTIFY_FLUSH_BUDGET: Duration = Duration::from_millis(50);

    pub(crate) struct KeeperLog {
        file: Option<File>,
        written: u64,
    }

    impl KeeperLog {
        fn open(keeper_dir: &Path) -> Self {
            let path = keeper_dir.join("keeper.log");
            let Ok(file) = OpenOptions::new()
                .create(true)
                .append(true)
                .mode(0o600)
                .open(&path)
            else {
                return Self {
                    file: None,
                    written: 0,
                };
            };
            let written = file.metadata().map(|m| m.len()).unwrap_or(0);
            Self {
                file: Some(file),
                written,
            }
        }

        fn as_raw_fd(&self) -> Option<RawFd> {
            self.file.as_ref().map(AsRawFd::as_raw_fd)
        }

        pub(crate) fn log(&mut self, msg: &str) {
            let Some(file) = self.file.as_mut() else {
                return;
            };
            let remaining = KEEPER_LOG_MAX_BYTES.saturating_sub(self.written) as usize;
            if remaining == 0 {
                return;
            }
            let line = format!("[axp-keeper] {msg}\n");
            let bytes = line.as_bytes();
            let to_write = &bytes[..bytes.len().min(remaining)];
            if file.write_all(to_write).is_ok() {
                self.written = self.written.saturating_add(to_write.len() as u64);
            }
        }
    }

    fn open_first_link(arg: &OsStr) -> std::io::Result<StdUnixStream> {
        let owned: OwnedFd = match arg.to_str() {
            Some("0") => std::io::stdin().as_fd().try_clone_to_owned()?,
            Some("1") => std::io::stdout().as_fd().try_clone_to_owned()?,
            Some("2") => std::io::stderr().as_fd().try_clone_to_owned()?,
            _ => return StdUnixStream::connect(Path::new(arg)),
        };
        Ok(StdUnixStream::from(owned))
    }

    fn append_keeper_spawn_log(
        spawn_log_path: &Path,
        identity: &KeeperIdentity,
    ) -> std::io::Result<()> {
        let (boot, pgid, sid, start) = match axp_sandbox::process_group_identity(identity.pid) {
            Some(pg) => (pg.boot, pg.pgid, pg.sid, pg.leader_start),
            None => (
                identity.boot_id.clone(),
                identity.pid,
                identity.pid,
                identity.start_time,
            ),
        };
        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .mode(0o600)
            .open(spawn_log_path)?;
        let line = format!("{boot} {pgid} {sid} {start}\n");
        file.write_all(line.as_bytes())
    }

    /// Read one frame without over-reading past the frame boundary (preserves
    /// subsequent `SCM_RIGHTS` dummy bytes on the socket).
    pub(crate) async fn recv_frame_exact(stream: &mut UnixStream) -> Result<(FrameKind, Vec<u8>)> {
        let mut header = [0u8; FRAME_HEADER_BYTES];
        stream
            .read_exact(&mut header)
            .await
            .map_err(|e| Error::ExecutionFailed {
                reason: format!("failed reading keeper frame header: {e}"),
            })?;
        let len = u32::from_be_bytes([header[0], header[1], header[2], header[3]]) as usize;
        let kind = FrameKind::from_byte(header[4])?;
        if len > MAX_FRAME_BYTES || (kind == FrameKind::Auth && len > MAX_AUTH_FRAME_BYTES) {
            return Err(Error::ExecutionFailed {
                reason: format!("keeper frame length {len} exceeds maximum"),
            });
        }
        let mut payload = vec![0u8; len];
        stream
            .read_exact(&mut payload)
            .await
            .map_err(|e| Error::ExecutionFailed {
                reason: format!("failed reading keeper frame payload: {e}"),
            })?;
        Ok((kind, payload))
    }

    pub(crate) async fn send_control_async(
        stream: &mut UnixStream,
        msg: &KeeperControl,
    ) -> Result<()> {
        let (kind, payload) = encode_control_frame(msg)?;
        let frame = crate::keeper::protocol::encode_frame(kind, &payload)?;
        stream
            .write_all(&frame)
            .await
            .map_err(|e| Error::ExecutionFailed {
                reason: format!("failed writing keeper control frame: {e}"),
            })?;
        stream.flush().await.map_err(|e| Error::ExecutionFailed {
            reason: format!("failed flushing keeper control frame: {e}"),
        })
    }

    pub(crate) async fn recv_control_async(stream: &mut UnixStream) -> Result<KeeperControl> {
        let (kind, payload) = recv_frame_exact(stream).await?;
        decode_control_frame(kind, &payload)
    }

    /// Cancel-safe frame reader for `tokio::select!` loops.
    pub(crate) async fn recv_control_buffered(
        stream: &mut UnixStream,
        read_buf: &mut Vec<u8>,
    ) -> Result<KeeperControl> {
        let mut tmp = [0u8; 8192];
        loop {
            if let Some((kind, payload, consumed)) = decode_frame_from_buf(read_buf)? {
                let res = decode_control_frame(kind, payload);
                read_buf.drain(..consumed);
                return res;
            }
            let n = stream
                .read(&mut tmp)
                .await
                .map_err(|e| Error::ExecutionFailed {
                    reason: format!("failed reading from keeper link: {e}"),
                })?;
            if n == 0 {
                return Err(Error::ExecutionFailed {
                    reason: "keeper link closed".to_owned(),
                });
            }
            if read_buf.len() + n > FRAME_HEADER_BYTES + MAX_FRAME_BYTES {
                return Err(Error::ExecutionFailed {
                    reason: "keeper link frame exceeded maximum size".to_owned(),
                });
            }
            read_buf.extend_from_slice(&tmp[..n]);
        }
    }

    pub(crate) fn sandbox_err_to_spawn_failed(err: SandboxError) -> KeeperControl {
        match err {
            SandboxError::EgressSetup { reason } => KeeperControl::SpawnFailed {
                error: reason,
                cause: Some("egress_setup_failed".to_owned()),
                path: None,
            },
            SandboxError::Unavailable { tier, reason } => KeeperControl::SpawnFailed {
                error: reason,
                cause: Some(format!("sandbox_unavailable:{tier:?}")),
                path: None,
            },
            SandboxError::Apply { reason } => KeeperControl::SpawnFailed {
                error: reason,
                cause: Some("sandbox_apply".to_owned()),
                path: None,
            },
            other => KeeperControl::SpawnFailed {
                error: other.to_string(),
                cause: None,
                path: None,
            },
        }
    }

    fn map_spawn_failed_error(
        first_net_grant: &str,
        tier: EnforcementTier,
        error: String,
        cause: Option<String>,
    ) -> Error {
        match cause.as_deref() {
            Some("egress_setup_failed") => {
                Error::grant_unenforced_with_cause(first_net_grant, "egress_setup_failed")
            }
            Some(c) if c.starts_with("sandbox_unavailable:") => Error::SandboxUnavailable {
                source: SandboxError::Unavailable {
                    tier,
                    reason: error,
                },
            },
            Some("sandbox_apply") => Error::SandboxApply {
                source: SandboxError::Apply { reason: error },
            },
            _ => Error::JobSpawn { reason: error },
        }
    }

    pub(crate) fn send_fds_retry(stream: &StdUnixStream, fds: &[RawFd]) -> std::io::Result<()> {
        let mut attempts = 0usize;
        loop {
            match axp_sandbox::send_fds_unix(stream, fds) {
                Ok(()) => return Ok(()),
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock && attempts < 200 => {
                    attempts += 1;
                    std::thread::sleep(Duration::from_millis(1));
                }
                Err(e) => return Err(e),
            }
        }
    }

    async fn recv_fds_async(
        stream: UnixStream,
        max_fds: usize,
    ) -> Result<(UnixStream, Vec<std::net::TcpListener>)> {
        let mut cur = stream;
        loop {
            cur.readable().await.map_err(|e| Error::ExecutionFailed {
                reason: format!("egress fd handoff readable wait failed: {e}"),
            })?;
            let std_stream = cur.into_std().map_err(|e| Error::ExecutionFailed {
                reason: format!("failed converting UnixStream for SCM_RIGHTS: {e}"),
            })?;
            match axp_sandbox::recv_fds_unix(&std_stream, max_fds) {
                Ok(owned_fds) => {
                    std_stream
                        .set_nonblocking(true)
                        .map_err(|e| Error::ExecutionFailed {
                            reason: format!("failed restoring nonblocking link: {e}"),
                        })?;
                    let async_stream =
                        UnixStream::from_std(std_stream).map_err(|e| Error::ExecutionFailed {
                            reason: format!("failed restoring tokio UnixStream: {e}"),
                        })?;
                    let mut listeners = Vec::with_capacity(owned_fds.len());
                    for fd in owned_fds {
                        let listener = std::net::TcpListener::from(fd);
                        listener
                            .set_nonblocking(true)
                            .map_err(|e| Error::ExecutionFailed {
                                reason: format!("failed setting handoff listener nonblocking: {e}"),
                            })?;
                        listeners.push(listener);
                    }
                    return Ok((async_stream, listeners));
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    cur =
                        UnixStream::from_std(std_stream).map_err(|err| Error::ExecutionFailed {
                            reason: format!("failed restoring tokio UnixStream: {err}"),
                        })?;
                }
                Err(e) => {
                    return Err(Error::ExecutionFailed {
                        reason: format!("failed receiving egress listeners via SCM_RIGHTS: {e}"),
                    });
                }
            }
        }
    }

    pub(super) async fn spawn_keeper_process(
        req: KeeperSpawnRequest,
    ) -> Result<KeeperJobConnection> {
        let (parent_sock, child_sock) = StdUnixStream::pair().map_err(|e| Error::JobSpawn {
            reason: format!("failed creating keeper control socketpair: {e}"),
        })?;
        parent_sock
            .set_nonblocking(true)
            .map_err(|e| Error::JobSpawn {
                reason: format!("failed setting keeper link nonblocking: {e}"),
            })?;

        let mut cmd = std::process::Command::new(&req.keeper_exe);
        cmd.arg(KEEPER_RUN_ARG)
            .arg(&req.keeper_dir)
            .arg(&req.owner)
            .arg("0");
        if let Some(spawn_log) = &req.spec.spawn_log_path {
            cmd.arg(spawn_log);
        }
        cmd.stdin(Stdio::from(OwnedFd::from(child_sock)))
            .stdout(Stdio::null())
            .stderr(Stdio::null());

        let mut keeper_child = cmd.spawn().map_err(|e| Error::JobSpawn {
            reason: format!("failed spawning keeper process: {e}"),
        })?;
        drop(cmd);

        let mut link = UnixStream::from_std(parent_sock).map_err(|e| Error::JobSpawn {
            reason: format!("failed wrapping keeper link in tokio: {e}"),
        })?;

        let tier = req.spec.policy.tier;
        let spawn_msg = KeeperControl::Spawn {
            spec: Box::new(req.spec.clone()),
        };

        let handshake = async {
            send_control_async(&mut link, &spawn_msg).await?;
            recv_control_async(&mut link).await
        };

        let reply = match tokio::time::timeout(SPAWN_SPEC_TIMEOUT, handshake).await {
            Ok(Ok(msg)) => msg,
            Ok(Err(err)) => {
                cleanup_failed_keeper_spawn(&mut keeper_child, req.spec.spawn_log_path.as_deref());
                return Err(Error::JobSpawn {
                    reason: format!("keeper closed initial control link before spawn reply: {err}"),
                });
            }
            Err(_) => {
                let _ = keeper_child.kill();
                cleanup_failed_keeper_spawn(&mut keeper_child, req.spec.spawn_log_path.as_deref());
                return Err(Error::JobSpawn {
                    reason: "timed out waiting for keeper spawn reply".to_owned(),
                });
            }
        };

        match reply {
            KeeperControl::Spawned {
                pid,
                pgid,
                egress_port,
            } => {
                let (link, egress_listeners) = if egress_port.is_some() {
                    match tokio::time::timeout(
                        SPAWN_SPEC_TIMEOUT,
                        recv_fds_async(link, MAX_HANDSHAKE_EGRESS_FDS),
                    )
                    .await
                    {
                        Ok(Ok(pair)) => pair,
                        Ok(Err(_err)) => {
                            let _ = keeper_child.kill();
                            cleanup_failed_keeper_spawn(
                                &mut keeper_child,
                                req.spec.spawn_log_path.as_deref(),
                            );
                            return Err(Error::grant_unenforced_with_cause(
                                &req.first_net_grant,
                                "egress_setup_failed",
                            ));
                        }
                        Err(_) => {
                            let _ = keeper_child.kill();
                            cleanup_failed_keeper_spawn(
                                &mut keeper_child,
                                req.spec.spawn_log_path.as_deref(),
                            );
                            return Err(Error::grant_unenforced_with_cause(
                                &req.first_net_grant,
                                "egress_setup_failed",
                            ));
                        }
                    }
                } else {
                    (link, Vec::new())
                };

                Ok(KeeperJobConnection {
                    pid,
                    pgid,
                    egress_port,
                    egress_listeners,
                    link,
                    keeper_child,
                })
            }
            KeeperControl::SpawnFailed { error, cause, .. } => {
                cleanup_failed_keeper_spawn(&mut keeper_child, req.spec.spawn_log_path.as_deref());
                Err(map_spawn_failed_error(
                    &req.first_net_grant,
                    tier,
                    error,
                    cause,
                ))
            }
            other => {
                let _ = keeper_child.kill();
                cleanup_failed_keeper_spawn(&mut keeper_child, req.spec.spawn_log_path.as_deref());
                Err(Error::JobSpawn {
                    reason: format!("unexpected keeper spawn reply: {other:?}"),
                })
            }
        }
    }

    fn cleanup_failed_keeper_spawn(
        keeper_child: &mut std::process::Child,
        spawn_log_path: Option<&Path>,
    ) {
        if let Some(path) = spawn_log_path {
            for identity in read_spawn_log(path) {
                let _ = kill_orphaned_process_group(&identity);
            }
        }
        let _ = keeper_child.wait();
    }

    pub(super) fn run_keeper<I, S>(args: I) -> i32
    where
        I: IntoIterator<Item = S>,
        S: Into<OsString>,
    {
        let argv: Vec<OsString> = args.into_iter().map(Into::into).collect();
        if argv.len() < 5 {
            return 2;
        }
        let keeper_dir = PathBuf::from(&argv[2]);
        let owner = argv[3].to_string_lossy().into_owned();
        let first_link_arg = &argv[4];
        let spawn_log_arg = argv.get(5).filter(|s| !s.is_empty()).map(PathBuf::from);

        let first_link = match open_first_link(first_link_arg) {
            Ok(s) => s,
            Err(_) => return 1,
        };
        let mut klog = KeeperLog::open(&keeper_dir);

        let mut keep_fds = vec![first_link.as_raw_fd()];
        if let Some(log_fd) = klog.as_raw_fd() {
            keep_fds.push(log_fd);
        }
        axp_sandbox::close_extra_fds_except(&keep_fds);

        if let Err(e) = axp_sandbox::configure_keeper_process() {
            klog.log(&format!("configure_keeper_process failed: {e}"));
            return 1;
        }

        let key = match read_key_file(&keeper_dir) {
            Ok(k) => k,
            Err(e) => {
                klog.log(&format!("failed reading keeper key: {e}"));
                return 1;
            }
        };

        let identity = match KeeperIdentity::current() {
            Ok(id) => id,
            Err(e) => {
                klog.log(&format!("failed querying keeper identity: {e}"));
                return 1;
            }
        };
        if let Err(e) = write_identity_atomic(&keeper_dir, &identity) {
            klog.log(&format!("failed writing keeper identity: {e}"));
            return 1;
        }

        let mut wrote_spawn_log = false;
        if let Some(sl_path) = &spawn_log_arg {
            if let Err(e) = append_keeper_spawn_log(sl_path, &identity) {
                klog.log(&format!("failed writing keeper spawn log: {e}"));
                return 1;
            }
            wrote_spawn_log = true;
        }

        let rt = match tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
        {
            Ok(rt) => rt,
            Err(e) => {
                klog.log(&format!("failed building single-thread runtime: {e}"));
                return 1;
            }
        };

        rt.block_on(run_keeper_async(
            keeper_dir,
            owner,
            key,
            identity,
            first_link,
            wrote_spawn_log,
            klog,
        ))
    }

    async fn run_keeper_async(
        keeper_dir: PathBuf,
        owner: String,
        key: [u8; 32],
        identity: KeeperIdentity,
        first_link_std: StdUnixStream,
        mut wrote_spawn_log: bool,
        mut klog: KeeperLog,
    ) -> i32 {
        let mut sigterm = match signal(SignalKind::terminate()) {
            Ok(s) => s,
            Err(e) => {
                klog.log(&format!("failed installing SIGTERM listener: {e}"));
                return 1;
            }
        };

        if let Err(e) = first_link_std.set_nonblocking(true) {
            klog.log(&format!("failed setting first link nonblocking: {e}"));
            return 1;
        }
        let mut first_link = match UnixStream::from_std(first_link_std) {
            Ok(s) => s,
            Err(e) => {
                klog.log(&format!("failed wrapping first link: {e}"));
                return 1;
            }
        };

        // Step 5: wait up to 10s on the inherited first link for Spawn { spec }.
        let spec = tokio::select! {
            _ = sigterm.recv() => {
                klog.log("received SIGTERM before spawn spec; exiting cleanly");
                return 0;
            }
            res = tokio::time::timeout(SPAWN_SPEC_TIMEOUT, recv_control_async(&mut first_link)) => {
                match res {
                    Ok(Ok(KeeperControl::Spawn { spec })) => *spec,
                    Ok(Ok(other)) => {
                        klog.log(&format!("unexpected first control frame {other:?}; exiting cleanly"));
                        return 0;
                    }
                    Ok(Err(e)) => {
                        klog.log(&format!("first control link closed before spawn spec: {e}"));
                        return 0;
                    }
                    Err(_) => {
                        klog.log("timed out waiting 10s for spawn spec; exiting cleanly");
                        return 0;
                    }
                }
            }
        };

        if !wrote_spawn_log && let Some(sl_path) = &spec.spawn_log_path {
            if let Err(e) = append_keeper_spawn_log(sl_path, &identity) {
                klog.log(&format!("failed writing spawn log from spec: {e}"));
                let _ = send_control_async(
                    &mut first_link,
                    &KeeperControl::SpawnFailed {
                        error: format!("failed writing spawn log: {e}"),
                        cause: None,
                        path: Some(sl_path.display().to_string()),
                    },
                )
                .await;
                return 1;
            }
            wrote_spawn_log = true;
        }
        let _ = wrote_spawn_log;

        if spec.kind() == KeeperKind::Terminal {
            return crate::keeper::terminal_runner::run_terminal_keeper_loop(
                keeper_dir, owner, key, first_link, spec, klog, sigterm,
            )
            .await;
        }

        let Some(log_path) = &spec.log_path else {
            let _ = send_control_async(
                &mut first_link,
                &KeeperControl::SpawnFailed {
                    error: "keeper SpawnSpec missing log_path for job".to_owned(),
                    cause: None,
                    path: None,
                },
            )
            .await;
            return 1;
        };
        let log_cap = spec
            .log_cap_bytes
            .unwrap_or(crate::job::DEFAULT_LOG_BYTE_CAP);
        let mut log_appender = match JobLogAppender::open(log_path, log_cap) {
            Ok(a) => a,
            Err(e) => {
                klog.log(&format!(
                    "failed opening job log `{}`: {e}",
                    log_path.display()
                ));
                let _ = send_control_async(
                    &mut first_link,
                    &KeeperControl::SpawnFailed {
                        error: format!("failed opening job log: {e}"),
                        cause: None,
                        path: Some(log_path.display().to_string()),
                    },
                )
                .await;
                return 1;
            }
        };

        if spec.argv.is_empty() {
            let _ = send_control_async(
                &mut first_link,
                &KeeperControl::SpawnFailed {
                    error: "keeper SpawnSpec argv cannot be empty".to_owned(),
                    cause: None,
                    path: None,
                },
            )
            .await;
            return 1;
        }

        // Step 6: spawn the supervised job process.
        let mut cmd = tokio::process::Command::new(&spec.argv[0]);
        cmd.args(&spec.argv[1..]);
        cmd.env_clear();
        for (k, v) in &spec.env {
            cmd.env(k, v);
        }
        if !spec.cwd.as_os_str().is_empty() {
            cmd.current_dir(&spec.cwd);
        }
        cmd.stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(false)
            .process_group(0);

        let keeper_pid = std::process::id();
        axp_sandbox::install_pdeathsig_hook(cmd.as_std_mut(), keeper_pid);

        if let Some(sl_path) = &spec.spawn_log_path {
            match axp_sandbox::SpawnLog::open(sl_path) {
                Ok(spawn_log) => spawn_log.install(cmd.as_std_mut()),
                Err(e) => {
                    klog.log(&format!("failed opening child spawn log: {e}"));
                    let _ = send_control_async(
                        &mut first_link,
                        &KeeperControl::SpawnFailed {
                            error: format!("failed opening spawn log: {e}"),
                            cause: None,
                            path: Some(sl_path.display().to_string()),
                        },
                    )
                    .await;
                    return 1;
                }
            }
        }

        let handoff = match spec.policy.apply(&mut cmd) {
            Ok(h) => h,
            Err(err) => {
                let msg = sandbox_err_to_spawn_failed(err);
                let _ = send_control_async(&mut first_link, &msg).await;
                return 1;
            }
        };

        let use_egress = spec.egress_proxy && spec.policy.tier != EnforcementTier::DevNone;
        let egress_port = if use_egress {
            let Some(port) = handoff.proxy_port() else {
                let _ = send_control_async(
                    &mut first_link,
                    &KeeperControl::SpawnFailed {
                        error: "missing egress proxy port from sandbox handoff".to_owned(),
                        cause: Some("egress_setup_failed".to_owned()),
                        path: None,
                    },
                )
                .await;
                return 1;
            };
            if let Some(pw) = &spec.egress_credential {
                for (k, v) in crate::egress::proxy_env_vars(port, pw) {
                    cmd.env(k, v);
                }
            }
            Some(port)
        } else {
            None
        };

        let mut child = match cmd.spawn() {
            Ok(c) => c,
            Err(e) => {
                let failed = if use_egress && handoff.namespace_hook_failed() {
                    KeeperControl::SpawnFailed {
                        error: e.to_string(),
                        cause: Some("egress_setup_failed".to_owned()),
                        path: None,
                    }
                } else {
                    KeeperControl::SpawnFailed {
                        error: e.to_string(),
                        cause: None,
                        path: None,
                    }
                };
                let _ = send_control_async(&mut first_link, &failed).await;
                return 1;
            }
        };

        let child_pid = child.id().unwrap_or(0);
        let pgid = child.id();

        let egress_listeners = match handoff.finish() {
            Ok(listeners) => listeners,
            Err(err) => {
                axp_sandbox::teardown_keeper_descendants(pgid, keeper_pid);
                let _ = tokio::time::timeout(TEARDOWN_WAIT_TIMEOUT, child.wait()).await;
                let msg = if use_egress {
                    KeeperControl::SpawnFailed {
                        error: err.to_string(),
                        cause: Some("egress_setup_failed".to_owned()),
                        path: None,
                    }
                } else {
                    sandbox_err_to_spawn_failed(err)
                };
                let _ = send_control_async(&mut first_link, &msg).await;
                return 1;
            }
        };

        if use_egress && egress_listeners.is_empty() {
            axp_sandbox::teardown_keeper_descendants(pgid, keeper_pid);
            let _ = tokio::time::timeout(TEARDOWN_WAIT_TIMEOUT, child.wait()).await;
            let _ = send_control_async(
                &mut first_link,
                &KeeperControl::SpawnFailed {
                    error: "no egress listeners returned by sandbox handoff".to_owned(),
                    cause: Some("egress_setup_failed".to_owned()),
                    path: None,
                },
            )
            .await;
            return 1;
        }
        for listener in &egress_listeners {
            let _ = listener.set_nonblocking(true);
        }

        let mut stdout = child.stdout.take();
        let mut stderr = child.stderr.take();

        if let Err(e) = send_control_async(
            &mut first_link,
            &KeeperControl::Spawned {
                pid: child_pid,
                pgid,
                egress_port,
            },
        )
        .await
        {
            klog.log(&format!("failed sending Spawned reply: {e}"));
            axp_sandbox::teardown_keeper_descendants(pgid, keeper_pid);
            let _ = tokio::time::timeout(TEARDOWN_WAIT_TIMEOUT, child.wait()).await;
            return 1;
        }

        let first_link_std = match first_link.into_std() {
            Ok(s) => s,
            Err(e) => {
                klog.log(&format!("failed converting first link to std: {e}"));
                axp_sandbox::teardown_keeper_descendants(pgid, keeper_pid);
                let _ = tokio::time::timeout(TEARDOWN_WAIT_TIMEOUT, child.wait()).await;
                return 1;
            }
        };

        if egress_port.is_some() {
            let raw_fds: Vec<RawFd> = egress_listeners.iter().map(AsRawFd::as_raw_fd).collect();
            if let Err(e) = send_fds_retry(&first_link_std, &raw_fds) {
                klog.log(&format!("failed sending egress fds via SCM_RIGHTS: {e}"));
                axp_sandbox::teardown_keeper_descendants(pgid, keeper_pid);
                let _ = tokio::time::timeout(TEARDOWN_WAIT_TIMEOUT, child.wait()).await;
                return 1;
            }
        }

        // Step 7: open the listen socket ONLY AFTER the tree spawned (RFC 0009 §4).
        let listener = match axp_sandbox::bind_keeper_unix_listener(&keeper_dir) {
            Ok(l) => l,
            Err(e) => {
                klog.log(&format!("failed binding keeper listen socket: {e}"));
                axp_sandbox::teardown_keeper_descendants(pgid, keeper_pid);
                let _ = tokio::time::timeout(TEARDOWN_WAIT_TIMEOUT, child.wait()).await;
                return 1;
            }
        };
        let mut challenges = match ChallengeStore::init(&keeper_dir) {
            Ok(c) => c,
            Err(e) => {
                klog.log(&format!("failed initializing challenge store: {e}"));
                axp_sandbox::teardown_keeper_descendants(pgid, keeper_pid);
                let _ = tokio::time::timeout(TEARDOWN_WAIT_TIMEOUT, child.wait()).await;
                return 1;
            }
        };

        let mut pool = PendingPool::new(listener);
        if first_link_std.set_nonblocking(true).is_ok() {
            pool.set_controller(ControllerLink::new(first_link_std));
        }

        let listener_async = match pool
            .listener()
            .as_fd()
            .try_clone_to_owned()
            .and_then(AsyncFd::new)
        {
            Ok(a) => a,
            Err(e) => {
                klog.log(&format!("failed wrapping keeper listener in AsyncFd: {e}"));
                axp_sandbox::teardown_keeper_descendants(pgid, keeper_pid);
                let _ = tokio::time::timeout(TEARDOWN_WAIT_TIMEOUT, child.wait()).await;
                return 1;
            }
        };

        let mut controller_async = clone_controller_async(&mut pool);
        let mut deadlines = StopDeadlines::new(
            Duration::from_millis(spec.reattach_window_ms),
            spec.job_timeout_ms.map(Duration::from_millis),
            spec.session_expires_at_ms,
            spec.session_idle_deadline_ms,
            Instant::now(),
        );
        if controller_async.is_none() {
            deadlines.on_disconnect(Instant::now());
        }

        let mut out_done = stdout.is_none();
        let mut err_done = stderr.is_none();
        let mut child_status: Option<std::io::Result<std::process::ExitStatus>> = None;
        let mut stop_reason: Option<KeeperExitReason> = None;
        let mut pending_appended: Option<(u64, u64)> = None;
        let turn_drain_cap = MAX_PIPE_DRAIN_BYTES_PER_TURN.min(log_cap.max(PIPE_READ_BUF_BYTES));
        let mut buf_out = [0u8; PIPE_READ_BUF_BYTES];
        let mut buf_err = [0u8; PIPE_READ_BUF_BYTES];
        let mut out_batch = Vec::with_capacity(turn_drain_cap);
        let mut err_batch = Vec::with_capacity(turn_drain_cap);
        let mut log_dirty = false;
        let mut next_log_sync: Option<Instant> = None;

        // Step 8: single-threaded event loop.
        loop {
            let now = Instant::now();
            if let Some(reason) =
                deadlines.check_expired(now, system_time_to_unix_ms(SystemTime::now()))
            {
                stop_reason = Some(reason);
                break;
            }
            if log_dirty && next_log_sync.is_some_and(|sync_at| now >= sync_at) {
                if let Err(e) = log_appender.sync_data() {
                    klog.log(&format!("job log sync_data failed: {e}"));
                }
                log_dirty = false;
                next_log_sync = None;
            }
            if out_done && err_done && child_status.is_some() {
                break;
            }

            // Coalesced Appended notification: queue only when the outgoing
            // link buffer is idle so a stalled server never blocks log writes.
            if let Some(ctrl) = pool.controller_mut() {
                let mut link_err = ctrl.try_flush_write().is_err();
                if !link_err
                    && !ctrl.has_pending_write()
                    && let Some((seq, log_len)) = pending_appended.take()
                    && (ctrl
                        .queue_control(&KeeperControl::Appended { seq, log_len })
                        .is_err()
                        || ctrl.try_flush_write().is_err())
                {
                    link_err = true;
                }
                if link_err {
                    pool.close_controller();
                    controller_async = None;
                    deadlines.on_disconnect(Instant::now());
                }
            }

            let want_write = pool
                .controller_mut()
                .as_deref()
                .is_some_and(ControllerLink::has_pending_write);
            let pending_sleep = (pool.pending_len() > 0).then(|| Duration::from_millis(2));
            let deadline_sleep =
                deadlines.next_sleep_duration(now, system_time_to_unix_ms(SystemTime::now()));
            let sync_sleep = if log_dirty {
                next_log_sync.map(|sync_at| sync_at.saturating_duration_since(now))
            } else {
                None
            };
            let sleep_dur = [pending_sleep, deadline_sleep, sync_sleep]
                .into_iter()
                .flatten()
                .min();

            tokio::select! {
                biased;

                _ = sigterm.recv() => {
                    stop_reason = Some(KeeperExitReason::Interrupted);
                    break;
                }

                res = listener_async.readable() => {
                    if let Ok(mut guard) = res {
                        guard.clear_ready();
                        if let Some(reason) = drive_pool_step(
                            &mut pool,
                            &key,
                            &mut challenges,
                            &mut controller_async,
                            &mut deadlines,
                            &owner,
                            child_status.is_none(),
                            &mut log_appender,
                            &mut log_dirty,
                            &mut next_log_sync,
                            spec.egress_credential.as_deref(),
                            &egress_listeners,
                        ) {
                            stop_reason = Some(reason);
                            break;
                        }
                    }
                }

                res = wait_controller_readable(&controller_async), if controller_async.is_some() => {
                    match res {
                        Ok(mut guard) => {
                            guard.clear_ready();
                            let outcome = drain_controller_frames(
                                &mut pool,
                                &mut deadlines,
                                child_status.is_none(),
                                &log_appender,
                                spec.egress_credential.as_deref(),
                                &egress_listeners,
                            );
                            match outcome {
                                DrainOutcome::Continue => {}
                                DrainOutcome::Stop(reason) => {
                                    stop_reason = Some(reason);
                                    break;
                                }
                                DrainOutcome::Detached => {
                                    if log_dirty {
                                        let _ = log_appender.sync_data();
                                        log_dirty = false;
                                        next_log_sync = None;
                                    }
                                    pool.close_controller();
                                    controller_async = None;
                                    deadlines.on_disconnect(Instant::now());
                                }
                                DrainOutcome::Disconnected => {
                                    pool.close_controller();
                                    controller_async = None;
                                    deadlines.on_disconnect(Instant::now());
                                }
                            }
                        }
                        Err(_) => {
                            pool.close_controller();
                            controller_async = None;
                            deadlines.on_disconnect(Instant::now());
                        }
                    }
                }

                res = wait_controller_writable(&controller_async), if want_write && controller_async.is_some() => {
                    match res {
                        Ok(mut guard) => {
                            guard.clear_ready();
                            if let Some(ctrl) = pool.controller_mut()
                                && ctrl.try_flush_write().is_err()
                            {
                                pool.close_controller();
                                controller_async = None;
                                deadlines.on_disconnect(Instant::now());
                            }
                        }
                        Err(_) => {
                            pool.close_controller();
                            controller_async = None;
                            deadlines.on_disconnect(Instant::now());
                        }
                    }
                }

                _ = sleep_opt(sleep_dur), if sleep_dur.is_some() => {
                    if pool.pending_len() > 0
                        && let Some(reason) = drive_pool_step(
                            &mut pool,
                            &key,
                            &mut challenges,
                            &mut controller_async,
                            &mut deadlines,
                            &owner,
                            child_status.is_none(),
                            &mut log_appender,
                            &mut log_dirty,
                            &mut next_log_sync,
                            spec.egress_credential.as_deref(),
                            &egress_listeners,
                        )
                    {
                        stop_reason = Some(reason);
                        break;
                    }
                }

                res = child.wait(), if child_status.is_none() => {
                    child_status = Some(res);
                }

                n = read_opt_pipe(&mut stdout, &mut buf_out), if !out_done => {
                    out_batch.clear();
                    err_batch.clear();
                    match n {
                        Ok(0) | Err(_) => out_done = true,
                        Ok(n) => {
                            out_batch.extend_from_slice(&buf_out[..n]);
                            let first_cap = if err_done {
                                turn_drain_cap
                            } else {
                                (turn_drain_cap / 2).max(n)
                            };
                            if !out_done && out_batch.len() < first_cap {
                                drain_pipe_nonblocking(&mut stdout, &mut out_batch, &mut out_done, first_cap).await;
                            }
                            if !err_done && out_batch.len() < turn_drain_cap {
                                let rem = turn_drain_cap - out_batch.len();
                                drain_pipe_nonblocking(&mut stderr, &mut err_batch, &mut err_done, rem).await;
                            }
                        }
                    }
                    match flush_turn_log_batches(
                        &mut log_appender,
                        &out_batch,
                        &err_batch,
                        false,
                    ) {
                        Ok(Some((seq, log_len))) => {
                            pending_appended = Some((seq, log_len));
                            log_dirty = true;
                            if next_log_sync.is_none() {
                                next_log_sync = Some(Instant::now() + LOG_SYNC_INTERVAL);
                            }
                        }
                        Ok(None) => {}
                        Err(Error::LogBufferOverflow { .. }) => {
                            stop_reason = Some(KeeperExitReason::LogOverflow);
                            out_done = true;
                            err_done = true;
                            break;
                        }
                        Err(e) => {
                            klog.log(&format!("job log append failed: {e}"));
                            stop_reason = Some(KeeperExitReason::Interrupted);
                            break;
                        }
                    }
                }

                n = read_opt_pipe(&mut stderr, &mut buf_err), if !err_done => {
                    out_batch.clear();
                    err_batch.clear();
                    match n {
                        Ok(0) | Err(_) => err_done = true,
                        Ok(n) => {
                            err_batch.extend_from_slice(&buf_err[..n]);
                            let first_cap = if out_done {
                                turn_drain_cap
                            } else {
                                (turn_drain_cap / 2).max(n)
                            };
                            if !err_done && err_batch.len() < first_cap {
                                drain_pipe_nonblocking(&mut stderr, &mut err_batch, &mut err_done, first_cap).await;
                            }
                            if !out_done && err_batch.len() < turn_drain_cap {
                                let rem = turn_drain_cap - err_batch.len();
                                drain_pipe_nonblocking(&mut stdout, &mut out_batch, &mut out_done, rem).await;
                            }
                        }
                    }
                    match flush_turn_log_batches(
                        &mut log_appender,
                        &out_batch,
                        &err_batch,
                        true,
                    ) {
                        Ok(Some((seq, log_len))) => {
                            pending_appended = Some((seq, log_len));
                            log_dirty = true;
                            if next_log_sync.is_none() {
                                next_log_sync = Some(Instant::now() + LOG_SYNC_INTERVAL);
                            }
                        }
                        Ok(None) => {}
                        Err(Error::LogBufferOverflow { .. }) => {
                            stop_reason = Some(KeeperExitReason::LogOverflow);
                            out_done = true;
                            err_done = true;
                            break;
                        }
                        Err(e) => {
                            klog.log(&format!("job log append failed: {e}"));
                            stop_reason = Some(KeeperExitReason::Interrupted);
                            break;
                        }
                    }
                }
            }
        }

        // Teardown on Kill, deadline expiry, LogOverflow, or SIGTERM.
        if let Some(reason) = stop_reason {
            axp_sandbox::teardown_keeper_descendants(pgid, keeper_pid);
            if reason != KeeperExitReason::LogOverflow && (!out_done || !err_done) {
                let drain_fut = async {
                    while !out_done || !err_done {
                        tokio::select! {
                            n = read_opt_pipe(&mut stdout, &mut buf_out), if !out_done => {
                                match n {
                                    Ok(0) | Err(_) => out_done = true,
                                    Ok(n) => {
                                        if log_appender
                                            .append(LogStream::Stdout, &buf_out[..n], SystemTime::now())
                                            .is_err()
                                        {
                                            out_done = true;
                                            err_done = true;
                                        }
                                    }
                                }
                            }
                            n = read_opt_pipe(&mut stderr, &mut buf_err), if !err_done => {
                                match n {
                                    Ok(0) | Err(_) => err_done = true,
                                    Ok(n) => {
                                        if log_appender
                                            .append(LogStream::Stderr, &buf_err[..n], SystemTime::now())
                                            .is_err()
                                        {
                                            out_done = true;
                                            err_done = true;
                                        }
                                    }
                                }
                            }
                        }
                    }
                };
                let _ = tokio::time::timeout(TEARDOWN_DRAIN_GRACE, drain_fut).await;
            }
            if child_status.is_none() {
                let _ = tokio::time::timeout(TEARDOWN_WAIT_TIMEOUT, child.wait()).await;
            }
        }

        if let Err(e) = log_appender.sync_all() {
            klog.log(&format!("job log sync_all failed before exit: {e}"));
        }

        let mut exit_record = match stop_reason {
            Some(reason) => KeeperExitRecord {
                owner: owner.clone(),
                exit_code: None,
                signal: None,
                reason,
                retained_frames: Vec::new(),
                hmac_hex: String::new(),
            },
            None => match child_status {
                Some(Ok(status)) => KeeperExitRecord {
                    owner: owner.clone(),
                    exit_code: status.code(),
                    signal: status.signal(),
                    reason: KeeperExitReason::Exited,
                    retained_frames: Vec::new(),
                    hmac_hex: String::new(),
                },
                Some(Err(_)) | None => KeeperExitRecord {
                    owner: owner.clone(),
                    exit_code: None,
                    signal: None,
                    reason: KeeperExitReason::Interrupted,
                    retained_frames: Vec::new(),
                    hmac_hex: String::new(),
                },
            },
        };

        if let Err(e) = write_exit_atomic(&keeper_dir, &key, &mut exit_record) {
            klog.log(&format!("failed writing signed exit record: {e}"));
            return 1;
        }

        if let Some(ctrl) = pool.controller_mut() {
            let exited_msg = KeeperControl::Exited {
                reason: exit_record.reason,
                exit_code: exit_record.exit_code,
                signal: exit_record.signal,
            };
            let flushed_prior = flush_controller_bounded(ctrl, EXIT_NOTIFY_FLUSH_BUDGET).await;
            if flushed_prior && ctrl.queue_control(&exited_msg).is_ok() {
                let _ = flush_controller_bounded(ctrl, EXIT_NOTIFY_FLUSH_BUDGET).await;
            }
        }

        0
    }

    pub(crate) async fn flush_controller_bounded(
        ctrl: &mut ControllerLink,
        budget: Duration,
    ) -> bool {
        let deadline = Instant::now() + budget;
        loop {
            match ctrl.try_flush_write() {
                Ok(true) => return true,
                Ok(false) => {
                    if Instant::now() >= deadline {
                        return false;
                    }
                    tokio::time::sleep(Duration::from_millis(2)).await;
                }
                Err(_) => return false,
            }
        }
    }

    pub(crate) fn clone_controller_async(pool: &mut PendingPool) -> Option<AsyncFd<OwnedFd>> {
        let ctrl = pool.controller_mut()?;
        let owned = ctrl.stream().as_fd().try_clone_to_owned().ok()?;
        AsyncFd::new(owned).ok()
    }

    enum DrainOutcome {
        Continue,
        Stop(KeeperExitReason),
        Detached,
        Disconnected,
    }

    #[allow(clippy::too_many_arguments)]
    fn drive_pool_step(
        pool: &mut PendingPool,
        key: &[u8; 32],
        challenges: &mut ChallengeStore,
        controller_async: &mut Option<AsyncFd<OwnedFd>>,
        deadlines: &mut StopDeadlines,
        owner: &str,
        running: bool,
        log_appender: &mut JobLogAppender,
        log_dirty: &mut bool,
        next_log_sync: &mut Option<Instant>,
        egress_credential: Option<&str>,
        egress_listeners: &[std::net::TcpListener],
    ) -> Option<KeeperExitReason> {
        let mut stats = pool.step(key, challenges);
        if !stats.authenticated && stats.accepted > 0 && pool.pending_len() > 0 {
            // Frame 1 often arrives right behind TCP/Unix connect; read immediately.
            let second = pool.step(key, challenges);
            stats.authenticated |= second.authenticated;
        }
        if !stats.authenticated {
            return None;
        }

        deadlines.on_authenticated();
        *controller_async = clone_controller_async(pool);
        if let Some(ctrl) = pool.controller_mut() {
            let hello = KeeperControl::Hello {
                proto_min: KEEPER_PROTO_MIN,
                proto_max: KEEPER_PROTO_MAX,
                owner: owner.to_owned(),
                kind: KeeperKind::Job,
            };
            if ctrl.queue_control(&hello).is_err() || ctrl.try_flush_write().is_err() {
                pool.close_controller();
                *controller_async = None;
                deadlines.on_disconnect(Instant::now());
                return None;
            }
        }

        match drain_controller_frames(
            pool,
            deadlines,
            running,
            log_appender,
            egress_credential,
            egress_listeners,
        ) {
            DrainOutcome::Continue => None,
            DrainOutcome::Stop(reason) => Some(reason),
            DrainOutcome::Detached => {
                if *log_dirty {
                    let _ = log_appender.sync_data();
                    *log_dirty = false;
                    *next_log_sync = None;
                }
                pool.close_controller();
                *controller_async = None;
                deadlines.on_disconnect(Instant::now());
                None
            }
            DrainOutcome::Disconnected => {
                pool.close_controller();
                *controller_async = None;
                deadlines.on_disconnect(Instant::now());
                None
            }
        }
    }

    fn drain_controller_frames(
        pool: &mut PendingPool,
        deadlines: &mut StopDeadlines,
        running: bool,
        log_appender: &JobLogAppender,
        egress_credential: Option<&str>,
        egress_listeners: &[std::net::TcpListener],
    ) -> DrainOutcome {
        let Some(ctrl) = pool.controller_mut() else {
            return DrainOutcome::Disconnected;
        };
        loop {
            match ctrl.try_recv_frame() {
                Ok(None) => return DrainOutcome::Continue,
                Ok(Some((FrameKind::Control, payload))) => {
                    let Ok(msg) = serde_json::from_slice::<KeeperControl>(&payload) else {
                        return DrainOutcome::Disconnected;
                    };
                    match msg {
                        KeeperControl::Deadlines {
                            session_expires_at_ms,
                            session_idle_deadline_ms,
                        } => {
                            deadlines.update_session_deadlines(
                                session_expires_at_ms,
                                session_idle_deadline_ms,
                            );
                        }
                        KeeperControl::Kill { reason } => {
                            return DrainOutcome::Stop(reason);
                        }
                        KeeperControl::Detach => {
                            return DrainOutcome::Detached;
                        }
                        KeeperControl::StatusReq => {
                            let resp = KeeperControl::StatusResp {
                                running,
                                seq: log_appender.next_seq(),
                                up_next_seq: 0,
                                control_epoch: 0,
                                lease_table_json: None,
                                egress_credential: egress_credential.map(str::to_owned),
                            };
                            if ctrl.queue_control(&resp).is_err() {
                                return DrainOutcome::Disconnected;
                            }
                            if !egress_listeners.is_empty() && egress_credential.is_some() {
                                let mut attempts = 0usize;
                                loop {
                                    match ctrl.try_flush_write() {
                                        Ok(true) => break,
                                        Ok(false) if attempts < 100 => {
                                            attempts += 1;
                                            std::thread::sleep(Duration::from_millis(1));
                                        }
                                        _ => return DrainOutcome::Disconnected,
                                    }
                                }
                                let fds: Vec<RawFd> =
                                    egress_listeners.iter().map(AsRawFd::as_raw_fd).collect();
                                if send_fds_retry(ctrl.stream(), &fds).is_err() {
                                    return DrainOutcome::Disconnected;
                                }
                            } else if ctrl.try_flush_write().is_err() {
                                return DrainOutcome::Disconnected;
                            }
                        }
                        _ => {}
                    }
                }
                Ok(Some(_)) => {}
                Err(_) => return DrainOutcome::Disconnected,
            }
        }
    }

    async fn read_opt_pipe<R>(pipe: &mut Option<R>, buf: &mut [u8]) -> std::io::Result<usize>
    where
        R: tokio::io::AsyncRead + Unpin,
    {
        match pipe.as_mut() {
            Some(r) => r.read(buf).await,
            None => Ok(0),
        }
    }

    async fn drain_pipe_nonblocking<R>(
        pipe: &mut Option<R>,
        out: &mut Vec<u8>,
        done: &mut bool,
        max_bytes: usize,
    ) where
        R: tokio::io::AsyncRead + Unpin,
    {
        let mut tmp = [0u8; PIPE_READ_BUF_BYTES];
        while out.len() < max_bytes {
            let Some(r) = pipe.as_mut() else {
                *done = true;
                break;
            };
            let max_chunk = tmp.len().min(max_bytes - out.len());
            let polled = std::future::poll_fn(|cx| {
                let mut read_buf = tokio::io::ReadBuf::new(&mut tmp[..max_chunk]);
                match std::pin::Pin::new(&mut *r).poll_read(cx, &mut read_buf) {
                    std::task::Poll::Ready(Ok(())) => {
                        std::task::Poll::Ready(Some(Ok(read_buf.filled().len())))
                    }
                    std::task::Poll::Ready(Err(e)) => std::task::Poll::Ready(Some(Err(e))),
                    std::task::Poll::Pending => std::task::Poll::Ready(None),
                }
            })
            .await;
            match polled {
                Some(Ok(0)) | Some(Err(_)) => {
                    *done = true;
                    break;
                }
                Some(Ok(n)) => out.extend_from_slice(&tmp[..n]),
                None => break,
            }
        }
    }

    fn flush_turn_log_batches(
        log_appender: &mut JobLogAppender,
        out_batch: &[u8],
        err_batch: &[u8],
        stderr_first: bool,
    ) -> Result<Option<(u64, u64)>> {
        let now = SystemTime::now();
        let mut items: [(LogStream, &[u8], SystemTime); 2] =
            [(LogStream::Stdout, &[], now), (LogStream::Stderr, &[], now)];
        let mut count = 0usize;
        if stderr_first {
            if !err_batch.is_empty() {
                items[count] = (LogStream::Stderr, err_batch, now);
                count += 1;
            }
            if !out_batch.is_empty() {
                items[count] = (LogStream::Stdout, out_batch, now);
                count += 1;
            }
        } else {
            if !out_batch.is_empty() {
                items[count] = (LogStream::Stdout, out_batch, now);
                count += 1;
            }
            if !err_batch.is_empty() {
                items[count] = (LogStream::Stderr, err_batch, now);
                count += 1;
            }
        }
        if count == 0 {
            return Ok(None);
        }
        match log_appender.append_batch(items[..count].iter().copied()) {
            Ok(res) => Ok(res),
            Err(Error::LogBufferOverflow { .. }) if count == 2 => {
                // Preserve a fitting leading chunk before reporting overflow.
                let _ = log_appender.append(items[0].0, items[0].1, items[0].2)?;
                let (seq, len) = log_appender.append(items[1].0, items[1].1, items[1].2)?;
                Ok(Some((seq, len)))
            }
            Err(e) => Err(e),
        }
    }

    pub(crate) async fn wait_controller_readable(
        opt: &Option<AsyncFd<OwnedFd>>,
    ) -> std::io::Result<tokio::io::unix::AsyncFdReadyGuard<'_, OwnedFd>> {
        match opt.as_ref() {
            Some(fd) => fd.readable().await,
            None => std::future::pending().await,
        }
    }

    pub(crate) async fn wait_controller_writable(
        opt: &Option<AsyncFd<OwnedFd>>,
    ) -> std::io::Result<tokio::io::unix::AsyncFdReadyGuard<'_, OwnedFd>> {
        match opt.as_ref() {
            Some(fd) => fd.writable().await,
            None => std::future::pending().await,
        }
    }

    pub(crate) async fn sleep_opt(opt: Option<Duration>) {
        match opt {
            Some(d) => tokio::time::sleep(d).await,
            None => std::future::pending().await,
        }
    }
}

#[cfg(unix)]
pub(crate) use unix_runner::{
    KeeperLog, clone_controller_async, flush_controller_bounded, recv_control_buffered,
    sandbox_err_to_spawn_failed, send_control_async, send_fds_retry, sleep_opt,
    wait_controller_readable, wait_controller_writable,
};

#[cfg(windows)]
pub(crate) use win_runner::send_control;

#[cfg(windows)]
mod win_runner {
    use std::os::windows::process::CommandExt;
    use std::path::{Path, PathBuf};
    use std::process::{Command, Stdio};
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex, mpsc};
    use std::time::{Duration, Instant, SystemTime};

    use axp_sandbox::windows::{
        WindowsAppContainerLaunch, WindowsCommandSpec, WindowsJobExit, WindowsJobLimits,
        WindowsJobObject, build_windows_argv_line, build_windows_env_block,
        build_windows_system_path, format_cmd_command_line, spawn_windows_process,
        windows_system_root,
    };
    use tokio::io::AsyncReadExt as _;

    use super::SPAWN_SPEC_TIMEOUT;
    use super::{KeeperJobConnection, KeeperSpawnRequest, StopDeadlines, system_time_to_unix_ms};
    use crate::error::{Error, Result};
    use crate::job::log::{JobLogAppender, LogStream};
    use crate::keeper::KEEPER_RUN_ARG;
    use crate::keeper::link::{ChallengeStore, connect_and_authenticate};
    use crate::keeper::protocol::{
        AuthFrame1, AuthFrame2, FrameKind, KEEPER_PROTO_MAX, KEEPER_PROTO_MIN, KeeperControl,
        KeeperKind, MAX_PENDING_CONNS, PENDING_TIMEOUT, compute_auth2_proof, decode_control_frame,
        encode_control_frame, read_frame, verify_auth1_proof, write_frame,
    };
    use crate::keeper::records::{
        KeeperExitReason, KeeperExitRecord, KeeperIdentity, read_key_file, write_exit_atomic,
        write_identity_atomic,
    };

    const DETACHED_PROCESS: u32 = 0x0000_0008;
    const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
    const CREATE_BREAKAWAY_FROM_JOB: u32 = 0x0100_0000;

    fn random_hex_16() -> Result<String> {
        let mut bytes = [0u8; 16];
        getrandom::getrandom(&mut bytes).map_err(|_| Error::Entropy)?;
        let mut out = String::with_capacity(32);
        for b in bytes {
            use std::fmt::Write as _;
            let _ = write!(out, "{b:02x}");
        }
        Ok(out)
    }

    pub(super) async fn spawn_keeper_process(
        req: KeeperSpawnRequest,
    ) -> Result<KeeperJobConnection> {
        let key = read_key_file(&req.keeper_dir)?;
        let pipe_name = axp_sandbox::keeper_pipe_name(&random_hex_16()?);
        let pipe_file = req.keeper_dir.join("pipe");
        std::fs::write(&pipe_file, pipe_name.as_bytes()).map_err(|e| Error::DurableState {
            path: pipe_file,
            reason: format!("write keeper pipe path failed: {e}"),
        })?;

        let mut cmd = Command::new(&req.keeper_exe);
        cmd.arg(KEEPER_RUN_ARG)
            .arg(&req.keeper_dir)
            .arg(&req.owner)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .creation_flags(
                DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP | CREATE_BREAKAWAY_FROM_JOB,
            );
        let mut keeper_child = cmd.spawn().map_err(|e| Error::JobSpawn {
            reason: format!("spawn keeper `{}` failed: {e}", req.keeper_exe.display()),
        })?;

        let keeper_dir = req.keeper_dir.clone();
        let spec = req.spec.clone();
        let connect_res = tokio::task::spawn_blocking(move || -> Result<_> {
            let deadline = Instant::now() + Duration::from_secs(5);
            let mut link = loop {
                match connect_and_authenticate(&keeper_dir, &key) {
                    Ok(link) => break link,
                    Err(err) => {
                        if Instant::now() >= deadline {
                            return Err(err);
                        }
                        std::thread::sleep(Duration::from_millis(25));
                    }
                }
            };
            link.send_control(&KeeperControl::Spawn {
                spec: Box::new(spec),
            })?;
            match link.recv_control()? {
                KeeperControl::Spawned {
                    pid,
                    pgid,
                    egress_port,
                } => Ok((link, pid, pgid, egress_port)),
                KeeperControl::SpawnFailed { error, .. } => Err(Error::JobSpawn { reason: error }),
                other => Err(Error::ExecutionFailed {
                    reason: format!("unexpected keeper control after Spawn: {other:?}"),
                }),
            }
        })
        .await
        .map_err(|e| Error::ExecutionFailed {
            reason: format!("keeper spawn task failed: {e}"),
        })?;

        match connect_res {
            Ok((link, pid, pgid, egress_port)) => Ok(KeeperJobConnection {
                pid,
                pgid,
                egress_port,
                egress_listeners: Vec::new(),
                link,
                pipe_name: Some(pipe_name),
                keeper_child,
            }),
            Err(err) => {
                let _ = keeper_child.kill();
                let _ = keeper_child.wait();
                Err(err)
            }
        }
    }

    fn complete_pipe_auth_after_accept(
        pipe: &mut std::fs::File,
        key: &[u8; 32],
        verify_and_rotate: impl FnOnce(&AuthFrame1) -> Result<()>,
        job: Option<&WindowsJobObject>,
        auth_timeout: Option<Duration>,
    ) -> Result<()> {
        let deadline = auth_timeout.map(|t| Instant::now() + t);
        if !axp_sandbox::verify_windows_pipe_peer(pipe, job).unwrap_or(false) {
            return Err(Error::InvalidToken {
                reason: "named pipe peer verification failed".to_owned(),
            });
        }
        if let Some(dl) = deadline {
            let remaining = dl.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(Error::InvalidToken {
                    reason: "keeper auth handshake timed out before Frame 1".to_owned(),
                });
            }
            axp_sandbox::wait_named_pipe_readable(pipe, remaining).map_err(|e| {
                Error::InvalidToken {
                    reason: format!("keeper auth handshake timed out waiting for Frame 1: {e}"),
                }
            })?;
        }
        let (kind, payload) = read_frame(pipe)?;
        if kind != FrameKind::Auth {
            return Err(Error::InvalidToken {
                reason: format!("expected AuthFrame1, got {kind:?}"),
            });
        }
        let frame1: AuthFrame1 =
            serde_json::from_slice(&payload).map_err(|e| Error::InvalidToken {
                reason: format!("invalid AuthFrame1 payload: {e}"),
            })?;
        verify_and_rotate(&frame1)?;
        if let Some(dl) = deadline
            && Instant::now() >= dl
        {
            return Err(Error::InvalidToken {
                reason: "keeper auth handshake timed out before Frame 2".to_owned(),
            });
        }
        let mut keeper_nonce = [0u8; 32];
        getrandom::getrandom(&mut keeper_nonce).map_err(|_| Error::Entropy)?;
        let frame2 = AuthFrame2 {
            keeper_nonce,
            proof: compute_auth2_proof(key, &frame1.server_nonce, &keeper_nonce),
            proto_min: KEEPER_PROTO_MIN,
            proto_max: KEEPER_PROTO_MAX,
        };
        let frame2_json = serde_json::to_vec(&frame2).map_err(|e| Error::ExecutionFailed {
            reason: format!("serialize AuthFrame2 failed: {e}"),
        })?;
        write_frame(pipe, FrameKind::Auth, &frame2_json)
    }

    fn authenticate_pipe_client(
        pipe: &mut std::fs::File,
        key: &[u8; 32],
        challenges: &mut ChallengeStore,
        job: Option<&WindowsJobObject>,
        auth_timeout: Option<Duration>,
    ) -> Result<()> {
        axp_sandbox::keeper_link_os::accept_keeper_named_pipe(pipe).map_err(|e| {
            Error::InvalidToken {
                reason: format!("named pipe accept failed: {e}"),
            }
        })?;
        complete_pipe_auth_after_accept(
            pipe,
            key,
            |frame1| {
                if !verify_auth1_proof(key, challenges.current(), frame1) {
                    return Err(Error::InvalidToken {
                        reason: "keeper Frame 1 HMAC verification failed".to_owned(),
                    });
                }
                challenges.rotate()
            },
            job,
            auth_timeout,
        )
    }

    pub(crate) fn send_control(pipe: &mut std::fs::File, ctrl: &KeeperControl) -> Result<()> {
        let (kind, payload) = encode_control_frame(ctrl)?;
        write_frame(pipe, kind, &payload)
    }

    enum PipeEvent {
        Connected(Arc<Mutex<std::fs::File>>),
        Control(KeeperControl),
        Disconnected,
    }

    struct PendingConnGuard(Arc<AtomicUsize>);

    impl Drop for PendingConnGuard {
        fn drop(&mut self) {
            self.0.fetch_sub(1, Ordering::AcqRel);
        }
    }

    fn run_authenticated_pipe_reader(mut reader_pipe: std::fs::File, tx: &mpsc::Sender<PipeEvent>) {
        while let Ok((kind, bytes)) = read_frame(&mut reader_pipe) {
            if let Ok(ctrl) = decode_control_frame(kind, &bytes)
                && tx.send(PipeEvent::Control(ctrl)).is_err()
            {
                return;
            }
        }
        let _ = tx.send(PipeEvent::Disconnected);
    }

    fn spawn_pipe_accept_thread(
        pipe_name: String,
        key: [u8; 32],
        challenges: ChallengeStore,
        job_obj: Arc<WindowsJobObject>,
        initial_pipe: std::fs::File,
        tx: mpsc::Sender<PipeEvent>,
    ) {
        let init_tx = tx.clone();
        std::thread::spawn(move || {
            run_authenticated_pipe_reader(initial_pipe, &init_tx);
        });

        let challenges = Arc::new(Mutex::new(challenges));
        let pending_conns = Arc::new(AtomicUsize::new(0));
        std::thread::spawn(move || {
            loop {
                let mut pipe = match axp_sandbox::create_keeper_named_pipe(&pipe_name, false) {
                    Ok(p) => p,
                    Err(_) => {
                        std::thread::sleep(Duration::from_millis(50));
                        continue;
                    }
                };
                if axp_sandbox::keeper_link_os::accept_keeper_named_pipe(&pipe).is_err() {
                    continue;
                }
                let mut admitted = false;
                let mut cur = pending_conns.load(Ordering::Acquire);
                while cur < MAX_PENDING_CONNS {
                    match pending_conns.compare_exchange_weak(
                        cur,
                        cur + 1,
                        Ordering::AcqRel,
                        Ordering::Acquire,
                    ) {
                        Ok(_) => {
                            admitted = true;
                            break;
                        }
                        Err(actual) => cur = actual,
                    }
                }
                if !admitted {
                    drop(pipe);
                    continue;
                }
                let guard = PendingConnGuard(Arc::clone(&pending_conns));
                let challenges_ref = Arc::clone(&challenges);
                let job_ref = Arc::clone(&job_obj);
                let conn_tx = tx.clone();
                std::thread::spawn(move || {
                    let pending_guard = guard;
                    let auth_res = complete_pipe_auth_after_accept(
                        &mut pipe,
                        &key,
                        |frame1| {
                            let mut store =
                                challenges_ref.lock().map_err(|_| Error::ExecutionFailed {
                                    reason: "keeper challenge store lock poisoned".to_owned(),
                                })?;
                            if !verify_auth1_proof(&key, store.current(), frame1) {
                                return Err(Error::InvalidToken {
                                    reason: "keeper Frame 1 HMAC verification failed".to_owned(),
                                });
                            }
                            store.rotate()
                        },
                        Some(&job_ref),
                        Some(PENDING_TIMEOUT),
                    );
                    drop(pending_guard);
                    if auth_res.is_err() {
                        return;
                    }
                    let Ok(reader_pipe) = pipe.try_clone() else {
                        return;
                    };
                    let writer = Arc::new(Mutex::new(pipe));
                    if conn_tx.send(PipeEvent::Connected(writer)).is_err() {
                        return;
                    }
                    run_authenticated_pipe_reader(reader_pipe, &conn_tx);
                });
            }
        });
    }

    pub(super) fn run_keeper<I, S>(args: I) -> i32
    where
        I: IntoIterator<Item = S>,
        S: Into<std::ffi::OsString>,
    {
        let mut it = args.into_iter().map(Into::into);
        let _exe = it.next();
        let _flag = it.next();
        let Some(keeper_dir_os) = it.next() else {
            return 2;
        };
        let Some(owner_os) = it.next() else {
            return 2;
        };
        let keeper_dir = Path::new(&keeper_dir_os).to_path_buf();
        let owner = owner_os.to_string_lossy().into_owned();

        let Ok(key) = read_key_file(&keeper_dir) else {
            return 1;
        };
        let Ok(pipe_name_raw) = std::fs::read_to_string(keeper_dir.join("pipe")) else {
            return 1;
        };
        let pipe_name = pipe_name_raw.trim().to_owned();
        let Ok(mut challenges) = ChallengeStore::init(&keeper_dir) else {
            return 1;
        };
        let Ok(identity) = KeeperIdentity::current() else {
            return 1;
        };
        if write_identity_atomic(&keeper_dir, &identity).is_err() {
            return 1;
        }
        let Ok(mut pipe) = axp_sandbox::create_keeper_named_pipe(&pipe_name, true) else {
            return 1;
        };
        if authenticate_pipe_client(
            &mut pipe,
            &key,
            &mut challenges,
            None,
            Some(SPAWN_SPEC_TIMEOUT),
        )
        .is_err()
        {
            return 1;
        }

        let Ok((kind, payload)) = read_frame(&mut pipe) else {
            return 1;
        };
        let Ok(KeeperControl::Spawn { spec }) = decode_control_frame(kind, &payload) else {
            return 1;
        };
        if spec.kind() == KeeperKind::Terminal {
            return crate::keeper::terminal_runner::run_terminal_keeper_loop(
                keeper_dir, owner, key, pipe_name, challenges, pipe, *spec,
            );
        }

        let Some(program) = spec.argv.first() else {
            let _ = send_control(
                &mut pipe,
                &KeeperControl::SpawnFailed {
                    error: "keeper spawn spec has empty argv".to_owned(),
                    cause: None,
                    path: None,
                },
            );
            return 1;
        };

        let limits = WindowsJobLimits::from_policy(&spec.policy);
        let job_obj = match WindowsJobObject::create(&limits) {
            Ok(j) => Arc::new(j),
            Err(err) => {
                let _ = send_control(
                    &mut pipe,
                    &KeeperControl::SpawnFailed {
                        error: format!("create windows job object failed: {err}"),
                        cause: None,
                        path: None,
                    },
                );
                return 1;
            }
        };

        let (app_container, _ac_profile) = if let Some(ac) = spec.windows_app_container.as_ref() {
            match WindowsAppContainerLaunch::from_spec(ac) {
                Ok((launch, profile)) => (Some(launch), Some(profile)),
                Err(err) => {
                    let _ = send_control(
                        &mut pipe,
                        &KeeperControl::SpawnFailed {
                            error: format!("windows AppContainer setup failed: {err}"),
                            cause: None,
                            path: None,
                        },
                    );
                    return 1;
                }
            }
        } else {
            (None, None)
        };

        let sys_root = match windows_system_root() {
            Ok(r) => r,
            Err(err) => {
                let _ = send_control(
                    &mut pipe,
                    &KeeperControl::SpawnFailed {
                        error: format!("resolve Windows system root failed: {err}"),
                        cause: None,
                        path: None,
                    },
                );
                return 1;
            }
        };
        let sys_path = spec
            .env
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("PATH"))
            .map(|(_, v)| v.clone())
            .unwrap_or_else(|| build_windows_system_path(&sys_root, None));
        let temp_dir = spec
            .env
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("TEMP") || k.eq_ignore_ascii_case("TMP"))
            .map(|(_, v)| v.clone())
            .unwrap_or_else(|| std::env::temp_dir().to_string_lossy().into_owned());
        let env_block = build_windows_env_block(&spec.env, &sys_root, &temp_dir, &sys_path);
        let is_cmd_exe = Path::new(&spec.argv[0])
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.eq_ignore_ascii_case("cmd.exe"));
        let command_line =
            if spec.argv.len() == 5 && is_cmd_exe && spec.argv[1..4] == ["/d", "/s", "/c"] {
                match format_cmd_command_line(Path::new(program), &spec.argv[4]) {
                    Ok(line) => line,
                    Err(err) => {
                        let _ = send_control(
                            &mut pipe,
                            &KeeperControl::SpawnFailed {
                                error: format!("format cmd.exe command line failed: {err}"),
                                cause: None,
                                path: Some(program.to_owned()),
                            },
                        );
                        return 1;
                    }
                }
            } else {
                build_windows_argv_line(program, &spec.argv[1..])
            };

        let cmd_spec = WindowsCommandSpec {
            application_name: PathBuf::from(program),
            command_line,
            current_dir: Some(spec.cwd.clone()),
            env_block,
            job: Arc::clone(&job_obj),
            app_container,
            allow_proc_spawn: spec.policy.allow_proc_spawn,
            create_no_window: !spec.tty,
            inherit_stdio_pipes: true,
            pseudoconsole: None,
        };

        let mut child = match spawn_windows_process(cmd_spec) {
            Ok(c) => c,
            Err(err) => {
                let _ = send_control(
                    &mut pipe,
                    &KeeperControl::SpawnFailed {
                        error: format!("spawn `{program}` failed: {err}"),
                        cause: None,
                        path: Some(program.clone()),
                    },
                );
                return 1;
            }
        };
        let child_pid = child.id();
        let _ = send_control(
            &mut pipe,
            &KeeperControl::Spawned {
                pid: child_pid,
                pgid: None,
                egress_port: None,
            },
        );

        let log = match spec.log_path.as_deref() {
            Some(p) => {
                let cap = spec
                    .log_cap_bytes
                    .unwrap_or(crate::job::DEFAULT_LOG_BYTE_CAP);
                match JobLogAppender::open(p, cap) {
                    Ok(a) => Some(Arc::new(Mutex::new(a))),
                    Err(_) => return 1,
                }
            }
            None => None,
        };

        let Ok(rt) = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
        else {
            return 1;
        };

        let log_dirty = Arc::new(AtomicBool::new(false));
        let stdout_handle = child.stdout.take().map(|mut out| {
            let log = log.clone();
            let dirty = Arc::clone(&log_dirty);
            rt.spawn(async move {
                let mut buf = vec![0u8; 64 * 1024];
                while let Ok(n) = out.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                    if let Some(l) = log.as_ref()
                        && let Ok(mut guard) = l.lock()
                    {
                        if guard
                            .append(LogStream::Stdout, &buf[..n], SystemTime::now())
                            .is_ok()
                        {
                            dirty.store(true, Ordering::Release);
                        }
                    }
                    tokio::task::yield_now().await;
                }
            })
        });
        let stderr_handle = child.stderr.take().map(|mut err_r| {
            let log = log.clone();
            let dirty = Arc::clone(&log_dirty);
            rt.spawn(async move {
                let mut buf = vec![0u8; 64 * 1024];
                while let Ok(n) = err_r.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                    if let Some(l) = log.as_ref()
                        && let Ok(mut guard) = l.lock()
                    {
                        if guard
                            .append(LogStream::Stderr, &buf[..n], SystemTime::now())
                            .is_ok()
                        {
                            dirty.store(true, Ordering::Release);
                        }
                    }
                    tokio::task::yield_now().await;
                }
            })
        });

        let (tx, rx) = mpsc::channel();
        let mut active_writer: Option<Arc<Mutex<std::fs::File>>> = Some(Arc::new(Mutex::new(pipe)));
        if let Some(writer_ref) = active_writer.as_ref()
            && let Ok(guard) = writer_ref.lock()
            && let Ok(initial_reader) = guard.try_clone()
        {
            spawn_pipe_accept_thread(
                pipe_name.clone(),
                key,
                challenges,
                Arc::clone(&job_obj),
                initial_reader,
                tx,
            );
        }

        let mut deadlines = StopDeadlines::new(
            Duration::from_millis(spec.reattach_window_ms),
            spec.job_timeout_ms.map(Duration::from_millis),
            spec.session_expires_at_ms,
            spec.session_idle_deadline_ms,
            tokio::time::Instant::now(),
        );
        let mut exit_reason = KeeperExitReason::Exited;
        let mut last_log_sync = Instant::now();

        let exit_code = loop {
            if let Ok(Some(exit)) = child.try_wait() {
                break match exit {
                    WindowsJobExit::Exited(code) => Some(code),
                    WindowsJobExit::CpuTimeLimit => {
                        exit_reason = KeeperExitReason::TimedOut;
                        None
                    }
                };
            }
            if let Some(reason) = deadlines.check_expired(
                tokio::time::Instant::now(),
                system_time_to_unix_ms(SystemTime::now()),
            ) {
                exit_reason = reason;
                let _ = job_obj.terminate(1);
                break None;
            }
            if last_log_sync.elapsed() >= Duration::from_millis(250)
                && log_dirty.swap(false, Ordering::AcqRel)
                && let Some(l) = log.as_ref()
                && let Ok(guard) = l.lock()
            {
                let _ = guard.sync_data();
                last_log_sync = Instant::now();
            }
            while let Ok(ev) = rx.try_recv() {
                match ev {
                    PipeEvent::Connected(writer) => {
                        active_writer = Some(writer);
                        deadlines.on_authenticated();
                    }
                    PipeEvent::Disconnected => {
                        active_writer = None;
                        deadlines.on_disconnect(tokio::time::Instant::now());
                    }
                    PipeEvent::Control(ctrl) => match ctrl {
                        KeeperControl::Kill { reason } => {
                            exit_reason = reason;
                            let _ = job_obj.terminate(1);
                            break;
                        }
                        KeeperControl::StatusReq => {
                            let seq = log
                                .as_ref()
                                .and_then(|l| l.lock().ok())
                                .map(|g| g.next_seq())
                                .unwrap_or(0);
                            if let Some(w) = active_writer.as_ref()
                                && let Ok(mut guard) = w.lock()
                            {
                                let _ = send_control(
                                    &mut guard,
                                    &KeeperControl::StatusResp {
                                        running: true,
                                        seq,
                                        up_next_seq: 0,
                                        control_epoch: 0,
                                        lease_table_json: None,
                                        egress_credential: None,
                                    },
                                );
                            }
                        }
                        KeeperControl::Deadlines {
                            session_expires_at_ms,
                            session_idle_deadline_ms,
                        } => {
                            deadlines.update_session_deadlines(
                                session_expires_at_ms,
                                session_idle_deadline_ms,
                            );
                        }
                        KeeperControl::Detach => {
                            if log_dirty.swap(false, Ordering::AcqRel)
                                && let Some(l) = log.as_ref()
                                && let Ok(guard) = l.lock()
                            {
                                let _ = guard.sync_data();
                                last_log_sync = Instant::now();
                            }
                            active_writer = None;
                            deadlines.on_disconnect(tokio::time::Instant::now());
                        }
                        _ => {}
                    },
                }
            }
            if exit_reason != KeeperExitReason::Exited {
                break None;
            }
            rt.block_on(tokio::time::sleep(Duration::from_millis(25)));
        };

        rt.block_on(async {
            if let Some(h) = stdout_handle {
                let _ = h.await;
            }
            if let Some(h) = stderr_handle {
                let _ = h.await;
            }
        });
        if let Some(l) = log.as_ref()
            && let Ok(guard) = l.lock()
        {
            let _ = guard.sync_all();
        }

        let mut exit_rec = KeeperExitRecord {
            owner,
            exit_code,
            signal: None,
            reason: exit_reason,
            retained_frames: Vec::new(),
            hmac_hex: String::new(),
        };
        let _ = write_exit_atomic(&keeper_dir, &key, &mut exit_rec);
        0
    }
}

#[cfg(all(test, unix))]
pub(crate) fn write_test_keeper_wrapper(dir: &std::path::Path) -> PathBuf {
    tests::write_test_keeper_wrapper(dir)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(unix)]
    use std::ffi::OsString;
    #[cfg(unix)]
    use std::path::Path;
    #[cfg(unix)]
    use std::time::Instant;

    #[cfg(unix)]
    use axp_sandbox::read_spawn_log;

    #[cfg(unix)]
    use crate::job::log::JobReplayLog;
    #[cfg(unix)]
    use crate::keeper::protocol::KeeperControl;

    #[test]
    fn exit_record_to_job_status_matches_rfc_table() {
        let mk = |reason, exit_code, signal| KeeperExitRecord {
            owner: "j_1".to_owned(),
            exit_code,
            signal,
            reason,
            retained_frames: Vec::new(),
            hmac_hex: String::new(),
        };

        assert_eq!(
            exit_record_to_job_status(&mk(KeeperExitReason::Exited, Some(42), None)),
            JobStatus::Exited { code: 42 }
        );
        assert_eq!(
            exit_record_to_job_status(&mk(KeeperExitReason::Exited, None, Some(9))),
            JobStatus::Killed
        );
        assert_eq!(
            exit_record_to_job_status(&mk(KeeperExitReason::Killed, None, None)),
            JobStatus::Killed
        );
        assert_eq!(
            exit_record_to_job_status(&mk(KeeperExitReason::SessionExpired, None, None)),
            JobStatus::Killed
        );
        assert_eq!(
            exit_record_to_job_status(&mk(KeeperExitReason::Interrupted, None, None)),
            JobStatus::Interrupted
        );

        let timeout = exit_record_to_job_status(&mk(KeeperExitReason::TimedOut, None, None));
        match timeout {
            JobStatus::Failed { reason, detail } => {
                assert_eq!(reason, "job timed out");
                assert_eq!(detail.expect("timeout detail").kind, ErrorKind::Timeout);
            }
            other => panic!("expected Failed for TimedOut, got {other:?}"),
        }

        let overflow = exit_record_to_job_status(&mk(KeeperExitReason::LogOverflow, None, None));
        match overflow {
            JobStatus::Failed { reason, detail } => {
                assert_eq!(reason, "log buffer overflow");
                assert!(detail.is_none());
            }
            other => panic!("expected Failed for LogOverflow, got {other:?}"),
        }
    }

    #[test]
    fn stop_deadlines_track_reattach_window_job_timeout_and_wall_clock_updates() {
        let t0 = tokio::time::Instant::now();
        let mut deadlines = StopDeadlines::new(
            Duration::from_secs(10),
            Some(Duration::from_secs(30)),
            Some(10_000),
            Some(12_000),
            t0,
        );

        assert_eq!(deadlines.check_expired(t0, 5_000), None);
        assert_eq!(
            deadlines.next_sleep_duration(t0, 5_000),
            Some(Duration::from_secs(5))
        );

        // Disconnect starts the reattach window; reconnect clears it.
        deadlines.on_disconnect(t0 + Duration::from_secs(2));
        assert_eq!(
            deadlines.check_expired(t0 + Duration::from_secs(11), 6_000),
            None
        );
        assert_eq!(
            deadlines.check_expired(t0 + Duration::from_secs(12), 6_000),
            Some(KeeperExitReason::Interrupted)
        );
        deadlines.on_authenticated();
        assert_eq!(
            deadlines.check_expired(t0 + Duration::from_secs(20), 6_000),
            None
        );

        // Wall-clock deadline update extends session expiry / idle deadline.
        deadlines.update_session_deadlines(Some(25_000), Some(20_000));
        assert_eq!(
            deadlines.check_expired(t0 + Duration::from_secs(20), 19_999),
            None
        );
        assert_eq!(
            deadlines.check_expired(t0 + Duration::from_secs(20), 20_000),
            Some(KeeperExitReason::SessionExpired)
        );

        // Job timeout fires on monotonic clock.
        assert_eq!(
            deadlines.check_expired(t0 + Duration::from_secs(30), 6_000),
            Some(KeeperExitReason::TimedOut)
        );
    }

    #[cfg(unix)]
    #[test]
    fn keeper_subprocess_entry() {
        let Some(arg1) = std::env::var_os("AXP_TEST_KEEPER_ARG1") else {
            return;
        };
        let mut args = vec![
            OsString::from("axp-keeper-test"),
            arg1,
            std::env::var_os("AXP_TEST_KEEPER_ARG2").unwrap_or_default(),
            std::env::var_os("AXP_TEST_KEEPER_ARG3").unwrap_or_default(),
            std::env::var_os("AXP_TEST_KEEPER_ARG4").unwrap_or_default(),
        ];
        if let Some(arg5) = std::env::var_os("AXP_TEST_KEEPER_ARG5")
            && !arg5.is_empty()
        {
            args.push(arg5);
        }
        let code = run_keeper_with_args(args);
        std::process::exit(code);
    }

    #[cfg(unix)]
    pub(crate) fn write_test_keeper_wrapper(dir: &Path) -> PathBuf {
        use std::os::unix::fs::PermissionsExt;

        let exe = std::env::current_exe().expect("current_exe");
        let escaped_exe = exe.to_string_lossy().replace('\'', "'\\''");
        let script = dir.join("keeper-wrapper.sh");
        let content = format!(
            "#!/bin/sh\n\
             export AXP_TEST_KEEPER_ARG1=\"$1\"\n\
             export AXP_TEST_KEEPER_ARG2=\"$2\"\n\
             export AXP_TEST_KEEPER_ARG3=\"$3\"\n\
             export AXP_TEST_KEEPER_ARG4=\"$4\"\n\
             export AXP_TEST_KEEPER_ARG5=\"$5\"\n\
             exec '{escaped_exe}' --exact keeper::job_runner::tests::keeper_subprocess_entry\n"
        );
        std::fs::write(&script, content).expect("write wrapper");
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o700)).expect("chmod");
        script
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn real_keeper_subprocess_streams_log_rotates_reattaches_and_writes_signed_exit() {
        use axp_sandbox::{EnforcementTier, SandboxPolicy};

        use crate::job::log::{FileJobReplayLog, InMemoryJobReplayLog};
        use crate::keeper::link::connect_and_authenticate;
        use crate::keeper::records::{
            create_keeper_dir, generate_keeper_key, is_keeper_identity_alive, read_and_verify_exit,
            read_identity, write_key_file,
        };
        use crate::keeper::tail_reader::JobLogTailReader;

        let dir = tempfile::tempdir().expect("tempdir");
        let wrapper = write_test_keeper_wrapper(dir.path());
        let state_dir = dir.path().join("state");
        std::fs::create_dir_all(&state_dir).expect("state dir");
        let keeper_dir = create_keeper_dir(&state_dir, "j_42").expect("keeper dir");
        let key = generate_keeper_key().expect("key");
        write_key_file(&keeper_dir, &key).expect("write key");

        let log_path = state_dir.join("j_42.log");
        drop(FileJobReplayLog::with_cap(&log_path, 1024 * 1024).expect("init log"));
        let spawn_log_path = state_dir.join("spawn_j_42");

        let spec = KeeperSpawnSpec {
            argv: vec![
                "sh".to_owned(),
                "-c".to_owned(),
                "echo line-one; sleep 0.15; echo line-two; exit 7".to_owned(),
            ],
            env: vec![("PATH".to_owned(), "/usr/local/bin:/usr/bin:/bin".to_owned())],
            cwd: dir.path().to_path_buf(),
            policy: SandboxPolicy::from_parts(
                EnforcementTier::DevNone,
                vec![dir.path().to_path_buf()],
                vec![dir.path().to_path_buf()],
                true,
                false,
            ),
            tty: false,
            cols: 80,
            rows: 24,
            log_path: Some(log_path.clone()),
            log_cap_bytes: Some(1024 * 1024),
            spawn_log_path: Some(spawn_log_path.clone()),
            terminal_retention_bytes: None,
            terminal_window_bytes: None,
            terminal_max_frame_bytes: None,
            terminal_snapshot: false,
            reattach_window_ms: 5_000,
            job_timeout_ms: Some(10_000),
            session_expires_at_ms: None,
            session_idle_deadline_ms: None,
            egress_proxy: false,
            egress_credential: None,
            windows_app_container: None,
        };

        let mut conn = spawn_keeper_job(KeeperSpawnRequest {
            keeper_exe: wrapper,
            keeper_dir: keeper_dir.clone(),
            owner: "j_42".to_owned(),
            spec,
            first_net_grant: "net.connect".to_owned(),
        })
        .await
        .expect("spawn keeper job");

        assert!(conn.pid > 0);
        let identity = read_identity(&keeper_dir)
            .expect("read identity")
            .expect("identity written");
        assert!(is_keeper_identity_alive(&identity));
        assert!(
            !read_spawn_log(&spawn_log_path).is_empty(),
            "spawn log must record keeper and job groups"
        );

        let mut tail = JobLogTailReader::open(&log_path, 1024 * 1024).expect("tail reader");
        let mut mem_log = InMemoryJobReplayLog::with_cap(1024 * 1024);
        let mut read_buf = Vec::new();

        // Wait until first line is written while connected on first_link.
        let deadline = Instant::now() + Duration::from_secs(3);
        while mem_log.next_seq() == 0 {
            assert!(Instant::now() < deadline, "timed out waiting for line-one");
            match tokio::time::timeout(
                Duration::from_millis(200),
                recv_control_buffered(&mut conn.link, &mut read_buf),
            )
            .await
            {
                Ok(Ok(KeeperControl::Appended { .. })) => {
                    let _ = tail.sync_into_log(&mut mem_log).expect("sync");
                }
                Ok(Ok(other)) => panic!("unexpected control before detach: {other:?}"),
                Ok(Err(e)) => panic!("link error: {e}"),
                Err(_) => {
                    let _ = tail.sync_into_log(&mut mem_log).expect("sync");
                }
            }
        }

        // Simulate clean server shutdown + restart: send Detach, close first_link,
        // then reconnect via ChallengeStore + HMAC auth.
        send_control_async(&mut conn.link, &KeeperControl::Detach)
            .await
            .expect("send Detach");
        drop(conn.link);

        let kd = keeper_dir.clone();
        let mut reattached =
            tokio::task::spawn_blocking(move || connect_and_authenticate(&kd, &key))
                .await
                .expect("join")
                .expect("reattach auth");

        // Keeper sends Hello upon authenticated reconnect.
        match reattached.recv_control().expect("recv hello") {
            KeeperControl::Hello { owner, .. } => assert_eq!(owner, "j_42"),
            other => panic!("expected Hello, got {other:?}"),
        }

        reattached
            .send_control(&KeeperControl::StatusReq)
            .expect("send StatusReq");

        let mut saw_status_resp = false;
        let mut saw_exited = false;
        let end_deadline = Instant::now() + Duration::from_secs(5);
        while !saw_exited {
            assert!(
                Instant::now() < end_deadline,
                "timed out waiting for Exited"
            );
            match reattached.recv_control().expect("recv frame") {
                KeeperControl::StatusResp { .. } => {
                    saw_status_resp = true;
                }
                KeeperControl::Appended { .. } => {
                    let _ = tail.sync_into_log(&mut mem_log).expect("sync");
                }
                KeeperControl::Exited {
                    reason,
                    exit_code,
                    signal,
                } => {
                    assert_eq!(reason, KeeperExitReason::Exited);
                    assert_eq!(exit_code, Some(7));
                    assert_eq!(signal, None);
                    saw_exited = true;
                }
                other => panic!("unexpected frame on reattached link: {other:?}"),
            }
        }
        assert!(saw_status_resp, "must receive StatusResp after StatusReq");

        let _ = tail.sync_into_log(&mut mem_log).expect("final sync");
        let all_bytes: Vec<u8> = mem_log
            .replay_from(0)
            .events()
            .iter()
            .flat_map(|ev| ev.data.iter().copied())
            .collect();
        let text = String::from_utf8_lossy(&all_bytes);
        assert!(text.contains("line-one"), "text={text:?}");
        assert!(text.contains("line-two"), "text={text:?}");

        let exit_rec = read_and_verify_exit(&keeper_dir, &key, "j_42")
            .expect("read exit")
            .expect("valid signed exit record");
        assert_eq!(
            exit_record_to_job_status(&exit_rec),
            JobStatus::Exited { code: 7 }
        );

        let _ = conn.keeper_child.wait();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn real_keeper_exits_cleanly_after_timeout_or_kill() {
        use axp_sandbox::{EnforcementTier, SandboxPolicy};

        use crate::job::log::FileJobReplayLog;
        use crate::keeper::records::{
            create_keeper_dir, generate_keeper_key, read_and_verify_exit, write_key_file,
        };

        let dir = tempfile::tempdir().expect("tempdir");
        let wrapper = write_test_keeper_wrapper(dir.path());
        let state_dir = dir.path().join("state");
        std::fs::create_dir_all(&state_dir).expect("state dir");
        let keeper_dir = create_keeper_dir(&state_dir, "j_timeout").expect("keeper dir");
        let key = generate_keeper_key().expect("key");
        write_key_file(&keeper_dir, &key).expect("write key");

        let log_path = state_dir.join("j_timeout.log");
        drop(FileJobReplayLog::with_cap(&log_path, 1024 * 1024).expect("init log"));

        let spec = KeeperSpawnSpec {
            argv: vec!["sh".to_owned(), "-c".to_owned(), "sleep 30".to_owned()],
            env: vec![("PATH".to_owned(), "/usr/local/bin:/usr/bin:/bin".to_owned())],
            cwd: dir.path().to_path_buf(),
            policy: SandboxPolicy::from_parts(
                EnforcementTier::DevNone,
                vec![dir.path().to_path_buf()],
                vec![dir.path().to_path_buf()],
                true,
                false,
            ),
            tty: false,
            cols: 80,
            rows: 24,
            log_path: Some(log_path),
            log_cap_bytes: Some(1024 * 1024),
            spawn_log_path: None,
            terminal_retention_bytes: None,
            terminal_window_bytes: None,
            terminal_max_frame_bytes: None,
            terminal_snapshot: false,
            reattach_window_ms: 5_000,
            job_timeout_ms: Some(150),
            session_expires_at_ms: None,
            session_idle_deadline_ms: None,
            egress_proxy: false,
            egress_credential: None,
            windows_app_container: None,
        };

        let mut conn = spawn_keeper_job(KeeperSpawnRequest {
            keeper_exe: wrapper,
            keeper_dir: keeper_dir.clone(),
            owner: "j_timeout".to_owned(),
            spec,
            first_net_grant: "net.connect".to_owned(),
        })
        .await
        .expect("spawn keeper");

        let mut read_buf = Vec::new();
        let msg = tokio::time::timeout(
            Duration::from_secs(3),
            recv_control_buffered(&mut conn.link, &mut read_buf),
        )
        .await
        .expect("timeout wait")
        .expect("recv Exited");
        assert!(matches!(
            msg,
            KeeperControl::Exited {
                reason: KeeperExitReason::TimedOut,
                ..
            }
        ));

        let exit_rec = read_and_verify_exit(&keeper_dir, &key, "j_timeout")
            .expect("read exit")
            .expect("valid exit");
        assert!(matches!(
            exit_record_to_job_status(&exit_rec),
            JobStatus::Failed { reason, detail: Some(d) }
                if reason == "job timed out" && d.kind == ErrorKind::Timeout
        ));
        let _ = conn.keeper_child.wait();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn real_keeper_stops_after_detach_window_expiry_and_records_interrupted() {
        use axp_sandbox::{EnforcementTier, SandboxPolicy};

        use crate::job::log::FileJobReplayLog;
        use crate::keeper::records::{
            create_keeper_dir, generate_keeper_key, is_keeper_identity_alive, read_and_verify_exit,
            read_identity, write_key_file,
        };

        let dir = tempfile::tempdir().expect("tempdir");
        let wrapper = write_test_keeper_wrapper(dir.path());
        let state_dir = dir.path().join("state");
        std::fs::create_dir_all(&state_dir).expect("state dir");
        let keeper_dir = create_keeper_dir(&state_dir, "j_detach_exp").expect("keeper dir");
        let key = generate_keeper_key().expect("key");
        write_key_file(&keeper_dir, &key).expect("write key");

        let log_path = state_dir.join("j_detach_exp.log");
        drop(FileJobReplayLog::with_cap(&log_path, 1024 * 1024).expect("init log"));

        let spec = KeeperSpawnSpec {
            argv: vec!["sh".to_owned(), "-c".to_owned(), "sleep 30".to_owned()],
            env: vec![("PATH".to_owned(), "/usr/local/bin:/usr/bin:/bin".to_owned())],
            cwd: dir.path().to_path_buf(),
            policy: SandboxPolicy::from_parts(
                EnforcementTier::DevNone,
                vec![dir.path().to_path_buf()],
                vec![dir.path().to_path_buf()],
                true,
                false,
            ),
            tty: false,
            cols: 80,
            rows: 24,
            log_path: Some(log_path),
            log_cap_bytes: Some(1024 * 1024),
            spawn_log_path: None,
            terminal_retention_bytes: None,
            terminal_window_bytes: None,
            terminal_max_frame_bytes: None,
            terminal_snapshot: false,
            reattach_window_ms: 150,
            job_timeout_ms: Some(10_000),
            session_expires_at_ms: None,
            session_idle_deadline_ms: None,
            egress_proxy: false,
            egress_credential: None,
            windows_app_container: None,
        };

        let mut conn = spawn_keeper_job(KeeperSpawnRequest {
            keeper_exe: wrapper,
            keeper_dir: keeper_dir.clone(),
            owner: "j_detach_exp".to_owned(),
            spec,
            first_net_grant: "net.connect".to_owned(),
        })
        .await
        .expect("spawn keeper");

        let identity = read_identity(&keeper_dir)
            .expect("read identity")
            .expect("identity");
        assert!(is_keeper_identity_alive(&identity));

        send_control_async(&mut conn.link, &KeeperControl::Detach)
            .await
            .expect("detach");
        drop(conn.link);

        let wait_dl = Instant::now() + Duration::from_secs(3);
        loop {
            if matches!(conn.keeper_child.try_wait(), Ok(Some(_))) {
                break;
            }
            assert!(
                Instant::now() < wait_dl,
                "keeper did not exit after reattach window"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }

        let exit_rec = read_and_verify_exit(&keeper_dir, &key, "j_detach_exp")
            .expect("read exit")
            .expect("signed exit record");
        assert_eq!(exit_rec.reason, KeeperExitReason::Interrupted);
        assert_eq!(exit_record_to_job_status(&exit_rec), JobStatus::Interrupted);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn real_keeper_handles_kill_and_reconnect_under_heavy_stdout_flood() {
        use axp_sandbox::{EnforcementTier, SandboxPolicy};

        use crate::job::log::FileJobReplayLog;
        use crate::keeper::link::connect_and_authenticate;
        use crate::keeper::records::{
            create_keeper_dir, generate_keeper_key, read_and_verify_exit, write_key_file,
        };

        let dir = tempfile::tempdir().expect("tempdir");
        let wrapper = write_test_keeper_wrapper(dir.path());
        let state_dir = dir.path().join("state");
        std::fs::create_dir_all(&state_dir).expect("state dir");
        let keeper_dir = create_keeper_dir(&state_dir, "j_flood").expect("keeper dir");
        let key = generate_keeper_key().expect("key");
        write_key_file(&keeper_dir, &key).expect("write key");

        let log_path = state_dir.join("j_flood.log");
        drop(FileJobReplayLog::with_cap(&log_path, 128 * 1024 * 1024).expect("init log"));

        let spec = KeeperSpawnSpec {
            argv: vec![
                "sh".to_owned(),
                "-c".to_owned(),
                "yes 0123456789abcdef0123456789abcdef".to_owned(),
            ],
            env: vec![("PATH".to_owned(), "/usr/local/bin:/usr/bin:/bin".to_owned())],
            cwd: dir.path().to_path_buf(),
            policy: SandboxPolicy::from_parts(
                EnforcementTier::DevNone,
                vec![dir.path().to_path_buf()],
                vec![dir.path().to_path_buf()],
                true,
                false,
            ),
            tty: false,
            cols: 80,
            rows: 24,
            log_path: Some(log_path),
            log_cap_bytes: Some(128 * 1024 * 1024),
            spawn_log_path: None,
            terminal_retention_bytes: None,
            terminal_window_bytes: None,
            terminal_max_frame_bytes: None,
            terminal_snapshot: false,
            reattach_window_ms: 5_000,
            job_timeout_ms: Some(30_000),
            session_expires_at_ms: None,
            session_idle_deadline_ms: None,
            egress_proxy: false,
            egress_credential: None,
            windows_app_container: None,
        };

        let mut conn = spawn_keeper_job(KeeperSpawnRequest {
            keeper_exe: wrapper,
            keeper_dir: keeper_dir.clone(),
            owner: "j_flood".to_owned(),
            spec,
            first_net_grant: "net.connect".to_owned(),
        })
        .await
        .expect("spawn keeper");

        // Let the child flood stdout briefly, then verify Detach + reconnect + Kill
        // are not starved by stdout pipe reads.
        tokio::time::sleep(Duration::from_millis(50)).await;
        send_control_async(&mut conn.link, &KeeperControl::Detach)
            .await
            .expect("detach");
        drop(conn.link);

        let kdir_clone = keeper_dir.clone();
        let mut reattached = tokio::time::timeout(
            Duration::from_secs(2),
            tokio::task::spawn_blocking(move || {
                let mut link = connect_and_authenticate(&kdir_clone, &key)?;
                let _hello = link.recv_control()?;
                link.send_control(&KeeperControl::StatusReq)?;
                let status = loop {
                    let msg = link.recv_control()?;
                    if matches!(msg, KeeperControl::StatusResp { .. }) {
                        break msg;
                    }
                };
                link.send_control(&KeeperControl::Kill {
                    reason: KeeperExitReason::Killed,
                })?;
                Ok::<_, Error>((link, status))
            }),
        )
        .await
        .expect("reconnect + kill timed out under stdout flood")
        .expect("join")
        .expect("reconnect + kill");
        assert!(matches!(
            reattached.1,
            KeeperControl::StatusResp { running: true, .. }
        ));
        let _ = reattached.0.recv_control();
        let _ = dir;

        let wait_dl = Instant::now() + Duration::from_secs(3);
        loop {
            if matches!(conn.keeper_child.try_wait(), Ok(Some(_))) {
                break;
            }
            assert!(
                Instant::now() < wait_dl,
                "keeper did not exit promptly after Kill under flood"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }

        let exit_rec = read_and_verify_exit(&keeper_dir, &key, "j_flood")
            .expect("read exit")
            .expect("signed exit record");
        assert_eq!(exit_rec.reason, KeeperExitReason::Killed);
    }
}
