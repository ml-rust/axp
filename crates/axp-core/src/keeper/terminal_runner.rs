//! Terminal keeper state machine, single-threaded PTY event loop, and
//! server-side terminal keeper spawn helper (RFC 0009 §§4, 5, 8, 9, 10, 13).

use std::collections::VecDeque;

use axp_proto::{TerminalCursor, TerminalScreenSnapshot};

use super::job_runner::KeeperSpawnRequest;
use super::protocol::{InputFence, QueuedInput};
use crate::error::{Error, Result};

/// Maximum number of `(control_epoch, epoch_end_seq)` fence entries retained.
pub const EPOCH_HISTORY_CAP: usize = 16;

/// Queued upstream terminal input frame held by [`TerminalKeeperCore`] (RFC 0009 §8).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingUpFrame {
    /// Monotonic upstream sequence number.
    pub seq: u64,
    /// Control epoch authorizing this frame.
    pub control_epoch: u64,
    /// Raw input bytes to write to the PTY master.
    pub data: Vec<u8>,
    /// Number of leading bytes already written to the PTY master.
    pub offset: usize,
    /// `true` once at least one byte has been written to the PTY master.
    pub started: bool,
}

/// Outcome of calling [`TerminalKeeperCore::enqueue_up`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UpEnqueueResult {
    /// Frame was accepted at `up_next_seq` and queued (or completed if empty).
    Queued,
    /// Frame had `seq < up_next_seq` and was ignored idempotently.
    Duplicate,
    /// Frame `control_epoch` did not match the active epoch and was discarded.
    StaleEpoch,
    /// Frame skipped ahead of `expected` (`seq > up_next_seq`).
    OutOfOrder {
        /// Next upstream sequence number expected by the keeper.
        expected: u64,
    },
    /// Upstream input queue exceeded `window_bytes`.
    WindowFull,
}

/// Pure, synchronous state machine for a terminal keeper (RFC 0009 §§8, 9).
pub struct TerminalKeeperCore {
    cols: u16,
    rows: u16,
    retention_bytes: usize,
    window_bytes: usize,
    down_next_seq: u64,
    down_earliest_seq: u64,
    down_frames: VecDeque<(u64, Vec<u8>)>,
    down_bytes: usize,
    confirmed_down_seq: Option<u64>,
    parser: Option<vt100::Parser>,
    screen_down_seq: u64,
    up_queue: VecDeque<PendingUpFrame>,
    up_queued_bytes: usize,
    up_next_seq: u64,
    last_written_seq: Option<u64>,
    control_epoch: u64,
    /// Oldest epoch whose input still applies.
    input_epoch: u64,
    lease_table_json: Option<String>,
    epoch_end_seqs: VecDeque<(u64, u64)>,
}

impl TerminalKeeperCore {
    /// Construct a new [`TerminalKeeperCore`] with initial terminal dimensions
    /// `(cols, rows)`, downstream `retention_bytes`, upstream `window_bytes`,
    /// and optional `vt100` screen snapshot tracking.
    #[must_use]
    pub fn new(
        cols: u16,
        rows: u16,
        retention_bytes: usize,
        window_bytes: usize,
        snapshot_enabled: bool,
    ) -> Self {
        Self {
            cols,
            rows,
            retention_bytes,
            window_bytes,
            down_next_seq: 0,
            down_earliest_seq: 0,
            down_frames: VecDeque::new(),
            down_bytes: 0,
            confirmed_down_seq: None,
            parser: snapshot_enabled.then(|| vt100::Parser::new(rows, cols, 0)),
            screen_down_seq: 0,
            up_queue: VecDeque::new(),
            up_queued_bytes: 0,
            up_next_seq: 0,
            last_written_seq: None,
            control_epoch: 0,
            input_epoch: 0,
            lease_table_json: None,
            epoch_end_seqs: VecDeque::with_capacity(EPOCH_HISTORY_CAP),
        }
    }

    /// Current terminal width in columns.
    #[must_use]
    pub fn cols(&self) -> u16 {
        self.cols
    }

    /// Current terminal height in rows.
    #[must_use]
    pub fn rows(&self) -> u16 {
        self.rows
    }

    /// Next downstream sequence number that [`Self::push_down`] will assign.
    #[must_use]
    pub fn down_next_seq(&self) -> u64 {
        self.down_next_seq
    }

    /// Earliest downstream sequence number still retained in memory.
    #[must_use]
    pub fn down_earliest_seq(&self) -> u64 {
        self.down_earliest_seq
    }

    /// Highest downstream sequence number confirmed by a server, if any.
    #[must_use]
    pub fn confirmed_down_seq(&self) -> Option<u64> {
        self.confirmed_down_seq
    }

    /// Total payload bytes currently retained in the downstream buffer.
    #[must_use]
    pub fn down_retained_bytes(&self) -> usize {
        self.down_bytes
    }

    /// Next upstream sequence number expected by [`Self::enqueue_up`].
    #[must_use]
    pub fn up_next_seq(&self) -> u64 {
        self.up_next_seq
    }

    /// Highest upstream sequence number completely written to the PTY master.
    #[must_use]
    pub fn last_written_seq(&self) -> Option<u64> {
        self.last_written_seq
    }

    /// Active control epoch stored by the keeper.
    #[must_use]
    pub fn control_epoch(&self) -> u64 {
        self.control_epoch
    }

    /// Opaque serialized lease table stored via [`Self::commit_lease`], if any.
    #[must_use]
    pub fn lease_table_json(&self) -> Option<&str> {
        self.lease_table_json.as_deref()
    }

    /// Ring of up to 16 ended `(control_epoch, epoch_end_seq)` pairs.
    #[must_use]
    pub fn epoch_end_seqs(&self) -> &VecDeque<(u64, u64)> {
        &self.epoch_end_seqs
    }

    /// Look up the recorded `epoch_end_seq` for `epoch`, if still retained.
    #[must_use]
    pub fn find_epoch_end(&self, epoch: u64) -> Option<u64> {
        self.epoch_end_seqs
            .iter()
            .rev()
            .find(|(e, _)| *e == epoch)
            .map(|(_, end_seq)| *end_seq)
    }

    /// Total unwritten upstream bytes currently queued.
    #[must_use]
    pub fn up_queued_bytes(&self) -> usize {
        self.up_queued_bytes
    }

    /// The unwritten input, if any.
    #[must_use]
    pub fn queued_input(&self) -> Option<QueuedInput> {
        self.up_queue.back().map(|last| QueuedInput {
            last_seq: last.seq,
            bytes: self.up_queued_bytes as u64,
        })
    }

    /// Number of pending upstream frames currently queued.
    #[must_use]
    pub fn up_queue_len(&self) -> usize {
        self.up_queue.len()
    }

    /// Whether any unwritten upstream bytes remain in the queue.
    #[must_use]
    pub fn has_pending_up(&self) -> bool {
        !self.up_queue.is_empty()
    }

    /// Assign the next monotonic `seq` to `data`, update the `vt100` parser (if
    /// enabled), retain the frame within `retention_bytes`, and return `seq`.
    pub fn push_down(&mut self, data: Vec<u8>) -> u64 {
        let seq = self.down_next_seq;
        self.down_next_seq = self.down_next_seq.saturating_add(1);

        if let Some(parser) = self.parser.as_mut() {
            parser.process(&data);
            self.screen_down_seq = seq;
        }

        if self.retention_bytes == 0 {
            self.down_frames.clear();
            self.down_bytes = 0;
            self.down_earliest_seq = self.down_next_seq;
            return seq;
        }

        let len = data.len();
        while let Some((_, front)) = self.down_frames.front() {
            if self.down_bytes.saturating_add(len) <= self.retention_bytes {
                break;
            }
            let front_len = front.len();
            self.down_frames.pop_front();
            self.down_bytes = self.down_bytes.saturating_sub(front_len);
            self.down_earliest_seq = self.down_earliest_seq.saturating_add(1);
        }

        if self.down_frames.is_empty() {
            self.down_earliest_seq = seq;
        }
        self.down_bytes = self.down_bytes.saturating_add(len);
        self.down_frames.push_back((seq, data));
        seq
    }

    /// Advance `confirmed_down_seq` monotonically up to `seq` (clamped to the
    /// highest emitted sequence number).
    pub fn confirm_down(&mut self, seq: u64) {
        if self.down_next_seq == 0 {
            return;
        }
        let clamped = seq.min(self.down_next_seq.saturating_sub(1));
        self.confirmed_down_seq = Some(
            self.confirmed_down_seq
                .map_or(clamped, |cur| cur.max(clamped)),
        );
    }

    /// Whether any retained downstream frame has not been confirmed by a server.
    #[must_use]
    pub fn has_unconfirmed_down(&self) -> bool {
        match (self.down_frames.back(), self.confirmed_down_seq) {
            (None, _) => false,
            (Some(_), None) => true,
            (Some((last_seq, _)), Some(conf)) => *last_seq > conf,
        }
    }

    /// Return retained downstream `(seq, bytes)` frames with `seq >= from_seq`
    /// (starting at `down_earliest_seq` if `from_seq` was evicted).
    #[must_use]
    pub fn fetch_down_from(&self, from_seq: u64) -> Vec<(u64, Vec<u8>)> {
        if from_seq >= self.down_next_seq || self.down_frames.is_empty() {
            return Vec::new();
        }
        let start_idx =
            usize::try_from(from_seq.saturating_sub(self.down_earliest_seq)).unwrap_or(usize::MAX);
        self.down_frames.iter().skip(start_idx).cloned().collect()
    }

    /// Borrow a single retained downstream frame payload by exact `seq`.
    #[must_use]
    pub fn get_down_frame(&self, seq: u64) -> Option<&[u8]> {
        if seq < self.down_earliest_seq || seq >= self.down_next_seq {
            return None;
        }
        let idx = usize::try_from(seq - self.down_earliest_seq).ok()?;
        self.down_frames.get(idx).map(|(_, data)| data.as_slice())
    }

    /// Return retained downstream frame payloads not yet confirmed by any server.
    #[must_use]
    pub fn unconfirmed_retained_frames(&self) -> Vec<Vec<u8>> {
        match self.confirmed_down_seq {
            None => self.down_frames.iter().map(|(_, d)| d.clone()).collect(),
            Some(conf) => self
                .down_frames
                .iter()
                .filter(|(seq, _)| *seq > conf)
                .map(|(_, d)| d.clone())
                .collect(),
        }
    }

    /// Update terminal dimensions and resize the `vt100` parser (if enabled).
    pub fn resize(&mut self, cols: u16, rows: u16) {
        self.cols = cols;
        self.rows = rows;
        if let Some(parser) = self.parser.as_mut() {
            parser.set_size(rows, cols);
        }
    }

    /// Render the current screen model as [`TerminalScreenSnapshot`], matching
    /// `crates/axp-core/src/channel/snapshot.rs`, when snapshot is enabled.
    #[must_use]
    pub fn screen_snapshot(&self) -> Option<TerminalScreenSnapshot> {
        let parser = self.parser.as_ref()?;
        let screen = parser.screen();
        let (rows, cols) = screen.size();
        let (row, col) = screen.cursor_position();
        let visible = !screen.hide_cursor();
        let alternate_screen = screen.alternate_screen();
        let lines: Vec<String> = screen
            .rows(0, cols)
            .map(|line| line.trim_end().to_owned())
            .collect();
        let title_str = screen.title();
        let title = (!title_str.is_empty()).then(|| title_str.to_owned());
        Some(TerminalScreenSnapshot {
            cols,
            rows,
            cursor: TerminalCursor { row, col, visible },
            alternate_screen,
            lines,
            title,
            down_seq: self.screen_down_seq,
        })
    }

    /// Serialize the current [`TerminalScreenSnapshot`] to JSON when enabled.
    ///
    /// # Errors
    ///
    /// Returns [`Error::ExecutionFailed`] if JSON serialization fails.
    pub fn screen_json(&self) -> Result<Option<String>> {
        let Some(snap) = self.screen_snapshot() else {
            return Ok(None);
        };
        serde_json::to_string(&snap)
            .map(Some)
            .map_err(|e| Error::ExecutionFailed {
                reason: format!("serialize terminal screen snapshot failed: {e}"),
            })
    }

    /// Validate and enqueue an upstream input frame, advancing `up_next_seq`
    /// when `seq == up_next_seq`, ignoring `< up_next_seq`, and enforcing `window_bytes`.
    pub fn enqueue_up(&mut self, seq: u64, control_epoch: u64, data: Vec<u8>) -> UpEnqueueResult {
        if control_epoch < self.input_epoch || control_epoch > self.control_epoch {
            return UpEnqueueResult::StaleEpoch;
        }
        if seq < self.up_next_seq {
            return UpEnqueueResult::Duplicate;
        }
        if seq > self.up_next_seq {
            return UpEnqueueResult::OutOfOrder {
                expected: self.up_next_seq,
            };
        }
        if self.up_queued_bytes.saturating_add(data.len()) > self.window_bytes {
            return UpEnqueueResult::WindowFull;
        }

        self.up_next_seq = self.up_next_seq.saturating_add(1);
        self.up_queued_bytes = self.up_queued_bytes.saturating_add(data.len());
        self.up_queue.push_back(PendingUpFrame {
            seq,
            control_epoch,
            data,
            offset: 0,
            started: false,
        });
        self.drain_finished_up_fronts();
        UpEnqueueResult::Queued
    }

    /// Take the place of a resize or a signal in the upstream sequence, which
    /// it shares with the input around it. Returns `false` for a duplicate, a
    /// stale epoch or a gap: the request must not be applied.
    pub fn accept_control(&mut self, seq: u64, control_epoch: u64) -> bool {
        self.enqueue_up(seq, control_epoch, Vec::new()) == UpEnqueueResult::Queued
    }

    /// Borrow the unwritten suffix of the head upstream frame, if any.
    #[must_use]
    pub fn front_up_slice(&self) -> Option<&[u8]> {
        self.up_queue
            .front()
            .and_then(|f| f.data.get(f.offset..))
            .filter(|s| !s.is_empty())
    }

    /// Record `n` bytes written from the head upstream frame to the PTY master.
    ///
    /// Marks `started = true` on the first byte written, advances `offset`,
    /// pops completed frames, updates `last_written_seq`, and returns the
    /// highest newly completed `seq`.
    pub fn mark_bytes_written(&mut self, n: usize) -> Option<u64> {
        if n == 0 {
            return None;
        }
        let prev_written = self.last_written_seq;
        let front = self.up_queue.front_mut()?;
        let remaining = front.data.len().saturating_sub(front.offset);
        let consumed = n.min(remaining);
        if consumed > 0 {
            front.started = true;
            front.offset = front.offset.saturating_add(consumed);
            self.up_queued_bytes = self.up_queued_bytes.saturating_sub(consumed);
        }
        self.drain_finished_up_fronts();
        if self.last_written_seq != prev_written {
            self.last_written_seq
        } else {
            None
        }
    }

    fn drain_finished_up_fronts(&mut self) {
        while let Some(front) = self.up_queue.front() {
            if front.offset < front.data.len() {
                break;
            }
            let Some(popped) = self.up_queue.pop_front() else {
                break;
            };
            self.last_written_seq = Some(popped.seq);
        }
    }

    /// Atomically commit `table_json` and optionally fence to `new_control_epoch`.
    ///
    /// An `input` fence at or below the current one changes the epoch and
    /// discards nothing: control passed to no other session, so the queued
    /// input still applies. The returned `epoch_end_seq` is then `None`.
    /// Without `input`, every new epoch is a hand-over.
    ///
    /// A hand-over:
    /// - discards queued `up` frames with `control_epoch < input.epoch && !started`,
    /// - advances `up_next_seq` to `input.first_seq`,
    /// - retains any `started` frame so it completes,
    /// - computes `epoch_end_seq` (`last_applied_or_started_seq + 1` or `0`),
    /// - records `(old_epoch, epoch_end_seq)` in the 16-entry ring, and
    /// - updates `control_epoch = new_ep`.
    pub fn commit_lease(
        &mut self,
        table_json: String,
        new_control_epoch: Option<u64>,
        input: Option<InputFence>,
    ) -> (u64, Option<u64>) {
        self.lease_table_json = Some(table_json);
        let Some(new_ep) = new_control_epoch else {
            return (self.control_epoch, None);
        };
        if new_ep <= self.control_epoch {
            return (self.control_epoch, None);
        }

        let old_ep = self.control_epoch;
        let fence = input.unwrap_or(InputFence {
            epoch: new_ep,
            first_seq: 0,
        });
        if fence.epoch <= self.input_epoch {
            self.record_epoch_end(old_ep, self.up_next_seq);
            self.control_epoch = new_ep;
            return (new_ep, None);
        }
        let mut kept = VecDeque::with_capacity(self.up_queue.len());
        let mut new_queued_bytes = 0usize;
        while let Some(frame) = self.up_queue.pop_front() {
            if frame.control_epoch < fence.epoch && !frame.started {
                continue;
            }
            new_queued_bytes =
                new_queued_bytes.saturating_add(frame.data.len().saturating_sub(frame.offset));
            kept.push_back(frame);
        }
        self.up_queue = kept;
        self.up_queued_bytes = new_queued_bytes;

        // `enqueue_up` admits only frames of the current epoch, so every
        // written frame belongs to an epoch at or below `old_ep`, and
        // `last_written_seq` is the highest seq applied in them.
        let started_max = self
            .up_queue
            .iter()
            .filter(|f| f.started && f.control_epoch <= old_ep)
            .map(|f| f.seq)
            .max();
        let highest = match (self.last_written_seq, started_max) {
            (Some(a), Some(b)) => Some(a.max(b)),
            (Some(a), None) => Some(a),
            (None, Some(b)) => Some(b),
            (None, None) => None,
        };
        let epoch_end_seq = highest.map_or(0, |s| s.saturating_add(1));

        self.record_epoch_end(old_ep, epoch_end_seq);
        self.control_epoch = new_ep;
        self.input_epoch = fence.epoch;
        self.up_next_seq = self.up_next_seq.max(fence.first_seq);

        (self.control_epoch, Some(epoch_end_seq))
    }

    fn record_epoch_end(&mut self, epoch: u64, end_seq: u64) {
        if self.epoch_end_seqs.len() >= EPOCH_HISTORY_CAP {
            self.epoch_end_seqs.pop_front();
        }
        self.epoch_end_seqs.push_back((epoch, end_seq));
    }
}

/// Active keeper subprocess and control link returned by [`spawn_keeper_terminal`].
#[derive(Debug)]
pub struct KeeperTerminalConn {
    /// Spawned terminal PTY child process identifier.
    pub pid: u32,
    /// Spawned terminal process group identifier, if any.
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
    pub link: tokio::net::windows::named_pipe::NamedPipeClient,
    /// Named pipe path for Windows keeper reconnects.
    #[cfg(windows)]
    pub pipe_name: Option<String>,
    /// Keeper child handle (never `kill_on_drop`; reaped only on normal exit).
    pub keeper_child: std::process::Child,
}

/// Spawn a keeper process for a terminal channel, send `KeeperControl::Spawn { spec }`,
/// and return the live [`KeeperTerminalConn`] once the PTY has started (RFC 0009 §§5, 8).
///
/// # Errors
///
/// Returns [`Error::InvalidParams`] if `spec.tty` is `false`, or [`Error::JobSpawn`],
/// [`Error::SandboxUnavailable`], [`Error::SandboxApply`], or [`Error::GrantUnenforced`]
/// if starting the keeper or spawning the PTY fails.
pub async fn spawn_keeper_terminal(req: KeeperSpawnRequest) -> Result<KeeperTerminalConn> {
    if !req.spec.tty {
        return Err(Error::InvalidParams {
            reason: "terminal keeper requires tty=true in KeeperSpawnSpec".to_owned(),
        });
    }
    #[cfg(unix)]
    {
        let conn = super::job_runner::spawn_keeper_job(req).await?;
        Ok(KeeperTerminalConn {
            pid: conn.pid,
            pgid: conn.pgid,
            egress_port: conn.egress_port,
            egress_listeners: conn.egress_listeners,
            link: conn.link,
            keeper_child: conn.keeper_child,
        })
    }
    #[cfg(windows)]
    {
        spawn_keeper_terminal_windows(req).await
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = req;
        Err(Error::NotImplemented("keeper terminal runner"))
    }
}

/// Launch a Windows terminal keeper and run the spawn exchange on an async
/// pipe client, so the server pump never blocks on the pipe (RFC 0009 §§5, 8).
#[cfg(windows)]
async fn spawn_keeper_terminal_windows(req: KeeperSpawnRequest) -> Result<KeeperTerminalConn> {
    use super::frame_io::{recv_control_async, send_control_async};
    use super::job_runner::{SPAWN_SPEC_TIMEOUT, launch_keeper, wait_keeper_ready};
    use super::link::connect_and_authenticate_async;
    use super::protocol::KeeperControl;

    const LOGIN_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

    let launch_req = req.clone();
    let (keeper_child, pipe_name, key) =
        tokio::task::spawn_blocking(move || launch_keeper(&launch_req))
            .await
            .map_err(|e| Error::ExecutionFailed {
                reason: format!("keeper launch task failed: {e}"),
            })??;
    let ready_pipe = pipe_name.clone();
    let (mut keeper_child, ready) = tokio::task::spawn_blocking(move || {
        let mut child = keeper_child;
        let res = wait_keeper_ready(&ready_pipe, &mut child);
        (child, res)
    })
    .await
    .map_err(|e| Error::ExecutionFailed {
        reason: format!("keeper readiness task failed: {e}"),
    })?;

    let exchange = async {
        ready?;
        let (mut link, _proto) =
            connect_and_authenticate_async(&req.keeper_dir, &key, LOGIN_TIMEOUT).await?;
        send_control_async(
            &mut link,
            &KeeperControl::Spawn {
                spec: Box::new(req.spec.clone()),
            },
        )
        .await?;
        let reply = tokio::time::timeout(SPAWN_SPEC_TIMEOUT, recv_control_async(&mut link))
            .await
            .map_err(|_| Error::JobSpawn {
                reason: "keeper did not answer the spawn spec within 10 s".to_owned(),
            })??;
        match reply {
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
    };
    match exchange.await {
        Ok((link, pid, pgid, egress_port)) => Ok(KeeperTerminalConn {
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
            let _ = tokio::task::spawn_blocking(move || keeper_child.wait()).await;
            Err(err)
        }
    }
}

#[cfg(unix)]
mod unix_terminal_runner {
    use std::collections::VecDeque;
    use std::os::fd::{AsFd, AsRawFd, RawFd};
    use std::path::PathBuf;
    use std::time::{Duration, SystemTime};

    use axp_proto::EnforcementTier;
    use axp_sandbox::{OwnedAsyncFd, PtyExitStatus, PtyHandle, PtyIo};
    use tokio::net::UnixStream;
    use tokio::signal::unix::Signal;
    use tokio::time::Instant;

    use super::*;
    use crate::keeper::job_runner::{
        KeeperLog, StopDeadlines, TreeExit, TreeState, clone_controller_async,
        flush_controller_bounded, handoff_status_fds, recv_tree_streams,
        sandbox_err_to_spawn_failed, send_control_async, send_fds_async, sleep_opt,
        system_time_to_unix_ms, wait_controller_readable, wait_controller_writable,
    };
    use crate::keeper::link::{ChallengeStore, ControllerLink, PendingPool};
    use crate::keeper::protocol::{
        KEEPER_PROTO_MAX, KEEPER_PROTO_MIN, KeeperControl, KeeperKind, KeeperSpawnSpec,
        MAX_FRAME_BYTES, decode_control_frame,
    };
    use crate::keeper::records::{KeeperExitReason, KeeperExitRecord, write_exit_atomic};

    const PTY_IO_BUF_BYTES: usize = 8192;
    const MAX_PTY_READ_CHUNKS_PER_TURN: usize = 4;
    const MAX_PTY_READ_BYTES_PER_TURN: usize = 64 * 1024;
    const TEARDOWN_DRAIN_GRACE: Duration = Duration::from_millis(250);
    const TEARDOWN_WAIT_TIMEOUT: Duration = Duration::from_secs(2);
    const EXIT_NOTIFY_FLUSH_BUDGET: Duration = Duration::from_millis(50);
    const POST_EXIT_CONNECTED_GRACE: Duration = Duration::from_millis(250);

    const POSIX_SIGHUP: i32 = 1;
    const POSIX_SIGINT: i32 = 2;
    const POSIX_SIGQUIT: i32 = 3;
    const POSIX_SIGILL: i32 = 4;
    const POSIX_SIGABRT: i32 = 6;
    const POSIX_SIGFPE: i32 = 8;
    const POSIX_SIGKILL: i32 = 9;
    const POSIX_SIGSEGV: i32 = 11;
    const POSIX_SIGPIPE: i32 = 13;
    const POSIX_SIGALRM: i32 = 14;
    const POSIX_SIGTERM: i32 = 15;

    fn parse_terminal_signal(name: &str) -> Option<i32> {
        match name.trim().to_ascii_uppercase().as_str() {
            "HUP" | "SIGHUP" => Some(POSIX_SIGHUP),
            "INT" | "SIGINT" => Some(POSIX_SIGINT),
            "QUIT" | "SIGQUIT" => Some(POSIX_SIGQUIT),
            "KILL" | "SIGKILL" => Some(POSIX_SIGKILL),
            "TERM" | "SIGTERM" => Some(POSIX_SIGTERM),
            _ => None,
        }
    }

    pub(crate) fn signal_name_to_number(name: &str) -> Option<i32> {
        match name {
            "SIGHUP" => Some(POSIX_SIGHUP),
            "SIGINT" => Some(POSIX_SIGINT),
            "SIGQUIT" => Some(POSIX_SIGQUIT),
            "SIGILL" => Some(POSIX_SIGILL),
            "SIGABRT" => Some(POSIX_SIGABRT),
            "SIGFPE" => Some(POSIX_SIGFPE),
            "SIGKILL" => Some(POSIX_SIGKILL),
            "SIGSEGV" => Some(POSIX_SIGSEGV),
            "SIGPIPE" => Some(POSIX_SIGPIPE),
            "SIGALRM" => Some(POSIX_SIGALRM),
            "SIGTERM" => Some(POSIX_SIGTERM),
            #[cfg(target_os = "macos")]
            "SIGUSR1" => Some(30),
            #[cfg(target_os = "macos")]
            "SIGUSR2" => Some(31),
            #[cfg(target_os = "macos")]
            "SIGSTOP" => Some(17),
            #[cfg(target_os = "macos")]
            "SIGTSTP" => Some(18),
            #[cfg(target_os = "macos")]
            "SIGCONT" => Some(19),
            #[cfg(not(target_os = "macos"))]
            "SIGUSR1" => Some(10),
            #[cfg(not(target_os = "macos"))]
            "SIGUSR2" => Some(12),
            #[cfg(not(target_os = "macos"))]
            "SIGSTOP" => Some(19),
            #[cfg(not(target_os = "macos"))]
            "SIGTSTP" => Some(20),
            #[cfg(not(target_os = "macos"))]
            "SIGCONT" => Some(18),
            other => other
                .strip_prefix("SIG(")
                .and_then(|rest| rest.strip_suffix(')'))
                .and_then(|num| num.parse::<i32>().ok()),
        }
    }

    fn spawn_failed(error: String, cause: Option<&str>, path: Option<String>) -> KeeperControl {
        KeeperControl::SpawnFailed {
            error,
            cause: cause.map(str::to_owned),
            path,
        }
    }

    /// The terminal tree behind the PTY master.
    enum PtyTree {
        Child(Box<PtyHandle>),
        Env,
    }

    impl PtyTree {
        /// Wait for the first process to exit. An environment tree's exit
        /// arrives on the link, so this never ends for one.
        async fn wait(&mut self) -> TreeExit {
            let Self::Child(pty) = self else {
                return std::future::pending().await;
            };
            match pty.wait().await {
                Ok(PtyExitStatus::Code(code)) => TreeExit {
                    reason: KeeperExitReason::Exited,
                    exit_code: Some(code),
                    signal: None,
                },
                Ok(PtyExitStatus::Signal(name)) => TreeExit {
                    reason: KeeperExitReason::Exited,
                    exit_code: None,
                    signal: signal_name_to_number(&name),
                },
                Err(_) => TreeExit::INTERRUPTED,
            }
        }

        /// Kill the host tree and reap its first process. The runtime kills an
        /// environment tree through its agent.
        async fn teardown(&mut self, pgid: Option<u32>, keeper_pid: u32) {
            if let Self::Child(pty) = self {
                axp_sandbox::teardown_keeper_descendants(pgid, keeper_pid);
                let _ = tokio::time::timeout(TEARDOWN_WAIT_TIMEOUT, pty.wait()).await;
            }
        }
    }

    /// A started terminal tree and what `Spawned` reports about it.
    struct StartedPty {
        tree: PtyTree,
        pty_io: std::sync::Arc<PtyIo>,
        pid: u32,
        pgid: Option<u32>,
        egress_port: Option<u16>,
        egress_listeners: Vec<std::net::TcpListener>,
    }

    /// Take over the PTY master of an environment tree.
    async fn adopt_env_terminal(link: &UnixStream) -> std::io::Result<StartedPty> {
        let master = recv_tree_streams(link, 1)
            .await?
            .pop()
            .ok_or(std::io::ErrorKind::InvalidData)?;
        Ok(StartedPty {
            tree: PtyTree::Env,
            pty_io: std::sync::Arc::new(PtyIo::from_master(master)?),
            pid: 0,
            pgid: None,
            egress_port: None,
            egress_listeners: Vec::new(),
        })
    }

    /// Spawn the host PTY tree of `spec` under its sandbox policy. The error is
    /// the `SpawnFailed` reply.
    async fn spawn_pty_tree(
        spec: &KeeperSpawnSpec,
        keeper_pid: u32,
        klog: &mut KeeperLog,
    ) -> std::result::Result<StartedPty, KeeperControl> {
        let Some(program) = spec.argv.first() else {
            return Err(spawn_failed(
                "keeper SpawnSpec argv cannot be empty".to_owned(),
                None,
                None,
            ));
        };
        let spawn_log = match &spec.spawn_log_path {
            Some(path) => Some(axp_sandbox::SpawnLog::open(path).map_err(|e| {
                klog.log(&format!("failed opening child spawn log: {e}"));
                spawn_failed(
                    format!("failed opening spawn log: {e}"),
                    None,
                    Some(path.display().to_string()),
                )
            })?),
            None => None,
        };

        let mut cmd = tokio::process::Command::new(program);
        cmd.args(&spec.argv[1..]);
        cmd.env_clear();
        for (k, v) in &spec.env {
            cmd.env(k, v);
        }
        if !spec.cwd.as_os_str().is_empty() {
            cmd.current_dir(&spec.cwd);
        }
        cmd.kill_on_drop(false);
        axp_sandbox::install_pdeathsig_hook(cmd.as_std_mut(), keeper_pid);

        let policy = spec.policy.clone().with_tty(true);
        let use_egress = spec.egress_proxy && policy.tier != EnforcementTier::DevNone;
        let egress_cause = use_egress.then_some("egress_setup_failed");
        let (pty_handle, handoff) = PtyHandle::spawn_recorded(
            cmd,
            &policy,
            spec.cols,
            spec.rows,
            spawn_log.as_ref(),
            |cmd, handoff| {
                if use_egress
                    && let (Some(port), Some(pw)) =
                        (handoff.proxy_port(), spec.egress_credential.as_deref())
                {
                    for (k, v) in crate::egress::proxy_env_vars(port, pw) {
                        cmd.env(k, v);
                    }
                }
            },
        )
        .map_err(sandbox_err_to_spawn_failed)?;

        let pid = pty_handle.pgid();
        let pgid = Some(pid);
        let pty_io = pty_handle.io();
        let mut tree = PtyTree::Child(Box::new(pty_handle));

        let egress_port = use_egress.then(|| handoff.proxy_port()).flatten();
        if use_egress && egress_port.is_none() {
            tree.teardown(pgid, keeper_pid).await;
            return Err(spawn_failed(
                "missing egress proxy port from sandbox handoff".to_owned(),
                egress_cause,
                None,
            ));
        }
        let egress_listeners = match handoff.finish() {
            Ok(listeners) => listeners,
            Err(err) => {
                tree.teardown(pgid, keeper_pid).await;
                return Err(if use_egress {
                    spawn_failed(err.to_string(), egress_cause, None)
                } else {
                    sandbox_err_to_spawn_failed(err)
                });
            }
        };
        if use_egress && egress_listeners.is_empty() {
            tree.teardown(pgid, keeper_pid).await;
            return Err(spawn_failed(
                "no egress listeners returned by sandbox handoff".to_owned(),
                egress_cause,
                None,
            ));
        }
        for listener in &egress_listeners {
            let _ = listener.set_nonblocking(true);
        }

        Ok(StartedPty {
            tree,
            pty_io,
            pid,
            pgid,
            egress_port,
            egress_listeners,
        })
    }

    enum DrainOutcome {
        Continue,
        Stop(KeeperExitReason),
        Detached,
        Disconnected,
        /// A `StatusResp` is queued and the egress listener fds go after it.
        HandoffFds,
    }

    /// Run the single-threaded terminal PTY and lease keeper event loop
    /// after `KeeperControl::Spawn { spec }` has been received (RFC 0009 §§8–10, §13).
    pub(crate) async fn run_terminal_keeper_loop(
        keeper_dir: PathBuf,
        owner: String,
        key: [u8; 32],
        mut first_link: UnixStream,
        spec: KeeperSpawnSpec,
        mut klog: KeeperLog,
        mut sigterm: Signal,
    ) -> i32 {
        // Start the supervised PTY tree, or take over an environment tree that
        // its agent started.
        let keeper_pid = std::process::id();
        let started = if spec.cols == 0 || spec.rows == 0 {
            Err(spawn_failed(
                "terminal cols and rows must be greater than 0".to_owned(),
                None,
                None,
            ))
        } else if spec.env_tree {
            adopt_env_terminal(&first_link).await.map_err(|e| {
                spawn_failed(
                    format!("failed taking over the terminal stream: {e}"),
                    None,
                    None,
                )
            })
        } else {
            spawn_pty_tree(&spec, keeper_pid, &mut klog).await
        };
        let StartedPty {
            mut tree,
            pty_io,
            pid: child_pid,
            pgid,
            egress_port,
            egress_listeners,
        } = match started {
            Ok(started) => started,
            Err(failed) => {
                let _ = send_control_async(&mut first_link, &failed).await;
                return 1;
            }
        };

        // Open the listen socket and challenge file ONLY AFTER the PTY spawned
        // and BEFORE sending `Spawned` so callers can connect as soon as the
        // spawn handshake completes (RFC 0009 §4).
        let listener = match axp_sandbox::bind_keeper_unix_listener(&keeper_dir) {
            Ok(l) => l,
            Err(e) => {
                klog.log(&format!("failed binding keeper listen socket: {e}"));
                tree.teardown(pgid, keeper_pid).await;
                return 1;
            }
        };
        let mut challenges = match ChallengeStore::init(&keeper_dir) {
            Ok(c) => c,
            Err(e) => {
                klog.log(&format!("failed initializing challenge store: {e}"));
                tree.teardown(pgid, keeper_pid).await;
                return 1;
            }
        };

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
            tree.teardown(pgid, keeper_pid).await;
            return 1;
        }

        let first_link_std = match first_link.into_std() {
            Ok(s) => s,
            Err(e) => {
                klog.log(&format!("failed converting first link to std: {e}"));
                tree.teardown(pgid, keeper_pid).await;
                return 1;
            }
        };

        if egress_port.is_some() {
            let raw_fds: Vec<RawFd> = egress_listeners.iter().map(AsRawFd::as_raw_fd).collect();
            if let Err(e) = send_fds_async(&first_link_std, &raw_fds).await {
                klog.log(&format!("failed sending egress fds via SCM_RIGHTS: {e}"));
                tree.teardown(pgid, keeper_pid).await;
                return 1;
            }
        }

        let mut pool = PendingPool::new(listener);
        if first_link_std.set_nonblocking(true).is_ok() {
            pool.set_controller(ControllerLink::new(first_link_std));
        }

        let listener_async = match pool
            .listener()
            .as_fd()
            .try_clone_to_owned()
            .and_then(OwnedAsyncFd::new)
        {
            Ok(a) => a,
            Err(e) => {
                klog.log(&format!("failed wrapping keeper listener in AsyncFd: {e}"));
                tree.teardown(pgid, keeper_pid).await;
                return 1;
            }
        };

        let retention_bytes = spec
            .terminal_retention_bytes
            .unwrap_or(crate::channel::DEFAULT_REPLAY_BYTES as usize);
        let window_bytes = spec
            .terminal_window_bytes
            .unwrap_or(crate::channel::DEFAULT_WINDOW_BYTES as usize);
        let max_frame_bytes = spec
            .terminal_max_frame_bytes
            .unwrap_or(crate::channel::DEFAULT_MAX_FRAME_BYTES as usize)
            .clamp(1, MAX_FRAME_BYTES);
        let read_chunk_cap =
            max_frame_bytes.clamp(1, MAX_PTY_READ_BYTES_PER_TURN.min(MAX_FRAME_BYTES - 16));

        let mut core = TerminalKeeperCore::new(
            spec.cols,
            spec.rows,
            retention_bytes,
            window_bytes,
            spec.terminal_snapshot,
        );

        let mut controller_async = clone_controller_async(&mut pool);
        let mut deadlines = StopDeadlines::new(
            Duration::from_millis(spec.reattach_window_ms),
            None,
            spec.session_expires_at_ms,
            spec.session_idle_deadline_ms,
            Instant::now(),
        );
        if controller_async.is_none() {
            deadlines.on_disconnect(Instant::now());
        }

        let mut pty_eof = false;
        let mut pty_write_failed = false;
        let mut state = TreeState {
            env_tree: spec.env_tree,
            exit: None,
        };
        let mut stop_reason: Option<KeeperExitReason> = None;
        let mut post_exit_grace_deadline: Option<Instant> = None;

        let mut live_down_cursor = 0u64;
        let mut replay_queue: VecDeque<KeeperControl> = VecDeque::new();
        let mut pending_written: Option<u64> = None;

        let mut read_buf = vec![0u8; read_chunk_cap];
        let mut up_buf = [0u8; PTY_IO_BUF_BYTES];

        loop {
            let tree_ended = pty_eof && state.exit.is_some();
            if state.env_tree && pty_eof && !tree_ended {
                deadlines.on_streams_ended(Instant::now());
            }
            if let Some(reason) =
                deadlines.check_expired(Instant::now(), system_time_to_unix_ms(SystemTime::now()))
            {
                if !tree_ended {
                    stop_reason = Some(reason);
                }
                break;
            }

            if let Some(ctrl) = pool.controller_mut() {
                let mut link_err = ctrl.try_flush_write().is_err();
                while !link_err && !ctrl.has_pending_write() {
                    let next_msg = if let Some(msg) = replay_queue.pop_front() {
                        Some(msg)
                    } else if let Some(ack_seq) = pending_written.take() {
                        Some(KeeperControl::TerminalWritten { ack_seq })
                    } else {
                        let earliest = core.down_earliest_seq();
                        if live_down_cursor < earliest {
                            live_down_cursor = earliest;
                        }
                        if live_down_cursor < core.down_next_seq() {
                            if let Some(bytes) = core.get_down_frame(live_down_cursor) {
                                let seq = live_down_cursor;
                                live_down_cursor = live_down_cursor.saturating_add(1);
                                Some(KeeperControl::TerminalDown {
                                    seq,
                                    data: bytes.to_vec(),
                                })
                            } else {
                                live_down_cursor = core.down_next_seq();
                                None
                            }
                        } else {
                            None
                        }
                    };
                    let Some(msg) = next_msg else {
                        break;
                    };
                    if ctrl.queue_control(&msg).is_err() || ctrl.try_flush_write().is_err() {
                        link_err = true;
                    }
                }
                if link_err {
                    pool.close_controller();
                    controller_async = None;
                    replay_queue.clear();
                    pending_written = None;
                    post_exit_grace_deadline = None;
                    deadlines.on_disconnect(Instant::now());
                }
            }

            if tree_ended {
                let link_idle = !pool.controller_mut().is_some_and(|c| c.has_pending_write());
                let all_flushed = replay_queue.is_empty()
                    && pending_written.is_none()
                    && (!pool.has_controller()
                        || (live_down_cursor >= core.down_next_seq() && link_idle));

                if !core.has_unconfirmed_down() {
                    if all_flushed {
                        break;
                    }
                } else if pool.has_controller() && all_flushed {
                    let now = Instant::now();
                    let grace_dl = *post_exit_grace_deadline.get_or_insert_with(|| {
                        let grace = POST_EXIT_CONNECTED_GRACE
                            .min(Duration::from_millis(spec.reattach_window_ms.max(1)));
                        now + grace
                    });
                    if now >= grace_dl {
                        break;
                    }
                }
            }

            let up_len = if !pty_write_failed && state.exit.is_none() {
                if let Some(slice) = core.front_up_slice() {
                    let n = slice.len().min(up_buf.len());
                    up_buf[..n].copy_from_slice(&slice[..n]);
                    n
                } else {
                    0
                }
            } else {
                0
            };

            let want_write = pool
                .controller_mut()
                .as_deref()
                .is_some_and(ControllerLink::has_pending_write);
            let pending_sleep = pool.needs_step().then(|| Duration::from_millis(2));
            let deadline_sleep = deadlines
                .next_sleep_duration(Instant::now(), system_time_to_unix_ms(SystemTime::now()));
            let grace_sleep =
                post_exit_grace_deadline.map(|dl| dl.saturating_duration_since(Instant::now()));
            let sleep_dur = [pending_sleep, deadline_sleep, grace_sleep]
                .into_iter()
                .flatten()
                .min();

            tokio::select! {
                biased;

                _ = sigterm.recv() => {
                    if !tree_ended {
                        stop_reason = Some(KeeperExitReason::Interrupted);
                    }
                    break;
                }

                res = wait_controller_readable(&controller_async), if controller_async.is_some() => {
                    match res {
                        Ok(mut guard) => {
                            guard.clear_ready();
                            let outcome = drain_with_handoff(
                                &mut pool,
                                &controller_async,
                                &mut deadlines,
                                !tree_ended,
                                &mut state,
                                &mut core,
                                &pty_io,
                                max_frame_bytes,
                                spec.egress_credential.as_deref(),
                                &egress_listeners,
                                &mut live_down_cursor,
                                &mut replay_queue,
                                &mut pending_written,
                                &mut klog,
                            )
                            .await;
                            match outcome {
                                DrainOutcome::Continue | DrainOutcome::HandoffFds => {}
                                DrainOutcome::Stop(reason) => {
                                    if !tree_ended {
                                        stop_reason = Some(reason);
                                    }
                                    break;
                                }
                                DrainOutcome::Detached | DrainOutcome::Disconnected => {
                                    pool.close_controller();
                                    controller_async = None;
                                    replay_queue.clear();
                                    pending_written = None;
                                    post_exit_grace_deadline = None;
                                    deadlines.on_disconnect(Instant::now());
                                }
                            }
                        }
                        Err(_) => {
                            pool.close_controller();
                            controller_async = None;
                            replay_queue.clear();
                            pending_written = None;
                            post_exit_grace_deadline = None;
                            deadlines.on_disconnect(Instant::now());
                        }
                    }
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
                            !tree_ended,
                            &mut state,
                            &mut core,
                            &pty_io,
                            max_frame_bytes,
                            spec.egress_credential.as_deref(),
                            &egress_listeners,
                            &mut live_down_cursor,
                            &mut replay_queue,
                            &mut pending_written,
                            &mut post_exit_grace_deadline,
                            &mut klog,
                        )
                        .await
                        {
                            if !tree_ended {
                                stop_reason = Some(reason);
                            }
                            break;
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
                                replay_queue.clear();
                                pending_written = None;
                                post_exit_grace_deadline = None;
                                deadlines.on_disconnect(Instant::now());
                            }
                        }
                        Err(_) => {
                            pool.close_controller();
                            controller_async = None;
                            replay_queue.clear();
                            pending_written = None;
                            post_exit_grace_deadline = None;
                            deadlines.on_disconnect(Instant::now());
                        }
                    }
                }

                exit = tree.wait(), if state.exit.is_none() => {
                    state.exit = Some(exit);
                }

                res = pty_io.write(&up_buf[..up_len]), if up_len > 0 => {
                    match res {
                        Ok(0) => pty_write_failed = true,
                        Ok(n) => {
                            if let Some(ack_seq) = core.mark_bytes_written(n) {
                                pending_written = Some(ack_seq);
                            }
                        }
                        Err(e) => {
                            klog.log(&format!("PTY write error: {e}"));
                            pty_write_failed = true;
                        }
                    }
                }

                res = pty_io.read(&mut read_buf), if !pty_eof => {
                    match res {
                        Ok(0) => pty_eof = true,
                        Ok(n) => {
                            core.push_down(read_buf[..n].to_vec());
                            let mut chunks_read = 1usize;
                            let mut bytes_read = n;
                            while chunks_read < MAX_PTY_READ_CHUNKS_PER_TURN
                                && bytes_read < MAX_PTY_READ_BYTES_PER_TURN
                            {
                                match tokio::time::timeout(
                                    Duration::ZERO,
                                    pty_io.read(&mut read_buf),
                                )
                                .await
                                {
                                    Ok(Ok(0)) => {
                                        pty_eof = true;
                                        break;
                                    }
                                    Ok(Ok(m)) => {
                                        core.push_down(read_buf[..m].to_vec());
                                        chunks_read += 1;
                                        bytes_read += m;
                                    }
                                    Ok(Err(e)) => {
                                        klog.log(&format!("PTY read error: {e}"));
                                        pty_eof = true;
                                        break;
                                    }
                                    Err(_) => break,
                                }
                            }
                        }
                        Err(e) => {
                            klog.log(&format!("PTY read error: {e}"));
                            pty_eof = true;
                        }
                    }
                }

                _ = sleep_opt(sleep_dur), if sleep_dur.is_some() => {
                    if pool.needs_step()
                        && let Some(reason) = drive_pool_step(
                            &mut pool,
                            &key,
                            &mut challenges,
                            &mut controller_async,
                            &mut deadlines,
                            &owner,
                            !tree_ended,
                            &mut state,
                            &mut core,
                            &pty_io,
                            max_frame_bytes,
                            spec.egress_credential.as_deref(),
                            &egress_listeners,
                            &mut live_down_cursor,
                            &mut replay_queue,
                            &mut pending_written,
                            &mut post_exit_grace_deadline,
                            &mut klog,
                        )
                        .await
                    {
                        if !tree_ended {
                            stop_reason = Some(reason);
                        }
                        break;
                    }
                }
            }
        }

        // Teardown on Kill, deadline expiry while running, or SIGTERM while running.
        if stop_reason.is_some() {
            if !spec.env_tree {
                axp_sandbox::teardown_keeper_descendants(pgid, keeper_pid);
            }
            if !pty_eof {
                let drain_fut = async {
                    while !pty_eof {
                        match pty_io.read(&mut read_buf).await {
                            Ok(0) | Err(_) => pty_eof = true,
                            Ok(n) => {
                                core.push_down(read_buf[..n].to_vec());
                            }
                        }
                    }
                };
                let _ = tokio::time::timeout(TEARDOWN_DRAIN_GRACE, drain_fut).await;
            }
            if state.exit.is_none() {
                tree.teardown(pgid, keeper_pid).await;
            }
        }

        let exit = match stop_reason {
            Some(reason) => TreeExit {
                reason,
                exit_code: None,
                signal: None,
            },
            None => state.exit.unwrap_or(TreeExit::INTERRUPTED),
        };
        let mut exit_record = KeeperExitRecord {
            owner: owner.clone(),
            exit_code: exit.exit_code,
            signal: exit.signal,
            reason: exit.reason,
            retained_frames: core.unconfirmed_retained_frames(),
            hmac_hex: String::new(),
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

    #[allow(clippy::too_many_arguments)]
    async fn drive_pool_step(
        pool: &mut PendingPool,
        key: &[u8; 32],
        challenges: &mut ChallengeStore,
        controller_async: &mut Option<OwnedAsyncFd>,
        deadlines: &mut StopDeadlines,
        owner: &str,
        running: bool,
        state: &mut TreeState,
        core: &mut TerminalKeeperCore,
        pty_io: &PtyIo,
        max_frame_bytes: usize,
        egress_credential: Option<&str>,
        egress_listeners: &[std::net::TcpListener],
        live_down_cursor: &mut u64,
        replay_queue: &mut VecDeque<KeeperControl>,
        pending_written: &mut Option<u64>,
        post_exit_grace_deadline: &mut Option<Instant>,
        klog: &mut KeeperLog,
    ) -> Option<KeeperExitReason> {
        let mut stats = pool.step(key, challenges);
        if !stats.authenticated && stats.accepted > 0 && pool.pending_len() > 0 {
            let second = pool.step(key, challenges);
            stats.authenticated |= second.authenticated;
        }
        if !stats.authenticated {
            return None;
        }

        deadlines.on_authenticated();
        *post_exit_grace_deadline = None;
        replay_queue.clear();
        *pending_written = None;
        *live_down_cursor = core.down_next_seq();
        *controller_async = clone_controller_async(pool);

        if let Some(ctrl) = pool.controller_mut() {
            let hello = KeeperControl::Hello {
                proto_min: KEEPER_PROTO_MIN,
                proto_max: KEEPER_PROTO_MAX,
                owner: owner.to_owned(),
                kind: KeeperKind::Terminal,
            };
            if ctrl.queue_control(&hello).is_err() || ctrl.try_flush_write().is_err() {
                pool.close_controller();
                *controller_async = None;
                deadlines.on_disconnect(Instant::now());
                return None;
            }
        }

        match drain_with_handoff(
            pool,
            controller_async,
            deadlines,
            running,
            state,
            core,
            pty_io,
            max_frame_bytes,
            egress_credential,
            egress_listeners,
            live_down_cursor,
            replay_queue,
            pending_written,
            klog,
        )
        .await
        {
            DrainOutcome::Continue | DrainOutcome::HandoffFds => None,
            DrainOutcome::Stop(reason) => Some(reason),
            DrainOutcome::Detached | DrainOutcome::Disconnected => {
                pool.close_controller();
                *controller_async = None;
                replay_queue.clear();
                *pending_written = None;
                *post_exit_grace_deadline = None;
                deadlines.on_disconnect(Instant::now());
                None
            }
        }
    }

    /// Drain controller frames, sending egress listener fds whenever a
    /// `StatusResp` asks for them, until no frame is left.
    #[allow(clippy::too_many_arguments)]
    async fn drain_with_handoff(
        pool: &mut PendingPool,
        controller_async: &Option<OwnedAsyncFd>,
        deadlines: &mut StopDeadlines,
        running: bool,
        state: &mut TreeState,
        core: &mut TerminalKeeperCore,
        pty_io: &PtyIo,
        max_frame_bytes: usize,
        egress_credential: Option<&str>,
        egress_listeners: &[std::net::TcpListener],
        live_down_cursor: &mut u64,
        replay_queue: &mut VecDeque<KeeperControl>,
        pending_written: &mut Option<u64>,
        klog: &mut KeeperLog,
    ) -> DrainOutcome {
        loop {
            let outcome = drain_controller_frames(
                pool,
                deadlines,
                running,
                state,
                core,
                pty_io,
                max_frame_bytes,
                egress_credential,
                egress_listeners,
                live_down_cursor,
                replay_queue,
                pending_written,
                klog,
            );
            if !matches!(outcome, DrainOutcome::HandoffFds) {
                return outcome;
            }
            let fds: Vec<RawFd> = egress_listeners.iter().map(AsRawFd::as_raw_fd).collect();
            if !handoff_status_fds(pool, controller_async, &fds).await {
                return DrainOutcome::Disconnected;
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn drain_controller_frames(
        pool: &mut PendingPool,
        deadlines: &mut StopDeadlines,
        running: bool,
        state: &mut TreeState,
        core: &mut TerminalKeeperCore,
        pty_io: &PtyIo,
        max_frame_bytes: usize,
        egress_credential: Option<&str>,
        egress_listeners: &[std::net::TcpListener],
        live_down_cursor: &mut u64,
        replay_queue: &mut VecDeque<KeeperControl>,
        pending_written: &mut Option<u64>,
        klog: &mut KeeperLog,
    ) -> DrainOutcome {
        let Some(ctrl) = pool.controller_mut() else {
            return DrainOutcome::Disconnected;
        };
        loop {
            match ctrl.try_recv_frame() {
                Ok(None) => return DrainOutcome::Continue,
                Ok(Some((kind, payload))) => {
                    let Ok(msg) = decode_control_frame(kind, &payload) else {
                        return DrainOutcome::Disconnected;
                    };
                    match msg {
                        KeeperControl::Deadlines {
                            session_expires_at_ms,
                            session_idle_deadline_ms,
                        } => {
                            // The agent stops an environment tree at these.
                            if !state.env_tree {
                                deadlines.update_session_deadlines(
                                    session_expires_at_ms,
                                    session_idle_deadline_ms,
                                );
                            }
                        }
                        KeeperControl::TreeExited {
                            reason,
                            exit_code,
                            signal,
                        } => state.on_tree_exited(TreeExit {
                            reason,
                            exit_code,
                            signal,
                        }),
                        KeeperControl::Kill { reason } => {
                            return DrainOutcome::Stop(reason);
                        }
                        KeeperControl::Detach => {
                            return DrainOutcome::Detached;
                        }
                        KeeperControl::TerminalUp {
                            seq,
                            control_epoch,
                            data,
                        } => {
                            if data.len() > max_frame_bytes {
                                klog.log("rejecting oversized TerminalUp frame");
                                let rej = KeeperControl::TerminalUpRejected {
                                    seq,
                                    up_next_seq: core.up_next_seq(),
                                    reason: "oversized".to_owned(),
                                };
                                if ctrl.queue_control(&rej).is_err()
                                    || ctrl.try_flush_write().is_err()
                                {
                                    return DrainOutcome::Disconnected;
                                }
                                continue;
                            }
                            let prev_written = core.last_written_seq();
                            match core.enqueue_up(seq, control_epoch, data) {
                                UpEnqueueResult::Queued => {
                                    if core.last_written_seq() != prev_written
                                        && let Some(ack) = core.last_written_seq()
                                    {
                                        *pending_written = Some(ack);
                                    }
                                }
                                UpEnqueueResult::Duplicate => {
                                    let rej = KeeperControl::TerminalUpRejected {
                                        seq,
                                        up_next_seq: core.up_next_seq(),
                                        reason: "duplicate".to_owned(),
                                    };
                                    if ctrl.queue_control(&rej).is_err()
                                        || ctrl.try_flush_write().is_err()
                                    {
                                        return DrainOutcome::Disconnected;
                                    }
                                }
                                UpEnqueueResult::StaleEpoch => {
                                    let rej = KeeperControl::TerminalUpRejected {
                                        seq,
                                        up_next_seq: core.up_next_seq(),
                                        reason: "stale_epoch".to_owned(),
                                    };
                                    if ctrl.queue_control(&rej).is_err()
                                        || ctrl.try_flush_write().is_err()
                                    {
                                        return DrainOutcome::Disconnected;
                                    }
                                }
                                UpEnqueueResult::OutOfOrder { expected } => {
                                    let rej = KeeperControl::TerminalUpRejected {
                                        seq,
                                        up_next_seq: expected,
                                        reason: format!("out_of_order: expected {expected}"),
                                    };
                                    if ctrl.queue_control(&rej).is_err()
                                        || ctrl.try_flush_write().is_err()
                                    {
                                        return DrainOutcome::Disconnected;
                                    }
                                }
                                UpEnqueueResult::WindowFull => {
                                    let rej = KeeperControl::TerminalUpRejected {
                                        seq,
                                        up_next_seq: core.up_next_seq(),
                                        reason: "window_full".to_owned(),
                                    };
                                    if ctrl.queue_control(&rej).is_err()
                                        || ctrl.try_flush_write().is_err()
                                    {
                                        return DrainOutcome::Disconnected;
                                    }
                                }
                            }
                        }
                        KeeperControl::TerminalFetch { from_seq } => {
                            if from_seq > 0 {
                                core.confirm_down(from_seq.saturating_sub(1));
                            }
                            let frames = core.fetch_down_from(from_seq);
                            for (seq, bytes) in frames {
                                if seq < *live_down_cursor {
                                    replay_queue.push_back(KeeperControl::TerminalDown {
                                        seq,
                                        data: bytes,
                                    });
                                }
                            }
                            if from_seq > *live_down_cursor {
                                *live_down_cursor = from_seq.min(core.down_next_seq());
                            }
                        }
                        KeeperControl::TerminalDownAck { seq } => {
                            core.confirm_down(seq);
                        }
                        KeeperControl::TerminalResize {
                            seq,
                            control_epoch,
                            cols,
                            rows,
                        } => {
                            if core.accept_control(seq, control_epoch) && cols > 0 && rows > 0 {
                                let _ = pty_io.resize(cols, rows);
                                core.resize(cols, rows);
                            }
                        }
                        KeeperControl::TerminalSignal {
                            seq,
                            control_epoch,
                            signal,
                        } => {
                            // The agent signals an environment tree.
                            if core.accept_control(seq, control_epoch)
                                && !state.env_tree
                                && let Some(sig) = parse_terminal_signal(&signal)
                            {
                                let _ = pty_io.signal(sig);
                            }
                        }
                        KeeperControl::TerminalScreenReq => {
                            let screen_json = core
                                .screen_json()
                                .ok()
                                .flatten()
                                .unwrap_or_else(|| "null".to_owned());
                            let resp = KeeperControl::TerminalScreenResp { screen_json };
                            if ctrl.queue_control(&resp).is_err() || ctrl.try_flush_write().is_err()
                            {
                                return DrainOutcome::Disconnected;
                            }
                        }
                        KeeperControl::LeaseCommit {
                            table_json,
                            new_control_epoch,
                            input,
                        } => {
                            let (control_epoch, epoch_end_seq) =
                                core.commit_lease(table_json, new_control_epoch, input);
                            let resp = KeeperControl::LeaseCommitted {
                                control_epoch,
                                epoch_end_seq,
                            };
                            if ctrl.queue_control(&resp).is_err() || ctrl.try_flush_write().is_err()
                            {
                                return DrainOutcome::Disconnected;
                            }
                        }
                        KeeperControl::StatusReq => {
                            let resp = KeeperControl::StatusResp {
                                running,
                                seq: core.down_next_seq(),
                                up_next_seq: core.up_next_seq(),
                                last_written_seq: core.last_written_seq(),
                                up_queued: core.queued_input(),
                                control_epoch: core.control_epoch(),
                                lease_table_json: core.lease_table_json().map(str::to_owned),
                                egress_credential: egress_credential.map(str::to_owned),
                            };
                            if ctrl.queue_control(&resp).is_err() {
                                return DrainOutcome::Disconnected;
                            }
                            if !egress_listeners.is_empty() && egress_credential.is_some() {
                                return DrainOutcome::HandoffFds;
                            } else if ctrl.try_flush_write().is_err() {
                                return DrainOutcome::Disconnected;
                            }
                        }
                        _ => {}
                    }
                }
                Err(_) => return DrainOutcome::Disconnected,
            }
        }
    }
}

#[cfg(unix)]
pub(crate) use unix_terminal_runner::{run_terminal_keeper_loop, signal_name_to_number};

#[cfg(windows)]
mod win_terminal_runner {
    use std::collections::VecDeque;
    use std::path::{Path, PathBuf};
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, SystemTime};

    use axp_proto::TerminalSignal;
    use axp_sandbox::windows::process::{
        build_windows_env_block, build_windows_system_path, strip_verbatim_drive_prefix,
        windows_system_root,
    };
    use axp_sandbox::windows::profile::ensure_private_helper_exe;
    use axp_sandbox::windows::{
        DEFAULT_CONPTY_SHUTDOWN_GRACE, WindowsAppContainerLaunch, WindowsJobExit, WindowsJobLimits,
        WindowsJobObject, WindowsPtyHandle, WindowsPtyIo, WindowsPtySpawnSpec,
    };
    use tokio::net::windows::named_pipe::NamedPipeServer;
    use tokio::sync::mpsc;
    use tokio::time::Instant;

    use super::*;
    use crate::keeper::frame_io::send_control_async;
    use crate::keeper::job_runner::{StopDeadlines, sleep_opt, system_time_to_unix_ms};
    use crate::keeper::link::ChallengeStore;
    use crate::keeper::protocol::{
        KEEPER_PROTO_MAX, KEEPER_PROTO_MIN, KeeperControl, KeeperKind, KeeperSpawnSpec,
        MAX_FRAME_BYTES,
    };
    use crate::keeper::records::{KeeperExitReason, KeeperExitRecord, write_exit_atomic};
    use crate::keeper::win_pipe::{self, ActiveLink, LinkChange};

    const PTY_IO_BUF_BYTES: usize = 8192;
    const MAX_PTY_READ_CHUNKS_PER_TURN: usize = 4;
    const MAX_PTY_READ_BYTES_PER_TURN: usize = 64 * 1024;
    const TEARDOWN_DRAIN_GRACE: Duration = Duration::from_millis(250);
    const POST_EXIT_CONNECTED_GRACE: Duration = Duration::from_millis(250);
    const EXIT_NOTIFY_FLUSH_BUDGET: Duration = Duration::from_millis(250);

    fn parse_windows_terminal_signal(name: &str) -> Option<TerminalSignal> {
        match name.trim().to_ascii_uppercase().as_str() {
            "HUP" | "SIGHUP" => Some(TerminalSignal::Hup),
            "INT" | "SIGINT" => Some(TerminalSignal::Int),
            "QUIT" | "SIGQUIT" => Some(TerminalSignal::Quit),
            "KILL" | "SIGKILL" => Some(TerminalSignal::Kill),
            "TERM" | "SIGTERM" => Some(TerminalSignal::Term),
            _ => None,
        }
    }

    fn resolve_private_helper_exe(keeper_dir: &Path) -> std::result::Result<PathBuf, String> {
        if let Ok(exe) = std::env::current_exe()
            && let Some(name) = exe.file_name().and_then(|n| n.to_str())
            && let Some(hex) = name
                .strip_prefix("axp-")
                .and_then(|s| s.strip_suffix(".exe"))
            && hex.len() == 64
            && hex.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Ok(exe);
        }
        let state_root = keeper_dir
            .parent()
            .and_then(Path::parent)
            .unwrap_or(keeper_dir);
        ensure_private_helper_exe(state_root).map_err(|e| e.to_string())
    }

    /// Run the single-threaded Windows ConPTY and lease keeper event loop after
    /// `KeeperControl::Spawn { spec }` has been received (RFC 0009 §§8–10, §13).
    pub(crate) async fn run_terminal_keeper_loop(
        keeper_dir: PathBuf,
        owner: String,
        key: [u8; 32],
        pipe_name: String,
        challenges: Arc<Mutex<ChallengeStore>>,
        mut first_pipe: NamedPipeServer,
        spec: KeeperSpawnSpec,
    ) -> i32 {
        if spec.argv.is_empty() {
            let _ = send_control_async(
                &mut first_pipe,
                &KeeperControl::SpawnFailed {
                    error: "keeper SpawnSpec argv cannot be empty".to_owned(),
                    cause: None,
                    path: None,
                },
            )
            .await;
            return 1;
        }
        if spec.cols == 0 || spec.rows == 0 {
            let _ = send_control_async(
                &mut first_pipe,
                &KeeperControl::SpawnFailed {
                    error: "terminal cols and rows must be greater than 0".to_owned(),
                    cause: None,
                    path: None,
                },
            )
            .await;
            return 1;
        }

        let limits = WindowsJobLimits::from_policy(&spec.policy);
        let job_obj = match WindowsJobObject::create(&limits) {
            Ok(j) => Arc::new(j),
            Err(err) => {
                let _ = send_control_async(
                    &mut first_pipe,
                    &KeeperControl::SpawnFailed {
                        error: format!("create windows job object failed: {err}"),
                        cause: None,
                        path: None,
                    },
                )
                .await;
                return 1;
            }
        };

        let (app_container, _ac_profile) = if let Some(ac) = spec.windows_app_container.as_ref() {
            match WindowsAppContainerLaunch::from_spec(ac) {
                Ok((launch, profile)) => (Some(launch), Some(profile)),
                Err(err) => {
                    let _ = send_control_async(
                        &mut first_pipe,
                        &KeeperControl::SpawnFailed {
                            error: format!("windows AppContainer setup failed: {err}"),
                            cause: None,
                            path: None,
                        },
                    )
                    .await;
                    return 1;
                }
            }
        } else {
            (None, None)
        };

        let sys_root = match windows_system_root() {
            Ok(r) => r,
            Err(err) => {
                let _ = send_control_async(
                    &mut first_pipe,
                    &KeeperControl::SpawnFailed {
                        error: format!("resolve Windows system root failed: {err}"),
                        cause: None,
                        path: None,
                    },
                )
                .await;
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

        let application_name = PathBuf::from(&spec.argv[0]);
        let command_line = match WindowsPtySpawnSpec::format_shell_command_line(
            &application_name,
            Some(&spec.argv),
        ) {
            Ok(line) => line,
            Err(err) => {
                let _ = send_control_async(
                    &mut first_pipe,
                    &KeeperControl::SpawnFailed {
                        error: format!("format terminal command line failed: {err}"),
                        cause: None,
                        path: Some(spec.argv[0].clone()),
                    },
                )
                .await;
                return 1;
            }
        };
        let private_helper_exe = match resolve_private_helper_exe(&keeper_dir) {
            Ok(p) => p,
            Err(err) => {
                let _ = send_control_async(
                    &mut first_pipe,
                    &KeeperControl::SpawnFailed {
                        error: format!("resolve ConPTY signal helper failed: {err}"),
                        cause: None,
                        path: None,
                    },
                )
                .await;
                return 1;
            }
        };
        let current_dir =
            (!spec.cwd.as_os_str().is_empty()).then(|| strip_verbatim_drive_prefix(&spec.cwd));

        let pty_spec = WindowsPtySpawnSpec {
            application_name,
            command_line,
            current_dir,
            env_block,
            cols: spec.cols,
            rows: spec.rows,
            allow_proc_spawn: limits.allow_proc_spawn,
            private_helper_exe,
        };

        {
            let pty_handle =
                match WindowsPtyHandle::spawn(pty_spec, Arc::clone(&job_obj), app_container) {
                    Ok(h) => h,
                    Err(err) => {
                        let _ = send_control_async(
                            &mut first_pipe,
                            &KeeperControl::SpawnFailed {
                                error: format!("spawn Windows ConPTY failed: {err}"),
                                cause: None,
                                path: None,
                            },
                        )
                        .await;
                        return 1;
                    }
                };

            let child_pid = pty_handle.pid();
            if send_control_async(
                &mut first_pipe,
                &KeeperControl::Spawned {
                    pid: child_pid,
                    pgid: None,
                    egress_port: None,
                },
            )
            .await
            .is_err()
            {
                let _ = pty_handle.shutdown(DEFAULT_CONPTY_SHUTDOWN_GRACE).await;
                return 1;
            }

            let retention_bytes = spec
                .terminal_retention_bytes
                .unwrap_or(crate::channel::DEFAULT_REPLAY_BYTES as usize);
            let window_bytes = spec
                .terminal_window_bytes
                .unwrap_or(crate::channel::DEFAULT_WINDOW_BYTES as usize);
            let max_frame_bytes = spec
                .terminal_max_frame_bytes
                .unwrap_or(crate::channel::DEFAULT_MAX_FRAME_BYTES as usize)
                .clamp(1, MAX_FRAME_BYTES);
            let read_chunk_cap =
                max_frame_bytes.clamp(1, MAX_PTY_READ_BYTES_PER_TURN.min(MAX_FRAME_BYTES - 16));

            let mut core = TerminalKeeperCore::new(
                spec.cols,
                spec.rows,
                retention_bytes,
                window_bytes,
                spec.terminal_snapshot,
            );
            let pty_io: Arc<WindowsPtyIo> = pty_handle.io();

            let (pipe_tx, mut pipe_rx) = mpsc::unbounded_channel();
            let mut link =
                ActiveLink::new(Some(win_pipe::start_link(0, first_pipe, pipe_tx.clone())));
            win_pipe::spawn_accept_loop(
                pipe_name,
                key,
                challenges,
                Arc::clone(&job_obj),
                pipe_tx,
                1,
            );

            let mut deadlines = StopDeadlines::new(
                Duration::from_millis(spec.reattach_window_ms),
                None,
                spec.session_expires_at_ms,
                spec.session_idle_deadline_ms,
                Instant::now(),
            );

            let mut pty_eof = false;
            let mut pty_write_failed = false;
            let mut pty_status: Option<std::result::Result<WindowsJobExit, _>> = None;
            let mut stop_reason: Option<KeeperExitReason> = None;
            let mut post_exit_grace_deadline: Option<Instant> = None;

            let mut live_down_cursor = 0u64;
            let mut replay_queue: VecDeque<KeeperControl> = VecDeque::new();
            let mut pending_written: Option<u64> = None;

            let mut read_buf = vec![0u8; read_chunk_cap];
            let mut up_buf = [0u8; PTY_IO_BUF_BYTES];

            loop {
                let tree_ended = pty_eof && pty_status.is_some();
                if let Some(reason) = deadlines
                    .check_expired(Instant::now(), system_time_to_unix_ms(SystemTime::now()))
                {
                    if !tree_ended {
                        stop_reason = Some(reason);
                    }
                    break;
                }

                let mut link_full = false;
                if link.is_connected() {
                    loop {
                        if !link.has_room() {
                            link_full = true;
                            break;
                        }
                        let next_msg = if let Some(msg) = replay_queue.pop_front() {
                            Some(msg)
                        } else if let Some(ack_seq) = pending_written.take() {
                            Some(KeeperControl::TerminalWritten { ack_seq })
                        } else {
                            let earliest = core.down_earliest_seq();
                            if live_down_cursor < earliest {
                                live_down_cursor = earliest;
                            }
                            if live_down_cursor < core.down_next_seq() {
                                if let Some(bytes) = core.get_down_frame(live_down_cursor) {
                                    let seq = live_down_cursor;
                                    live_down_cursor = live_down_cursor.saturating_add(1);
                                    Some(KeeperControl::TerminalDown {
                                        seq,
                                        data: bytes.to_vec(),
                                    })
                                } else {
                                    live_down_cursor = core.down_next_seq();
                                    None
                                }
                            } else {
                                None
                            }
                        };
                        let Some(msg) = next_msg else {
                            break;
                        };
                        if !link.send(&msg) {
                            replay_queue.clear();
                            pending_written = None;
                            post_exit_grace_deadline = None;
                            deadlines.on_disconnect(Instant::now());
                            break;
                        }
                    }
                }

                if tree_ended {
                    let all_flushed = replay_queue.is_empty()
                        && pending_written.is_none()
                        && !link_full
                        && (!link.is_connected() || live_down_cursor >= core.down_next_seq());

                    if !core.has_unconfirmed_down() {
                        if all_flushed {
                            break;
                        }
                    } else if link.is_connected() && all_flushed {
                        let now = Instant::now();
                        let grace_dl = *post_exit_grace_deadline.get_or_insert_with(|| {
                            let grace = POST_EXIT_CONNECTED_GRACE
                                .min(Duration::from_millis(spec.reattach_window_ms.max(1)));
                            now + grace
                        });
                        if now >= grace_dl {
                            break;
                        }
                    }
                }

                let up_len = if !pty_write_failed && pty_status.is_none() {
                    if let Some(slice) = core.front_up_slice() {
                        let n = slice.len().min(up_buf.len());
                        up_buf[..n].copy_from_slice(&slice[..n]);
                        n
                    } else {
                        0
                    }
                } else {
                    0
                };

                let deadline_sleep = deadlines
                    .next_sleep_duration(Instant::now(), system_time_to_unix_ms(SystemTime::now()));
                let grace_sleep =
                    post_exit_grace_deadline.map(|dl| dl.saturating_duration_since(Instant::now()));
                let sleep_dur = [deadline_sleep, grace_sleep].into_iter().flatten().min();

                tokio::select! {
                    biased;

                    ev = pipe_rx.recv() => {
                        let change = match ev {
                            Some(ev) => link.apply(ev),
                            None => LinkChange::Stale,
                        };
                        match change {
                            LinkChange::Stale => {}
                            LinkChange::Connected => {
                                deadlines.on_authenticated();
                                post_exit_grace_deadline = None;
                                replay_queue.clear();
                                pending_written = None;
                                live_down_cursor = core.down_next_seq();
                                let hello = KeeperControl::Hello {
                                    proto_min: KEEPER_PROTO_MIN,
                                    proto_max: KEEPER_PROTO_MAX,
                                    owner: owner.clone(),
                                    kind: KeeperKind::Terminal,
                                };
                                if !link.send(&hello) {
                                    deadlines.on_disconnect(Instant::now());
                                }
                            }
                            LinkChange::Disconnected => {
                                replay_queue.clear();
                                pending_written = None;
                                post_exit_grace_deadline = None;
                                deadlines.on_disconnect(Instant::now());
                            }
                            LinkChange::Control(msg) => {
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
                                        if !tree_ended {
                                            stop_reason = Some(reason);
                                        }
                                        break;
                                    }
                                    KeeperControl::Detach => {
                                        link.close();
                                        replay_queue.clear();
                                        pending_written = None;
                                        post_exit_grace_deadline = None;
                                        deadlines.on_disconnect(Instant::now());
                                    }
                                    KeeperControl::TerminalUp {
                                        seq,
                                        control_epoch,
                                        data,
                                    } => {
                                        if data.len() > max_frame_bytes {
                                            let _ = link.send(
                                                &KeeperControl::TerminalUpRejected {
                                                    seq,
                                                    up_next_seq: core.up_next_seq(),
                                                    reason: "oversized".to_owned(),
                                                },
                                            );
                                            continue;
                                        }
                                        let prev_written = core.last_written_seq();
                                        match core.enqueue_up(seq, control_epoch, data) {
                                            UpEnqueueResult::Queued => {
                                                if core.last_written_seq() != prev_written
                                                    && let Some(ack) = core.last_written_seq()
                                                {
                                                    pending_written = Some(ack);
                                                }
                                            }
                                            UpEnqueueResult::Duplicate => {
                                                let _ = link.send(
                                                    &KeeperControl::TerminalUpRejected {
                                                        seq,
                                                        up_next_seq: core.up_next_seq(),
                                                        reason: "duplicate".to_owned(),
                                                    },
                                                );
                                            }
                                            UpEnqueueResult::StaleEpoch => {
                                                let _ = link.send(
                                                    &KeeperControl::TerminalUpRejected {
                                                        seq,
                                                        up_next_seq: core.up_next_seq(),
                                                        reason: "stale_epoch".to_owned(),
                                                    },
                                                );
                                            }
                                            UpEnqueueResult::OutOfOrder { expected } => {
                                                let _ = link.send(
                                                    &KeeperControl::TerminalUpRejected {
                                                        seq,
                                                        up_next_seq: expected,
                                                        reason: format!(
                                                            "out_of_order: expected {expected}"
                                                        ),
                                                    },
                                                );
                                            }
                                            UpEnqueueResult::WindowFull => {
                                                let _ = link.send(
                                                    &KeeperControl::TerminalUpRejected {
                                                        seq,
                                                        up_next_seq: core.up_next_seq(),
                                                        reason: "window_full".to_owned(),
                                                    },
                                                );
                                            }
                                        }
                                    }
                                    KeeperControl::TerminalFetch { from_seq } => {
                                        if from_seq > 0 {
                                            core.confirm_down(from_seq.saturating_sub(1));
                                        }
                                        let frames = core.fetch_down_from(from_seq);
                                        for (seq, bytes) in frames {
                                            if seq < live_down_cursor {
                                                replay_queue.push_back(KeeperControl::TerminalDown {
                                                    seq,
                                                    data: bytes,
                                                });
                                            }
                                        }
                                        if from_seq > live_down_cursor {
                                            live_down_cursor = from_seq.min(core.down_next_seq());
                                        }
                                    }
                                    KeeperControl::TerminalDownAck { seq } => {
                                        core.confirm_down(seq);
                                    }
                                    KeeperControl::TerminalResize {
                                        seq,
                                        control_epoch,
                                        cols,
                                        rows,
                                    } => {
                                        if core.accept_control(seq, control_epoch)
                                            && cols > 0
                                            && rows > 0
                                        {
                                            let _ = pty_io.resize(cols, rows);
                                            core.resize(cols, rows);
                                        }
                                    }
                                    KeeperControl::TerminalSignal {
                                        seq,
                                        control_epoch,
                                        signal,
                                    } => {
                                        if core.accept_control(seq, control_epoch)
                                            && let Some(sig) =
                                                parse_windows_terminal_signal(&signal)
                                        {
                                            let _ = pty_io.signal(sig).await;
                                        }
                                    }
                                    KeeperControl::TerminalScreenReq => {
                                        let screen_json = core
                                            .screen_json()
                                            .ok()
                                            .flatten()
                                            .unwrap_or_else(|| "null".to_owned());
                                        let _ = link.send(
                                            &KeeperControl::TerminalScreenResp { screen_json },
                                        );
                                    }
                                    KeeperControl::LeaseCommit {
                                        table_json,
                                        new_control_epoch,
                                        input,
                                    } => {
                                        let (control_epoch, epoch_end_seq) =
                                            core.commit_lease(table_json, new_control_epoch, input);
                                        let _ = link.send(
                                            &KeeperControl::LeaseCommitted {
                                                control_epoch,
                                                epoch_end_seq,
                                            },
                                        );
                                    }
                                    KeeperControl::StatusReq => {
                                        let _ = link.send(
                                            &KeeperControl::StatusResp {
                                                running: !tree_ended,
                                                seq: core.down_next_seq(),
                                                up_next_seq: core.up_next_seq(),
                                                last_written_seq: core.last_written_seq(),
                                                up_queued: core.queued_input(),
                                                control_epoch: core.control_epoch(),
                                                lease_table_json: core
                                                    .lease_table_json()
                                                    .map(str::to_owned),
                                                egress_credential: None,
                                            },
                                        );
                                    }
                                    _ => {}
                                }
                            }
                        }
                    }

                    res = pty_handle.wait(), if pty_status.is_none() => {
                        pty_status = Some(res);
                    }

                    res = pty_io.write(&up_buf[..up_len]), if up_len > 0 => {
                        match res {
                            Ok(0) => pty_write_failed = true,
                            Ok(n) => {
                                if let Some(ack_seq) = core.mark_bytes_written(n) {
                                    pending_written = Some(ack_seq);
                                }
                            }
                            Err(_) => pty_write_failed = true,
                        }
                    }

                    res = pty_io.read(&mut read_buf), if !pty_eof => {
                        match res {
                            Ok(0) => pty_eof = true,
                            Ok(n) => {
                                core.push_down(read_buf[..n].to_vec());
                                let mut chunks_read = 1usize;
                                let mut bytes_read = n;
                                while chunks_read < MAX_PTY_READ_CHUNKS_PER_TURN
                                    && bytes_read < MAX_PTY_READ_BYTES_PER_TURN
                                {
                                    match tokio::time::timeout(
                                        Duration::ZERO,
                                        pty_io.read(&mut read_buf),
                                    )
                                    .await
                                    {
                                        Ok(Ok(0)) => {
                                            pty_eof = true;
                                            break;
                                        }
                                        Ok(Ok(m)) => {
                                            core.push_down(read_buf[..m].to_vec());
                                            chunks_read += 1;
                                            bytes_read += m;
                                        }
                                        Ok(Err(_)) => {
                                            pty_eof = true;
                                            break;
                                        }
                                        Err(_) => break,
                                    }
                                }
                            }
                            Err(_) => pty_eof = true,
                        }
                    }

                    () = link.wrote(), if link_full => {}

                    _ = sleep_opt(sleep_dur), if sleep_dur.is_some() => {}
                }
            }

            if stop_reason.is_some() {
                let _ = pty_handle.shutdown(DEFAULT_CONPTY_SHUTDOWN_GRACE).await;
                if !pty_eof {
                    let drain_fut = async {
                        while !pty_eof {
                            match pty_io.read(&mut read_buf).await {
                                Ok(0) | Err(_) => pty_eof = true,
                                Ok(n) => {
                                    core.push_down(read_buf[..n].to_vec());
                                }
                            }
                        }
                    };
                    let _ = tokio::time::timeout(TEARDOWN_DRAIN_GRACE, drain_fut).await;
                }
            } else {
                let _ = pty_handle.shutdown(DEFAULT_CONPTY_SHUTDOWN_GRACE).await;
            }

            let mut exit_record = match stop_reason {
                Some(reason) => KeeperExitRecord {
                    owner: owner.clone(),
                    exit_code: None,
                    signal: None,
                    reason,
                    retained_frames: core.unconfirmed_retained_frames(),
                    hmac_hex: String::new(),
                },
                None => match pty_status {
                    Some(Ok(WindowsJobExit::Exited(code))) => KeeperExitRecord {
                        owner: owner.clone(),
                        exit_code: Some(code),
                        signal: None,
                        reason: KeeperExitReason::Exited,
                        retained_frames: core.unconfirmed_retained_frames(),
                        hmac_hex: String::new(),
                    },
                    Some(Ok(WindowsJobExit::CpuTimeLimit)) => KeeperExitRecord {
                        owner: owner.clone(),
                        exit_code: None,
                        signal: None,
                        reason: KeeperExitReason::TimedOut,
                        retained_frames: core.unconfirmed_retained_frames(),
                        hmac_hex: String::new(),
                    },
                    Some(Err(_)) | None => KeeperExitRecord {
                        owner: owner.clone(),
                        exit_code: None,
                        signal: None,
                        reason: KeeperExitReason::Interrupted,
                        retained_frames: core.unconfirmed_retained_frames(),
                        hmac_hex: String::new(),
                    },
                },
            };

            if write_exit_atomic(&keeper_dir, &key, &mut exit_record).is_err() {
                return 1;
            }

            let exited_msg = KeeperControl::Exited {
                reason: exit_record.reason,
                exit_code: exit_record.exit_code,
                signal: exit_record.signal,
            };
            let _ = link.send(&exited_msg);
            link.finish(EXIT_NOTIFY_FLUSH_BUDGET).await;

            0
        }
    }
}

#[cfg(windows)]
pub(crate) use win_terminal_runner::run_terminal_keeper_loop;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn terminal_core_down_retention_eviction_fetch_and_confirm() {
        let mut core = TerminalKeeperCore::new(80, 24, 10, 1024, false);
        assert_eq!(core.push_down(b"1234".to_vec()), 0);
        assert_eq!(core.push_down(b"5678".to_vec()), 1);
        assert_eq!(core.down_earliest_seq(), 0);
        assert_eq!(core.down_next_seq(), 2);
        assert_eq!(core.down_retained_bytes(), 8);

        // Exceeding 10 bytes evicts seq 0 (4 bytes) so seq 1..=2 fit (8 bytes).
        assert_eq!(core.push_down(b"abcd".to_vec()), 2);
        assert_eq!(core.down_earliest_seq(), 1);
        assert_eq!(core.down_next_seq(), 3);
        assert_eq!(core.down_retained_bytes(), 8);

        // Fetch from 0 starts at earliest retained seq 1.
        assert_eq!(
            core.fetch_down_from(0),
            vec![(1, b"5678".to_vec()), (2, b"abcd".to_vec())]
        );
        assert_eq!(core.fetch_down_from(2), vec![(2, b"abcd".to_vec())]);
        assert!(core.fetch_down_from(3).is_empty());

        // Confirmation filters unconfirmed_retained_frames monotonically.
        assert!(core.has_unconfirmed_down());
        assert_eq!(
            core.unconfirmed_retained_frames(),
            vec![b"5678".to_vec(), b"abcd".to_vec()]
        );

        core.confirm_down(1);
        assert_eq!(core.confirmed_down_seq(), Some(1));
        assert!(core.has_unconfirmed_down());
        assert_eq!(core.unconfirmed_retained_frames(), vec![b"abcd".to_vec()]);

        // Regression attempts cannot move confirmed_down_seq backward.
        core.confirm_down(0);
        assert_eq!(core.confirmed_down_seq(), Some(1));

        core.confirm_down(99);
        assert_eq!(core.confirmed_down_seq(), Some(2));
        assert!(!core.has_unconfirmed_down());
        assert!(core.unconfirmed_retained_frames().is_empty());
    }

    #[test]
    fn terminal_core_partial_up_write_and_written_ack() {
        let mut core = TerminalKeeperCore::new(80, 24, 1024, 10, false);

        assert_eq!(
            core.enqueue_up(0, 0, b"hello".to_vec()),
            UpEnqueueResult::Queued
        );
        assert_eq!(core.up_next_seq(), 1);
        assert_eq!(core.up_queued_bytes(), 5);

        // Out-of-order and duplicate frames are rejected/ignored without advancing.
        assert_eq!(
            core.enqueue_up(2, 0, b"x".to_vec()),
            UpEnqueueResult::OutOfOrder { expected: 1 }
        );
        assert_eq!(
            core.enqueue_up(0, 0, b"dup".to_vec()),
            UpEnqueueResult::Duplicate
        );
        assert_eq!(core.up_next_seq(), 1);

        // Window enforcement rejects a 6-byte frame when 5 bytes are already queued (cap 10).
        assert_eq!(
            core.enqueue_up(1, 0, b"123456".to_vec()),
            UpEnqueueResult::WindowFull
        );
        assert_eq!(core.up_next_seq(), 1);

        // Enqueue a 4-byte second frame (5 + 4 = 9 <= 10).
        assert_eq!(
            core.enqueue_up(1, 0, b"wxyz".to_vec()),
            UpEnqueueResult::Queued
        );
        assert_eq!(core.up_next_seq(), 2);
        assert_eq!(core.front_up_slice(), Some(b"hello".as_slice()));

        // Partial write of 2 bytes marks head started without advancing last_written_seq.
        assert_eq!(core.mark_bytes_written(2), None);
        assert_eq!(core.last_written_seq(), None);
        assert_eq!(core.front_up_slice(), Some(b"llo".as_slice()));
        assert_eq!(core.up_queued_bytes(), 7);

        // Remaining 3 bytes finish seq 0 and advance the written ack.
        assert_eq!(core.mark_bytes_written(3), Some(0));
        assert_eq!(core.last_written_seq(), Some(0));
        assert_eq!(core.front_up_slice(), Some(b"wxyz".as_slice()));

        // Finish seq 1.
        assert_eq!(core.mark_bytes_written(4), Some(1));
        assert_eq!(core.last_written_seq(), Some(1));
        assert_eq!(core.front_up_slice(), None);
        assert_eq!(core.up_queued_bytes(), 0);
    }

    #[test]
    fn terminal_core_commit_lease_fences_unstarted_keeps_started_and_caps_16_epochs() {
        let mut core = TerminalKeeperCore::new(80, 24, 1024, 1024, false);

        assert_eq!(
            core.enqueue_up(0, 0, b"done".to_vec()),
            UpEnqueueResult::Queued
        );
        assert_eq!(core.mark_bytes_written(4), Some(0));

        // Frame 1 is partially written (started), frames 2 and 3 are unstarted.
        assert_eq!(
            core.enqueue_up(1, 0, b"started-frame".to_vec()),
            UpEnqueueResult::Queued
        );
        assert_eq!(
            core.enqueue_up(2, 0, b"queued-2".to_vec()),
            UpEnqueueResult::Queued
        );
        assert_eq!(
            core.enqueue_up(3, 0, b"queued-3".to_vec()),
            UpEnqueueResult::Queued
        );
        assert_eq!(core.mark_bytes_written(7), None);

        // Fence to epoch 1: frame 1 stays, frames 2 & 3 discarded, epoch_end_seq == 2.
        let (ep, end_seq) = core.commit_lease(r#"{"epoch":1}"#.to_owned(), Some(1), None);
        assert_eq!(ep, 1);
        assert_eq!(end_seq, Some(2));
        assert_eq!(core.control_epoch(), 1);
        assert_eq!(core.lease_table_json(), Some(r#"{"epoch":1}"#));
        assert_eq!(core.find_epoch_end(0), Some(2));
        assert_eq!(core.up_queue_len(), 1);
        assert_eq!(core.front_up_slice(), Some(b"-frame".as_slice()));

        // Old-epoch frame at seq 4 is rejected after fence.
        assert_eq!(
            core.enqueue_up(4, 0, b"stale".to_vec()),
            UpEnqueueResult::StaleEpoch
        );

        // Started frame 1 still completes cleanly.
        assert_eq!(core.mark_bytes_written(6), Some(1));
        assert_eq!(core.last_written_seq(), Some(1));

        // Same-epoch lease update leaves epoch_end_seq as None and updates table_json.
        assert_eq!(
            core.commit_lease(r#"{"epoch":1,"renewed":true}"#.to_owned(), None, None),
            (1, None)
        );
        assert_eq!(
            core.lease_table_json(),
            Some(r#"{"epoch":1,"renewed":true}"#)
        );

        // Advance 17 more epochs and confirm the ring caps at 16 entries.
        for next_ep in 2u64..=18 {
            let (cur, end) =
                core.commit_lease(format!(r#"{{"epoch":{next_ep}}}"#), Some(next_ep), None);
            assert_eq!(cur, next_ep);
            assert_eq!(end, Some(2));
        }
        assert_eq!(core.epoch_end_seqs().len(), EPOCH_HISTORY_CAP);
        assert_eq!(core.find_epoch_end(0), None);
        assert_eq!(core.find_epoch_end(1), None);
        assert_eq!(core.find_epoch_end(2), Some(2));
        assert_eq!(core.find_epoch_end(17), Some(2));
    }

    #[test]
    fn terminal_core_vt100_alternate_screen_resize_and_partial_escape_snapshot() {
        let mut core = TerminalKeeperCore::new(20, 4, 4096, 1024, true);
        let mut reference = vt100::Parser::new(4, 20, 0);

        let chunks: &[&[u8]] = &[
            b"\x1b]0;term-",
            b"keep\x07hello   \r\n",
            b"world\x1b[?25",
            b"l",
            b"\x1b[?10",
            b"49hALT-SCREEN",
        ];
        let mut full = Vec::new();
        for (idx, chunk) in chunks.iter().enumerate() {
            assert_eq!(core.push_down(chunk.to_vec()), idx as u64);
            full.extend_from_slice(chunk);
        }
        reference.process(&full);

        let snap = core.screen_snapshot().expect("snapshot enabled");
        let ref_screen = reference.screen();
        let (ref_rows, ref_cols) = ref_screen.size();
        let (ref_r, ref_c) = ref_screen.cursor_position();
        assert_eq!(snap.cols, ref_cols);
        assert_eq!(snap.rows, ref_rows);
        assert_eq!(snap.cursor.row, ref_r);
        assert_eq!(snap.cursor.col, ref_c);
        assert!(!snap.cursor.visible);
        assert!(snap.alternate_screen);
        assert_eq!(snap.title.as_deref(), Some("term-keep"));
        assert_eq!(snap.down_seq, (chunks.len() - 1) as u64);
        assert_eq!(snap.lines[0], "ALT-SCREEN");

        let json = core.screen_json().expect("json").expect("some");
        let decoded: TerminalScreenSnapshot = serde_json::from_str(&json).expect("decode");
        assert_eq!(decoded, snap);

        // Resize updates dimensions while staying on alternate screen.
        core.resize(80, 24);
        let resized = core.screen_snapshot().expect("resized snapshot");
        assert_eq!(resized.cols, 80);
        assert_eq!(resized.rows, 24);
        assert_eq!(resized.lines.len(), 24);
        assert!(resized.alternate_screen);

        // Snapshot disabled returns None.
        let disabled = TerminalKeeperCore::new(80, 24, 1024, 1024, false);
        assert!(disabled.screen_snapshot().is_none());
        assert_eq!(disabled.screen_json().expect("ok"), None);
    }

    #[test]
    fn terminal_core_keeps_input_until_a_hand_over_cuts_it() {
        let mut core = TerminalKeeperCore::new(80, 24, 1024, 1024, false);
        for seq in 0..3 {
            assert_eq!(
                core.enqueue_up(seq, 0, b"ab".to_vec()),
                UpEnqueueResult::Queued
            );
        }
        assert_eq!(core.mark_bytes_written(2), Some(0));
        assert_eq!(
            core.queued_input(),
            Some(QueuedInput {
                last_seq: 2,
                bytes: 4
            })
        );

        // Control went to no other session: the queued input stays valid, and
        // so does a frame of the old epoch that was on its way.
        let kept = InputFence::default();
        assert_eq!(
            core.commit_lease("{}".to_owned(), Some(2), Some(kept)),
            (2, None)
        );
        assert_eq!(core.up_queue_len(), 2);
        assert_eq!(
            core.enqueue_up(3, 0, b"cd".to_vec()),
            UpEnqueueResult::Queued
        );

        // Another session took control, and the runtime had used numbers up to 8.
        let cut = InputFence {
            epoch: 3,
            first_seq: 9,
        };
        assert_eq!(
            core.commit_lease("{}".to_owned(), Some(3), Some(cut)),
            (3, Some(1))
        );
        assert_eq!(core.queued_input(), None);
        assert_eq!(
            core.enqueue_up(4, 2, b"late".to_vec()),
            UpEnqueueResult::StaleEpoch
        );
        assert_eq!(
            core.enqueue_up(9, 3, b"new".to_vec()),
            UpEnqueueResult::Queued
        );
        assert_eq!(core.mark_bytes_written(3), Some(9));
    }

    #[test]
    fn terminal_core_commit_lease_handles_empty_old_epoch_and_in_flight_started() {
        let mut core = TerminalKeeperCore::new(80, 24, 1024, 1024, false);

        // 1. Fresh core: nothing applied in epoch 0 -> advancing to epoch 1 gives Some(0).
        let (ep, end_seq) = core.commit_lease(r#"{"epoch":1}"#.to_owned(), Some(1), None);
        assert_eq!(ep, 1);
        assert_eq!(end_seq, Some(0));

        // 2. Apply seq 0 and 1 in epoch 1, then advance to epoch 2 (epoch 1 applied 0..=1).
        assert_eq!(
            core.enqueue_up(0, 1, b"ab".to_vec()),
            UpEnqueueResult::Queued
        );
        assert_eq!(
            core.enqueue_up(1, 1, b"cd".to_vec()),
            UpEnqueueResult::Queued
        );
        assert_eq!(core.mark_bytes_written(2), Some(0));
        assert_eq!(core.mark_bytes_written(2), Some(1));
        let (ep, end_seq) = core.commit_lease(r#"{"epoch":2}"#.to_owned(), Some(2), None);
        assert_eq!(ep, 2);
        assert_eq!(end_seq, Some(2));

        // 3. Nothing applied in epoch 2 -> advancing to epoch 3 yields up_next_seq == 2.
        let (ep, end_seq) = core.commit_lease(r#"{"epoch":3}"#.to_owned(), Some(3), None);
        assert_eq!(ep, 3);
        assert_eq!(end_seq, Some(2));
        assert_eq!(core.find_epoch_end(2), Some(2));

        // 4. Epoch 3 applies seq 2, starts seq 3 (partial write), and leaves seq 4 unstarted.
        assert_eq!(
            core.enqueue_up(2, 3, b"ef".to_vec()),
            UpEnqueueResult::Queued
        );
        assert_eq!(
            core.enqueue_up(3, 3, b"ghij".to_vec()),
            UpEnqueueResult::Queued
        );
        assert_eq!(
            core.enqueue_up(4, 3, b"kl".to_vec()),
            UpEnqueueResult::Queued
        );
        assert_eq!(core.mark_bytes_written(2), Some(2));
        assert_eq!(core.mark_bytes_written(1), None);
        let (ep, end_seq) = core.commit_lease(r#"{"epoch":4}"#.to_owned(), Some(4), None);
        assert_eq!(ep, 4);
        assert_eq!(end_seq, Some(4));
        assert_eq!(core.up_queue_len(), 1);
        assert_eq!(core.front_up_slice(), Some(b"hij".as_slice()));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn real_terminal_keeper_subprocess_streams_detaches_fetches_snapshots_commits_lease_and_kills()
     {
        use axp_sandbox::{EnforcementTier, SandboxPolicy, read_spawn_log};
        use std::time::{Duration, Instant};

        use crate::keeper::job_runner::{
            KeeperSpawnRequest, recv_control_buffered, send_control_async,
            write_test_keeper_wrapper,
        };
        use crate::keeper::link::{TEST_RECONNECT_WAIT, connect_and_authenticate_with_timeout};
        use crate::keeper::protocol::{KeeperControl, KeeperKind, KeeperSpawnSpec};
        use crate::keeper::records::{
            KeeperExitReason, create_keeper_dir, generate_keeper_key, is_keeper_identity_alive,
            read_and_verify_exit, read_identity, write_key_file,
        };

        let dir = tempfile::tempdir().expect("tempdir");
        let wrapper = write_test_keeper_wrapper(dir.path());
        let state_dir = dir.path().join("state");
        std::fs::create_dir_all(&state_dir).expect("state dir");
        let keeper_dir = create_keeper_dir(&state_dir, "c_42").expect("keeper dir");
        let key = generate_keeper_key().expect("key");
        write_key_file(&keeper_dir, &key).expect("write key");

        let spawn_log_path = state_dir.join("spawn_c_42");
        let trigger_path = dir.path().join("draw.trigger");
        let drawn_path = dir.path().join("draw.done");

        let script = format!(
            "printf '\\033]0;live-term\\007FIRST-LINE\\r\\n'; \
             while [ ! -f '{}' ]; do sleep 0.01; done; \
             printf '\\033[?1049hALT-DETACHED\\r\\n'; \
             touch '{}'; \
             exec sleep 30",
            trigger_path.display(),
            drawn_path.display()
        );

        let spec = KeeperSpawnSpec {
            argv: vec!["sh".to_owned(), "-c".to_owned(), script],
            env: vec![("PATH".to_owned(), "/usr/local/bin:/usr/bin:/bin".to_owned())],
            cwd: dir.path().to_path_buf(),
            policy: SandboxPolicy::from_parts(
                EnforcementTier::DevNone,
                vec![dir.path().to_path_buf()],
                vec![dir.path().to_path_buf()],
                true,
                false,
            )
            .with_tty(true),
            tty: true,
            cols: 40,
            rows: 10,
            log_path: None,
            log_cap_bytes: None,
            spawn_log_path: Some(spawn_log_path.clone()),
            terminal_retention_bytes: Some(64 * 1024),
            terminal_window_bytes: Some(64 * 1024),
            terminal_max_frame_bytes: Some(16 * 1024),
            terminal_snapshot: true,
            reattach_window_ms: 5_000,
            job_timeout_ms: None,
            session_expires_at_ms: None,
            session_idle_deadline_ms: None,
            egress_proxy: false,
            egress_credential: None,
            windows_app_container: None,
            env_tree: false,
        };

        let mut conn = spawn_keeper_terminal(KeeperSpawnRequest {
            keeper_exe: wrapper,
            keeper_dir: keeper_dir.clone(),
            owner: "c_42".to_owned(),
            spec,
            first_net_grant: "net.connect".to_owned(),
        })
        .await
        .expect("spawn terminal keeper");

        assert!(conn.pid > 0);
        let identity = read_identity(&keeper_dir)
            .expect("read identity")
            .expect("identity");
        assert!(is_keeper_identity_alive(&identity));
        assert!(!read_spawn_log(&spawn_log_path).is_empty());

        let mut read_buf = Vec::new();
        let mut initial_bytes = Vec::new();
        let mut next_fetch_seq = 0u64;
        let deadline = Instant::now() + Duration::from_secs(60);
        while !String::from_utf8_lossy(&initial_bytes).contains("FIRST-LINE") {
            assert!(
                Instant::now() < deadline,
                "timed out waiting for FIRST-LINE"
            );
            match tokio::time::timeout(
                Duration::from_millis(300),
                recv_control_buffered(&mut conn.link, &mut read_buf),
            )
            .await
            {
                Ok(Ok(KeeperControl::TerminalDown { seq, data })) => {
                    assert_eq!(seq, next_fetch_seq);
                    next_fetch_seq = seq.saturating_add(1);
                    initial_bytes.extend_from_slice(&data);
                }
                Ok(Ok(other)) => panic!("unexpected frame before input: {other:?}"),
                Ok(Err(e)) => panic!("link error: {e}"),
                Err(_) => {}
            }
        }

        // Verify TerminalUp -> TerminalWritten ack on PTY master.
        send_control_async(
            &mut conn.link,
            &KeeperControl::TerminalUp {
                seq: 0,
                control_epoch: 0,
                data: b"ok\n".to_vec(),
            },
        )
        .await
        .expect("send TerminalUp");
        let ack_deadline = Instant::now() + Duration::from_secs(60);
        let mut saw_written = false;
        while !saw_written {
            assert!(
                Instant::now() < ack_deadline,
                "timed out waiting for TerminalWritten"
            );
            match recv_control_buffered(&mut conn.link, &mut read_buf)
                .await
                .expect("recv")
            {
                KeeperControl::TerminalWritten { ack_seq } => {
                    assert_eq!(ack_seq, 0);
                    saw_written = true;
                }
                KeeperControl::TerminalDown { seq, data } => {
                    next_fetch_seq = next_fetch_seq.max(seq + 1);
                    initial_bytes.extend_from_slice(&data);
                }
                other => panic!("unexpected frame waiting for written: {other:?}"),
            }
        }

        // Verify duplicate and out-of-order TerminalUp return explicit TerminalUpRejected.
        send_control_async(
            &mut conn.link,
            &KeeperControl::TerminalUp {
                seq: 0,
                control_epoch: 0,
                data: b"dup".to_vec(),
            },
        )
        .await
        .expect("send duplicate TerminalUp");
        send_control_async(
            &mut conn.link,
            &KeeperControl::TerminalUp {
                seq: 9,
                control_epoch: 0,
                data: b"gap".to_vec(),
            },
        )
        .await
        .expect("send gap TerminalUp");
        let mut saw_dup_rej = false;
        let mut saw_gap_rej = false;
        let rej_deadline = Instant::now() + Duration::from_secs(60);
        while !(saw_dup_rej && saw_gap_rej) {
            assert!(
                Instant::now() < rej_deadline,
                "timed out waiting for TerminalUpRejected"
            );
            match recv_control_buffered(&mut conn.link, &mut read_buf)
                .await
                .expect("recv rejection")
            {
                KeeperControl::TerminalUpRejected {
                    seq,
                    up_next_seq,
                    reason,
                } => {
                    if seq == 0 {
                        assert_eq!(up_next_seq, 1);
                        assert_eq!(reason, "duplicate");
                        saw_dup_rej = true;
                    } else if seq == 9 {
                        assert_eq!(up_next_seq, 1);
                        assert!(reason.starts_with("out_of_order"));
                        saw_gap_rej = true;
                    }
                }
                KeeperControl::TerminalDown { seq, data } => {
                    next_fetch_seq = next_fetch_seq.max(seq + 1);
                    initial_bytes.extend_from_slice(&data);
                }
                other => panic!("unexpected frame waiting for rejection: {other:?}"),
            }
        }

        // Detach controller and trigger output while no server is connected.
        send_control_async(&mut conn.link, &KeeperControl::Detach)
            .await
            .expect("send Detach");
        drop(conn.link);

        std::fs::write(&trigger_path, b"go").expect("write trigger");
        let draw_deadline = Instant::now() + Duration::from_secs(60);
        while !drawn_path.exists() {
            assert!(
                Instant::now() < draw_deadline,
                "timed out waiting for detached draw"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }

        // Reconnect and authenticate as a restarted server.
        let kd = keeper_dir.clone();
        let mut reattached = tokio::task::spawn_blocking(move || {
            connect_and_authenticate_with_timeout(&kd, &key, TEST_RECONNECT_WAIT)
        })
        .await
        .expect("join")
        .expect("reattach auth");

        match reattached.recv_control().expect("recv hello") {
            KeeperControl::Hello { owner, kind, .. } => {
                assert_eq!(owner, "c_42");
                assert_eq!(kind, KeeperKind::Terminal);
            }
            other => panic!("expected Hello, got {other:?}"),
        }

        // Poll StatusReq / TerminalScreenReq briefly until the PTY bytes reach the keeper.
        let poll_deadline = Instant::now() + Duration::from_secs(60);
        let snap = loop {
            assert!(
                Instant::now() < poll_deadline,
                "timed out waiting for ALT-DETACHED snapshot"
            );
            reattached
                .send_control(&KeeperControl::TerminalScreenReq)
                .expect("send TerminalScreenReq");
            match reattached.recv_control().expect("recv screen resp") {
                KeeperControl::TerminalScreenResp { screen_json } => {
                    let parsed: TerminalScreenSnapshot =
                        serde_json::from_str(&screen_json).expect("parse screen");
                    if parsed.alternate_screen
                        && parsed.lines.iter().any(|l| l.contains("ALT-DETACHED"))
                    {
                        break parsed;
                    }
                }
                KeeperControl::TerminalDown { .. } => {}
                other => panic!("unexpected frame polling screen: {other:?}"),
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        };
        assert_eq!(snap.title.as_deref(), Some("live-term"));
        assert_eq!(snap.cols, 40);
        assert_eq!(snap.rows, 10);

        // Check StatusReq and fetch missed frames from `next_fetch_seq`.
        reattached
            .send_control(&KeeperControl::StatusReq)
            .expect("send StatusReq");
        match reattached.recv_control().expect("recv StatusResp") {
            KeeperControl::StatusResp {
                running,
                seq,
                up_next_seq,
                control_epoch,
                lease_table_json,
                ..
            } => {
                assert!(running);
                assert!(seq > next_fetch_seq);
                assert_eq!(up_next_seq, 1);
                assert_eq!(control_epoch, 0);
                assert_eq!(lease_table_json, None);
            }
            other => panic!("expected StatusResp, got {other:?}"),
        }

        reattached
            .send_control(&KeeperControl::TerminalFetch {
                from_seq: next_fetch_seq,
            })
            .expect("send TerminalFetch");
        let mut fetched_bytes = Vec::new();
        let fetch_deadline = Instant::now() + Duration::from_secs(60);
        while !String::from_utf8_lossy(&fetched_bytes).contains("ALT-DETACHED") {
            assert!(
                Instant::now() < fetch_deadline,
                "timed out fetching missed frames"
            );
            match reattached.recv_control().expect("recv fetched down") {
                KeeperControl::TerminalDown { seq, data } => {
                    assert!(seq >= next_fetch_seq);
                    fetched_bytes.extend_from_slice(&data);
                }
                other => panic!("unexpected frame during fetch: {other:?}"),
            }
        }

        // Resize PTY + vt100 screen model via TerminalResize.
        reattached
            .send_control(&KeeperControl::TerminalResize {
                seq: 1,
                control_epoch: 0,
                cols: 100,
                rows: 30,
            })
            .expect("send resize");
        reattached
            .send_control(&KeeperControl::TerminalScreenReq)
            .expect("send screen after resize");
        let resized_snap = loop {
            match reattached.recv_control().expect("recv screen resp") {
                KeeperControl::TerminalScreenResp { screen_json } => {
                    break serde_json::from_str::<TerminalScreenSnapshot>(&screen_json)
                        .expect("parse screen");
                }
                KeeperControl::TerminalDown { .. } => {}
                other => panic!("unexpected frame after resize: {other:?}"),
            }
        };
        assert_eq!(resized_snap.cols, 100);
        assert_eq!(resized_snap.rows, 30);

        // Commit lease table atomically to the keeper and verify StatusResp reflects it.
        let lease_json =
            r#"{"enabled":true,"control_epoch":1,"held":{"lease_id":"l_1"}}"#.to_owned();
        reattached
            .send_control(&KeeperControl::LeaseCommit {
                table_json: lease_json.clone(),
                new_control_epoch: Some(1),
                input: None,
            })
            .expect("send LeaseCommit");
        loop {
            match reattached.recv_control().expect("recv LeaseCommitted") {
                KeeperControl::LeaseCommitted {
                    control_epoch,
                    epoch_end_seq,
                } => {
                    assert_eq!(control_epoch, 1);
                    // The input took seq 0 and the resize seq 1.
                    assert_eq!(epoch_end_seq, Some(2));
                    break;
                }
                KeeperControl::TerminalDown { .. } => {}
                other => panic!("expected LeaseCommitted, got {other:?}"),
            }
        }

        reattached
            .send_control(&KeeperControl::StatusReq)
            .expect("send StatusReq after lease");
        loop {
            match reattached
                .recv_control()
                .expect("recv StatusResp after lease")
            {
                KeeperControl::StatusResp {
                    control_epoch,
                    lease_table_json,
                    ..
                } => {
                    assert_eq!(control_epoch, 1);
                    assert_eq!(lease_table_json.as_deref(), Some(lease_json.as_str()));
                    break;
                }
                KeeperControl::TerminalDown { .. } => {}
                other => panic!("expected StatusResp, got {other:?}"),
            }
        }

        // A server that dies before it reads `LeaseCommitted` leaves a table
        // and an epoch that agree.
        let second_json =
            r#"{"enabled":true,"control_epoch":2,"held":{"lease_id":"l_2"}}"#.to_owned();
        reattached
            .send_control(&KeeperControl::LeaseCommit {
                table_json: second_json.clone(),
                new_control_epoch: Some(2),
                input: None,
            })
            .expect("send second LeaseCommit");
        drop(reattached);
        let kd = keeper_dir.clone();
        let mut reattached = tokio::task::spawn_blocking(move || {
            connect_and_authenticate_with_timeout(&kd, &key, TEST_RECONNECT_WAIT)
        })
        .await
        .expect("join")
        .expect("reattach after the lost reply");
        reattached
            .send_control(&KeeperControl::StatusReq)
            .expect("send StatusReq after the lost reply");
        loop {
            if let KeeperControl::StatusResp {
                control_epoch,
                lease_table_json,
                ..
            } = reattached.recv_control().expect("recv StatusResp")
            {
                let expected = match control_epoch {
                    1 => &lease_json,
                    2 => &second_json,
                    other => panic!("unexpected epoch {other}"),
                };
                assert_eq!(lease_table_json.as_ref(), Some(expected));
                break;
            }
        }

        // Kill keeper and verify signed exit record.
        reattached
            .send_control(&KeeperControl::Kill {
                reason: KeeperExitReason::Killed,
            })
            .expect("send Kill");
        loop {
            match reattached.recv_control().expect("recv Exited") {
                KeeperControl::Exited { reason, .. } => {
                    assert_eq!(reason, KeeperExitReason::Killed);
                    break;
                }
                KeeperControl::TerminalDown { .. } => {}
                other => panic!("unexpected frame waiting for Exited: {other:?}"),
            }
        }

        let _ = conn.keeper_child.wait();
        let exit_rec = read_and_verify_exit(&keeper_dir, &key, "c_42")
            .expect("read exit")
            .expect("valid signed exit record");
        assert_eq!(exit_rec.reason, KeeperExitReason::Killed);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn real_terminal_keeper_retains_exit_output_for_reconnect_and_records_unconfirmed() {
        use axp_sandbox::{EnforcementTier, SandboxPolicy};
        use std::time::{Duration, Instant};

        use crate::keeper::job_runner::{
            KeeperSpawnRequest, send_control_async, write_test_keeper_wrapper,
        };
        use crate::keeper::link::{TEST_RECONNECT_WAIT, connect_and_authenticate_with_timeout};
        use crate::keeper::protocol::{KeeperControl, KeeperSpawnSpec};
        use crate::keeper::records::{
            KeeperExitReason, create_keeper_dir, generate_keeper_key, read_and_verify_exit,
            write_key_file,
        };

        let dir = tempfile::tempdir().expect("tempdir");
        let wrapper = write_test_keeper_wrapper(dir.path());
        let state_dir = dir.path().join("state");
        std::fs::create_dir_all(&state_dir).expect("state dir");

        // Case 1: PTY exits while detached; reattach fetches frames, confirms them, gets Exited(5).
        let kd1 = create_keeper_dir(&state_dir, "c_exit_ack").expect("dir1");
        let key1 = generate_keeper_key().expect("key1");
        write_key_file(&kd1, &key1).expect("write key1");
        let trig1 = dir.path().join("exit1.trigger");
        let spec1 = KeeperSpawnSpec {
            argv: vec![
                "sh".to_owned(),
                "-c".to_owned(),
                format!(
                    "while [ ! -f '{}' ]; do sleep 0.01; done; printf 'BYE-OUTPUT\\r\\n'; exit 5",
                    trig1.display()
                ),
            ],
            env: vec![("PATH".to_owned(), "/usr/local/bin:/usr/bin:/bin".to_owned())],
            cwd: dir.path().to_path_buf(),
            policy: SandboxPolicy::from_parts(
                EnforcementTier::DevNone,
                vec![dir.path().to_path_buf()],
                vec![dir.path().to_path_buf()],
                true,
                false,
            )
            .with_tty(true),
            tty: true,
            cols: 80,
            rows: 24,
            log_path: None,
            log_cap_bytes: None,
            spawn_log_path: None,
            terminal_retention_bytes: Some(64 * 1024),
            terminal_window_bytes: Some(64 * 1024),
            terminal_max_frame_bytes: Some(16 * 1024),
            terminal_snapshot: false,
            reattach_window_ms: 5_000,
            job_timeout_ms: None,
            session_expires_at_ms: None,
            session_idle_deadline_ms: None,
            egress_proxy: false,
            egress_credential: None,
            windows_app_container: None,
            env_tree: false,
        };

        let mut conn1 = spawn_keeper_terminal(KeeperSpawnRequest {
            keeper_exe: wrapper.clone(),
            keeper_dir: kd1.clone(),
            owner: "c_exit_ack".to_owned(),
            spec: spec1,
            first_net_grant: "net.connect".to_owned(),
        })
        .await
        .expect("spawn 1");

        send_control_async(&mut conn1.link, &KeeperControl::Detach)
            .await
            .expect("detach 1");
        drop(conn1.link);

        std::fs::write(&trig1, b"go").expect("trigger 1");
        let kd1_clone = kd1.clone();
        let mut reattached = tokio::task::spawn_blocking(move || {
            connect_and_authenticate_with_timeout(&kd1_clone, &key1, TEST_RECONNECT_WAIT)
        })
        .await
        .expect("join")
        .expect("auth 1");
        assert!(matches!(
            reattached.recv_control().expect("hello"),
            KeeperControl::Hello { .. }
        ));

        let wait_exit_dl = Instant::now() + Duration::from_secs(60);
        let final_seq = loop {
            assert!(
                Instant::now() < wait_exit_dl,
                "timed out waiting for PTY exit"
            );
            reattached
                .send_control(&KeeperControl::StatusReq)
                .expect("status req");
            match reattached.recv_control().expect("status resp") {
                KeeperControl::StatusResp { running, seq, .. } if !running && seq > 0 => {
                    break seq;
                }
                KeeperControl::StatusResp { .. } | KeeperControl::TerminalDown { .. } => {}
                other => panic!("unexpected frame: {other:?}"),
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        };

        reattached
            .send_control(&KeeperControl::TerminalFetch { from_seq: 0 })
            .expect("fetch 0");
        let mut replayed = Vec::new();
        while !String::from_utf8_lossy(&replayed).contains("BYE-OUTPUT") {
            match reattached.recv_control().expect("recv replay") {
                KeeperControl::TerminalDown { data, .. } => {
                    replayed.extend_from_slice(&data);
                }
                KeeperControl::StatusResp { .. } => {}
                other => panic!("unexpected frame during replay: {other:?}"),
            }
        }
        reattached
            .send_control(&KeeperControl::TerminalDownAck {
                seq: final_seq.saturating_sub(1),
            })
            .expect("confirm down");

        loop {
            match reattached.recv_control().expect("recv exited") {
                KeeperControl::Exited {
                    reason,
                    exit_code,
                    signal,
                } => {
                    assert_eq!(reason, KeeperExitReason::Exited);
                    assert_eq!(exit_code, Some(5));
                    assert_eq!(signal, None);
                    break;
                }
                KeeperControl::TerminalDown { .. } => {}
                other => panic!("unexpected frame: {other:?}"),
            }
        }
        let _ = conn1.keeper_child.wait();
        let rec1 = read_and_verify_exit(&kd1, &key1, "c_exit_ack")
            .expect("read exit1")
            .expect("valid exit1");
        assert_eq!(rec1.exit_code, Some(5));
        assert!(rec1.retained_frames.is_empty());

        // Case 2: PTY exits while detached and reattach window expires without confirmation;
        // exit record retains unconfirmed frames and real exit code.
        let kd2 = create_keeper_dir(&state_dir, "c_exit_unconf").expect("dir2");
        let key2 = generate_keeper_key().expect("key2");
        write_key_file(&kd2, &key2).expect("write key2");
        let spec2 = KeeperSpawnSpec {
            argv: vec![
                "sh".to_owned(),
                "-c".to_owned(),
                "printf 'UNCONFIRMED-BYE\\r\\n'; exit 3".to_owned(),
            ],
            env: vec![("PATH".to_owned(), "/usr/local/bin:/usr/bin:/bin".to_owned())],
            cwd: dir.path().to_path_buf(),
            policy: SandboxPolicy::from_parts(
                EnforcementTier::DevNone,
                vec![dir.path().to_path_buf()],
                vec![dir.path().to_path_buf()],
                true,
                false,
            )
            .with_tty(true),
            tty: true,
            cols: 80,
            rows: 24,
            log_path: None,
            log_cap_bytes: None,
            spawn_log_path: None,
            terminal_retention_bytes: Some(64 * 1024),
            terminal_window_bytes: Some(64 * 1024),
            terminal_max_frame_bytes: Some(16 * 1024),
            terminal_snapshot: false,
            reattach_window_ms: 150,
            job_timeout_ms: None,
            session_expires_at_ms: None,
            session_idle_deadline_ms: None,
            egress_proxy: false,
            egress_credential: None,
            windows_app_container: None,
            env_tree: false,
        };
        let mut conn2 = spawn_keeper_terminal(KeeperSpawnRequest {
            keeper_exe: wrapper,
            keeper_dir: kd2.clone(),
            owner: "c_exit_unconf".to_owned(),
            spec: spec2,
            first_net_grant: "net.connect".to_owned(),
        })
        .await
        .expect("spawn 2");
        send_control_async(&mut conn2.link, &KeeperControl::Detach)
            .await
            .expect("detach 2");
        drop(conn2.link);

        let dl2 = Instant::now() + Duration::from_secs(60);
        loop {
            if matches!(conn2.keeper_child.try_wait(), Ok(Some(_))) {
                break;
            }
            assert!(Instant::now() < dl2, "keeper2 did not exit after window");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let rec2 = read_and_verify_exit(&kd2, &key2, "c_exit_unconf")
            .expect("read exit2")
            .expect("valid exit2");
        assert_eq!(rec2.reason, KeeperExitReason::Exited);
        assert_eq!(rec2.exit_code, Some(3));
        let joined: Vec<u8> = rec2.retained_frames.into_iter().flatten().collect();
        assert!(
            String::from_utf8_lossy(&joined).contains("UNCONFIRMED-BYE"),
            "retained={:?}",
            String::from_utf8_lossy(&joined)
        );
    }
}
