//! Linux PID-1 environment agent, spawner, per-tree init, proxy relay, and
//! instance validation checks 1–10 (RFC 0006 §8.2).

use std::collections::HashMap;
use std::ffi::{CStr, CString};
use std::fs;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::fs::MetadataExt;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicI32, AtomicUsize, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use axp_env_agent::protocol::{
    AGENT_BINARY_VERSION, AgentAuthResponse, AgentHello, AgentMessage, AgentRequest,
    AgentRequestOp, AgentResponsePayload, AgentSignal, CONTROL_PROTOCOL_VERSION,
    HEARTBEAT_INTERVAL_SECS, KeptTreeInfo, MAX_UNAUTH_FRAME_BYTES, ObservedShare,
    RuntimeAuthMessage, ShareCheckSpec, TreesResponse, ValidationReport, VmBusKind,
    compute_agent_mac, decode_frame, encode_payload, hex_decode_32, hex_encode, read_frame_capped,
    recv_frame_with_fds, send_frame_with_fds, verify_runtime_mac, write_frame,
};
use axp_sandbox::{
    EnvTreeSeccompFilter, LINUX_PROXY_PORT, ResolveUnixSupport, build_env_tree_seccomp,
    build_resolve_unix_ruleset, landlock_abi_v9_available,
};
use serde::{Deserialize, Serialize};

use crate::vm_init::{
    VmBootState, spawn_vm_stream_relays, sync_and_poweroff, sync_clock_if_drifted,
};

const DEFAULT_CONTROL_SOCK: &str = "/axp/control.sock";
const DEFAULT_EGRESS_SOCK: &str = "/axp/egress.sock";
const DEFAULT_SELF_EXE: &str = "/axp/bin/axp-env-agent";
const RECONNECT_BACKOFF: Duration = Duration::from_millis(200);
const MAX_SCAN_FD: libc::c_int = 1 << 20;
const LINUX_CAPABILITY_VERSION_3: u32 = 0x2008_0522;
const CAP_KILL_NUM: u32 = 5;
const NETLINK_AUDIT: libc::c_int = 9;
const MAX_PROXY_CONNECTIONS: usize = 64;
const DEFAULT_FALLBACK_PATH: &str = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";

const MASKED_PROC_PATHS: &[&str] = &[
    "/proc/asound",
    "/proc/acpi",
    "/proc/kcore",
    "/proc/keys",
    "/proc/latency_stats",
    "/proc/timer_list",
    "/proc/timer_stats",
    "/proc/sched_debug",
    "/proc/scsi",
    "/proc/interrupts",
];

static SIGCHLD_PIPE_WRITE_FD: AtomicI32 = AtomicI32::new(-1);

extern "C" fn sigchld_handler(_sig: libc::c_int) {
    let fd = SIGCHLD_PIPE_WRITE_FD.load(Ordering::Relaxed);
    if fd >= 0 {
        let byte = [1u8; 1];
        // SAFETY: `write(2)` on a non-blocking pipe fd is async-signal-safe.
        let _ = unsafe { libc::write(fd, byte.as_ptr().cast::<libc::c_void>(), 1) };
    }
}

#[repr(C)]
struct CapUserHeader {
    version: u32,
    pid: libc::c_int,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct CapUserData {
    effective: u32,
    permitted: u32,
    inheritable: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct SpawnJobSpec {
    argv: Vec<String>,
    env: Vec<(String, String)>,
    cwd: String,
    tty: bool,
    terminal_size: Option<(u16, u16)>,
    stdin: bool,
    uid: u32,
    gid: u32,
    has_shares: bool,
}

#[derive(Debug, Serialize, Deserialize)]
enum SpawnerRequest {
    Spawn(SpawnJobSpec),
}

#[derive(Debug, Serialize, Deserialize)]
enum SpawnerReply {
    Ok {
        init_pid: i32,
        runtime_fd_count: usize,
    },
    Error {
        reason: String,
        message: String,
    },
}

#[derive(Debug, Serialize, Deserialize)]
enum ChildStartupMsg {
    Ready,
    Failed { reason: String, message: String },
}

#[derive(Debug, Serialize, Deserialize)]
enum InitControlMsg {
    Signal(AgentSignal),
}

#[derive(Debug, Serialize, Deserialize)]
enum InitEventMsg {
    Exited {
        code: Option<i32>,
        signal: Option<String>,
    },
}

#[derive(Debug, Serialize, Deserialize)]
struct SelfCheckProbeOutput {
    caps_zero: bool,
    no_new_privs: bool,
    pid_ns_isolated: bool,
    proc_masked: bool,
    seccomp_enforced: bool,
    unix_socket_blocked: bool,
    fds_clean: bool,
}

#[derive(Debug, Serialize, Deserialize)]
struct SelfCheckVmViewOutput {
    dev_entries: Vec<String>,
    sys_empty: bool,
    proc_cmdline_empty: bool,
}

#[derive(Debug, Clone)]
struct TreeDeadlines {
    reattach: bool,
    window_secs: Option<u64>,
    spawned_at: Instant,
    job_timeout: Option<Duration>,
    session_expires_at_ms: Option<u64>,
    session_idle_deadline_ms: Option<u64>,
    control_lost_at: Option<Instant>,
}

impl TreeDeadlines {
    fn earliest_remaining(
        &self,
        now_mono: Instant,
        now_wall_ms: u64,
    ) -> Option<(Duration, &'static str)> {
        let mut best: Option<(Duration, &'static str)> = None;
        let mut consider = |rem: Duration, reason: &'static str| match best {
            None => best = Some((rem, reason)),
            Some((best_rem, _)) if rem < best_rem => best = Some((rem, reason)),
            _ => {}
        };

        if let (Some(lost_at), Some(secs)) = (self.control_lost_at, self.window_secs) {
            let deadline = lost_at + Duration::from_secs(secs);
            consider(deadline.saturating_duration_since(now_mono), "interrupted");
        }
        if let Some(job_timeout) = self.job_timeout {
            let deadline = self.spawned_at + job_timeout;
            consider(deadline.saturating_duration_since(now_mono), "timed_out");
        }
        if let Some(exp_ms) = self.session_expires_at_ms {
            let rem_ms = exp_ms.saturating_sub(now_wall_ms);
            consider(Duration::from_millis(rem_ms), "session_expired");
        }
        if let Some(idle_ms) = self.session_idle_deadline_ms {
            let rem_ms = idle_ms.saturating_sub(now_wall_ms);
            consider(Duration::from_millis(rem_ms), "session_expired");
        }
        best
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct KeptTreeExit {
    exit_code: Option<i32>,
    signal: Option<i32>,
    exit_reason: Option<String>,
}

/// Most kept tree exits the agent holds for the runtime (RFC 0009 §11).
const MAX_KEPT_EXITS: usize = 1024;

/// Shortest time a kept exit waits for the runtime. A tree that ran out of its
/// window leaves its exit here after the window, so the window alone is no bound.
const MIN_KEPT_EXIT_RETENTION: Duration = Duration::from_secs(300);

/// A kept tree exit and when the agent drops it unacknowledged.
#[derive(Debug, Clone)]
struct KeptExitEntry {
    exit: KeptTreeExit,
    expires_at: Instant,
    /// Insertion order, to break ties between equal expiry times.
    seq: u64,
}

struct ActiveTree {
    init_pid: libc::pid_t,
    init_ctl_fd: OwnedFd,
    pty_master: Option<OwnedFd>,
    kept_stdout_fd: Option<OwnedFd>,
    kept_stderr_fd: Option<OwnedFd>,
    suppress_kept_exit: bool,
    deadlines: TreeDeadlines,
}

pub(crate) struct AgentTreeState {
    active_trees: HashMap<String, ActiveTree>,
    kept_exits: HashMap<String, KeptExitEntry>,
    next_exit_seq: u64,
}

impl AgentTreeState {
    pub(crate) fn new() -> Self {
        Self {
            active_trees: HashMap::new(),
            kept_exits: HashMap::new(),
            next_exit_seq: 0,
        }
    }

    /// Keep `exit` for the runtime until it acknowledges it or its retention
    /// passes. Past [`MAX_KEPT_EXITS`] entries the entry that
    /// expires first is dropped (RFC 0009 §11).
    fn keep_exit(&mut self, tree_id: String, exit: KeptTreeExit, window_secs: Option<u64>) {
        let now = Instant::now();
        self.prune_kept_exits(now);
        if !self.kept_exits.contains_key(&tree_id) && self.kept_exits.len() >= MAX_KEPT_EXITS {
            let oldest = self
                .kept_exits
                .iter()
                .min_by_key(|(_, e)| (e.expires_at, e.seq))
                .map(|(id, _)| id.clone());
            if let Some(id) = oldest {
                self.kept_exits.remove(&id);
            }
        }
        let retention = window_secs
            .map_or(MIN_KEPT_EXIT_RETENTION, Duration::from_secs)
            .max(MIN_KEPT_EXIT_RETENTION);
        let seq = self.next_exit_seq;
        self.next_exit_seq = self.next_exit_seq.wrapping_add(1);
        self.kept_exits.insert(
            tree_id,
            KeptExitEntry {
                exit,
                expires_at: now + retention,
                seq,
            },
        );
    }

    /// Drop kept exits whose retention has passed.
    fn prune_kept_exits(&mut self, now: Instant) {
        self.kept_exits.retain(|_, e| e.expires_at > now);
    }

    fn on_reconnected(&mut self) {
        for tree in self.active_trees.values_mut() {
            tree.deadlines.control_lost_at = None;
        }
    }

    fn on_control_lost(&mut self) {
        let now = Instant::now();
        let mut to_remove = Vec::new();
        for (tree_id, tree) in &mut self.active_trees {
            if tree.deadlines.reattach && !tree.suppress_kept_exit {
                tree.deadlines.control_lost_at = Some(now);
            } else {
                to_remove.push(tree_id.clone());
            }
        }
        for tree_id in to_remove {
            if let Some(tree) = self.active_trees.remove(&tree_id)
                && tree.init_pid > 1
            {
                // SAFETY: `tree.init_pid` is a validated positive child init PID.
                unsafe { libc::kill(tree.init_pid, libc::SIGKILL) };
            }
        }
        let _ = self.enforce_deadlines(None);
    }

    fn kill_all_and_clear(&mut self) {
        for (_, tree) in self.active_trees.drain() {
            if tree.init_pid > 1 {
                // SAFETY: `tree.init_pid` is a validated positive child init PID.
                unsafe { libc::kill(tree.init_pid, libc::SIGKILL) };
            }
        }
        self.kept_exits.clear();
    }

    fn earliest_deadline_timeout(&self, now_mono: Instant, now_wall_ms: u64) -> Option<Duration> {
        self.active_trees
            .values()
            .filter_map(|tree| {
                tree.deadlines
                    .earliest_remaining(now_mono, now_wall_ms)
                    .map(|(rem, _)| rem)
            })
            .min()
    }

    fn enforce_deadlines(&mut self, ctrl_fd: Option<RawFd>) -> io::Result<()> {
        let now_mono = Instant::now();
        let now_wall_ms = now_millis();
        let mut expired: Vec<(String, &'static str)> = self
            .active_trees
            .iter()
            .filter_map(|(tree_id, tree)| {
                tree.deadlines
                    .earliest_remaining(now_mono, now_wall_ms)
                    .and_then(|(rem, reason)| {
                        if rem.is_zero() {
                            Some((tree_id.clone(), reason))
                        } else {
                            None
                        }
                    })
            })
            .collect();
        expired.sort_by(|a, b| a.0.cmp(&b.0));

        for (tree_id, reason) in expired {
            let Some(tree) = self.active_trees.remove(&tree_id) else {
                continue;
            };
            if tree.init_pid > 1 {
                // SAFETY: `tree.init_pid` is a validated positive child init PID.
                unsafe { libc::kill(tree.init_pid, libc::SIGKILL) };
            }
            if tree.deadlines.reattach && !tree.suppress_kept_exit {
                self.keep_exit(
                    tree_id.clone(),
                    KeptTreeExit {
                        exit_code: None,
                        signal: Some(libc::SIGKILL),
                        exit_reason: Some(reason.to_string()),
                    },
                    tree.deadlines.window_secs,
                );
            }
            if let Some(fd) = ctrl_fd {
                let msg = AgentMessage::TreeExited {
                    tree_id,
                    code: None,
                    signal: Some("SIGKILL".to_string()),
                    exit_reason: Some(reason.to_string()),
                };
                send_control_message(fd, &msg, &[])?;
            }
        }
        Ok(())
    }

    fn handle_tree_exit(&mut self, tree_id: &str, ctrl_fd: Option<RawFd>) -> io::Result<()> {
        let Some(tree) = self.active_trees.remove(tree_id) else {
            return Ok(());
        };
        let (code, signal) = match recv_frame_with_fds(tree.init_ctl_fd.as_raw_fd(), 0) {
            Ok((bytes, _)) => match decode_frame::<InitEventMsg>(&bytes) {
                Ok(InitEventMsg::Exited { code, signal }) => (code, signal),
                Err(_) => (None, Some("SIGKILL".to_string())),
            },
            Err(_) => (None, Some("SIGKILL".to_string())),
        };
        if tree.deadlines.reattach && !tree.suppress_kept_exit {
            let sig_num = signal.as_deref().and_then(parse_signal_number);
            self.keep_exit(
                tree_id.to_string(),
                KeptTreeExit {
                    exit_code: code,
                    signal: sig_num,
                    exit_reason: None,
                },
                tree.deadlines.window_secs,
            );
        }
        if let Some(fd) = ctrl_fd {
            let msg = AgentMessage::TreeExited {
                tree_id: tree_id.to_string(),
                code,
                signal,
                exit_reason: None,
            };
            send_control_message(fd, &msg, &[])?;
        }
        Ok(())
    }

    fn list_kept_trees_with_fds(&self) -> (Vec<KeptTreeInfo>, Vec<RawFd>) {
        let mut entries: Vec<(KeptTreeInfo, Option<RawFd>, Option<RawFd>)> = Vec::new();
        for (tree_id, tree) in &self.active_trees {
            if tree.deadlines.reattach && !tree.suppress_kept_exit {
                let stdout_fd = tree.kept_stdout_fd.as_ref().map(AsRawFd::as_raw_fd);
                let stderr_fd = tree.kept_stderr_fd.as_ref().map(AsRawFd::as_raw_fd);
                entries.push((
                    KeptTreeInfo {
                        tree_id: tree_id.clone(),
                        running: true,
                        exit_code: None,
                        signal: None,
                        exit_reason: None,
                        has_stdout_fd: stdout_fd.is_some(),
                        has_stderr_fd: stderr_fd.is_some(),
                    },
                    stdout_fd,
                    stderr_fd,
                ));
            }
        }
        let now = Instant::now();
        for (tree_id, entry) in self.kept_exits.iter().filter(|(_, e)| e.expires_at > now) {
            let exit = &entry.exit;
            entries.push((
                KeptTreeInfo {
                    tree_id: tree_id.clone(),
                    running: false,
                    exit_code: exit.exit_code,
                    signal: exit.signal,
                    exit_reason: exit.exit_reason.clone(),
                    has_stdout_fd: false,
                    has_stderr_fd: false,
                },
                None,
                None,
            ));
        }
        entries.sort_by(|a, b| a.0.tree_id.cmp(&b.0.tree_id));
        let mut trees = Vec::with_capacity(entries.len());
        let mut fds = Vec::new();
        for (info, stdout_fd, stderr_fd) in entries {
            if let Some(fd) = stdout_fd {
                fds.push(fd);
            }
            if let Some(fd) = stderr_fd {
                fds.push(fd);
            }
            trees.push(info);
        }
        (trees, fds)
    }

    #[cfg(test)]
    fn list_kept_trees(&self) -> Vec<KeptTreeInfo> {
        self.list_kept_trees_with_fds().0
    }

    fn poll_while_disconnected(
        &mut self,
        spawner_pid: libc::pid_t,
        sigchld_r_fd: RawFd,
        max_wait: Duration,
    ) {
        let stop_at = Instant::now() + max_wait;
        loop {
            reap_zombies(spawner_pid);
            drain_pipe(sigchld_r_fd);
            let _ = self.enforce_deadlines(None);

            let now = Instant::now();
            if now >= stop_at {
                break;
            }
            let wait_rem = stop_at.saturating_duration_since(now);
            let deadline_rem = self
                .earliest_deadline_timeout(now, now_millis())
                .unwrap_or(wait_rem);
            let timeout_ms =
                wait_rem.min(deadline_rem).as_millis().min(i32::MAX as u128) as libc::c_int;

            let mut tree_keys: Vec<String> = self.active_trees.keys().cloned().collect();
            tree_keys.sort();

            let mut pollfds = Vec::with_capacity(1 + tree_keys.len());
            pollfds.push(libc::pollfd {
                fd: sigchld_r_fd,
                events: libc::POLLIN,
                revents: 0,
            });
            for key in &tree_keys {
                if let Some(tree) = self.active_trees.get(key) {
                    pollfds.push(libc::pollfd {
                        fd: tree.init_ctl_fd.as_raw_fd(),
                        events: libc::POLLIN,
                        revents: 0,
                    });
                }
            }

            // SAFETY: `pollfds` points to valid `pollfd` entries for `pollfds.len()`.
            let rc = unsafe {
                libc::poll(
                    pollfds.as_mut_ptr(),
                    pollfds.len() as libc::nfds_t,
                    timeout_ms,
                )
            };
            if rc < 0 {
                let err = io::Error::last_os_error();
                if err.raw_os_error() == Some(libc::EINTR) {
                    continue;
                }
                break;
            }
            if (pollfds[0].revents & libc::POLLIN) != 0 {
                drain_pipe(sigchld_r_fd);
                reap_zombies(spawner_pid);
            }
            for (idx, tree_id) in tree_keys.iter().enumerate() {
                if pollfds[1 + idx].revents != 0 {
                    let _ = self.handle_tree_exit(tree_id, None);
                }
            }
        }
    }
}

pub(crate) struct AgentConfig {
    pub(crate) environment_id: String,
    pub(crate) generation: u64,
    pub(crate) control_sock: String,
    pub(crate) egress_sock: String,
    pub(crate) self_exe: String,
    pub(crate) vm_mode: bool,
    pub(crate) vm_bus: Option<VmBusKind>,
}

/// Entrypoint for the Linux PID-1 environment agent.
pub fn run() -> io::Result<()> {
    let config = load_agent_config();
    mark_non_stdio_cloexec()?;

    let sigchld_r = install_sigchld_pipe()?;
    let (spawner_fd, spawner_pid) = start_spawner_process()?;

    let egress_exists = fs::symlink_metadata(&config.egress_sock).is_ok();
    if egress_exists {
        let egress_sock = config.egress_sock.clone();
        std::thread::Builder::new()
            .name("axp-proxy-relay".to_string())
            .spawn(move || run_proxy_relay(&egress_sock))?;
    }

    let mut agent_key: Option<[u8; 32]> = None;
    let mut tree_state = AgentTreeState::new();

    loop {
        reap_zombies(spawner_pid);
        drain_pipe(sigchld_r.as_raw_fd());
        let _ = tree_state.enforce_deadlines(None);

        let stream = match UnixStream::connect(&config.control_sock) {
            Ok(s) => s,
            Err(_) => {
                tree_state.poll_while_disconnected(
                    spawner_pid,
                    sigchld_r.as_raw_fd(),
                    RECONNECT_BACKOFF,
                );
                continue;
            }
        };

        let _ = set_cloexec(stream.as_raw_fd());

        match authenticate_connection(stream, &config, &mut agent_key) {
            Ok(authed_stream) => {
                run_control_loop(
                    authed_stream.as_raw_fd(),
                    &config,
                    None,
                    spawner_fd.as_raw_fd(),
                    spawner_pid,
                    sigchld_r.as_raw_fd(),
                    &mut tree_state,
                );
            }
            Err(_) => {
                tree_state.poll_while_disconnected(
                    spawner_pid,
                    sigchld_r.as_raw_fd(),
                    RECONNECT_BACKOFF,
                );
            }
        }
    }
}

fn load_agent_config() -> AgentConfig {
    let mut environment_id = std::env::var("AXP_ENV_ID").unwrap_or_default();
    let mut generation = std::env::var("AXP_ENV_GEN")
        .ok()
        .and_then(|v| v.parse::<u64>().ok());

    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--env-id" => {
                if let Some(val) = args.next()
                    && environment_id.is_empty()
                {
                    environment_id = val;
                }
            }
            "--generation" => {
                if let Some(val) = args.next()
                    && generation.is_none()
                {
                    generation = val.parse::<u64>().ok();
                }
            }
            _ => {}
        }
    }

    if environment_id.is_empty() {
        environment_id = "env_default".to_string();
    }
    let generation = generation.unwrap_or(1);

    let control_sock =
        std::env::var("AXP_CONTROL_SOCK").unwrap_or_else(|_| DEFAULT_CONTROL_SOCK.to_string());
    let egress_sock =
        std::env::var("AXP_EGRESS_SOCK").unwrap_or_else(|_| DEFAULT_EGRESS_SOCK.to_string());

    let self_exe = if Path::new(DEFAULT_SELF_EXE).exists() {
        DEFAULT_SELF_EXE.to_string()
    } else {
        std::env::current_exe()
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_else(|_| DEFAULT_SELF_EXE.to_string())
    };

    AgentConfig {
        environment_id,
        generation,
        control_sock,
        egress_sock,
        self_exe,
        vm_mode: false,
        vm_bus: None,
    }
}

pub(crate) fn install_sigchld_pipe() -> io::Result<OwnedFd> {
    let mut fds = [-1i32; 2];
    // SAFETY: `fds` is a valid 2-element array for `pipe2`.
    if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_NONBLOCK | libc::O_CLOEXEC) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `pipe2` returned two newly opened descriptors.
    let read_fd = unsafe { OwnedFd::from_raw_fd(fds[0]) };
    // Intentionally leak `write_fd` for the process lifetime so `SIGCHLD_PIPE_WRITE_FD` stays valid.
    SIGCHLD_PIPE_WRITE_FD.store(fds[1], Ordering::Release);

    // SAFETY: `libc::sigaction` is POD where zeroed bytes are valid.
    let mut sa: libc::sigaction = unsafe { std::mem::zeroed() };
    sa.sa_sigaction = sigchld_handler as *const () as usize;
    sa.sa_flags = libc::SA_RESTART | libc::SA_NOCLDSTOP;
    // SAFETY: `sa` is initialized and `sigchld_handler` is async-signal-safe.
    if unsafe { libc::sigaction(libc::SIGCHLD, &raw const sa, std::ptr::null_mut()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(read_fd)
}

pub(crate) fn drain_pipe(fd: RawFd) {
    let mut buf = [0u8; 64];
    loop {
        // SAFETY: `fd` is an open non-blocking pipe read end.
        let n = unsafe { libc::read(fd, buf.as_mut_ptr().cast::<libc::c_void>(), buf.len()) };
        if n <= 0 {
            break;
        }
    }
}

pub(crate) fn reap_zombies(spawner_pid: libc::pid_t) {
    loop {
        let mut status: libc::c_int = 0;
        // SAFETY: `waitpid(-1, ..., WNOHANG)` reaps any exited child without blocking.
        let pid = unsafe { libc::waitpid(-1, &raw mut status, libc::WNOHANG) };
        if pid <= 0 {
            break;
        }
        if pid == spawner_pid {
            // Spawner should never exit while PID 1 lives.
            break;
        }
    }
}

pub(crate) fn mark_non_stdio_cloexec() -> io::Result<()> {
    // SAFETY: `close_range(2)` only updates fd flags and is safe on Linux 5.11+.
    let rc = unsafe {
        libc::syscall(
            libc::SYS_close_range,
            3 as libc::c_uint,
            libc::c_uint::MAX,
            libc::CLOSE_RANGE_CLOEXEC,
        )
    };
    if rc == 0 {
        return Ok(());
    }

    let scan_end = scan_fd_bound();
    for fd in 3..scan_end {
        // SAFETY: `F_GETFD` on any integer returns -1/EBADF if closed.
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
        if flags == -1 || (flags & libc::FD_CLOEXEC) != 0 {
            continue;
        }
        // SAFETY: `fd` is open and `F_SETFD` updates `FD_CLOEXEC`.
        let _ = unsafe { libc::fcntl(fd, libc::F_SETFD, flags | libc::FD_CLOEXEC) };
    }
    Ok(())
}

fn close_range_above_stdio_except(keep_fd: Option<RawFd>) {
    match keep_fd {
        None => {
            // SAFETY: `close_range(2)` closes descriptors `3..=u32::MAX`.
            let rc = unsafe {
                libc::syscall(
                    libc::SYS_close_range,
                    3 as libc::c_uint,
                    libc::c_uint::MAX,
                    0,
                )
            };
            if rc == 0 {
                return;
            }
            let scan_end = scan_fd_bound();
            for fd in 3..scan_end {
                // SAFETY: closing an unopened fd returns `EBADF`, which is ignored.
                unsafe { libc::close(fd) };
            }
        }
        Some(keep) => {
            let _ = set_cloexec(keep);
            let mut ok = true;
            if keep > 3 {
                // SAFETY: `close_range(2)` closes `[3, keep - 1]`.
                let rc = unsafe {
                    libc::syscall(
                        libc::SYS_close_range,
                        3 as libc::c_uint,
                        (keep - 1) as libc::c_uint,
                        0,
                    )
                };
                if rc != 0 {
                    ok = false;
                }
            }
            // SAFETY: `close_range(2)` closes `[keep + 1, u32::MAX]`.
            let rc = unsafe {
                libc::syscall(
                    libc::SYS_close_range,
                    (keep + 1) as libc::c_uint,
                    libc::c_uint::MAX,
                    0,
                )
            };
            if rc != 0 {
                ok = false;
            }
            if ok {
                return;
            }
            let scan_end = scan_fd_bound();
            for fd in 3..scan_end {
                if fd != keep {
                    // SAFETY: closing an unopened fd returns `EBADF`, which is ignored.
                    unsafe { libc::close(fd) };
                }
            }
        }
    }
}

fn scan_fd_bound() -> libc::c_int {
    let mut lim = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: `lim` is writable `rlimit` storage.
    if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &raw mut lim) } == 0 {
        #[allow(clippy::unnecessary_cast)]
        let cur = lim.rlim_cur as u64;
        if cur > MAX_SCAN_FD as u64 {
            MAX_SCAN_FD
        } else {
            cur as libc::c_int
        }
    } else {
        1024
    }
}

fn set_cloexec(fd: RawFd) -> io::Result<()> {
    // SAFETY: `fd` is an open descriptor.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
    if flags < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `fd` is open and `flags | FD_CLOEXEC` sets close-on-exec.
    if unsafe { libc::fcntl(fd, libc::F_SETFD, flags | libc::FD_CLOEXEC) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn dup_cloexec(fd: RawFd) -> io::Result<OwnedFd> {
    // SAFETY: `F_DUPFD_CLOEXEC` duplicates `fd` onto `>= 3` with `FD_CLOEXEC`.
    let duped = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 3) };
    if duped < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `duped` is a newly created descriptor owned here.
    Ok(unsafe { OwnedFd::from_raw_fd(duped) })
}

fn authenticate_connection(
    mut stream: UnixStream,
    config: &AgentConfig,
    agent_key: &mut Option<[u8; 32]>,
) -> io::Result<UnixStream> {
    let hello = AgentHello {
        version: CONTROL_PROTOCOL_VERSION,
        environment_id: config.environment_id.clone(),
        generation: config.generation,
        boot_id_hex: None,
        agent_version: Some(AGENT_BINARY_VERSION.to_string()),
    };
    write_frame(&mut stream, &hello)?;

    let auth_msg: RuntimeAuthMessage = read_frame_capped(&mut stream, MAX_UNAUTH_FRAME_BYTES)?;
    match (agent_key.as_ref(), auth_msg) {
        (None, RuntimeAuthMessage::ProvisionKey { key_hex }) => {
            let key = hex_decode_32(&key_hex)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
            *agent_key = Some(key);
            Ok(stream)
        }
        (Some(key), RuntimeAuthMessage::AuthChallenge { nonce_r_hex }) => {
            let nonce_r = hex_decode_32(&nonce_r_hex)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
            let mut nonce_a = [0u8; 32];
            getrandom::getrandom(&mut nonce_a)
                .map_err(|e| io::Error::other(format!("getrandom failed: {e}")))?;

            let agent_mac = compute_agent_mac(
                key,
                &config.environment_id,
                config.generation,
                &nonce_r,
                &nonce_a,
            );
            let resp = AgentAuthResponse {
                nonce_a_hex: hex_encode(&nonce_a),
                mac_hex: hex_encode(&agent_mac),
            };
            write_frame(&mut stream, &resp)?;

            let ok_msg: RuntimeAuthMessage =
                read_frame_capped(&mut stream, MAX_UNAUTH_FRAME_BYTES)?;
            match ok_msg {
                RuntimeAuthMessage::AuthOk { mac_hex, .. } => {
                    let runtime_mac = hex_decode_32(&mac_hex)
                        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
                    if verify_runtime_mac(
                        key,
                        &config.environment_id,
                        config.generation,
                        &nonce_a,
                        &nonce_r,
                        &runtime_mac,
                    ) {
                        Ok(stream)
                    } else {
                        Err(io::Error::new(
                            io::ErrorKind::PermissionDenied,
                            "runtime HMAC verification failed",
                        ))
                    }
                }
                _ => Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "expected AuthOk after AgentAuthResponse",
                )),
            }
        }
        _ => Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "unexpected auth state during handshake",
        )),
    }
}

struct ProxyConnGuard(Arc<AtomicUsize>);

impl Drop for ProxyConnGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

fn try_acquire_proxy_slot(active: &AtomicUsize) -> bool {
    let mut current = active.load(Ordering::Acquire);
    loop {
        if current >= MAX_PROXY_CONNECTIONS {
            return false;
        }
        match active.compare_exchange_weak(
            current,
            current + 1,
            Ordering::AcqRel,
            Ordering::Acquire,
        ) {
            Ok(_) => return true,
            Err(actual) => current = actual,
        }
    }
}

fn run_proxy_relay(egress_sock_path: &str) {
    let listener = match TcpListener::bind(("127.0.0.1", LINUX_PROXY_PORT)) {
        Ok(l) => l,
        Err(_) => return,
    };
    let active_conns = Arc::new(AtomicUsize::new(0));

    for conn in listener.incoming() {
        let Ok(tcp) = conn else {
            continue;
        };
        if !try_acquire_proxy_slot(&active_conns) {
            drop(tcp);
            continue;
        }
        let guard = ProxyConnGuard(Arc::clone(&active_conns));
        let sock_path = egress_sock_path.to_string();
        if std::thread::Builder::new()
            .name("axp-proxy-conn".to_string())
            .spawn(move || {
                let _guard = guard;
                relay_tcp_to_unix(tcp, &sock_path);
            })
            .is_err()
        {
            // `guard` is dropped here if spawn failed, releasing the slot.
        }
    }
}

fn relay_tcp_to_unix(mut tcp_in: TcpStream, egress_sock_path: &str) {
    let Ok(mut unix_out) = UnixStream::connect(egress_sock_path) else {
        let _ = tcp_in.shutdown(Shutdown::Both);
        return;
    };
    let Ok(mut tcp_out) = tcp_in.try_clone() else {
        let _ = tcp_in.shutdown(Shutdown::Both);
        let _ = unix_out.shutdown(Shutdown::Both);
        return;
    };
    let Ok(mut unix_in) = unix_out.try_clone() else {
        let _ = tcp_in.shutdown(Shutdown::Both);
        let _ = unix_out.shutdown(Shutdown::Both);
        return;
    };

    let t1 = std::thread::spawn(move || {
        let _ = io::copy(&mut tcp_in, &mut unix_out);
        let _ = tcp_in.shutdown(Shutdown::Both);
        let _ = unix_out.shutdown(Shutdown::Both);
    });
    let _ = io::copy(&mut unix_in, &mut tcp_out);
    let _ = unix_in.shutdown(Shutdown::Both);
    let _ = tcp_out.shutdown(Shutdown::Both);
    let _ = t1.join();
}

pub(crate) fn run_control_loop(
    ctrl_fd: RawFd,
    config: &AgentConfig,
    vm_state: Option<&VmBootState>,
    spawner_fd: RawFd,
    spawner_pid: libc::pid_t,
    sigchld_r_fd: RawFd,
    tree_state: &mut AgentTreeState,
) {
    tree_state.on_reconnected();
    let hb_interval = Duration::from_secs(HEARTBEAT_INTERVAL_SECS);
    let mut next_heartbeat = Instant::now() + hb_interval;

    loop {
        reap_zombies(spawner_pid);
        drain_pipe(sigchld_r_fd);
        if tree_state.enforce_deadlines(Some(ctrl_fd)).is_err() {
            break;
        }

        let now = Instant::now();
        if now >= next_heartbeat {
            let hb = AgentMessage::Heartbeat {
                ts_millis: now_millis(),
            };
            if send_control_message(ctrl_fd, &hb, &[]).is_err() {
                break;
            }
            next_heartbeat = now + hb_interval;
        }

        let hb_remaining = next_heartbeat.saturating_duration_since(Instant::now());
        let deadline_remaining = tree_state
            .earliest_deadline_timeout(Instant::now(), now_millis())
            .unwrap_or(hb_remaining);
        let remaining = hb_remaining.min(deadline_remaining);
        let timeout_ms = remaining.as_millis().min(i32::MAX as u128) as libc::c_int;

        let mut tree_keys: Vec<String> = tree_state.active_trees.keys().cloned().collect();
        tree_keys.sort();

        let mut pollfds = Vec::with_capacity(2 + tree_keys.len());
        pollfds.push(libc::pollfd {
            fd: ctrl_fd,
            events: libc::POLLIN,
            revents: 0,
        });
        pollfds.push(libc::pollfd {
            fd: sigchld_r_fd,
            events: libc::POLLIN,
            revents: 0,
        });
        for key in &tree_keys {
            if let Some(tree) = tree_state.active_trees.get(key) {
                pollfds.push(libc::pollfd {
                    fd: tree.init_ctl_fd.as_raw_fd(),
                    events: libc::POLLIN,
                    revents: 0,
                });
            }
        }

        // SAFETY: `pollfds` points to valid `pollfd` entries for `pollfds.len()`.
        let rc = unsafe {
            libc::poll(
                pollfds.as_mut_ptr(),
                pollfds.len() as libc::nfds_t,
                timeout_ms,
            )
        };
        if rc < 0 {
            let err = io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            break;
        }

        if (pollfds[1].revents & libc::POLLIN) != 0 {
            drain_pipe(sigchld_r_fd);
            reap_zombies(spawner_pid);
        }

        // Check per-tree init control sockets for TreeExited or EOF (SIGKILL).
        for (idx, tree_id) in tree_keys.iter().enumerate() {
            let revents = pollfds[2 + idx].revents;
            if revents == 0 {
                continue;
            }
            if tree_state.handle_tree_exit(tree_id, Some(ctrl_fd)).is_err() {
                tree_state.on_control_lost();
                return;
            }
        }

        // Check control socket for incoming runtime requests or disconnect.
        let ctrl_revents = pollfds[0].revents;
        if (ctrl_revents & (libc::POLLHUP | libc::POLLERR | libc::POLLNVAL)) != 0
            && (ctrl_revents & libc::POLLIN) == 0
        {
            break;
        }
        if (ctrl_revents & libc::POLLIN) != 0 {
            let Ok((frame_bytes, _)) = recv_frame_with_fds(ctrl_fd, 0) else {
                break;
            };
            let Ok(req) = decode_frame::<AgentRequest>(&frame_bytes) else {
                break;
            };
            if handle_request(
                ctrl_fd,
                spawner_fd,
                spawner_pid,
                config,
                vm_state,
                tree_state,
                req,
            )
            .is_err()
            {
                break;
            }
        }
    }

    tree_state.on_control_lost();
}

fn send_control_message(ctrl_fd: RawFd, msg: &AgentMessage, fds: &[RawFd]) -> io::Result<()> {
    let payload = encode_payload(msg).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    send_frame_with_fds(ctrl_fd, &payload, fds)
}

fn send_error_response(
    ctrl_fd: RawFd,
    id: u64,
    reason: &str,
    message: impl Into<String>,
) -> io::Result<()> {
    let msg = AgentMessage::Response {
        id,
        ok: false,
        payload: None,
        error_reason: Some(reason.to_string()),
        error_message: Some(message.into()),
    };
    send_control_message(ctrl_fd, &msg, &[])
}

fn handle_request(
    ctrl_fd: RawFd,
    spawner_fd: RawFd,
    spawner_pid: libc::pid_t,
    config: &AgentConfig,
    vm_state: Option<&VmBootState>,
    tree_state: &mut AgentTreeState,
    req: AgentRequest,
) -> io::Result<()> {
    let id = req.id;
    match req.op {
        AgentRequestOp::Validate {
            shares,
            marker_path,
            share_socket_path,
            has_network: _,
            uid,
            gid,
        } => {
            let report = run_validation(
                spawner_fd,
                spawner_pid,
                config,
                &shares,
                &marker_path,
                share_socket_path.as_deref(),
                uid,
                gid,
            );
            let msg = AgentMessage::Response {
                id,
                ok: true,
                payload: Some(AgentResponsePayload::Validation(report)),
                error_reason: None,
                error_message: None,
            };
            send_control_message(ctrl_fd, &msg, &[])
        }
        AgentRequestOp::CheckMounts { shares } => {
            let observed = inspect_shares(&shares);
            let msg = AgentMessage::Response {
                id,
                ok: true,
                payload: Some(AgentResponsePayload::Mounts { shares: observed }),
                error_reason: None,
                error_message: None,
            };
            send_control_message(ctrl_fd, &msg, &[])
        }
        AgentRequestOp::ProbeRoDisk { device } => {
            let (refused, detail) = probe_ro_disk_impl(&device);
            let msg = AgentMessage::Response {
                id,
                ok: true,
                payload: Some(AgentResponsePayload::ProbeRoDisk { refused, detail }),
                error_reason: None,
                error_message: None,
            };
            send_control_message(ctrl_fd, &msg, &[])
        }
        AgentRequestOp::Spawn {
            tree_id,
            argv,
            env,
            cwd,
            tty,
            terminal_size,
            stdin,
            uid,
            gid,
            has_shares,
            reattach,
            window_secs,
            session_expires_at_ms,
            session_idle_deadline_ms,
            job_timeout_ms,
        } => {
            if tree_state.active_trees.contains_key(&tree_id)
                || tree_state.kept_exits.contains_key(&tree_id)
            {
                return send_error_response(
                    ctrl_fd,
                    id,
                    "invalid_params",
                    format!("tree_id {tree_id} already active"),
                );
            }
            let deadlines = TreeDeadlines {
                reattach,
                window_secs,
                spawned_at: Instant::now(),
                job_timeout: job_timeout_ms.map(Duration::from_millis),
                session_expires_at_ms,
                session_idle_deadline_ms,
                control_lost_at: None,
            };
            let spec = SpawnJobSpec {
                argv,
                env,
                cwd,
                tty,
                terminal_size,
                stdin,
                uid,
                gid,
                has_shares,
            };
            match request_spawn_from_spawner(spawner_fd, &spec) {
                Ok((init_pid, init_ctl_fd, runtime_fds)) => {
                    let pty_master = if tty {
                        runtime_fds
                            .first()
                            .and_then(|fd| dup_cloexec(fd.as_raw_fd()).ok())
                    } else {
                        None
                    };
                    if config.vm_mode {
                        let Some(state) = vm_state else {
                            if init_pid > 1 {
                                // SAFETY: `init_pid` is a validated child init PID.
                                unsafe { libc::kill(init_pid, libc::SIGKILL) };
                            }
                            return send_error_response(
                                ctrl_fd,
                                id,
                                "environment_agent_protocol",
                                "missing VM boot state",
                            );
                        };
                        let streams =
                            match spawn_vm_stream_relays(state, &tree_id, tty, runtime_fds) {
                                Ok(s) => s,
                                Err(err) => {
                                    if init_pid > 1 {
                                        // SAFETY: `init_pid` is a validated child init PID.
                                        unsafe { libc::kill(init_pid, libc::SIGKILL) };
                                    }
                                    return send_error_response(
                                        ctrl_fd,
                                        id,
                                        "environment_agent_protocol",
                                        format!("failed to start stream relays: {err}"),
                                    );
                                }
                            };
                        let msg = AgentMessage::Response {
                            id,
                            ok: true,
                            payload: Some(AgentResponsePayload::Spawned {
                                tree_id: tree_id.clone(),
                                init_pid,
                                fd_count: 0,
                                streams,
                            }),
                            error_reason: None,
                            error_message: None,
                        };
                        tree_state.active_trees.insert(
                            tree_id,
                            ActiveTree {
                                init_pid,
                                init_ctl_fd,
                                pty_master,
                                kept_stdout_fd: None,
                                kept_stderr_fd: None,
                                suppress_kept_exit: false,
                                deadlines,
                            },
                        );
                        send_control_message(ctrl_fd, &msg, &[])
                    } else {
                        let (kept_stdout_fd, kept_stderr_fd) = if deadlines.reattach && !tty {
                            (
                                runtime_fds
                                    .first()
                                    .and_then(|fd| dup_cloexec(fd.as_raw_fd()).ok()),
                                runtime_fds
                                    .get(1)
                                    .and_then(|fd| dup_cloexec(fd.as_raw_fd()).ok()),
                            )
                        } else {
                            (None, None)
                        };
                        let fd_count = runtime_fds.len();
                        let raw_fds: Vec<RawFd> =
                            runtime_fds.iter().map(AsRawFd::as_raw_fd).collect();
                        let msg = AgentMessage::Response {
                            id,
                            ok: true,
                            payload: Some(AgentResponsePayload::Spawned {
                                tree_id: tree_id.clone(),
                                init_pid,
                                fd_count,
                                streams: Vec::new(),
                            }),
                            error_reason: None,
                            error_message: None,
                        };
                        tree_state.active_trees.insert(
                            tree_id,
                            ActiveTree {
                                init_pid,
                                init_ctl_fd,
                                pty_master,
                                kept_stdout_fd,
                                kept_stderr_fd,
                                suppress_kept_exit: false,
                                deadlines,
                            },
                        );
                        send_control_message(ctrl_fd, &msg, &raw_fds)
                    }
                }
                Err((reason, message)) => send_error_response(ctrl_fd, id, &reason, message),
            }
        }
        AgentRequestOp::Deadlines {
            tree_id,
            session_expires_at_ms,
            session_idle_deadline_ms,
        } => {
            if let Some(tree) = tree_state.active_trees.get_mut(&tree_id) {
                tree.deadlines.session_expires_at_ms = session_expires_at_ms;
                tree.deadlines.session_idle_deadline_ms = session_idle_deadline_ms;
            } else if !tree_state.kept_exits.contains_key(&tree_id) {
                return send_error_response(
                    ctrl_fd,
                    id,
                    "not_found",
                    format!("unknown tree_id {tree_id}"),
                );
            }
            let msg = AgentMessage::Response {
                id,
                ok: true,
                payload: Some(AgentResponsePayload::Ack),
                error_reason: None,
                error_message: None,
            };
            send_control_message(ctrl_fd, &msg, &[])
        }
        AgentRequestOp::Trees => {
            let (trees, fds) = tree_state.list_kept_trees_with_fds();
            let msg = AgentMessage::Response {
                id,
                ok: true,
                payload: Some(AgentResponsePayload::Trees(TreesResponse { trees })),
                error_reason: None,
                error_message: None,
            };
            send_control_message(ctrl_fd, &msg, &fds)
        }
        AgentRequestOp::AckExit { tree_id } => {
            tree_state.kept_exits.remove(&tree_id);
            let msg = AgentMessage::Response {
                id,
                ok: true,
                payload: Some(AgentResponsePayload::Ack),
                error_reason: None,
                error_message: None,
            };
            send_control_message(ctrl_fd, &msg, &[])
        }
        AgentRequestOp::Resize {
            tree_id,
            cols,
            rows,
        } => {
            let Some(tree) = tree_state.active_trees.get(&tree_id) else {
                return send_error_response(
                    ctrl_fd,
                    id,
                    "not_found",
                    format!("unknown tree_id {tree_id}"),
                );
            };
            if let Some(master) = &tree.pty_master {
                let ws = libc::winsize {
                    ws_row: rows,
                    ws_col: cols,
                    ws_xpixel: 0,
                    ws_ypixel: 0,
                };
                // SAFETY: `master` is an open PTY master fd and `ws` is a valid `winsize`.
                if unsafe { libc::ioctl(master.as_raw_fd(), libc::TIOCSWINSZ, &raw const ws) } != 0
                {
                    let err = io::Error::last_os_error();
                    return send_error_response(
                        ctrl_fd,
                        id,
                        "environment_agent_protocol",
                        format!("TIOCSWINSZ failed: {err}"),
                    );
                }
            }
            let msg = AgentMessage::Response {
                id,
                ok: true,
                payload: Some(AgentResponsePayload::Ack),
                error_reason: None,
                error_message: None,
            };
            send_control_message(ctrl_fd, &msg, &[])
        }
        AgentRequestOp::Signal { tree_id, signal } => {
            let Some(tree) = tree_state.active_trees.get(&tree_id) else {
                return send_error_response(
                    ctrl_fd,
                    id,
                    "not_found",
                    format!("unknown tree_id {tree_id}"),
                );
            };
            if let Ok(payload) = encode_payload(&InitControlMsg::Signal(signal)) {
                let _ = send_frame_with_fds(tree.init_ctl_fd.as_raw_fd(), &payload, &[]);
            }
            let msg = AgentMessage::Response {
                id,
                ok: true,
                payload: Some(AgentResponsePayload::Ack),
                error_reason: None,
                error_message: None,
            };
            send_control_message(ctrl_fd, &msg, &[])
        }
        AgentRequestOp::KillTree { tree_id } => {
            tree_state.kept_exits.remove(&tree_id);
            if let Some(tree) = tree_state.active_trees.get_mut(&tree_id) {
                tree.suppress_kept_exit = true;
                if tree.init_pid > 1 {
                    // SAFETY: `tree.init_pid` is a valid child init PID.
                    unsafe { libc::kill(tree.init_pid, libc::SIGKILL) };
                }
            }
            let msg = AgentMessage::Response {
                id,
                ok: true,
                payload: Some(AgentResponsePayload::Ack),
                error_reason: None,
                error_message: None,
            };
            send_control_message(ctrl_fd, &msg, &[])
        }
        AgentRequestOp::KillAllTrees => {
            tree_state.kept_exits.clear();
            for tree in tree_state.active_trees.values_mut() {
                tree.suppress_kept_exit = true;
                if tree.init_pid > 1 {
                    // SAFETY: `tree.init_pid` is a valid child init PID.
                    unsafe { libc::kill(tree.init_pid, libc::SIGKILL) };
                }
            }
            let msg = AgentMessage::Response {
                id,
                ok: true,
                payload: Some(AgentResponsePayload::Ack),
                error_reason: None,
                error_message: None,
            };
            send_control_message(ctrl_fd, &msg, &[])
        }
        AgentRequestOp::HeartbeatAck { utc_millis } => {
            sync_clock_if_drifted(utc_millis);
            Ok(())
        }
        AgentRequestOp::Shutdown => {
            tree_state.kill_all_and_clear();
            let msg = AgentMessage::Response {
                id,
                ok: true,
                payload: Some(AgentResponsePayload::Ack),
                error_reason: None,
                error_message: None,
            };
            let _ = send_control_message(ctrl_fd, &msg, &[]);
            if config.vm_mode {
                sync_and_poweroff();
            } else {
                std::process::exit(0);
            }
        }
    }
}

fn request_spawn_from_spawner(
    spawner_fd: RawFd,
    spec: &SpawnJobSpec,
) -> Result<(libc::pid_t, OwnedFd, Vec<OwnedFd>), (String, String)> {
    let payload = encode_payload(&SpawnerRequest::Spawn(spec.clone()))
        .map_err(|e| ("environment_agent_protocol".to_string(), e.to_string()))?;
    send_frame_with_fds(spawner_fd, &payload, &[])
        .map_err(|e| ("environment_agent_protocol".to_string(), e.to_string()))?;

    let (reply_bytes, mut fds) = recv_frame_with_fds(spawner_fd, 4)
        .map_err(|e| ("environment_agent_protocol".to_string(), e.to_string()))?;
    let reply: SpawnerReply = decode_frame(&reply_bytes)
        .map_err(|e| ("environment_agent_protocol".to_string(), e.to_string()))?;

    match reply {
        SpawnerReply::Ok {
            init_pid,
            runtime_fd_count,
        } => {
            if fds.len() != 1 + runtime_fd_count {
                return Err((
                    "environment_agent_protocol".to_string(),
                    format!(
                        "spawner returned {} fds, expected {}",
                        fds.len(),
                        1 + runtime_fd_count
                    ),
                ));
            }
            let init_ctl_fd = fds.remove(0);
            Ok((init_pid as libc::pid_t, init_ctl_fd, fds))
        }
        SpawnerReply::Error { reason, message } => Err((reason, message)),
    }
}

// ---------------------------------------------------------------------------
// Instance validation checks 1-10
// ---------------------------------------------------------------------------

#[allow(clippy::too_many_arguments)]
fn run_validation(
    spawner_fd: RawFd,
    spawner_pid: libc::pid_t,
    config: &AgentConfig,
    shares: &[ShareCheckSpec],
    marker_path: &str,
    share_socket_path: Option<&str>,
    uid: u32,
    gid: u32,
) -> ValidationReport {
    let observed_shares = inspect_shares(shares);
    let (lo_only, connect_errno) = check_network();
    let (pid1_ok, pid_ns_inode) = check_pid1();
    let marker_absent = check_marker(marker_path);
    let landlock_active = landlock_abi_v9_available();

    let has_shares = !shares.is_empty() || share_socket_path.is_some();
    let probe = run_self_check_probe(spawner_fd, config, share_socket_path, uid, gid, has_shares);
    let daemon_killed =
        run_self_check_daemon(spawner_fd, spawner_pid, config, uid, gid, has_shares);

    let mut failed_check = None;

    // Checks 1 & 2: share identities, flags, and submounts.
    for (spec, obs) in shares.iter().zip(observed_shares.iter()) {
        if !obs.exists || !obs.mount_found {
            failed_check.get_or_insert_with(|| "share_mount".to_string());
            break;
        }
        if let Some(expected) = &spec.expected_identity
            && obs.identity_token.as_ref() != Some(expected)
        {
            failed_check.get_or_insert_with(|| "share_identity".to_string());
            break;
        }
        if (!spec.writable && !obs.read_only) || !obs.nodev || !obs.nosuid {
            failed_check.get_or_insert_with(|| "share_flags".to_string());
            break;
        }
        if !obs.unexpected_submounts.is_empty() {
            failed_check.get_or_insert_with(|| "share_submount".to_string());
            break;
        }
    }

    // Check 3: network isolation (lo only + ENETUNREACH).
    if failed_check.is_none() && (!lo_only || connect_errno != Some(libc::ENETUNREACH)) {
        failed_check = Some("network_none".to_string());
    }

    // Check 4: PID 1 & PID namespace (V3 in VM mode).
    if failed_check.is_none() && (!pid1_ok || (!config.vm_mode && pid_ns_inode.is_none())) {
        failed_check = Some("pid_namespace".to_string());
    }

    // Check 5: host marker absent (dropped in VM mode).
    if failed_check.is_none() && !config.vm_mode && !marker_absent {
        failed_check = Some("host_marker_absent".to_string());
    }

    // Check 6: tree capabilities, no_new_privs, PID ns, masked /proc.
    if failed_check.is_none()
        && (!probe.caps_zero || !probe.no_new_privs || !probe.pid_ns_isolated || !probe.proc_masked)
    {
        failed_check = Some("tree_isolation".to_string());
    }

    // Check 7: tree seccomp rules.
    if failed_check.is_none() && !probe.seccomp_enforced {
        failed_check = Some("tree_seccomp".to_string());
    }

    // Check 8: tree Unix socket blocked against share socket.
    if failed_check.is_none() && !probe.unix_socket_blocked {
        failed_check = Some("tree_unix_socket".to_string());
    }

    // Check 9: killing tree init kills setsid daemon.
    if failed_check.is_none() && !daemon_killed {
        failed_check = Some("tree_daemon_kill".to_string());
    }

    // Check 10: clean stdio-only descriptors.
    if failed_check.is_none() && !probe.fds_clean {
        failed_check = Some("tree_fds_clean".to_string());
    }

    let (
        devices,
        kernel_version,
        proc_modules_present,
        agent_is_pid1,
        tree_dev_entries,
        tree_sys_empty,
        tree_proc_cmdline_empty,
    ) = if config.vm_mode {
        let devices = list_vm_bus_devices(config.vm_bus);
        let kernel_version = fs::read_to_string("/proc/version")
            .ok()
            .map(|s| s.trim().to_string());
        let proc_modules_present = Path::new("/proc/modules").exists();
        let vm_view = run_self_check_vm_view(spawner_fd, config, uid, gid, has_shares);

        if failed_check.is_none() && proc_modules_present {
            failed_check = Some("vm_kernel_modules".to_string());
        }
        if failed_check.is_none() && !vm_view.sys_empty {
            failed_check = Some("vm_tree_sys".to_string());
        }
        if failed_check.is_none() && !vm_view.proc_cmdline_empty {
            failed_check = Some("vm_tree_proc_cmdline".to_string());
        }

        (
            Some(devices),
            kernel_version,
            Some(proc_modules_present),
            Some(pid1_ok),
            Some(vm_view.dev_entries),
            Some(vm_view.sys_empty),
            Some(vm_view.proc_cmdline_empty),
        )
    } else {
        (None, None, None, None, None, None, None)
    };

    ValidationReport {
        pid1_ok,
        pid_ns_inode,
        shares: observed_shares,
        lo_only,
        connect_errno,
        marker_absent,
        tree_caps_zero: probe.caps_zero,
        tree_no_new_privs: probe.no_new_privs,
        tree_pid_ns_isolated: probe.pid_ns_isolated,
        tree_proc_masked: probe.proc_masked,
        tree_seccomp_enforced: probe.seccomp_enforced,
        tree_unix_socket_blocked: probe.unix_socket_blocked,
        tree_daemon_killed: daemon_killed,
        tree_fds_clean: probe.fds_clean,
        landlock_active,
        failed_check,
        devices,
        kernel_version,
        proc_modules_present,
        agent_is_pid1,
        tree_dev_entries,
        tree_sys_empty,
        tree_proc_cmdline_empty,
    }
}

/// List the class of every device on the VM bus (RFC 0008 §10 V1).
///
/// A device directory name is a per-boot instance id, so the class comes from a sysfs
/// attribute: `class_id` (the VMBus interface type GUID, which for a Hyper-V socket is the
/// service GUID of its port) or `device` (the virtio device id, such as `0x0002` for a
/// block device). A device whose class cannot be read is reported as
/// `unreadable:<instance>`, which no allow-list holds.
fn list_vm_bus_devices(bus: Option<VmBusKind>) -> Vec<String> {
    let (dir, attr) = match bus {
        Some(VmBusKind::Vmbus) => ("/sys/bus/vmbus/devices", "class_id"),
        Some(VmBusKind::Virtio) | None => ("/sys/bus/virtio/devices", "device"),
    };
    let mut devices = Vec::new();
    if let Ok(entries) = fs::read_dir(dir) {
        for entry in entries.flatten() {
            let class = fs::read_to_string(entry.path().join(attr))
                .ok()
                .and_then(|raw| normalize_bus_device_class(&raw));
            devices.push(
                class.unwrap_or_else(|| {
                    format!("unreadable:{}", entry.file_name().to_string_lossy())
                }),
            );
        }
    }
    devices.sort();
    devices
}

/// Normalize a sysfs device class: trim, strip GUID braces, lowercase.
fn normalize_bus_device_class(raw: &str) -> Option<String> {
    let class = raw
        .trim()
        .trim_start_matches('{')
        .trim_end_matches('}')
        .to_ascii_lowercase();
    (!class.is_empty()).then_some(class)
}

fn run_self_check_vm_view(
    spawner_fd: RawFd,
    config: &AgentConfig,
    uid: u32,
    gid: u32,
    has_shares: bool,
) -> SelfCheckVmViewOutput {
    let default_fail = SelfCheckVmViewOutput {
        dev_entries: Vec::new(),
        sys_empty: false,
        proc_cmdline_empty: false,
    };

    let spec = SpawnJobSpec {
        argv: vec![
            config.self_exe.clone(),
            "--self-check".to_string(),
            "vm-view".to_string(),
        ],
        env: Vec::new(),
        cwd: "/".to_string(),
        tty: false,
        terminal_size: None,
        stdin: false,
        uid,
        gid,
        has_shares,
    };

    let Ok((_init_pid, init_ctl_fd, fds)) = request_spawn_from_spawner(spawner_fd, &spec) else {
        return default_fail;
    };
    let Some(stdout_fd) = fds.into_iter().next() else {
        return default_fail;
    };
    let mut stdout_file = fs::File::from(stdout_fd);
    let mut output = String::new();
    let _ = stdout_file.read_to_string(&mut output);
    let _ = recv_frame_with_fds(init_ctl_fd.as_raw_fd(), 0);

    serde_json::from_str::<SelfCheckVmViewOutput>(output.trim()).unwrap_or(default_fail)
}

struct MountInfoEntry {
    mount_point: String,
    mount_opts: Vec<String>,
    super_opts: Vec<String>,
}

fn parse_mountinfo() -> Vec<MountInfoEntry> {
    let Ok(text) = fs::read_to_string("/proc/self/mountinfo") else {
        return Vec::new();
    };
    let mut entries = Vec::new();
    for line in text.lines() {
        let mut fields = line.split(' ');
        let Some(mount_point_raw) = fields.nth(4) else {
            continue;
        };
        let Some(mount_opts_raw) = fields.next() else {
            continue;
        };
        if !fields.any(|f| f == "-") {
            continue;
        }
        let _fstype = fields.next();
        let _source = fields.next();
        let Some(super_opts_raw) = fields.next() else {
            continue;
        };
        let mount_point = unescape_mount_path(mount_point_raw);
        let mount_opts = mount_opts_raw.split(',').map(str::to_string).collect();
        let super_opts = super_opts_raw.split(',').map(str::to_string).collect();
        entries.push(MountInfoEntry {
            mount_point,
            mount_opts,
            super_opts,
        });
    }
    entries
}

fn unescape_mount_path(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut idx = 0;
    while idx < bytes.len() {
        if bytes[idx] == b'\\' && idx + 3 < bytes.len() {
            let d0 = bytes[idx + 1];
            let d1 = bytes[idx + 2];
            let d2 = bytes[idx + 3];
            if (b'0'..=b'3').contains(&d0)
                && (b'0'..=b'7').contains(&d1)
                && (b'0'..=b'7').contains(&d2)
            {
                let val = ((d0 - b'0') << 6) | ((d1 - b'0') << 3) | (d2 - b'0');
                out.push(val);
                idx += 4;
                continue;
            }
        }
        out.push(bytes[idx]);
        idx += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn normalize_mount_path(path: &str) -> String {
    if path == "/" {
        "/".to_string()
    } else {
        path.trim_end_matches('/').to_string()
    }
}

fn inspect_shares(shares: &[ShareCheckSpec]) -> Vec<ObservedShare> {
    let mounts = parse_mountinfo();
    let declared: Vec<String> = shares
        .iter()
        .map(|s| normalize_mount_path(&s.container_path))
        .collect();

    shares
        .iter()
        .map(|spec| {
            let target = normalize_mount_path(&spec.container_path);
            let meta = fs::symlink_metadata(&target);
            let (exists, dev, ino, identity_token) = match meta {
                Ok(m) => {
                    let d = m.dev();
                    let i = m.ino();
                    (true, Some(d), Some(i), Some(format!("{d}:{i}")))
                }
                Err(_) => (false, None, None, None),
            };

            let mount_entry = mounts.iter().rfind(|m| m.mount_point == target);
            let (mount_found, read_only, nodev, nosuid) = match mount_entry {
                Some(entry) => {
                    let ro = entry.mount_opts.iter().any(|o| o == "ro")
                        || entry.super_opts.iter().any(|o| o == "ro");
                    let nd = entry.mount_opts.iter().any(|o| o == "nodev");
                    let ns = entry.mount_opts.iter().any(|o| o == "nosuid");
                    (true, ro, nd, ns)
                }
                None => (false, false, false, false),
            };

            let prefix = if target == "/" {
                "/".to_string()
            } else {
                format!("{target}/")
            };
            let mut unexpected_submounts = Vec::new();
            for m in &mounts {
                if m.mount_point != target
                    && m.mount_point.starts_with(&prefix)
                    && !declared.iter().any(|d| d == &m.mount_point)
                {
                    unexpected_submounts.push(m.mount_point.clone());
                }
            }

            ObservedShare {
                container_path: spec.container_path.clone(),
                exists,
                dev,
                ino,
                identity_token,
                read_only,
                nodev,
                nosuid,
                unexpected_submounts,
                mount_found,
            }
        })
        .collect()
}

fn check_network() -> (bool, Option<i32>) {
    let mut saw_lo = false;
    let mut saw_other = false;
    if let Ok(entries) = fs::read_dir("/sys/class/net") {
        for entry in entries.flatten() {
            let name = entry.file_name();
            if name == "lo" {
                saw_lo = true;
            } else {
                saw_other = true;
            }
        }
    } else {
        saw_other = true;
    }
    let lo_only = saw_lo && !saw_other;

    let connect_errno = {
        // SAFETY: creating a plain AF_INET TCP socket for connectivity check.
        let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) };
        if fd < 0 {
            Some(
                io::Error::last_os_error()
                    .raw_os_error()
                    .unwrap_or(libc::EPERM),
            )
        } else {
            // SAFETY: `fd` is owned and closed automatically on drop.
            let _owned = unsafe { OwnedFd::from_raw_fd(fd) };
            // SAFETY: `sockaddr_in` is POD where zeroed bytes are valid.
            let mut addr: libc::sockaddr_in = unsafe { std::mem::zeroed() };
            addr.sin_family = libc::AF_INET as libc::sa_family_t;
            addr.sin_port = 9u16.to_be();
            addr.sin_addr = libc::in_addr {
                s_addr: u32::from_ne_bytes([192, 0, 2, 1]),
            };
            // SAFETY: `fd` is open and `addr` is initialized `sockaddr_in`.
            let rc = unsafe {
                libc::connect(
                    fd,
                    (&raw const addr).cast::<libc::sockaddr>(),
                    std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
                )
            };
            if rc == 0 {
                None
            } else {
                io::Error::last_os_error().raw_os_error()
            }
        }
    };

    (lo_only, connect_errno)
}

fn check_pid1() -> (bool, Option<String>) {
    // SAFETY: `getpid(2)` has no preconditions.
    let pid1_ok = unsafe { libc::getpid() } == 1;
    let pid_ns_inode = fs::read_link("/proc/1/ns/pid")
        .ok()
        .map(|p| p.to_string_lossy().into_owned());
    (pid1_ok, pid_ns_inode)
}

fn check_marker(marker_path: &str) -> bool {
    matches!(
        fs::symlink_metadata(marker_path),
        Err(err) if err.kind() == io::ErrorKind::NotFound
    )
}

fn run_self_check_probe(
    spawner_fd: RawFd,
    config: &AgentConfig,
    share_socket_path: Option<&str>,
    uid: u32,
    gid: u32,
    has_shares: bool,
) -> SelfCheckProbeOutput {
    let default_fail = SelfCheckProbeOutput {
        caps_zero: false,
        no_new_privs: false,
        pid_ns_isolated: false,
        proc_masked: false,
        seccomp_enforced: false,
        unix_socket_blocked: false,
        fds_clean: false,
    };

    let mut argv = vec![
        config.self_exe.clone(),
        "--self-check".to_string(),
        "probe".to_string(),
    ];
    if let Some(sock) = share_socket_path {
        argv.push(sock.to_string());
    }

    let spec = SpawnJobSpec {
        argv,
        env: Vec::new(),
        cwd: "/".to_string(),
        tty: false,
        terminal_size: None,
        stdin: false,
        uid,
        gid,
        has_shares,
    };

    let Ok((_init_pid, init_ctl_fd, fds)) = request_spawn_from_spawner(spawner_fd, &spec) else {
        return default_fail;
    };
    if fds.len() < 2 {
        return default_fail;
    }
    let mut iter = fds.into_iter();
    let Some(stdout_fd) = iter.next() else {
        return default_fail;
    };
    let _stderr_fd = iter.next();

    let mut stdout_file = fs::File::from(stdout_fd);
    let mut output = String::new();
    let _ = stdout_file.read_to_string(&mut output);
    let _ = recv_frame_with_fds(init_ctl_fd.as_raw_fd(), 0);

    serde_json::from_str::<SelfCheckProbeOutput>(output.trim()).unwrap_or(default_fail)
}

fn run_self_check_daemon(
    spawner_fd: RawFd,
    spawner_pid: libc::pid_t,
    config: &AgentConfig,
    uid: u32,
    gid: u32,
    has_shares: bool,
) -> bool {
    let spec = SpawnJobSpec {
        argv: vec![
            config.self_exe.clone(),
            "--self-check".to_string(),
            "daemon".to_string(),
        ],
        env: Vec::new(),
        cwd: "/".to_string(),
        tty: false,
        terminal_size: None,
        stdin: false,
        uid,
        gid,
        has_shares,
    };

    let Ok((init_pid, init_ctl_fd, fds)) = request_spawn_from_spawner(spawner_fd, &spec) else {
        return false;
    };
    if fds.len() < 2 {
        if init_pid > 1 {
            // SAFETY: `init_pid` is a validated child init PID.
            unsafe { libc::kill(init_pid, libc::SIGKILL) };
        }
        return false;
    }
    let mut iter = fds.into_iter();
    let Some(stdout_fd) = iter.next() else {
        return false;
    };
    let _stderr_fd = iter.next();

    let stdout_file = fs::File::from(stdout_fd);
    let mut reader = BufReader::new(stdout_file);
    let mut line = String::new();
    let ready = reader.read_line(&mut line).is_ok() && line.trim() == "DAEMON_READY";
    drop(reader);

    let descendants = if ready {
        collect_descendant_pids(init_pid)
    } else {
        Vec::new()
    };
    let saw_daemon = ready && descendants.len() >= 2;

    if init_pid > 1 {
        // SAFETY: `init_pid` is a validated child init PID.
        unsafe { libc::kill(init_pid, libc::SIGKILL) };
    }
    let _ = recv_frame_with_fds(init_ctl_fd.as_raw_fd(), 0);
    drop(init_ctl_fd);

    let deadline = Instant::now() + Duration::from_millis(500);
    let mut all_gone = false;
    while Instant::now() < deadline {
        reap_zombies(spawner_pid);
        if descendants
            .iter()
            .all(|pid| !Path::new(&format!("/proc/{pid}")).exists())
        {
            all_gone = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(5));
    }

    saw_daemon && all_gone
}

fn collect_descendant_pids(root_pid: libc::pid_t) -> Vec<libc::pid_t> {
    let mut children_map: HashMap<libc::pid_t, Vec<libc::pid_t>> = HashMap::new();
    if let Ok(entries) = fs::read_dir("/proc") {
        for entry in entries.flatten() {
            let name = entry.file_name();
            let Some(name_str) = name.to_str() else {
                continue;
            };
            let Ok(pid) = name_str.parse::<libc::pid_t>() else {
                continue;
            };
            if let Ok(status) = fs::read_to_string(entry.path().join("status")) {
                for line in status.lines() {
                    if let Some(rest) = line.strip_prefix("PPid:")
                        && let Ok(ppid) = rest.trim().parse::<libc::pid_t>()
                    {
                        children_map.entry(ppid).or_default().push(pid);
                        break;
                    }
                }
            }
        }
    }

    let mut result = Vec::new();
    let mut stack = vec![root_pid];
    while let Some(cur) = stack.pop() {
        if let Some(kids) = children_map.get(&cur) {
            for &kid in kids {
                result.push(kid);
                stack.push(kid);
            }
        }
    }
    result
}

/// Entrypoint for `--self-check` helper trees spawned through the spawner/init/seccomp path.
pub fn run_self_check(mode: &str, share_socket_path: Option<&str>) -> i32 {
    match mode {
        "probe" => {
            let report = SelfCheckProbeOutput {
                caps_zero: self_check_caps_zero(),
                no_new_privs: self_check_no_new_privs(),
                // SAFETY: `getpid` and `getppid` are always safe.
                pid_ns_isolated: unsafe { libc::getpid() == 2 && libc::getppid() == 1 },
                proc_masked: self_check_proc_masked(),
                seccomp_enforced: self_check_seccomp(),
                unix_socket_blocked: self_check_unix_socket(share_socket_path),
                fds_clean: self_check_fds_clean(),
            };
            if let Ok(json) = serde_json::to_string(&report) {
                println!("{json}");
                0
            } else {
                1
            }
        }
        "daemon" => {
            // SAFETY: `fork` in single-threaded helper process.
            let pid = unsafe { libc::fork() };
            if pid < 0 {
                return 1;
            }
            if pid == 0 {
                // SAFETY: `setsid` creates a new session in the grandchild daemon.
                unsafe { libc::setsid() };
                println!("DAEMON_READY");
                let _ = io::stdout().flush();
                loop {
                    std::thread::sleep(Duration::from_secs(60));
                }
            }
            loop {
                std::thread::sleep(Duration::from_secs(60));
            }
        }
        "ro-disk" => {
            let device = share_socket_path.unwrap_or("/dev/sda");
            self_check_ro_disk(device)
        }
        "vm-view" => {
            let mut dev_entries = Vec::new();
            if let Ok(entries) = fs::read_dir("/dev") {
                for entry in entries.flatten() {
                    if let Some(name) = entry.file_name().to_str() {
                        dev_entries.push(name.to_string());
                    }
                }
            }
            dev_entries.sort();

            let sys_empty = match fs::read_dir("/sys") {
                Ok(mut rd) => rd.next().is_none(),
                Err(e) if e.kind() == io::ErrorKind::NotFound => true,
                Err(_) => false,
            };

            let proc_cmdline_empty = match fs::read("/proc/cmdline") {
                Ok(bytes) => bytes.is_empty(),
                Err(e) if e.kind() == io::ErrorKind::NotFound => true,
                Err(_) => false,
            };

            let view = SelfCheckVmViewOutput {
                dev_entries,
                sys_empty,
                proc_cmdline_empty,
            };
            if let Ok(json) = serde_json::to_string(&view) {
                println!("{json}");
                0
            } else {
                1
            }
        }
        _ => 2,
    }
}

fn self_check_ro_disk(device: &str) -> i32 {
    let (refused, _) = probe_ro_disk_impl(device);
    if refused { 0 } else { 1 }
}

fn probe_ro_disk_impl(device: &str) -> (bool, String) {
    use std::ffi::CString;

    const BLKROSET: libc::c_ulong = 0x125d;
    const SG_IO: libc::c_ulong = 0x2285;
    const SG_DXFER_TO_DEV: libc::c_int = -2;

    #[repr(C)]
    struct SgIoHdr {
        interface_id: libc::c_int,
        dxfer_direction: libc::c_int,
        cmd_len: u8,
        mx_sb_len: u8,
        iovec_count: u16,
        dxfer_len: libc::c_uint,
        dxferp: *mut libc::c_void,
        cmdp: *mut u8,
        sbp: *mut u8,
        timeout: libc::c_uint,
        flags: libc::c_uint,
        pack_id: libc::c_int,
        usr_ptr: *mut libc::c_void,
        status: u8,
        masked_status: u8,
        msg_status: u8,
        sb_len_wr: u8,
        host_status: u16,
        driver_status: u16,
        resid: libc::c_int,
        duration: libc::c_uint,
        info: libc::c_uint,
    }

    let Ok(c_dev) = CString::new(device) else {
        return (false, format!("invalid device path {device:?}"));
    };

    // SAFETY: `c_dev` is a valid NUL-terminated path.
    let mut fd = unsafe { libc::open(c_dev.as_ptr(), libc::O_RDWR | libc::O_NONBLOCK) };
    if fd < 0 {
        // Root with CAP_SYS_RAWIO can issue BLKROSET and SG_IO on O_RDONLY;
        // never short-circuit on O_RDWR EROFS/EACCES.
        // SAFETY: `c_dev` is a valid NUL-terminated path.
        fd = unsafe { libc::open(c_dev.as_ptr(), libc::O_RDONLY | libc::O_NONBLOCK) };
        if fd < 0 {
            let err = std::io::Error::last_os_error();
            return (false, format!("open({device}) failed: {err}"));
        }
    }

    let ro_val: libc::c_int = 0;
    // SAFETY: `fd` is a valid open file descriptor and `ro_val` is a valid `c_int`.
    let _ = unsafe { libc::ioctl(fd, BLKROSET as _, &ro_val) };

    let mut data = [0u8; 512];
    let mut cdb = [0x2au8, 0, 0, 0, 0, 0, 0, 0, 1, 0];
    let mut sense = [0u8; 32];
    let mut hdr = SgIoHdr {
        interface_id: b'S' as libc::c_int,
        dxfer_direction: SG_DXFER_TO_DEV,
        cmd_len: cdb.len() as u8,
        mx_sb_len: sense.len() as u8,
        iovec_count: 0,
        dxfer_len: data.len() as libc::c_uint,
        dxferp: data.as_mut_ptr().cast(),
        cmdp: cdb.as_mut_ptr(),
        sbp: sense.as_mut_ptr(),
        timeout: 5000,
        flags: 0,
        pack_id: 0,
        usr_ptr: std::ptr::null_mut(),
        status: 0,
        masked_status: 0,
        msg_status: 0,
        sb_len_wr: 0,
        host_status: 0,
        driver_status: 0,
        resid: 0,
        duration: 0,
        info: 0,
    };

    // SAFETY: `fd` is an open block device fd and `hdr` points to valid stack buffers.
    let rc = unsafe { libc::ioctl(fd, SG_IO as _, &mut hdr) };
    let ioctl_err = if rc < 0 {
        Some(std::io::Error::last_os_error())
    } else {
        None
    };
    // SAFETY: `fd` is valid and owned here.
    unsafe { libc::close(fd) };

    if let Some(err) = ioctl_err {
        return (
            true,
            format!("SG_IO WRITE(10) ioctl refused on {device}: {err}"),
        );
    }
    if hdr.status != 0 || hdr.host_status != 0 || hdr.driver_status != 0 {
        return (
            true,
            format!(
                "SG_IO WRITE(10) refused on {device}: status={} host_status={} driver_status={}",
                hdr.status, hdr.host_status, hdr.driver_status
            ),
        );
    }
    (
        false,
        format!("SG_IO WRITE(10) succeeded unexpectedly on {device}"),
    )
}

fn self_check_caps_zero() -> bool {
    let Ok(status) = fs::read_to_string("/proc/self/status") else {
        return false;
    };
    let mut seen = [false; 5];
    let prefixes = ["CapInh:", "CapPrm:", "CapEff:", "CapBnd:", "CapAmb:"];
    for line in status.lines() {
        for (idx, prefix) in prefixes.iter().enumerate() {
            if let Some(rest) = line.strip_prefix(prefix) {
                let Ok(val) = u64::from_str_radix(rest.trim(), 16) else {
                    return false;
                };
                if val != 0 {
                    return false;
                }
                seen[idx] = true;
            }
        }
    }
    seen.into_iter().all(|s| s)
}

fn self_check_no_new_privs() -> bool {
    let Ok(status) = fs::read_to_string("/proc/self/status") else {
        return false;
    };
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("NoNewPrivs:") {
            return rest.trim() == "1";
        }
    }
    false
}

fn self_check_proc_masked() -> bool {
    let entries = parse_mountinfo();
    for &path_str in MASKED_PROC_PATHS {
        let meta = match fs::symlink_metadata(path_str) {
            Ok(m) => m,
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(_) => return false,
        };
        let has_mount = entries
            .iter()
            .any(|e| normalize_mount_path(&e.mount_point) == path_str);
        if !has_mount {
            return false;
        }
        if meta.is_dir() {
            let Ok(mut rd) = fs::read_dir(path_str) else {
                return false;
            };
            if rd.next().is_some() {
                return false;
            }
        } else {
            let Ok(mut f) = fs::File::open(path_str) else {
                return false;
            };
            let mut buf = [0u8; 16];
            if !matches!(f.read(&mut buf), Ok(0)) {
                return false;
            }
        }
    }
    true
}

fn self_check_seccomp() -> bool {
    let check_socket_eperm = |domain: libc::c_int, ty: libc::c_int, proto: libc::c_int| -> bool {
        // SAFETY: testing blocked socket creation.
        let fd = unsafe { libc::socket(domain, ty, proto) };
        if fd >= 0 {
            // SAFETY: close unexpected fd.
            unsafe { libc::close(fd) };
            return false;
        }
        io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
    };

    let vsock_blocked = check_socket_eperm(libc::AF_VSOCK, libc::SOCK_STREAM, 0);
    let packet_blocked = check_socket_eperm(libc::AF_PACKET, libc::SOCK_RAW, 0);
    let audit_blocked = check_socket_eperm(libc::AF_NETLINK, libc::SOCK_RAW, NETLINK_AUDIT);

    // SAFETY: `unshare(CLONE_NEWUSER)` must fail with `EPERM` under seccomp.
    let unshare_rc = unsafe { libc::unshare(libc::CLONE_NEWUSER) };
    let unshare_blocked = if unshare_rc == 0 {
        false
    } else {
        io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
    };

    vsock_blocked && packet_blocked && audit_blocked && unshare_blocked
}

fn self_check_unix_socket(share_socket_path: Option<&str>) -> bool {
    let Some(path) = share_socket_path else {
        return true;
    };
    // SAFETY: testing `AF_UNIX` socket creation/connection against share socket.
    let fd = unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) };
    if fd < 0 {
        return matches!(
            io::Error::last_os_error().raw_os_error(),
            Some(libc::EPERM | libc::EACCES)
        );
    }
    // SAFETY: `fd` is owned and closed on drop.
    let _owned = unsafe { OwnedFd::from_raw_fd(fd) };
    let Ok(cpath) = CString::new(path) else {
        return false;
    };
    let bytes = cpath.as_bytes_with_nul();
    // SAFETY: `sockaddr_un` is POD where zeroed bytes are valid.
    let mut addr: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    if bytes.len() > addr.sun_path.len() {
        return false;
    }
    addr.sun_family = libc::AF_UNIX as libc::sa_family_t;
    for (idx, &b) in bytes.iter().enumerate() {
        addr.sun_path[idx] = b as libc::c_char;
    }
    let len = std::mem::offset_of!(libc::sockaddr_un, sun_path) + bytes.len();
    // SAFETY: `fd` is open and `addr` holds a NUL-terminated path within `sun_path`.
    let rc = unsafe {
        libc::connect(
            fd,
            (&raw const addr).cast::<libc::sockaddr>(),
            len as libc::socklen_t,
        )
    };
    if rc == 0 {
        return false;
    }
    matches!(
        io::Error::last_os_error().raw_os_error(),
        Some(libc::EACCES | libc::EPERM)
    )
}

fn self_check_fds_clean() -> bool {
    let Ok(cdir) = CString::new("/proc/self/fd") else {
        return false;
    };
    // SAFETY: `cdir` is NUL-terminated.
    let dir = unsafe { libc::opendir(cdir.as_ptr()) };
    if dir.is_null() {
        return false;
    }
    // SAFETY: `dir` is a valid non-null `DIR*`.
    let dir_fd = unsafe { libc::dirfd(dir) };
    let mut clean = true;
    loop {
        // SAFETY: `dir` is valid and owned by this function.
        let entry = unsafe { libc::readdir(dir) };
        if entry.is_null() {
            break;
        }
        // SAFETY: `d_name` is a NUL-terminated C string inside `dirent`.
        let name = unsafe { CStr::from_ptr((*entry).d_name.as_ptr()) };
        let Ok(name_str) = name.to_str() else {
            clean = false;
            break;
        };
        if name_str == "." || name_str == ".." {
            continue;
        }
        let Ok(fd_num) = name_str.parse::<libc::c_int>() else {
            clean = false;
            break;
        };
        if fd_num != 0 && fd_num != 1 && fd_num != 2 && fd_num != dir_fd {
            clean = false;
            break;
        }
    }
    // SAFETY: `dir` is valid and closed once here.
    unsafe { libc::closedir(dir) };
    clean
}

// ---------------------------------------------------------------------------
// Spawner process & per-tree clone(CLONE_NEWPID | CLONE_NEWNS | SIGCHLD) init
// ---------------------------------------------------------------------------

fn start_spawner_process() -> io::Result<(OwnedFd, libc::pid_t)> {
    start_spawner_process_with_mode(false, 0)
}

pub(crate) fn start_spawner_process_with_mode(
    vm_mode: bool,
    vm_memory_bytes: u64,
) -> io::Result<(OwnedFd, libc::pid_t)> {
    let mut pair = [-1i32; 2];
    // SAFETY: `pair` points to writable 2-element stack storage.
    if unsafe {
        libc::socketpair(
            libc::AF_UNIX,
            libc::SOCK_STREAM | libc::SOCK_CLOEXEC,
            0,
            pair.as_mut_ptr(),
        )
    } != 0
    {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `socketpair` returned two newly opened descriptors.
    let agent_fd = unsafe { OwnedFd::from_raw_fd(pair[0]) };
    let spawner_fd = unsafe { OwnedFd::from_raw_fd(pair[1]) };

    // SAFETY: `fork()` called before starting worker threads in PID 1.
    let pid = unsafe { libc::fork() };
    if pid < 0 {
        return Err(io::Error::last_os_error());
    }
    if pid == 0 {
        drop(agent_fd);
        let code = run_spawner_process(spawner_fd, vm_mode, vm_memory_bytes);
        // SAFETY: child process exits without unwinding into parent handlers.
        unsafe { libc::_exit(code) };
    }

    drop(spawner_fd);
    let mut ready_buf = [0u8; 1];
    // SAFETY: waiting for spawner initialization byte.
    let n = unsafe {
        libc::read(
            agent_fd.as_raw_fd(),
            ready_buf.as_mut_ptr().cast::<libc::c_void>(),
            1,
        )
    };
    if n != 1 || ready_buf[0] != 1 {
        return Err(io::Error::other("spawner failed to initialize"));
    }

    Ok((agent_fd, pid))
}

fn run_spawner_process(cmd_fd: OwnedFd, vm_mode: bool, vm_memory_bytes: u64) -> i32 {
    let Ok(sigchld_r) = install_sigchld_pipe() else {
        return 1;
    };
    let landlock_active = match build_resolve_unix_ruleset() {
        Ok(ResolveUnixSupport::Supported(rs)) => {
            if rs.apply().is_err() {
                return 1;
            }
            true
        }
        Ok(ResolveUnixSupport::Unsupported) => false,
        Err(_) => return 1,
    };

    let Ok(seccomp_allow_unix) = build_env_tree_seccomp(true) else {
        return 1;
    };
    let Ok(seccomp_deny_unix) = build_env_tree_seccomp(false) else {
        return 1;
    };

    let empty_dir = ensure_empty_ro_dir();

    // Signal agent that spawner setup succeeded.
    let ready = [1u8; 1];
    // SAFETY: `cmd_fd` is open and `ready` is 1 byte.
    if unsafe { libc::write(cmd_fd.as_raw_fd(), ready.as_ptr().cast::<libc::c_void>(), 1) } != 1 {
        return 1;
    }

    let raw_cmd_fd = cmd_fd.as_raw_fd();
    let raw_sig_fd = sigchld_r.as_raw_fd();
    loop {
        reap_all_children();
        drain_pipe(raw_sig_fd);

        let mut pfds = [
            libc::pollfd {
                fd: raw_cmd_fd,
                events: libc::POLLIN,
                revents: 0,
            },
            libc::pollfd {
                fd: raw_sig_fd,
                events: libc::POLLIN,
                revents: 0,
            },
        ];
        // SAFETY: `pfds` points to 2 valid `pollfd` entries.
        let rc = unsafe { libc::poll(pfds.as_mut_ptr(), 2, -1) };
        if rc < 0 {
            if io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            break;
        }
        if (pfds[1].revents & libc::POLLIN) != 0 {
            drain_pipe(raw_sig_fd);
            reap_all_children();
        }
        if (pfds[0].revents & (libc::POLLHUP | libc::POLLERR | libc::POLLNVAL)) != 0
            && (pfds[0].revents & libc::POLLIN) == 0
        {
            break;
        }
        if (pfds[0].revents & libc::POLLIN) != 0 {
            let Ok((bytes, _)) = recv_frame_with_fds(raw_cmd_fd, 0) else {
                break;
            };
            let Ok(req) = decode_frame::<SpawnerRequest>(&bytes) else {
                break;
            };
            match req {
                SpawnerRequest::Spawn(spec) => {
                    let allow_unix = landlock_active || !spec.has_shares;
                    let seccomp = if allow_unix {
                        &seccomp_allow_unix
                    } else {
                        &seccomp_deny_unix
                    };
                    spawn_tree_from_spawner(
                        raw_cmd_fd,
                        &spec,
                        seccomp,
                        empty_dir.as_deref(),
                        vm_mode,
                        vm_memory_bytes,
                    );
                }
            }
        }
    }
    0
}

fn reap_all_children() {
    loop {
        let mut status: libc::c_int = 0;
        // SAFETY: non-blocking wait on any exited child init.
        if unsafe { libc::waitpid(-1, &raw mut status, libc::WNOHANG) } <= 0 {
            break;
        }
    }
}

fn ensure_empty_ro_dir() -> Option<CString> {
    for candidate in ["/run/.axp-empty", "/tmp/.axp-empty"] {
        if fs::create_dir_all(candidate).is_ok()
            && let Ok(cstr) = CString::new(candidate)
        {
            // SAFETY: `cstr` is NUL-terminated.
            unsafe { libc::chmod(cstr.as_ptr(), 0o555) };
            return Some(cstr);
        }
    }
    None
}

fn send_spawner_error(cmd_fd: RawFd, reason: &str, message: impl Into<String>) {
    let reply = SpawnerReply::Error {
        reason: reason.to_string(),
        message: message.into(),
    };
    if let Ok(bytes) = encode_payload(&reply) {
        let _ = send_frame_with_fds(cmd_fd, &bytes, &[]);
    }
}

fn build_exe_candidates(argv0: &str, env: &[(String, String)]) -> io::Result<Vec<CString>> {
    if argv0.is_empty() {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "empty argv[0]"));
    }
    if argv0.contains('/') {
        let c = CString::new(argv0).map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
        return Ok(vec![c]);
    }
    let container_path = std::env::var("PATH").ok().filter(|p| !p.is_empty());
    let path_val = env
        .iter()
        .find(|(k, _)| k == "PATH")
        .map(|(_, v)| v.as_str())
        .filter(|v| !v.is_empty())
        .or(container_path.as_deref())
        .unwrap_or(DEFAULT_FALLBACK_PATH);
    let mut candidates = Vec::new();
    for dir in path_val.split(':') {
        let prefix = if dir.is_empty() { "." } else { dir };
        let joined = format!("{prefix}/{argv0}");
        if let Ok(c) = CString::new(joined) {
            candidates.push(c);
        }
    }
    if candidates.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("no PATH candidates for {argv0}"),
        ));
    }
    Ok(candidates)
}

fn spawn_tree_from_spawner(
    cmd_fd: RawFd,
    spec: &SpawnJobSpec,
    seccomp: &EnvTreeSeccompFilter,
    empty_dir: Option<&CStr>,
    vm_mode: bool,
    vm_memory_bytes: u64,
) {
    if spec.argv.is_empty() {
        send_spawner_error(cmd_fd, "invalid_params", "argv must not be empty");
        return;
    }

    let Ok(exe_candidates) = build_exe_candidates(&spec.argv[0], &spec.env) else {
        send_spawner_error(cmd_fd, "invalid_params", "invalid executable path");
        return;
    };
    let mut argv_c = Vec::with_capacity(spec.argv.len());
    for a in &spec.argv {
        let Ok(c) = CString::new(a.as_str()) else {
            send_spawner_error(cmd_fd, "invalid_params", "argv contains NUL byte");
            return;
        };
        argv_c.push(c);
    }
    let has_non_empty_path = spec.env.iter().any(|(k, v)| k == "PATH" && !v.is_empty());
    let mut env_c = Vec::with_capacity(spec.env.len() + usize::from(!has_non_empty_path));
    for (k, v) in &spec.env {
        if k == "PATH" && v.is_empty() {
            continue;
        }
        let Ok(c) = CString::new(format!("{k}={v}")) else {
            send_spawner_error(cmd_fd, "invalid_params", "env contains NUL byte");
            return;
        };
        env_c.push(c);
    }
    if !has_non_empty_path {
        let default_path = std::env::var("PATH")
            .ok()
            .filter(|p| !p.is_empty())
            .unwrap_or_else(|| DEFAULT_FALLBACK_PATH.to_string());
        let Ok(c) = CString::new(format!("PATH={default_path}")) else {
            send_spawner_error(cmd_fd, "invalid_params", "PATH contains NUL byte");
            return;
        };
        env_c.push(c);
    }
    let Ok(cwd_c) = CString::new(spec.cwd.as_str()) else {
        send_spawner_error(cmd_fd, "environment_cwd_invalid", "cwd contains NUL byte");
        return;
    };

    let mut init_ctl_pair = [-1i32; 2];
    // SAFETY: creating `AF_UNIX` stream socketpair for agent <-> per-tree init.
    if unsafe {
        libc::socketpair(
            libc::AF_UNIX,
            libc::SOCK_STREAM | libc::SOCK_CLOEXEC,
            0,
            init_ctl_pair.as_mut_ptr(),
        )
    } != 0
    {
        send_spawner_error(
            cmd_fd,
            "environment_agent_protocol",
            format!("socketpair failed: {}", io::Error::last_os_error()),
        );
        return;
    }
    // SAFETY: wrapping newly opened descriptors.
    let agent_init_fd = unsafe { OwnedFd::from_raw_fd(init_ctl_pair[0]) };
    let init_ctl_fd = unsafe { OwnedFd::from_raw_fd(init_ctl_pair[1]) };

    let mut startup_pair = [-1i32; 2];
    // SAFETY: creating `AF_UNIX` stream socketpair for spawner <-> tree child startup.
    if unsafe {
        libc::socketpair(
            libc::AF_UNIX,
            libc::SOCK_STREAM | libc::SOCK_CLOEXEC,
            0,
            startup_pair.as_mut_ptr(),
        )
    } != 0
    {
        send_spawner_error(
            cmd_fd,
            "environment_agent_protocol",
            format!("startup socketpair failed: {}", io::Error::last_os_error()),
        );
        return;
    }
    // SAFETY: wrapping newly opened descriptors.
    let spawner_wait_fd = unsafe { OwnedFd::from_raw_fd(startup_pair[0]) };
    let child_status_fd = unsafe { OwnedFd::from_raw_fd(startup_pair[1]) };

    let mut stdout_read: Option<OwnedFd> = None;
    let mut stdout_write: Option<OwnedFd> = None;
    let mut stderr_read: Option<OwnedFd> = None;
    let mut stderr_write: Option<OwnedFd> = None;
    let mut stdin_read: Option<OwnedFd> = None;
    let mut stdin_write: Option<OwnedFd> = None;

    if !spec.tty {
        let Ok((r, w)) = create_pipe() else {
            send_spawner_error(cmd_fd, "environment_agent_protocol", "stdout pipe2 failed");
            return;
        };
        stdout_read = Some(r);
        stdout_write = Some(w);

        let Ok((r, w)) = create_pipe() else {
            send_spawner_error(cmd_fd, "environment_agent_protocol", "stderr pipe2 failed");
            return;
        };
        stderr_read = Some(r);
        stderr_write = Some(w);

        if spec.stdin {
            let Ok((r, w)) = create_pipe() else {
                send_spawner_error(cmd_fd, "environment_agent_protocol", "stdin pipe2 failed");
                return;
            };
            stdin_read = Some(r);
            stdin_write = Some(w);
        }
    }

    let clone_flags = (libc::CLONE_NEWPID | libc::CLONE_NEWNS | libc::SIGCHLD) as libc::c_long;
    // SAFETY: single-threaded spawner calls `SYS_clone` with `stack = 0` (COW stack)
    // to create a per-tree init in a fresh PID and mount namespace.
    #[cfg(not(target_arch = "s390x"))]
    let init_pid = unsafe {
        libc::syscall(
            libc::SYS_clone,
            clone_flags,
            0_usize,
            0_usize,
            0_usize,
            0_usize,
        )
    } as libc::pid_t;
    #[cfg(target_arch = "s390x")]
    let init_pid = unsafe {
        libc::syscall(
            libc::SYS_clone,
            0_usize,
            clone_flags,
            0_usize,
            0_usize,
            0_usize,
        )
    } as libc::pid_t;

    if init_pid < 0 {
        send_spawner_error(
            cmd_fd,
            "environment_agent_protocol",
            format!(
                "clone(CLONE_NEWPID|CLONE_NEWNS) failed: {}",
                io::Error::last_os_error()
            ),
        );
        return;
    }

    if init_pid == 0 {
        // Inside per-tree init (PID 1 of new PID namespace).
        // SAFETY: closing parent-side fds via `OwnedFd::drop` and running isolated init.
        drop(agent_init_fd);
        drop(spawner_wait_fd);
        drop(stdout_read);
        drop(stderr_read);
        drop(stdin_write);
        // SAFETY: `cmd_fd` belongs to spawner; close it in per-tree init.
        unsafe { libc::close(cmd_fd) };

        let exit_code = run_per_tree_init(
            init_ctl_fd,
            child_status_fd,
            spec,
            &exe_candidates,
            &argv_c,
            &env_c,
            &cwd_c,
            seccomp,
            empty_dir,
            vm_mode,
            vm_memory_bytes,
            stdin_read,
            stdout_write,
            stderr_write,
        );
        // SAFETY: init exits directly without running parent cleanup.
        unsafe { libc::_exit(exit_code) };
    }

    // Back in spawner: drop init/child-side descriptors immediately.
    drop(init_ctl_fd);
    drop(child_status_fd);
    drop(stdout_write);
    drop(stderr_write);
    drop(stdin_read);

    // Wait for child startup report (+ PTY master fd if tty).
    let max_child_fds = if spec.tty { 1 } else { 0 };
    match recv_frame_with_fds(spawner_wait_fd.as_raw_fd(), max_child_fds) {
        Ok((bytes, mut pty_fds)) => match decode_frame::<ChildStartupMsg>(&bytes) {
            Ok(ChildStartupMsg::Ready) => {
                let mut fds_to_agent: Vec<OwnedFd> = Vec::with_capacity(4);
                fds_to_agent.push(agent_init_fd);
                let runtime_fd_count = if spec.tty {
                    if let Some(master) = pty_fds.pop() {
                        fds_to_agent.push(master);
                        1
                    } else {
                        // SAFETY: kill init if PTY master missing.
                        unsafe { libc::kill(init_pid, libc::SIGKILL) };
                        send_spawner_error(
                            cmd_fd,
                            "environment_agent_protocol",
                            "child reported Ready without PTY master fd",
                        );
                        return;
                    }
                } else {
                    if let Some(fd) = stdout_read {
                        fds_to_agent.push(fd);
                    }
                    if let Some(fd) = stderr_read {
                        fds_to_agent.push(fd);
                    }
                    if let Some(fd) = stdin_write {
                        fds_to_agent.push(fd);
                        3
                    } else {
                        2
                    }
                };

                let raw_fds: Vec<RawFd> = fds_to_agent.iter().map(AsRawFd::as_raw_fd).collect();
                let reply = SpawnerReply::Ok {
                    init_pid: init_pid as i32,
                    runtime_fd_count,
                };
                if let Ok(reply_bytes) = encode_payload(&reply) {
                    let _ = send_frame_with_fds(cmd_fd, &reply_bytes, &raw_fds);
                }
            }
            Ok(ChildStartupMsg::Failed { reason, message }) => {
                // SAFETY: startup failed; terminate tree init cleanly.
                unsafe { libc::kill(init_pid, libc::SIGKILL) };
                let mut st: libc::c_int = 0;
                // SAFETY: reap terminated init.
                unsafe { libc::waitpid(init_pid, &raw mut st, 0) };
                send_spawner_error(cmd_fd, &reason, message);
            }
            Err(err) => {
                // SAFETY: malformed child status; terminate tree init.
                unsafe { libc::kill(init_pid, libc::SIGKILL) };
                send_spawner_error(cmd_fd, "environment_agent_protocol", err.to_string());
            }
        },
        Err(err) => {
            // SAFETY: child exited before reporting Ready; terminate tree init.
            unsafe { libc::kill(init_pid, libc::SIGKILL) };
            let mut st: libc::c_int = 0;
            // SAFETY: reap terminated init.
            unsafe { libc::waitpid(init_pid, &raw mut st, 0) };
            send_spawner_error(
                cmd_fd,
                "environment_agent_protocol",
                format!("child failed during startup: {err}"),
            );
        }
    }
}

fn create_pipe() -> io::Result<(OwnedFd, OwnedFd)> {
    let mut fds = [-1i32; 2];
    // SAFETY: `fds` points to 2-element stack storage.
    if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: wrapping newly opened pipe descriptors.
    Ok(unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) })
}

#[allow(clippy::too_many_arguments)]
fn run_per_tree_init(
    init_ctl_fd: OwnedFd,
    child_status_fd: OwnedFd,
    spec: &SpawnJobSpec,
    exe_candidates: &[CString],
    argv_c: &[CString],
    env_c: &[CString],
    cwd_c: &CStr,
    seccomp: &EnvTreeSeccompFilter,
    empty_dir: Option<&CStr>,
    vm_mode: bool,
    vm_memory_bytes: u64,
    stdin_read: Option<OwnedFd>,
    stdout_write: Option<OwnedFd>,
    stderr_write: Option<OwnedFd>,
) -> i32 {
    if vm_mode {
        // Place tree in `axp-trees` cgroup and reset `oom_score_adj` to 0 before forking.
        let _ = fs::write("/sys/fs/cgroup/axp-trees/cgroup.procs", b"0");
        let _ = fs::write("/proc/self/oom_score_adj", b"0");
    }

    // Step 1: Mount fresh /proc and mask sensitive /proc paths.
    if let Err(err) = setup_tree_proc(empty_dir, vm_mode) {
        send_child_failure(
            child_status_fd.as_raw_fd(),
            "environment_agent_protocol",
            format!("setup_tree_proc failed: {err}"),
        );
        return 1;
    }

    if vm_mode {
        if let Err(err) = setup_vm_tree_dev(vm_memory_bytes) {
            send_child_failure(
                child_status_fd.as_raw_fd(),
                "environment_agent_protocol",
                format!("setup_vm_tree_dev failed: {err}"),
            );
            return 1;
        }
    }

    // Step 2: Mount private devpts on /dev/pts and bind /dev/pts/ptmx over /dev/ptmx.
    if let Err(err) = setup_tree_devpts() {
        send_child_failure(
            child_status_fd.as_raw_fd(),
            "environment_agent_protocol",
            format!("setup_tree_devpts failed: {err}"),
        );
        return 1;
    }

    if vm_mode && let Err(err) = unmount_vm_tree_sys() {
        send_child_failure(
            child_status_fd.as_raw_fd(),
            "environment_agent_protocol",
            format!("unmount_vm_tree_sys failed: {err}"),
        );
        return 1;
    }

    let Ok(sigchld_r) = install_sigchld_pipe() else {
        send_child_failure(
            child_status_fd.as_raw_fd(),
            "environment_agent_protocol",
            "failed to install SIGCHLD pipe in init".to_string(),
        );
        return 1;
    };

    // Step 3: Fork the tree's first process.
    // SAFETY: per-tree init is single-threaded here.
    let child_pid = unsafe { libc::fork() };
    if child_pid < 0 {
        send_child_failure(
            child_status_fd.as_raw_fd(),
            "environment_agent_protocol",
            format!("init fork failed: {}", io::Error::last_os_error()),
        );
        return 1;
    }

    if child_pid == 0 {
        drop(init_ctl_fd);
        drop(sigchld_r);
        run_tree_first_process(
            child_status_fd,
            spec,
            exe_candidates,
            argv_c,
            env_c,
            cwd_c,
            seccomp,
            stdin_read,
            stdout_write,
            stderr_write,
        );
    }

    // Parent (init): drop child-only descriptors.
    drop(child_status_fd);
    drop(stdin_read);
    drop(stdout_write);
    drop(stderr_write);

    // Step 9: Init drops all capabilities except CAP_KILL while staying UID 0 in userns.
    if retain_only_cap_kill().is_err() {
        // SAFETY: `child_pid` is a valid child PID in this tree's PID namespace.
        let _ = unsafe { libc::kill(child_pid, libc::SIGKILL) };
        return 1;
    }

    let raw_ctl = init_ctl_fd.as_raw_fd();
    let raw_sig = sigchld_r.as_raw_fd();
    loop {
        if let Some(exited) = reap_init_children(child_pid) {
            if let Ok(bytes) = encode_payload(&exited) {
                let _ = send_frame_with_fds(raw_ctl, &bytes, &[]);
            }
            return 0;
        }

        let mut pollfds = [
            libc::pollfd {
                fd: raw_ctl,
                events: libc::POLLIN,
                revents: 0,
            },
            libc::pollfd {
                fd: raw_sig,
                events: libc::POLLIN,
                revents: 0,
            },
        ];
        // SAFETY: `pollfds` points to 2 valid `pollfd` entries.
        let rc = unsafe { libc::poll(pollfds.as_mut_ptr(), 2, -1) };
        if rc < 0 {
            if io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            break;
        }

        if (pollfds[1].revents & libc::POLLIN) != 0 {
            drain_pipe(raw_sig);
            if let Some(exited) = reap_init_children(child_pid) {
                if let Ok(bytes) = encode_payload(&exited) {
                    let _ = send_frame_with_fds(raw_ctl, &bytes, &[]);
                }
                return 0;
            }
        }

        if (pollfds[0].revents & (libc::POLLHUP | libc::POLLERR | libc::POLLNVAL)) != 0
            && (pollfds[0].revents & libc::POLLIN) == 0
        {
            break;
        }

        if (pollfds[0].revents & libc::POLLIN) != 0 {
            match recv_frame_with_fds(raw_ctl, 0) {
                Ok((bytes, _)) => {
                    if let Ok(InitControlMsg::Signal(sig)) = decode_frame::<InitControlMsg>(&bytes)
                    {
                        let signo = map_agent_signal(sig);
                        if child_pid > 1 {
                            // SAFETY: child called `setsid()`, so `-child_pid` targets its process group.
                            unsafe { libc::kill(-child_pid, signo) };
                        }
                    }
                }
                Err(_) => break,
            }
        }
    }

    if child_pid > 1 {
        // SAFETY: agent connection or init control socket lost; kill tree.
        unsafe { libc::kill(-child_pid, libc::SIGKILL) };
    }
    0
}

fn reap_init_children(first_child_pid: libc::pid_t) -> Option<InitEventMsg> {
    loop {
        let mut status: libc::c_int = 0;
        // SAFETY: non-blocking wait on any exited process in this PID namespace.
        let pid = unsafe { libc::waitpid(-1, &raw mut status, libc::WNOHANG) };
        if pid <= 0 {
            return None;
        }
        if pid == first_child_pid {
            let code = if libc::WIFEXITED(status) {
                Some(libc::WEXITSTATUS(status))
            } else {
                None
            };
            let signal = if libc::WIFSIGNALED(status) {
                Some(signal_name(libc::WTERMSIG(status)))
            } else {
                None
            };
            return Some(InitEventMsg::Exited { code, signal });
        }
    }
}

fn map_agent_signal(sig: AgentSignal) -> libc::c_int {
    match sig {
        AgentSignal::Interrupt => libc::SIGINT,
        AgentSignal::Terminate => libc::SIGTERM,
        AgentSignal::Hangup => libc::SIGHUP,
        AgentSignal::Quit => libc::SIGQUIT,
        AgentSignal::Kill => libc::SIGKILL,
    }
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

fn parse_signal_number(name: &str) -> Option<i32> {
    match name {
        "SIGHUP" => Some(libc::SIGHUP),
        "SIGINT" => Some(libc::SIGINT),
        "SIGQUIT" => Some(libc::SIGQUIT),
        "SIGILL" => Some(libc::SIGILL),
        "SIGABRT" => Some(libc::SIGABRT),
        "SIGFPE" => Some(libc::SIGFPE),
        "SIGKILL" => Some(libc::SIGKILL),
        "SIGSEGV" => Some(libc::SIGSEGV),
        "SIGPIPE" => Some(libc::SIGPIPE),
        "SIGALRM" => Some(libc::SIGALRM),
        "SIGTERM" => Some(libc::SIGTERM),
        "SIGUSR1" => Some(libc::SIGUSR1),
        "SIGUSR2" => Some(libc::SIGUSR2),
        "SIGSTOP" => Some(libc::SIGSTOP),
        "SIGTSTP" => Some(libc::SIGTSTP),
        "SIGCONT" => Some(libc::SIGCONT),
        "SIGWINCH" => Some(libc::SIGWINCH),
        other => other
            .strip_prefix("SIG(")
            .and_then(|rest| rest.strip_suffix(')'))
            .and_then(|num| num.parse::<i32>().ok()),
    }
}

fn setup_tree_proc(empty_dir: Option<&CStr>, vm_mode: bool) -> io::Result<()> {
    let root = c"/";
    // Private propagation inside the new mount namespace.
    // SAFETY: static NUL-terminated path and valid mount flags.
    if unsafe {
        libc::mount(
            std::ptr::null(),
            root.as_ptr(),
            std::ptr::null(),
            libc::MS_REC | libc::MS_PRIVATE,
            std::ptr::null(),
        )
    } != 0
    {
        return Err(io::Error::last_os_error());
    }

    let src = c"proc";
    let target = c"/proc";
    let fstype = c"proc";
    // SAFETY: static NUL-terminated strings for mounting fresh `/proc`.
    if unsafe {
        libc::mount(
            src.as_ptr(),
            target.as_ptr(),
            fstype.as_ptr(),
            libc::MS_NOSUID | libc::MS_NOEXEC | libc::MS_NODEV,
            std::ptr::null(),
        )
    } != 0
    {
        return Err(io::Error::last_os_error());
    }

    let dir = empty_dir
        .ok_or_else(|| io::Error::other("missing empty read-only directory for /proc masking"))?;
    let dev_null = c"/dev/null";
    let extra_vm: &[&str] = if vm_mode { &["/proc/cmdline"] } else { &[] };
    for path in MASKED_PROC_PATHS.iter().chain(extra_vm.iter()) {
        let Ok(cpath) = CString::new(*path) else {
            continue;
        };
        // SAFETY: `stat_buf` is POD where zeroed bytes are valid.
        let mut stat_buf: libc::stat = unsafe { std::mem::zeroed() };
        // SAFETY: `cpath` is NUL-terminated.
        if unsafe { libc::lstat(cpath.as_ptr(), &raw mut stat_buf) } != 0 {
            continue;
        }
        let is_dir = (stat_buf.st_mode & libc::S_IFMT) == libc::S_IFDIR;
        if is_dir {
            // SAFETY: `dir` and `cpath` are NUL-terminated paths.
            if unsafe {
                libc::mount(
                    dir.as_ptr(),
                    cpath.as_ptr(),
                    std::ptr::null(),
                    libc::MS_BIND,
                    std::ptr::null(),
                )
            } != 0
            {
                return Err(io::Error::last_os_error());
            }
            // SAFETY: remount bind read-only.
            if unsafe {
                libc::mount(
                    std::ptr::null(),
                    cpath.as_ptr(),
                    std::ptr::null(),
                    libc::MS_BIND | libc::MS_REMOUNT | libc::MS_RDONLY,
                    std::ptr::null(),
                )
            } != 0
            {
                return Err(io::Error::last_os_error());
            }
        } else {
            // SAFETY: `dev_null` and `cpath` are NUL-terminated paths.
            if unsafe {
                libc::mount(
                    dev_null.as_ptr(),
                    cpath.as_ptr(),
                    std::ptr::null(),
                    libc::MS_BIND,
                    std::ptr::null(),
                )
            } != 0
            {
                return Err(io::Error::last_os_error());
            }
        }
    }
    Ok(())
}

fn setup_vm_tree_dev(memory_bytes: u64) -> io::Result<()> {
    let dev_src = c"tmpfs";
    let dev_tgt = c"/dev";
    let dev_opts = c"mode=0755";
    // SAFETY: static NUL-terminated strings for mounting fresh `/dev` tmpfs.
    if unsafe {
        libc::mount(
            dev_src.as_ptr(),
            dev_tgt.as_ptr(),
            dev_src.as_ptr(),
            libc::MS_NOSUID,
            dev_opts.as_ptr().cast::<libc::c_void>(),
        )
    } != 0
    {
        return Err(io::Error::last_os_error());
    }

    let nodes: &[(&CStr, u32, u32)] = &[
        (c"/dev/null", 1, 3),
        (c"/dev/zero", 1, 5),
        (c"/dev/full", 1, 7),
        (c"/dev/random", 1, 8),
        (c"/dev/urandom", 1, 9),
        (c"/dev/tty", 5, 0),
    ];
    for (path, major, minor) in nodes {
        let dev = libc::makedev(*major, *minor);
        // SAFETY: creating standard character device node with mode `0666`.
        if unsafe { libc::mknod(path.as_ptr(), libc::S_IFCHR | 0o666, dev) } != 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `chmod` ensures `0666` regardless of process umask.
        if unsafe { libc::chmod(path.as_ptr(), 0o666) } != 0 {
            return Err(io::Error::last_os_error());
        }
    }

    fs::create_dir_all("/dev/pts")?;
    std::os::unix::fs::symlink("pts/ptmx", "/dev/ptmx")?;
    std::os::unix::fs::symlink("/proc/self/fd", "/dev/fd")?;
    std::os::unix::fs::symlink("/proc/self/fd/0", "/dev/stdin")?;
    std::os::unix::fs::symlink("/proc/self/fd/1", "/dev/stdout")?;
    std::os::unix::fs::symlink("/proc/self/fd/2", "/dev/stderr")?;

    fs::create_dir_all("/dev/shm")?;
    let shm_bytes = (memory_bytes / 10).max(1024 * 1024);
    let shm_opts = CString::new(format!("size={shm_bytes}"))
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    let shm_tgt = c"/dev/shm";
    // SAFETY: static/validated NUL-terminated paths for `/dev/shm` tmpfs.
    if unsafe {
        libc::mount(
            dev_src.as_ptr(),
            shm_tgt.as_ptr(),
            dev_src.as_ptr(),
            libc::MS_NOSUID | libc::MS_NODEV,
            shm_opts.as_ptr().cast::<libc::c_void>(),
        )
    } != 0
    {
        return Err(io::Error::last_os_error());
    }

    Ok(())
}

fn unmount_vm_tree_sys() -> io::Result<()> {
    let sys_tgt = c"/sys";
    // SAFETY: detaching `/sys` in the per-tree mount namespace.
    if unsafe { libc::umount2(sys_tgt.as_ptr(), libc::MNT_DETACH) } != 0 {
        let err = io::Error::last_os_error();
        if !matches!(err.raw_os_error(), Some(libc::ENOENT | libc::EINVAL)) {
            return Err(err);
        }
    }
    Ok(())
}

fn setup_tree_devpts() -> io::Result<()> {
    let pts_target = c"/dev/pts";
    // SAFETY: `stat_buf` is POD where zeroed bytes are valid.
    let mut stat_buf: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: `pts_target` is NUL-terminated.
    if unsafe { libc::lstat(pts_target.as_ptr(), &raw mut stat_buf) } != 0 {
        return Ok(());
    }

    let src = c"devpts";
    let fstype = c"devpts";
    let opts = c"newinstance,ptmxmode=0666,mode=0620";
    // SAFETY: static NUL-terminated strings for mounting private devpts instance.
    if unsafe {
        libc::mount(
            src.as_ptr(),
            pts_target.as_ptr(),
            fstype.as_ptr(),
            libc::MS_NOSUID | libc::MS_NOEXEC,
            opts.as_ptr().cast::<libc::c_void>(),
        )
    } != 0
    {
        return Err(io::Error::last_os_error());
    }

    let ptmx_target = c"/dev/ptmx";
    // SAFETY: `ptmx_stat` is POD where zeroed bytes are valid.
    let mut ptmx_stat: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: `ptmx_target` is NUL-terminated.
    if unsafe { libc::lstat(ptmx_target.as_ptr(), &raw mut ptmx_stat) } == 0
        && (ptmx_stat.st_mode & libc::S_IFMT) != libc::S_IFLNK
    {
        let pts_ptmx = c"/dev/pts/ptmx";
        // SAFETY: `pts_ptmx` and `ptmx_target` are NUL-terminated paths.
        if unsafe {
            libc::mount(
                pts_ptmx.as_ptr(),
                ptmx_target.as_ptr(),
                std::ptr::null(),
                libc::MS_BIND,
                std::ptr::null(),
            )
        } != 0
        {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

fn retain_only_cap_kill() -> io::Result<()> {
    // Clear ambient capabilities.
    // SAFETY: `PR_CAP_AMBIENT_CLEAR_ALL` takes integer args.
    if unsafe {
        libc::prctl(
            libc::PR_CAP_AMBIENT,
            libc::PR_CAP_AMBIENT_CLEAR_ALL,
            0,
            0,
            0,
        )
    } != 0
    {
        let err = io::Error::last_os_error();
        if err.raw_os_error() != Some(libc::EINVAL) {
            return Err(err);
        }
    }

    // Drop every bounding capability except CAP_KILL.
    for cap in 0..=63u32 {
        if cap == CAP_KILL_NUM {
            continue;
        }
        // SAFETY: `PR_CAPBSET_DROP` drops capability `cap` from bounding set.
        let rc = unsafe { libc::prctl(libc::PR_CAPBSET_DROP, cap as libc::c_ulong, 0, 0, 0) };
        if rc != 0 {
            let err = io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::EINVAL) {
                break;
            }
            return Err(err);
        }
    }

    let mut hdr = CapUserHeader {
        version: LINUX_CAPABILITY_VERSION_3,
        pid: 0,
    };
    let mut data = [CapUserData {
        effective: 0,
        permitted: 0,
        inheritable: 0,
    }; 2];
    // SAFETY: `hdr` and `data` are valid v3 `capget` structs.
    if unsafe { libc::syscall(libc::SYS_capget, &raw mut hdr, data.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let mask = 1u32 << CAP_KILL_NUM;
    data[0].effective &= mask;
    data[0].permitted &= mask;
    data[0].inheritable = 0;
    data[1] = CapUserData {
        effective: 0,
        permitted: 0,
        inheritable: 0,
    };
    // SAFETY: `hdr` and `data` are valid v3 `capset` structs.
    if unsafe { libc::syscall(libc::SYS_capset, &raw const hdr, data.as_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn send_child_failure(status_fd: RawFd, reason: &str, message: String) {
    let msg = ChildStartupMsg::Failed {
        reason: reason.to_string(),
        message,
    };
    if let Ok(bytes) = encode_payload(&msg) {
        let _ = send_frame_with_fds(status_fd, &bytes, &[]);
    }
}

#[allow(clippy::too_many_arguments)]
fn run_tree_first_process(
    child_status_fd: OwnedFd,
    spec: &SpawnJobSpec,
    exe_candidates: &[CString],
    argv_c: &[CString],
    env_c: &[CString],
    cwd_c: &CStr,
    seccomp: &EnvTreeSeccompFilter,
    stdin_read: Option<OwnedFd>,
    stdout_write: Option<OwnedFd>,
    stderr_write: Option<OwnedFd>,
) -> ! {
    let status_fd = child_status_fd.as_raw_fd();

    // Step 4: setsid, drop bounding caps, setgroups/setgid/setuid, clear inheritable caps.
    // SAFETY: child just forked and creates its own session.
    if unsafe { libc::setsid() } < 0 {
        send_child_failure(
            status_fd,
            "environment_agent_protocol",
            format!("setsid failed: {}", io::Error::last_os_error()),
        );
        // SAFETY: exit child without unwinding.
        unsafe { libc::_exit(1) };
    }

    // SAFETY: clear ambient caps before dropping bounding caps.
    if unsafe {
        libc::prctl(
            libc::PR_CAP_AMBIENT,
            libc::PR_CAP_AMBIENT_CLEAR_ALL,
            0,
            0,
            0,
        )
    } != 0
    {
        let err = io::Error::last_os_error();
        if err.raw_os_error() != Some(libc::EINVAL) {
            send_child_failure(
                status_fd,
                "environment_agent_protocol",
                format!("PR_CAP_AMBIENT_CLEAR_ALL failed: {err}"),
            );
            // SAFETY: exit child without unwinding.
            unsafe { libc::_exit(1) };
        }
    }
    for cap in 0..=63u32 {
        // SAFETY: drop bounding cap `cap`.
        let rc = unsafe { libc::prctl(libc::PR_CAPBSET_DROP, cap as libc::c_ulong, 0, 0, 0) };
        if rc != 0 {
            let err = io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::EINVAL) {
                break;
            }
            send_child_failure(
                status_fd,
                "environment_agent_protocol",
                format!("PR_CAPBSET_DROP({cap}) failed: {err}"),
            );
            // SAFETY: exit child without unwinding.
            unsafe { libc::_exit(1) };
        }
    }

    // SAFETY: clearing supplementary groups before dropping privileges.
    if unsafe { libc::setgroups(0, std::ptr::null()) } != 0 {
        send_child_failure(
            status_fd,
            "environment_agent_protocol",
            format!("setgroups failed: {}", io::Error::last_os_error()),
        );
        // SAFETY: exit child without unwinding.
        unsafe { libc::_exit(1) };
    }
    // SAFETY: switching GID to template group.
    if unsafe { libc::setgid(spec.gid) } != 0 {
        send_child_failure(
            status_fd,
            "environment_agent_protocol",
            format!(
                "setgid({}) failed: {}",
                spec.gid,
                io::Error::last_os_error()
            ),
        );
        // SAFETY: exit child without unwinding.
        unsafe { libc::_exit(1) };
    }
    // SAFETY: switching UID to template user (clears effective/permitted/ambient).
    if unsafe { libc::setuid(spec.uid) } != 0 {
        send_child_failure(
            status_fd,
            "environment_agent_protocol",
            format!(
                "setuid({}) failed: {}",
                spec.uid,
                io::Error::last_os_error()
            ),
        );
        // SAFETY: exit child without unwinding.
        unsafe { libc::_exit(1) };
    }

    let hdr = CapUserHeader {
        version: LINUX_CAPABILITY_VERSION_3,
        pid: 0,
    };
    let data = [CapUserData {
        effective: 0,
        permitted: 0,
        inheritable: 0,
    }; 2];
    // SAFETY: zero effective, permitted, and inheritable capability sets.
    if unsafe { libc::syscall(libc::SYS_capset, &raw const hdr, data.as_ptr()) } != 0 {
        send_child_failure(
            status_fd,
            "environment_agent_protocol",
            format!("capset failed: {}", io::Error::last_os_error()),
        );
        // SAFETY: exit child without unwinding.
        unsafe { libc::_exit(1) };
    }

    // Step 5: Configure stdio (PTY or pipes).
    let mut pty_master_fd: Option<OwnedFd> = None;
    let mut pty_slave_fd: Option<OwnedFd> = None;

    if spec.tty {
        match open_child_pty(spec.terminal_size) {
            Ok((master, slave)) => {
                // SAFETY: duplicating slave fd onto stdio (0, 1, 2) clears FD_CLOEXEC on 0/1/2.
                let s_raw = slave.as_raw_fd();
                if unsafe { libc::dup2(s_raw, 0) } < 0
                    || unsafe { libc::dup2(s_raw, 1) } < 0
                    || unsafe { libc::dup2(s_raw, 2) } < 0
                {
                    send_child_failure(
                        status_fd,
                        "environment_agent_protocol",
                        format!("dup2 PTY slave failed: {}", io::Error::last_os_error()),
                    );
                    // SAFETY: exit child without unwinding.
                    unsafe { libc::_exit(1) };
                }
                pty_master_fd = Some(master);
                pty_slave_fd = Some(slave);
            }
            Err(err) => {
                send_child_failure(
                    status_fd,
                    "environment_agent_protocol",
                    format!("open_child_pty failed: {err}"),
                );
                // SAFETY: exit child without unwinding.
                unsafe { libc::_exit(1) };
            }
        }
    } else {
        if let Some(sin) = &stdin_read {
            // SAFETY: dup2 onto fd 0.
            if unsafe { libc::dup2(sin.as_raw_fd(), 0) } < 0 {
                send_child_failure(
                    status_fd,
                    "environment_agent_protocol",
                    format!("dup2 stdin failed: {}", io::Error::last_os_error()),
                );
                // SAFETY: exit child without unwinding.
                unsafe { libc::_exit(1) };
            }
        } else {
            let devnull = c"/dev/null";
            // SAFETY: static NUL-terminated path.
            let dn = unsafe { libc::open(devnull.as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC) };
            if dn >= 0 {
                // SAFETY: dup2 onto fd 0 and close temporary fd.
                unsafe {
                    libc::dup2(dn, 0);
                    libc::close(dn);
                }
            }
        }
        if let Some(sout) = &stdout_write {
            // SAFETY: dup2 onto fd 1.
            if unsafe { libc::dup2(sout.as_raw_fd(), 1) } < 0 {
                send_child_failure(
                    status_fd,
                    "environment_agent_protocol",
                    format!("dup2 stdout failed: {}", io::Error::last_os_error()),
                );
                // SAFETY: exit child without unwinding.
                unsafe { libc::_exit(1) };
            }
        }
        if let Some(serr) = &stderr_write {
            // SAFETY: dup2 onto fd 2.
            if unsafe { libc::dup2(serr.as_raw_fd(), 2) } < 0 {
                send_child_failure(
                    status_fd,
                    "environment_agent_protocol",
                    format!("dup2 stderr failed: {}", io::Error::last_os_error()),
                );
                // SAFETY: exit child without unwinding.
                unsafe { libc::_exit(1) };
            }
        }
    }

    // Step 6: chdir(cwd) — report `environment_cwd_invalid` on failure.
    // SAFETY: `cwd_c` is NUL-terminated.
    if unsafe { libc::chdir(cwd_c.as_ptr()) } != 0 {
        let err = io::Error::last_os_error();
        send_child_failure(
            status_fd,
            "environment_cwd_invalid",
            format!("chdir('{}') failed: {err}", spec.cwd),
        );
        // SAFETY: exit child without exec.
        unsafe { libc::_exit(126) };
    }

    // Send Ready (plus PTY master fd if tty) before closing descriptors in Step 7.
    if let Ok(ready_bytes) = encode_payload(&ChildStartupMsg::Ready) {
        let send_res = if let Some(master) = &pty_master_fd {
            send_frame_with_fds(status_fd, &ready_bytes, &[master.as_raw_fd()])
        } else {
            send_frame_with_fds(status_fd, &ready_bytes, &[])
        };
        if send_res.is_err() {
            // SAFETY: exit child without exec if status handoff failed.
            unsafe { libc::_exit(1) };
        }
    }

    // Drop Rust FD wrappers (forgetting any that were somehow <= 2) before `close_range`.
    drop(pty_master_fd);
    drop_non_stdio(pty_slave_fd);
    drop_non_stdio(stdin_read);
    drop_non_stdio(stdout_write);
    drop_non_stdio(stderr_write);
    drop(child_status_fd);

    // Step 7: close every descriptor >= 3 (except an open `/proc/self/fd/<N>` self-exec fd,
    // which has `FD_CLOEXEC` set and is closed atomically by `execve`).
    let keep_exec_fd = exe_candidates
        .first()
        .and_then(|c| c.to_str().ok())
        .and_then(|s| s.strip_prefix("/proc/self/fd/"))
        .and_then(|n| n.parse::<RawFd>().ok());
    close_range_above_stdio_except(keep_exec_fd);

    // Step 8: PR_SET_NO_NEW_PRIVS, reset signals, seccomp, execve.
    // SAFETY: `PR_SET_NO_NEW_PRIVS` with arg 1 prevents privilege gain across exec.
    if unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) } != 0 {
        // SAFETY: exit child without exec.
        unsafe { libc::_exit(127) };
    }

    reset_signals_to_default();

    if seccomp.apply().is_err() {
        // SAFETY: exit child without exec.
        unsafe { libc::_exit(127) };
    }

    let mut argv_ptrs: Vec<*const libc::c_char> = argv_c.iter().map(|c| c.as_ptr()).collect();
    argv_ptrs.push(std::ptr::null());
    let mut env_ptrs: Vec<*const libc::c_char> = env_c.iter().map(|c| c.as_ptr()).collect();
    env_ptrs.push(std::ptr::null());

    for exe in exe_candidates {
        // SAFETY: `exe`, `argv_ptrs`, and `env_ptrs` are NUL-terminated arrays valid for `execve`.
        unsafe { libc::execve(exe.as_ptr(), argv_ptrs.as_ptr(), env_ptrs.as_ptr()) };
        let err = io::Error::last_os_error().raw_os_error();
        if !matches!(err, Some(libc::ENOENT | libc::ENOTDIR | libc::EACCES)) {
            break;
        }
    }

    // SAFETY: `execve` failed on all candidates.
    unsafe { libc::_exit(127) };
}

fn open_child_pty(terminal_size: Option<(u16, u16)>) -> io::Result<(OwnedFd, OwnedFd)> {
    let ptmx = c"/dev/ptmx";
    // SAFETY: static NUL-terminated path.
    let master_raw = unsafe {
        libc::open(
            ptmx.as_ptr(),
            libc::O_RDWR | libc::O_NOCTTY | libc::O_CLOEXEC,
        )
    };
    if master_raw < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `master_raw` is newly opened.
    let master = unsafe { OwnedFd::from_raw_fd(master_raw) };

    let unlock: libc::c_int = 0;
    // SAFETY: `TIOCSPTLCK` unlocks the PTY slave device.
    if unsafe { libc::ioctl(master.as_raw_fd(), libc::TIOCSPTLCK, &raw const unlock) } != 0 {
        return Err(io::Error::last_os_error());
    }

    let mut ptn: libc::c_uint = 0;
    // SAFETY: `TIOCGPTN` retrieves the slave PTY index under `/dev/pts/`.
    if unsafe { libc::ioctl(master.as_raw_fd(), libc::TIOCGPTN, &raw mut ptn) } != 0 {
        return Err(io::Error::last_os_error());
    }

    let slave_path = CString::new(format!("/dev/pts/{ptn}"))
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    // SAFETY: `slave_path` is NUL-terminated.
    let slave_raw = unsafe {
        libc::open(
            slave_path.as_ptr(),
            libc::O_RDWR | libc::O_NOCTTY | libc::O_CLOEXEC,
        )
    };
    if slave_raw < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `slave_raw` is newly opened.
    let slave = unsafe { OwnedFd::from_raw_fd(slave_raw) };

    if let Some((cols, rows)) = terminal_size {
        let ws = libc::winsize {
            ws_row: rows,
            ws_col: cols,
            ws_xpixel: 0,
            ws_ypixel: 0,
        };
        // SAFETY: `slave` is an open PTY slave fd and `ws` is initialized.
        let _ = unsafe { libc::ioctl(slave.as_raw_fd(), libc::TIOCSWINSZ, &raw const ws) };
    }

    // SAFETY: `TIOCSCTTY` assigns `slave` as the session's controlling terminal.
    if unsafe { libc::ioctl(slave.as_raw_fd(), libc::TIOCSCTTY, 0 as libc::c_int) } != 0 {
        return Err(io::Error::last_os_error());
    }

    Ok((master, slave))
}

fn reset_signals_to_default() {
    // SAFETY: `sigaction` and `sigset_t` are POD types.
    let mut sa: libc::sigaction = unsafe { std::mem::zeroed() };
    sa.sa_sigaction = libc::SIG_DFL;
    for sig in [
        libc::SIGCHLD,
        libc::SIGPIPE,
        libc::SIGINT,
        libc::SIGTERM,
        libc::SIGHUP,
        libc::SIGQUIT,
    ] {
        // SAFETY: restoring default disposition for standard signals.
        unsafe { libc::sigaction(sig, &raw const sa, std::ptr::null_mut()) };
    }

    // SAFETY: `sigset_t` is POD where zeroed bytes are valid.
    let mut empty_mask: libc::sigset_t = unsafe { std::mem::zeroed() };
    // SAFETY: clears signal mask so child starts unblocked.
    unsafe {
        libc::sigemptyset(&raw mut empty_mask);
        libc::sigprocmask(
            libc::SIG_SETMASK,
            &raw const empty_mask,
            std::ptr::null_mut(),
        );
    }
}

fn drop_non_stdio(fd: Option<OwnedFd>) {
    if let Some(f) = fd
        && f.as_raw_fd() <= 2
    {
        std::mem::forget(f);
    }
}

fn now_millis() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bus_device_class_normalization() {
        assert_eq!(
            normalize_bus_device_class("{BA6163D9-04A1-4D29-B605-72E2FFB1DC7F}\n").as_deref(),
            Some("ba6163d9-04a1-4d29-b605-72e2ffb1dc7f")
        );
        assert_eq!(
            normalize_bus_device_class("0x0013\n").as_deref(),
            Some("0x0013")
        );
        assert_eq!(normalize_bus_device_class(" \n"), None);
        assert_eq!(normalize_bus_device_class("{}"), None);
    }

    fn make_socketpair() -> (OwnedFd, OwnedFd) {
        let mut fds = [-1i32; 2];
        // SAFETY: 2-element fd array for `socketpair`.
        assert_eq!(
            unsafe {
                libc::socketpair(
                    libc::AF_UNIX,
                    libc::SOCK_STREAM | libc::SOCK_CLOEXEC,
                    0,
                    fds.as_mut_ptr(),
                )
            },
            0
        );
        // SAFETY: `socketpair` returned valid descriptors.
        unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) }
    }

    fn dummy_config() -> AgentConfig {
        AgentConfig {
            environment_id: "env_test".to_string(),
            generation: 1,
            control_sock: String::new(),
            egress_sock: String::new(),
            self_exe: String::new(),
            vm_mode: false,
            vm_bus: None,
        }
    }

    #[test]
    fn tree_deadlines_pick_earliest_source() {
        let now = Instant::now();
        let deadlines = TreeDeadlines {
            reattach: true,
            window_secs: Some(30),
            spawned_at: now,
            job_timeout: Some(Duration::from_secs(10)),
            session_expires_at_ms: Some(5_000),
            session_idle_deadline_ms: Some(2_000),
            control_lost_at: Some(now),
        };
        assert_eq!(
            deadlines.earliest_remaining(now, 1_500),
            Some((Duration::from_millis(500), "session_expired"))
        );

        let deadlines_job = TreeDeadlines {
            reattach: true,
            window_secs: Some(30),
            spawned_at: now,
            job_timeout: Some(Duration::from_secs(5)),
            session_expires_at_ms: Some(20_000),
            session_idle_deadline_ms: None,
            control_lost_at: Some(now),
        };
        assert_eq!(
            deadlines_job.earliest_remaining(now, 1_000),
            Some((Duration::from_secs(5), "timed_out"))
        );

        let deadlines_window = TreeDeadlines {
            reattach: true,
            window_secs: Some(2),
            spawned_at: now,
            job_timeout: Some(Duration::from_secs(60)),
            session_expires_at_ms: None,
            session_idle_deadline_ms: None,
            control_lost_at: Some(now),
        };
        assert_eq!(
            deadlines_window.earliest_remaining(now, 1_000),
            Some((Duration::from_secs(2), "interrupted"))
        );
    }

    #[test]
    fn control_loss_keeps_marked_trees_and_retains_exit_until_ack() {
        let (unmarked_agent_fd, unmarked_init_fd) = make_socketpair();
        let (marked_agent_fd, marked_init_fd) = make_socketpair();
        let (sigchld_r, _sigchld_w) = create_pipe().expect("pipe");
        // SAFETY: `sigchld_r` is a valid pipe fd owned by this test.
        unsafe {
            let flags = libc::fcntl(sigchld_r.as_raw_fd(), libc::F_GETFL);
            assert!(flags >= 0);
            assert_eq!(
                libc::fcntl(
                    sigchld_r.as_raw_fd(),
                    libc::F_SETFL,
                    flags | libc::O_NONBLOCK
                ),
                0
            );
        }
        let (spawner_fd, _spawner_peer) = make_socketpair();
        let cfg = dummy_config();

        let mut state = AgentTreeState::new();
        state.active_trees.insert(
            "unmarked".to_string(),
            ActiveTree {
                init_pid: 0,
                init_ctl_fd: unmarked_agent_fd,
                pty_master: None,
                kept_stdout_fd: None,
                kept_stderr_fd: None,
                suppress_kept_exit: false,
                deadlines: TreeDeadlines {
                    reattach: false,
                    window_secs: None,
                    spawned_at: Instant::now(),
                    job_timeout: None,
                    session_expires_at_ms: None,
                    session_idle_deadline_ms: None,
                    control_lost_at: None,
                },
            },
        );
        state.active_trees.insert(
            "marked".to_string(),
            ActiveTree {
                init_pid: 0,
                init_ctl_fd: marked_agent_fd,
                pty_master: None,
                kept_stdout_fd: None,
                kept_stderr_fd: None,
                suppress_kept_exit: false,
                deadlines: TreeDeadlines {
                    reattach: true,
                    window_secs: Some(60),
                    spawned_at: Instant::now(),
                    job_timeout: None,
                    session_expires_at_ms: None,
                    session_idle_deadline_ms: None,
                    control_lost_at: None,
                },
            },
        );

        // First control connection: verify both active, then drop control link.
        let (ctrl1_agent, ctrl1_rt) = make_socketpair();
        std::thread::scope(|s| {
            let h = s.spawn(|| {
                run_control_loop(
                    ctrl1_agent.as_raw_fd(),
                    &cfg,
                    None,
                    spawner_fd.as_raw_fd(),
                    0,
                    sigchld_r.as_raw_fd(),
                    &mut state,
                );
            });
            drop(ctrl1_rt);
            h.join().expect("first loop exits on EOF");
        });

        // Unmarked tree was torn down; marked tree stayed active with control_lost_at armed.
        assert!(!state.active_trees.contains_key("unmarked"));
        let mut buf = [0u8; 1];
        // SAFETY: `unmarked_init_fd` sees EOF when `unmarked_agent_fd` is dropped.
        assert_eq!(
            unsafe { libc::read(unmarked_init_fd.as_raw_fd(), buf.as_mut_ptr().cast(), 1) },
            0
        );
        let kept = state.active_trees.get("marked").expect("marked tree kept");
        assert!(kept.deadlines.control_lost_at.is_some());

        // Marked tree exits while control link is down.
        let exit_payload = encode_payload(&InitEventMsg::Exited {
            code: Some(42),
            signal: None,
        })
        .expect("encode exit");
        send_frame_with_fds(marked_init_fd.as_raw_fd(), &exit_payload, &[]).expect("send exit");
        state.poll_while_disconnected(0, sigchld_r.as_raw_fd(), Duration::from_millis(20));

        assert!(!state.active_trees.contains_key("marked"));
        assert_eq!(
            state.list_kept_trees(),
            vec![KeptTreeInfo {
                tree_id: "marked".to_string(),
                running: false,
                exit_code: Some(42),
                signal: None,
                exit_reason: None,
                has_stdout_fd: false,
                has_stderr_fd: false,
            }]
        );

        // Reconnect: Trees returns retained exit, AckExit clears it.
        let (ctrl2_agent, ctrl2_rt) = make_socketpair();
        std::thread::scope(|s| {
            let h = s.spawn(|| {
                run_control_loop(
                    ctrl2_agent.as_raw_fd(),
                    &cfg,
                    None,
                    spawner_fd.as_raw_fd(),
                    0,
                    sigchld_r.as_raw_fd(),
                    &mut state,
                );
            });

            let trees_req = encode_payload(&AgentRequest {
                id: 1,
                op: AgentRequestOp::Trees,
            })
            .expect("encode Trees");
            send_frame_with_fds(ctrl2_rt.as_raw_fd(), &trees_req, &[]).expect("send Trees");
            let (resp_bytes, _) = recv_frame_with_fds(ctrl2_rt.as_raw_fd(), 0).expect("recv Trees");
            let msg: AgentMessage = decode_frame(&resp_bytes).expect("decode Trees");
            assert_eq!(
                msg,
                AgentMessage::Response {
                    id: 1,
                    ok: true,
                    payload: Some(AgentResponsePayload::Trees(TreesResponse {
                        trees: vec![KeptTreeInfo {
                            tree_id: "marked".to_string(),
                            running: false,
                            exit_code: Some(42),
                            signal: None,
                            exit_reason: None,
                            has_stdout_fd: false,
                            has_stderr_fd: false,
                        }],
                    })),
                    error_reason: None,
                    error_message: None,
                }
            );

            let ack_req = encode_payload(&AgentRequest {
                id: 2,
                op: AgentRequestOp::AckExit {
                    tree_id: "marked".to_string(),
                },
            })
            .expect("encode AckExit");
            send_frame_with_fds(ctrl2_rt.as_raw_fd(), &ack_req, &[]).expect("send AckExit");
            let (ack_bytes, _) = recv_frame_with_fds(ctrl2_rt.as_raw_fd(), 0).expect("recv Ack");
            let ack_msg: AgentMessage = decode_frame(&ack_bytes).expect("decode Ack");
            assert_eq!(
                ack_msg,
                AgentMessage::Response {
                    id: 2,
                    ok: true,
                    payload: Some(AgentResponsePayload::Ack),
                    error_reason: None,
                    error_message: None,
                }
            );

            drop(ctrl2_rt);
            h.join().expect("second loop exits on EOF");
        });

        assert!(state.list_kept_trees().is_empty());
    }

    #[test]
    fn expired_window_deadline_on_control_loss_records_interrupted_exit() {
        let (marked_agent_fd, _marked_init_fd) = make_socketpair();
        let mut state = AgentTreeState::new();
        state.active_trees.insert(
            "marked_window".to_string(),
            ActiveTree {
                init_pid: 0,
                init_ctl_fd: marked_agent_fd,
                pty_master: None,
                kept_stdout_fd: None,
                kept_stderr_fd: None,
                suppress_kept_exit: false,
                deadlines: TreeDeadlines {
                    reattach: true,
                    window_secs: Some(0),
                    spawned_at: Instant::now(),
                    job_timeout: None,
                    session_expires_at_ms: None,
                    session_idle_deadline_ms: None,
                    control_lost_at: None,
                },
            },
        );

        state.on_control_lost();

        assert!(state.active_trees.is_empty());
        assert_eq!(
            state.list_kept_trees(),
            vec![KeptTreeInfo {
                tree_id: "marked_window".to_string(),
                running: false,
                exit_code: None,
                signal: Some(libc::SIGKILL),
                exit_reason: Some("interrupted".to_string()),
                has_stdout_fd: false,
                has_stderr_fd: false,
            }]
        );
    }

    #[test]
    fn kill_tree_on_reattach_tree_does_not_leave_kept_exit_after_process_exits() {
        let (agent_init_fd, peer_init_fd) = make_socketpair();
        let (sigchld_r, _sigchld_w) = create_pipe().expect("pipe");
        // SAFETY: `sigchld_r` is a valid pipe fd owned by this test.
        unsafe {
            let flags = libc::fcntl(sigchld_r.as_raw_fd(), libc::F_GETFL);
            assert!(flags >= 0);
            assert_eq!(
                libc::fcntl(
                    sigchld_r.as_raw_fd(),
                    libc::F_SETFL,
                    flags | libc::O_NONBLOCK
                ),
                0
            );
        }
        let (spawner_fd, _spawner_peer) = make_socketpair();
        let cfg = dummy_config();

        let mut state = AgentTreeState::new();
        state.active_trees.insert(
            "killed_tree".to_string(),
            ActiveTree {
                init_pid: 0,
                init_ctl_fd: agent_init_fd,
                pty_master: None,
                kept_stdout_fd: None,
                kept_stderr_fd: None,
                suppress_kept_exit: false,
                deadlines: TreeDeadlines {
                    reattach: true,
                    window_secs: Some(60),
                    spawned_at: Instant::now(),
                    job_timeout: None,
                    session_expires_at_ms: None,
                    session_idle_deadline_ms: None,
                    control_lost_at: None,
                },
            },
        );

        let (ctrl_agent, ctrl_rt) = make_socketpair();
        std::thread::scope(|s| {
            let h = s.spawn(|| {
                run_control_loop(
                    ctrl_agent.as_raw_fd(),
                    &cfg,
                    None,
                    spawner_fd.as_raw_fd(),
                    0,
                    sigchld_r.as_raw_fd(),
                    &mut state,
                );
            });

            let kill_req = encode_payload(&AgentRequest {
                id: 1,
                op: AgentRequestOp::KillTree {
                    tree_id: "killed_tree".to_string(),
                },
            })
            .expect("encode KillTree");
            send_frame_with_fds(ctrl_rt.as_raw_fd(), &kill_req, &[]).expect("send KillTree");
            let (ack_bytes, _) = recv_frame_with_fds(ctrl_rt.as_raw_fd(), 0).expect("recv Ack");
            assert_eq!(
                decode_frame::<AgentMessage>(&ack_bytes).expect("decode Ack"),
                AgentMessage::Response {
                    id: 1,
                    ok: true,
                    payload: Some(AgentResponsePayload::Ack),
                    error_reason: None,
                    error_message: None,
                }
            );

            // Simulate async SIGKILL completion after KillTree already returned Ack.
            let exit_payload = encode_payload(&InitEventMsg::Exited {
                code: None,
                signal: Some("SIGKILL".to_string()),
            })
            .expect("encode exit");
            send_frame_with_fds(peer_init_fd.as_raw_fd(), &exit_payload, &[]).expect("send exit");
            drop(peer_init_fd);

            let (exited_bytes, _) =
                recv_frame_with_fds(ctrl_rt.as_raw_fd(), 0).expect("recv TreeExited");
            assert_eq!(
                decode_frame::<AgentMessage>(&exited_bytes).expect("decode TreeExited"),
                AgentMessage::TreeExited {
                    tree_id: "killed_tree".to_string(),
                    code: None,
                    signal: Some("SIGKILL".to_string()),
                    exit_reason: None,
                }
            );

            let trees_req = encode_payload(&AgentRequest {
                id: 2,
                op: AgentRequestOp::Trees,
            })
            .expect("encode Trees");
            send_frame_with_fds(ctrl_rt.as_raw_fd(), &trees_req, &[]).expect("send Trees");
            let (trees_bytes, fds) =
                recv_frame_with_fds(ctrl_rt.as_raw_fd(), 4).expect("recv Trees");
            assert!(fds.is_empty());
            assert_eq!(
                decode_frame::<AgentMessage>(&trees_bytes).expect("decode Trees"),
                AgentMessage::Response {
                    id: 2,
                    ok: true,
                    payload: Some(AgentResponsePayload::Trees(TreesResponse {
                        trees: Vec::new(),
                    })),
                    error_reason: None,
                    error_message: None,
                }
            );

            drop(ctrl_rt);
            h.join().expect("control loop exits on EOF");
        });

        assert!(state.active_trees.is_empty());
        assert!(state.kept_exits.is_empty());
        assert!(state.list_kept_trees().is_empty());
    }

    #[test]
    fn kept_exits_are_capped_and_expire() {
        let exit = KeptTreeExit {
            exit_code: Some(0),
            signal: None,
            exit_reason: None,
        };
        let mut state = AgentTreeState::new();
        for i in 0..MAX_KEPT_EXITS + 10 {
            state.keep_exit(format!("t_{i:05}"), exit.clone(), Some(60));
        }
        assert_eq!(state.kept_exits.len(), MAX_KEPT_EXITS);
        // The ten entries that expire first are the ones dropped.
        assert!(!state.kept_exits.contains_key("t_00000"));
        assert!(!state.kept_exits.contains_key("t_00009"));
        assert!(state.kept_exits.contains_key("t_00010"));

        let mut aged = AgentTreeState::new();
        aged.keep_exit("t_gone".to_owned(), exit.clone(), Some(0));
        aged.keep_exit("t_kept".to_owned(), exit, Some(3600));
        assert!(aged.kept_exits.contains_key("t_gone"));
        aged.prune_kept_exits(Instant::now() + MIN_KEPT_EXIT_RETENTION);
        assert!(!aged.kept_exits.contains_key("t_gone"));
        let listed: Vec<String> = aged
            .list_kept_trees()
            .into_iter()
            .map(|t| t.tree_id)
            .collect();
        assert_eq!(listed, vec!["t_kept".to_owned()]);
    }

    #[test]
    fn trees_returns_live_stream_fds_matching_stdout_and_stderr_flags() {
        let (both_init_agent, _both_init_peer) = make_socketpair();
        let (out_only_init_agent, _out_only_init_peer) = make_socketpair();
        let (sigchld_r, _sigchld_w) = create_pipe().expect("pipe");
        // SAFETY: `sigchld_r` is a valid pipe fd owned by this test.
        unsafe {
            let flags = libc::fcntl(sigchld_r.as_raw_fd(), libc::F_GETFL);
            assert!(flags >= 0);
            assert_eq!(
                libc::fcntl(
                    sigchld_r.as_raw_fd(),
                    libc::F_SETFL,
                    flags | libc::O_NONBLOCK
                ),
                0
            );
        }
        let (spawner_fd, _spawner_peer) = make_socketpair();
        let cfg = dummy_config();

        let (both_out_r, both_out_w) = create_pipe().expect("both out pipe");
        let (both_err_r, both_err_w) = create_pipe().expect("both err pipe");
        let (single_out_r, single_out_w) = create_pipe().expect("single out pipe");

        let mut state = AgentTreeState::new();
        state.active_trees.insert(
            "t_both".to_string(),
            ActiveTree {
                init_pid: 0,
                init_ctl_fd: both_init_agent,
                pty_master: None,
                kept_stdout_fd: Some(both_out_r),
                kept_stderr_fd: Some(both_err_r),
                suppress_kept_exit: false,
                deadlines: TreeDeadlines {
                    reattach: true,
                    window_secs: Some(60),
                    spawned_at: Instant::now(),
                    job_timeout: None,
                    session_expires_at_ms: None,
                    session_idle_deadline_ms: None,
                    control_lost_at: None,
                },
            },
        );
        state.active_trees.insert(
            "t_stdout".to_string(),
            ActiveTree {
                init_pid: 0,
                init_ctl_fd: out_only_init_agent,
                pty_master: None,
                kept_stdout_fd: Some(single_out_r),
                kept_stderr_fd: None,
                suppress_kept_exit: false,
                deadlines: TreeDeadlines {
                    reattach: true,
                    window_secs: Some(60),
                    spawned_at: Instant::now(),
                    job_timeout: None,
                    session_expires_at_ms: None,
                    session_idle_deadline_ms: None,
                    control_lost_at: None,
                },
            },
        );
        state.keep_exit(
            "t_exited".to_string(),
            KeptTreeExit {
                exit_code: Some(0),
                signal: None,
                exit_reason: None,
            },
            Some(60),
        );

        let (ctrl_agent, ctrl_rt) = make_socketpair();
        std::thread::scope(|s| {
            let h = s.spawn(|| {
                run_control_loop(
                    ctrl_agent.as_raw_fd(),
                    &cfg,
                    None,
                    spawner_fd.as_raw_fd(),
                    0,
                    sigchld_r.as_raw_fd(),
                    &mut state,
                );
            });

            let trees_req = encode_payload(&AgentRequest {
                id: 1,
                op: AgentRequestOp::Trees,
            })
            .expect("encode Trees");
            send_frame_with_fds(ctrl_rt.as_raw_fd(), &trees_req, &[]).expect("send Trees");
            let (resp_bytes, fds) =
                recv_frame_with_fds(ctrl_rt.as_raw_fd(), 8).expect("recv Trees with fds");
            let msg: AgentMessage = decode_frame(&resp_bytes).expect("decode Trees");

            assert_eq!(
                msg,
                AgentMessage::Response {
                    id: 1,
                    ok: true,
                    payload: Some(AgentResponsePayload::Trees(TreesResponse {
                        trees: vec![
                            KeptTreeInfo {
                                tree_id: "t_both".to_string(),
                                running: true,
                                exit_code: None,
                                signal: None,
                                exit_reason: None,
                                has_stdout_fd: true,
                                has_stderr_fd: true,
                            },
                            KeptTreeInfo {
                                tree_id: "t_exited".to_string(),
                                running: false,
                                exit_code: Some(0),
                                signal: None,
                                exit_reason: None,
                                has_stdout_fd: false,
                                has_stderr_fd: false,
                            },
                            KeptTreeInfo {
                                tree_id: "t_stdout".to_string(),
                                running: true,
                                exit_code: None,
                                signal: None,
                                exit_reason: None,
                                has_stdout_fd: true,
                                has_stderr_fd: false,
                            },
                        ],
                    })),
                    error_reason: None,
                    error_message: None,
                }
            );

            assert_eq!(fds.len(), 3);
            // SAFETY: writing to and reading from valid pipe fds owned by this test.
            unsafe {
                assert_eq!(
                    libc::write(both_out_w.as_raw_fd(), b"O1".as_ptr().cast(), 2),
                    2
                );
                assert_eq!(
                    libc::write(both_err_w.as_raw_fd(), b"E1".as_ptr().cast(), 2),
                    2
                );
                assert_eq!(
                    libc::write(single_out_w.as_raw_fd(), b"O2".as_ptr().cast(), 2),
                    2
                );
                let mut buf = [0u8; 2];
                assert_eq!(
                    libc::read(fds[0].as_raw_fd(), buf.as_mut_ptr().cast(), 2),
                    2
                );
                assert_eq!(&buf, b"O1");
                assert_eq!(
                    libc::read(fds[1].as_raw_fd(), buf.as_mut_ptr().cast(), 2),
                    2
                );
                assert_eq!(&buf, b"E1");
                assert_eq!(
                    libc::read(fds[2].as_raw_fd(), buf.as_mut_ptr().cast(), 2),
                    2
                );
                assert_eq!(&buf, b"O2");
            }

            drop(ctrl_rt);
            h.join().expect("control loop exits on EOF");
        });
    }
}
