//! Control socket listener, mutual authentication, `SCM_RIGHTS` validation,
//! and runtime heartbeat/mount watchers (RFC 0006 §8.2).

use std::collections::{HashMap, HashSet};
use std::fs::OpenOptions;
use std::io::{self, Write};
use std::net::Shutdown;
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::net::UnixStream as StdUnixStream;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, Instant};

use axp_core::environment::{EnvironmentLoss, ExitStatus, ShareSpec, ShareVerification};
use axp_core::{EnvironmentFailureCause, Error, Result};
use axp_env_agent::protocol::{
    AgentAuthResponse, AgentHello, AgentMessage, AgentRequest, AgentRequestOp,
    AgentResponsePayload, CONTROL_PROTOCOL_VERSION, HEARTBEAT_INTERVAL_SECS, KeptTreeInfo,
    MAX_UNAUTH_FRAME_BYTES, MIN_CONTROL_PROTOCOL_VERSION, ObservedShare, RuntimeAuthMessage,
    ShareCheckSpec, compute_runtime_mac, decode_frame, encode_payload, hex_decode_32, hex_encode,
    read_frame_capped, recv_frame_with_fds, send_frame_with_fds, verify_agent_mac, write_frame,
};
use tokio::net::UnixListener;
use tokio::sync::{oneshot, watch};
use tokio::task::JoinHandle;

use crate::sys_linux;

/// Maximum unauthenticated concurrent connections allowed on `control.sock`.
pub const MAX_UNAUTH_CONNECTIONS: usize = 4;
/// Handshake timeout for unauthenticated control connections.
pub const AUTH_TIMEOUT: Duration = Duration::from_secs(5);
/// Number of consecutive missed heartbeats before declaring `EnvironmentFailureCause::Lost`.
pub const MAX_MISSED_HEARTBEATS: u32 = 3;
/// Periodic interval for repeating share mount & identity checks (checks 1 & 2).
pub const MOUNT_CHECK_INTERVAL: Duration = Duration::from_secs(60);

/// Timing configuration for control authentication and runtime watchers.
#[derive(Debug, Clone, Copy)]
pub struct WatchConfig {
    pub auth_timeout: Duration,
    pub heartbeat_interval: Duration,
    pub max_missed_heartbeats: u32,
    pub mount_check_interval: Duration,
}

impl Default for WatchConfig {
    fn default() -> Self {
        Self {
            auth_timeout: AUTH_TIMEOUT,
            heartbeat_interval: Duration::from_secs(HEARTBEAT_INTERVAL_SECS),
            max_missed_heartbeats: MAX_MISSED_HEARTBEATS,
            mount_check_interval: MOUNT_CHECK_INTERVAL,
        }
    }
}

/// Outcome observed by [`ControlHandle::spawn_tree`] exit watchers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TreeExitOutcome {
    Exited(ExitStatus),
    Lost(String),
}

/// Reattach and stop-deadline options passed to [`ControlHandle::spawn_tree_with_reattach`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TreeReattachOptions {
    pub reattach: bool,
    pub window_secs: Option<u64>,
    pub session_expires_at_ms: Option<u64>,
    pub session_idle_deadline_ms: Option<u64>,
    pub job_timeout_ms: Option<u64>,
}

/// Key provisioning mode for [`ControlHandle`].
pub enum KeyProvisionMode {
    /// Initial creation: provision a fresh 32-byte key on the first connection
    /// after verifying `SO_PEERCRED` matches `expected_pid1`.
    Initial {
        expected_pid1: watch::Receiver<Option<u32>>,
        key_file_path: Option<PathBuf>,
    },
    /// Adoption/reconnect: require HMAC-SHA256 mutual auth using the persisted key.
    ReconnectOnly { key: [u8; 32] },
}

enum ExpectedReplyKind {
    Validation,
    Mounts,
    Spawn { tty: bool, stdin: bool },
    Trees,
    Ack,
}

enum ReplyOutcome {
    Validation(axp_env_agent::protocol::ValidationReport),
    Mounts(Vec<ObservedShare>),
    Spawned {
        tree_id: String,
        init_pid: i32,
        fds: Vec<OwnedFd>,
    },
    Trees {
        trees: Vec<KeptTreeInfo>,
        fds: Vec<OwnedFd>,
    },
    Ack,
}

struct PendingRequest {
    expected: ExpectedReplyKind,
    tx: oneshot::Sender<Result<ReplyOutcome>>,
}

struct ActiveConnection {
    conn_id: u64,
    writer: StdUnixStream,
    write_lock: Mutex<()>,
}

struct AuthState {
    key: Option<[u8; 32]>,
    key_file_path: Option<PathBuf>,
    expected_pid1: Option<watch::Receiver<Option<u32>>>,
}

struct ControlInner {
    environment_id: String,
    generation: u64,
    shares: Vec<ShareSpec>,
    watch_config: WatchConfig,
    runtime_handle: Option<tokio::runtime::Handle>,
    unauth_count: AtomicUsize,
    next_req_id: AtomicU64,
    next_conn_id: AtomicU64,
    stopping: AtomicBool,
    container_pid1: AtomicU32,
    agent_protocol_version: AtomicU32,
    auth_state: Mutex<AuthState>,
    active_conn: Mutex<Option<Arc<ActiveConnection>>>,
    authed_tx: watch::Sender<bool>,
    pending: Mutex<HashMap<u64, PendingRequest>>,
    tree_exits: Mutex<HashMap<String, watch::Sender<Option<TreeExitOutcome>>>>,
    #[allow(clippy::type_complexity)]
    retained_tree_fds: Mutex<HashMap<String, (Option<OwnedFd>, Option<OwnedFd>)>>,
    retained_tree_exits: Mutex<HashMap<String, TreeExitOutcome>>,
    retained_tree_exit_rxs: Mutex<HashMap<String, watch::Receiver<Option<TreeExitOutcome>>>>,
    last_heartbeat: Mutex<Option<Instant>>,
    loss_tx: watch::Sender<Option<EnvironmentLoss>>,
}

struct UnauthGuard<'a> {
    counter: &'a AtomicUsize,
    active: bool,
}

impl<'a> UnauthGuard<'a> {
    fn new(counter: &'a AtomicUsize) -> Self {
        Self {
            counter,
            active: true,
        }
    }

    fn disarm(&mut self) {
        if self.active {
            self.active = false;
            self.counter.fetch_sub(1, Ordering::AcqRel);
        }
    }
}

impl Drop for UnauthGuard<'_> {
    fn drop(&mut self) {
        self.disarm();
    }
}

/// Control plane client & listener handle for a single OCI container environment.
pub struct ControlHandle {
    inner: Arc<ControlInner>,
    sock_path: PathBuf,
    accept_task: Mutex<Option<JoinHandle<()>>>,
    watcher_task: Mutex<Option<JoinHandle<()>>>,
}

impl ControlHandle {
    /// Bind `sock_path` (with mode `0666`) and start accepting agent connections.
    pub fn bind(
        sock_path: PathBuf,
        environment_id: String,
        generation: u64,
        shares: Vec<ShareSpec>,
        key_mode: KeyProvisionMode,
        watch_config: WatchConfig,
    ) -> io::Result<Arc<Self>> {
        if let Some(parent) = sock_path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let _ = std::fs::remove_file(&sock_path);

        let std_listener = std::os::unix::net::UnixListener::bind(&sock_path)?;
        sys_linux::set_mode(&sock_path, 0o666)?;
        sys_linux::set_nonblocking(std_listener.as_raw_fd())?;
        let listener = UnixListener::from_std(std_listener)?;

        let auth_state = match key_mode {
            KeyProvisionMode::Initial {
                expected_pid1,
                key_file_path,
            } => AuthState {
                key: None,
                key_file_path,
                expected_pid1: Some(expected_pid1),
            },
            KeyProvisionMode::ReconnectOnly { key } => AuthState {
                key: Some(key),
                key_file_path: None,
                expected_pid1: None,
            },
        };

        let (authed_tx, _) = watch::channel(false);
        let (loss_tx, _) = watch::channel(None);

        let inner = Arc::new(ControlInner {
            environment_id,
            generation,
            shares,
            watch_config,
            runtime_handle: tokio::runtime::Handle::try_current().ok(),
            unauth_count: AtomicUsize::new(0),
            next_req_id: AtomicU64::new(1),
            next_conn_id: AtomicU64::new(1),
            stopping: AtomicBool::new(false),
            container_pid1: AtomicU32::new(0),
            agent_protocol_version: AtomicU32::new(1),
            auth_state: Mutex::new(auth_state),
            active_conn: Mutex::new(None),
            authed_tx,
            pending: Mutex::new(HashMap::new()),
            tree_exits: Mutex::new(HashMap::new()),
            retained_tree_fds: Mutex::new(HashMap::new()),
            retained_tree_exits: Mutex::new(HashMap::new()),
            retained_tree_exit_rxs: Mutex::new(HashMap::new()),
            last_heartbeat: Mutex::new(None),
            loss_tx,
        });

        let accept_inner = Arc::clone(&inner);
        let accept_task = tokio::spawn(async move {
            accept_loop(listener, accept_inner).await;
        });

        Ok(Arc::new(Self {
            inner,
            sock_path,
            accept_task: Mutex::new(Some(accept_task)),
            watcher_task: Mutex::new(None),
        }))
    }

    /// Wait until an authenticated agent connection is established (or `timeout` expires).
    pub async fn wait_authenticated(&self, timeout: Duration) -> Result<()> {
        let mut rx = self.inner.authed_tx.subscribe();
        let mut loss_rx = self.inner.loss_tx.subscribe();
        if *rx.borrow() {
            return Ok(());
        }
        if let Some(loss) = loss_rx.borrow().clone() {
            return Err(loss_to_error(loss));
        }
        tokio::select! {
            res = tokio::time::timeout(timeout, rx.wait_for(|v| *v)) => {
                match res {
                    Ok(Ok(_)) => Ok(()),
                    Ok(Err(_)) => Err(Error::ExecutionFailed {
                        reason: "control channel closed before authentication".to_owned(),
                    }),
                    Err(_) => Err(Error::ExecutionFailed {
                        reason: "timed out waiting for agent authentication".to_owned(),
                    }),
                }
            }
            loss_res = loss_rx.wait_for(|v| v.is_some()) => {
                match loss_res {
                    Ok(guard) => match guard.as_ref().cloned() {
                        Some(loss) => Err(loss_to_error(loss)),
                        None => Err(Error::ExecutionFailed {
                            reason: "environment lost before authentication".to_owned(),
                        }),
                    },
                    Err(_) => Err(Error::ExecutionFailed {
                        reason: "environment lost before authentication".to_owned(),
                    }),
                }
            }
        }
    }

    /// Record the container PID 1 so unexpected control EOF can check liveness immediately.
    pub fn set_container_pid1(&self, pid: u32) {
        self.inner.container_pid1.store(pid, Ordering::Release);
    }

    /// Start background heartbeat (10s / 3 missed -> Lost) and mount-check (60s -> ValidationFailed) watchers.
    pub fn start_watchers(self: &Arc<Self>) {
        let mut slot = self.watcher_task.lock().unwrap_or_else(|p| p.into_inner());
        if slot.is_some() {
            return;
        }
        let weak = Arc::downgrade(self);
        *slot = Some(tokio::spawn(async move {
            run_watchers(weak).await;
        }));
    }

    /// Subscribe to asynchronous environment loss notifications.
    pub fn subscribe_loss(&self) -> watch::Receiver<Option<EnvironmentLoss>> {
        self.inner.loss_tx.subscribe()
    }

    /// Return current unauthenticated connection count (diagnostic / tests).
    pub fn unauthenticated_count(&self) -> usize {
        self.inner.unauth_count.load(Ordering::Acquire)
    }

    /// Return the provisioned 32-byte agent key if available.
    pub fn provisioned_key(&self) -> Option<[u8; 32]> {
        self.inner
            .auth_state
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .key
    }

    /// Return the control protocol version advertised by the authenticated agent (defaults to `1`).
    pub fn agent_protocol_version(&self) -> u32 {
        self.inner.agent_protocol_version.load(Ordering::Acquire)
    }

    /// Return `true` when the agent speaks protocol `2` or newer and supports kept reattach trees.
    pub fn supports_reattach_trees(&self) -> bool {
        self.agent_protocol_version() >= 2
    }

    /// Send `Validate` request to the PID-1 agent.
    pub async fn validate(
        &self,
        shares: Vec<ShareCheckSpec>,
        marker_path: String,
        share_socket_path: Option<String>,
        has_network: bool,
        uid: u32,
        gid: u32,
    ) -> Result<axp_env_agent::protocol::ValidationReport> {
        let reply = self
            .send_request(
                AgentRequestOp::Validate {
                    shares,
                    marker_path,
                    share_socket_path,
                    has_network,
                    uid,
                    gid,
                },
                ExpectedReplyKind::Validation,
                Duration::from_secs(30),
            )
            .await?;
        match reply {
            ReplyOutcome::Validation(report) => Ok(report),
            _ => Err(Error::EnvironmentAgentProtocol {
                reason: "unexpected reply kind for Validate".to_owned(),
            }),
        }
    }

    /// Send `CheckMounts` request to the PID-1 agent.
    pub async fn check_mounts(&self, shares: Vec<ShareCheckSpec>) -> Result<Vec<ObservedShare>> {
        let reply = self
            .send_request(
                AgentRequestOp::CheckMounts { shares },
                ExpectedReplyKind::Mounts,
                Duration::from_secs(15),
            )
            .await?;
        match reply {
            ReplyOutcome::Mounts(shares) => Ok(shares),
            _ => Err(Error::ExecutionFailed {
                reason: "unexpected reply kind for CheckMounts".to_owned(),
            }),
        }
    }

    /// Send `Spawn` request to the PID-1 agent and return `(init_pid, fds, exit_rx)`.
    #[allow(clippy::too_many_arguments)]
    pub async fn spawn_tree(
        &self,
        tree_id: String,
        argv: Vec<String>,
        env: Vec<(String, String)>,
        cwd: String,
        tty: bool,
        terminal_size: Option<(u16, u16)>,
        stdin: bool,
        uid: u32,
        gid: u32,
        has_shares: bool,
    ) -> Result<(i32, Vec<OwnedFd>, watch::Receiver<Option<TreeExitOutcome>>)> {
        self.spawn_tree_with_reattach(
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
            TreeReattachOptions::default(),
        )
        .await
    }

    /// Send `Spawn` request with optional RFC 0009 `reattach` and deadline metadata.
    ///
    /// When talking to a protocol `1` agent (`!self.supports_reattach_trees()`), reattach
    /// options are cleared so no v2-only fields are sent.
    #[allow(clippy::too_many_arguments)]
    pub async fn spawn_tree_with_reattach(
        &self,
        tree_id: String,
        argv: Vec<String>,
        env: Vec<(String, String)>,
        cwd: String,
        tty: bool,
        terminal_size: Option<(u16, u16)>,
        stdin: bool,
        uid: u32,
        gid: u32,
        has_shares: bool,
        reattach: TreeReattachOptions,
    ) -> Result<(i32, Vec<OwnedFd>, watch::Receiver<Option<TreeExitOutcome>>)> {
        let effective = if self.supports_reattach_trees() {
            reattach
        } else {
            TreeReattachOptions::default()
        };

        let (exit_tx, exit_rx) = watch::channel(None);
        {
            let mut exits = self
                .inner
                .tree_exits
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            exits.insert(tree_id.clone(), exit_tx);
        }

        let res = self
            .send_request(
                AgentRequestOp::Spawn {
                    tree_id: tree_id.clone(),
                    argv,
                    env,
                    cwd,
                    tty,
                    terminal_size,
                    stdin,
                    uid,
                    gid,
                    has_shares,
                    reattach: effective.reattach,
                    window_secs: effective.window_secs,
                    session_expires_at_ms: effective.session_expires_at_ms,
                    session_idle_deadline_ms: effective.session_idle_deadline_ms,
                    job_timeout_ms: effective.job_timeout_ms,
                },
                ExpectedReplyKind::Spawn { tty, stdin },
                Duration::from_secs(30),
            )
            .await;

        match res {
            Ok(ReplyOutcome::Spawned {
                tree_id: reply_tree_id,
                init_pid,
                fds,
            }) if reply_tree_id == tree_id => Ok((init_pid, fds, exit_rx)),
            Ok(_) => {
                self.inner
                    .tree_exits
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .remove(&tree_id);
                Err(Error::ExecutionFailed {
                    reason: "unexpected reply kind for Spawn".to_owned(),
                })
            }
            Err(err) => {
                self.inner
                    .tree_exits
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .remove(&tree_id);
                Err(err)
            }
        }
    }

    /// Update stop deadlines (`session_expires_at_ms`, `session_idle_deadline_ms`) on a running marked tree.
    pub async fn update_tree_deadlines(
        &self,
        tree_id: String,
        session_expires_at_ms: Option<u64>,
        session_idle_deadline_ms: Option<u64>,
    ) -> Result<()> {
        if !self.supports_reattach_trees() {
            return Err(Error::EnvironmentAgentProtocol {
                reason: "agent control protocol 1 does not support Deadlines".to_owned(),
            });
        }
        self.send_request(
            AgentRequestOp::Deadlines {
                tree_id,
                session_expires_at_ms,
                session_idle_deadline_ms,
            },
            ExpectedReplyKind::Ack,
            Duration::from_secs(10),
        )
        .await?;
        Ok(())
    }

    /// Query kept reattachable trees, unacknowledged exits, and any live stream
    /// descriptors returned via `SCM_RIGHTS` (`Trees`).
    pub async fn list_kept_trees_with_fds(
        &self,
    ) -> Result<Vec<(KeptTreeInfo, Option<OwnedFd>, Option<OwnedFd>)>> {
        if !self.supports_reattach_trees() {
            return Ok(Vec::new());
        }
        let reply = self
            .send_request(
                AgentRequestOp::Trees,
                ExpectedReplyKind::Trees,
                Duration::from_secs(10),
            )
            .await?;
        match reply {
            ReplyOutcome::Trees { trees, fds } => {
                let mut fd_iter = fds.into_iter();
                let mut out = Vec::with_capacity(trees.len());
                for tree in trees {
                    let stdout_fd = if tree.has_stdout_fd {
                        fd_iter.next()
                    } else {
                        None
                    };
                    let stderr_fd = if tree.has_stderr_fd {
                        fd_iter.next()
                    } else {
                        None
                    };
                    out.push((tree, stdout_fd, stderr_fd));
                }
                Ok(out)
            }
            _ => Err(Error::EnvironmentAgentProtocol {
                reason: "unexpected reply kind for Trees".to_owned(),
            }),
        }
    }

    /// Query kept reattachable trees and unacknowledged exits from the agent (`Trees`).
    pub async fn list_kept_trees(&self) -> Result<Vec<KeptTreeInfo>> {
        Ok(self
            .list_kept_trees_with_fds()
            .await?
            .into_iter()
            .map(|(info, _, _)| info)
            .collect())
    }

    /// Take the retained `(stdout, stderr)` stream descriptors received for `tree_id`
    /// during [`Self::reconcile_kept_trees`].
    pub fn take_kept_tree_fds(&self, tree_id: &str) -> Option<(Option<OwnedFd>, Option<OwnedFd>)> {
        self.inner
            .retained_tree_fds
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .remove(tree_id)
    }

    /// Let [`Self::wait_kept_tree_exit`] wait on a kept tree that this runtime
    /// started itself, as it does on one retained at adoption.
    pub fn watch_kept_tree(
        &self,
        tree_id: String,
        exit_rx: watch::Receiver<Option<TreeExitOutcome>>,
    ) {
        self.inner
            .retained_tree_exit_rxs
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .insert(tree_id, exit_rx);
    }

    /// Wait for a retained kept tree `tree_id` to exit, checking any already-exited
    /// outcome from [`Self::reconcile_kept_trees`] first and acknowledging the exit
    /// record once consumed. The tree's keeper holds its streams, so descriptors
    /// the agent passed again at adoption are closed here.
    pub async fn wait_kept_tree_exit(&self, tree_id: &str) -> Result<TreeExitOutcome> {
        drop(self.take_kept_tree_fds(tree_id));
        let immediate = self
            .inner
            .retained_tree_exits
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .remove(tree_id);
        if let Some(outcome) = immediate {
            let _ = self.ack_tree_exit(tree_id.to_owned()).await;
            return Ok(outcome);
        }

        let mut rx = self
            .inner
            .retained_tree_exit_rxs
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(tree_id)
            .cloned()
            .ok_or_else(|| Error::ResourceUnavailable {
                reason: format!("kept tree `{tree_id}` not found"),
            })?;

        let initial = rx.borrow().clone();
        if let Some(outcome) = initial {
            self.inner
                .retained_tree_exit_rxs
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .remove(tree_id);
            let _ = self.ack_tree_exit(tree_id.to_owned()).await;
            return Ok(outcome);
        }

        let _ = rx.wait_for(|v| v.is_some()).await;
        let outcome = rx
            .borrow()
            .clone()
            .ok_or_else(|| Error::ResourceUnavailable {
                reason: format!("kept tree `{tree_id}` exit channel closed unexpectedly"),
            })?;
        self.inner
            .retained_tree_exit_rxs
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .remove(tree_id);
        let _ = self.ack_tree_exit(tree_id.to_owned()).await;
        Ok(outcome)
    }

    /// Acknowledge a retained exit record for `tree_id` (`AckExit`).
    pub async fn ack_tree_exit(&self, tree_id: String) -> Result<()> {
        if !self.supports_reattach_trees() {
            return Ok(());
        }
        self.send_request(
            AgentRequestOp::AckExit { tree_id },
            ExpectedReplyKind::Ack,
            Duration::from_secs(10),
        )
        .await?;
        Ok(())
    }

    /// Reconcile kept trees during adoption against `restored_tree_ids`.
    ///
    /// On protocol `1` agents, falls back to `kill_all_trees()`. On protocol `2+` agents,
    /// queries `list_kept_trees_with_fds()`, retains any tree in `restored_tree_ids` (storing its
    /// re-handed-off stream FDs), kills unknown running trees, acknowledges unknown trees, and
    /// returns the retained kept trees.
    pub async fn reconcile_kept_trees(
        &self,
        restored_tree_ids: &HashSet<String>,
    ) -> Result<Vec<KeptTreeInfo>> {
        if !self.supports_reattach_trees() {
            self.kill_all_trees().await?;
            return Ok(Vec::new());
        }
        let entries = self.list_kept_trees_with_fds().await?;
        let mut retained = Vec::new();
        let mut unowned = Vec::new();
        let mut retained_fds = HashMap::new();
        let mut retained_exits = HashMap::new();
        let mut retained_exit_txs = Vec::new();
        let mut retained_exit_rxs = HashMap::new();
        for (tree, stdout_fd, stderr_fd) in entries {
            if restored_tree_ids.contains(&tree.tree_id) {
                if stdout_fd.is_some() || stderr_fd.is_some() {
                    retained_fds.insert(tree.tree_id.clone(), (stdout_fd, stderr_fd));
                }
                if tree.running {
                    let (tx, rx) = watch::channel(None);
                    retained_exit_txs.push((tree.tree_id.clone(), tx));
                    retained_exit_rxs.insert(tree.tree_id.clone(), rx);
                } else {
                    retained_exits.insert(
                        tree.tree_id.clone(),
                        TreeExitOutcome::Exited(ExitStatus {
                            code: tree.exit_code,
                            signal: tree.signal.map(|s| s.to_string()),
                            reason: tree.exit_reason.clone(),
                        }),
                    );
                }
                retained.push(tree);
            } else {
                drop((stdout_fd, stderr_fd));
                unowned.push(tree);
            }
        }
        if !retained_exit_txs.is_empty() {
            let mut exits = self
                .inner
                .tree_exits
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            for (tree_id, tx) in retained_exit_txs {
                exits.insert(tree_id, tx);
            }
        }
        *self
            .inner
            .retained_tree_fds
            .lock()
            .unwrap_or_else(|p| p.into_inner()) = retained_fds;
        *self
            .inner
            .retained_tree_exits
            .lock()
            .unwrap_or_else(|p| p.into_inner()) = retained_exits;
        *self
            .inner
            .retained_tree_exit_rxs
            .lock()
            .unwrap_or_else(|p| p.into_inner()) = retained_exit_rxs;
        for tree in unowned {
            if tree.running {
                self.kill_tree(tree.tree_id.clone()).await?;
            }
            self.ack_tree_exit(tree.tree_id).await?;
        }
        Ok(retained)
    }

    /// Send `Resize` for a TTY tree.
    pub async fn resize(&self, tree_id: String, cols: u16, rows: u16) -> Result<()> {
        self.send_request(
            AgentRequestOp::Resize {
                tree_id,
                cols,
                rows,
            },
            ExpectedReplyKind::Ack,
            Duration::from_secs(10),
        )
        .await?;
        Ok(())
    }

    /// Send `Signal` to a tree's foreground process group.
    pub async fn signal(
        &self,
        tree_id: String,
        signal: axp_env_agent::protocol::AgentSignal,
    ) -> Result<()> {
        self.send_request(
            AgentRequestOp::Signal { tree_id, signal },
            ExpectedReplyKind::Ack,
            Duration::from_secs(10),
        )
        .await?;
        Ok(())
    }

    /// Send `KillTree` to kill a process tree immediately.
    pub async fn kill_tree(&self, tree_id: String) -> Result<()> {
        self.send_request(
            AgentRequestOp::KillTree { tree_id },
            ExpectedReplyKind::Ack,
            Duration::from_secs(10),
        )
        .await?;
        Ok(())
    }

    /// Send `KillAllTrees` (used during adoption and teardown).
    pub async fn kill_all_trees(&self) -> Result<()> {
        self.send_request(
            AgentRequestOp::KillAllTrees,
            ExpectedReplyKind::Ack,
            Duration::from_secs(10),
        )
        .await?;
        Ok(())
    }

    /// Stop background tasks, close active control socket, and remove `control.sock`.
    pub fn shutdown(&self) {
        self.inner.stopping.store(true, Ordering::Release);
        if let Some(task) = self
            .watcher_task
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .take()
        {
            task.abort();
        }
        if let Some(task) = self
            .accept_task
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .take()
        {
            task.abort();
        }
        if let Some(conn) = self
            .inner
            .active_conn
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .take()
        {
            let _ = conn.writer.shutdown(Shutdown::Both);
        }
        self.inner
            .retained_tree_fds
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clear();
        fail_all_pending(&self.inner, "environment stopped");
        notify_all_trees_lost(&self.inner, "environment stopped");
        let _ = std::fs::remove_file(&self.sock_path);
    }

    async fn send_request(
        &self,
        op: AgentRequestOp,
        expected: ExpectedReplyKind,
        timeout: Duration,
    ) -> Result<ReplyOutcome> {
        let conn = {
            self.inner
                .active_conn
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .clone()
        }
        .ok_or_else(|| Error::ExecutionFailed {
            reason: "control connection is not active".to_owned(),
        })?;

        let id = self.inner.next_req_id.fetch_add(1, Ordering::Relaxed);
        let req = AgentRequest { id, op };
        let payload = encode_payload(&req).map_err(|e| Error::ExecutionFailed {
            reason: format!("encode agent request failed: {e}"),
        })?;

        let (tx, rx) = oneshot::channel();
        {
            let mut pending = self.inner.pending.lock().unwrap_or_else(|p| p.into_inner());
            pending.insert(id, PendingRequest { expected, tx });
        }

        let send_res = tokio::task::spawn_blocking(move || {
            let _guard = conn.write_lock.lock().unwrap_or_else(|p| p.into_inner());
            send_frame_with_fds(conn.writer.as_raw_fd(), &payload, &[])
        })
        .await;

        match send_res {
            Ok(Ok(())) => {}
            Ok(Err(err)) => {
                self.inner
                    .pending
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .remove(&id);
                return Err(Error::ExecutionFailed {
                    reason: format!("failed to send agent request: {err}"),
                });
            }
            Err(join_err) => {
                self.inner
                    .pending
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .remove(&id);
                return Err(Error::ExecutionFailed {
                    reason: format!("control write task failed: {join_err}"),
                });
            }
        }

        match tokio::time::timeout(timeout, rx).await {
            Ok(Ok(res)) => res,
            Ok(Err(_)) => Err(Error::ExecutionFailed {
                reason: "control connection dropped before response".to_owned(),
            }),
            Err(_) => {
                self.inner
                    .pending
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .remove(&id);
                Err(Error::ExecutionFailed {
                    reason: format!(
                        "agent request {id} timed out after {}ms",
                        timeout.as_millis()
                    ),
                })
            }
        }
    }
}

impl Drop for ControlHandle {
    fn drop(&mut self) {
        self.shutdown();
    }
}

fn try_acquire_unauth_slot(counter: &AtomicUsize) -> bool {
    let mut current = counter.load(Ordering::Acquire);
    loop {
        if current >= MAX_UNAUTH_CONNECTIONS {
            return false;
        }
        match counter.compare_exchange_weak(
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

async fn accept_loop(listener: UnixListener, inner: Arc<ControlInner>) {
    loop {
        if inner.stopping.load(Ordering::Acquire) {
            break;
        }
        let Ok((stream, _)) = listener.accept().await else {
            break;
        };
        let Ok(std_stream) = stream.into_std() else {
            continue;
        };
        if sys_linux::set_blocking(std_stream.as_raw_fd()).is_err() {
            continue;
        }
        // Enforce max 4 concurrent unauthenticated connections.
        if !try_acquire_unauth_slot(&inner.unauth_count) {
            drop(std_stream);
            continue;
        }

        let conn_inner = Arc::clone(&inner);
        let spawn_res = std::thread::Builder::new()
            .name("axp-oci-ctrl".to_owned())
            .spawn(move || handle_connection(std_stream, conn_inner));
        if spawn_res.is_err() {
            inner.unauth_count.fetch_sub(1, Ordering::AcqRel);
        }
    }
}

fn handle_connection(mut stream: StdUnixStream, inner: Arc<ControlInner>) {
    let mut unauth_guard = UnauthGuard::new(&inner.unauth_count);
    let auth_timeout = inner.watch_config.auth_timeout;
    if sys_linux::set_socket_timeouts(stream.as_raw_fd(), auth_timeout).is_err() {
        return;
    }

    let deadline = Instant::now() + auth_timeout;
    let hello: AgentHello = match read_frame_capped(&mut stream, MAX_UNAUTH_FRAME_BYTES) {
        Ok(h) => h,
        Err(_) => return,
    };
    if !(MIN_CONTROL_PROTOCOL_VERSION..=CONTROL_PROTOCOL_VERSION).contains(&hello.version)
        || hello.environment_id != inner.environment_id
        || hello.generation != inner.generation
    {
        return;
    }

    // Decide initial key provisioning vs HMAC-SHA256 mutual auth.
    let (existing_key, pid1_rx) = {
        let auth = inner.auth_state.lock().unwrap_or_else(|p| p.into_inner());
        (auth.key, auth.expected_pid1.clone())
    };

    let authed_ok = match existing_key {
        None => {
            // Initial connection: wait for expected PID 1, verify SO_PEERCRED, issue fresh key.
            let Some(pid1_rx) = pid1_rx else {
                return;
            };
            let Some(expected_pid1) = wait_for_pid1(&pid1_rx, deadline) else {
                return;
            };
            inner.container_pid1.store(expected_pid1, Ordering::Release);
            let Ok(actual_pid) = sys_linux::peer_pid(stream.as_raw_fd()) else {
                return;
            };
            if actual_pid != expected_pid1 {
                return;
            }

            let mut key = [0u8; 32];
            if getrandom::getrandom(&mut key).is_err() {
                return;
            }
            {
                let mut auth = inner.auth_state.lock().unwrap_or_else(|p| p.into_inner());
                if auth.key.is_some() {
                    // Another connection already provisioned the key.
                    return;
                }
                if let Some(key_path) = &auth.key_file_path
                    && persist_agent_key(key_path, &key).is_err()
                {
                    return;
                }
                auth.key = Some(key);
            }
            let msg = RuntimeAuthMessage::ProvisionKey {
                key_hex: hex_encode(&key),
            };
            write_frame(&mut stream, &msg).is_ok()
        }
        Some(key) => {
            // Subsequent/reconnect/adopt connection: HMAC-SHA256 mutual auth.
            let mut nonce_r = [0u8; 32];
            if getrandom::getrandom(&mut nonce_r).is_err() {
                return;
            }
            let challenge = RuntimeAuthMessage::AuthChallenge {
                nonce_r_hex: hex_encode(&nonce_r),
            };
            if write_frame(&mut stream, &challenge).is_err() {
                return;
            }
            let resp: AgentAuthResponse =
                match read_frame_capped(&mut stream, MAX_UNAUTH_FRAME_BYTES) {
                    Ok(r) => r,
                    Err(_) => return,
                };
            let Ok(nonce_a) = hex_decode_32(&resp.nonce_a_hex) else {
                return;
            };
            let Ok(agent_mac) = hex_decode_32(&resp.mac_hex) else {
                return;
            };
            if !verify_agent_mac(
                &key,
                &inner.environment_id,
                inner.generation,
                &nonce_r,
                &nonce_a,
                &agent_mac,
            ) {
                return;
            }
            let runtime_mac = compute_runtime_mac(
                &key,
                &inner.environment_id,
                inner.generation,
                &nonce_a,
                &nonce_r,
            );
            let ok_msg = RuntimeAuthMessage::AuthOk {
                mac_hex: hex_encode(&runtime_mac),
                utc_millis: None,
            };
            write_frame(&mut stream, &ok_msg).is_ok()
        }
    };

    if !authed_ok {
        return;
    }
    if sys_linux::clear_socket_timeouts(stream.as_raw_fd()).is_err() {
        return;
    }

    // Disarm unauthenticated connection slot before entering active session.
    unauth_guard.disarm();

    let Ok(writer) = stream.try_clone() else {
        return;
    };
    let conn_id = inner.next_conn_id.fetch_add(1, Ordering::AcqRel);
    let active_entry = Arc::new(ActiveConnection {
        conn_id,
        writer,
        write_lock: Mutex::new(()),
    });

    // Only one authenticated connection is permitted per environment.
    // Allow a brief 20ms grace window if a previous connection is in the middle of EOF teardown.
    let mut registered = false;
    for attempt in 0..5 {
        let mut active = inner.active_conn.lock().unwrap_or_else(|p| p.into_inner());
        if active.is_none() {
            *active = Some(Arc::clone(&active_entry));
            registered = true;
            break;
        }
        drop(active);
        if attempt < 4 {
            std::thread::sleep(Duration::from_millis(5));
        }
    }
    if !registered {
        let _ = stream.shutdown(Shutdown::Both);
        return;
    }

    inner
        .agent_protocol_version
        .store(hello.version, Ordering::Release);
    *inner
        .last_heartbeat
        .lock()
        .unwrap_or_else(|p| p.into_inner()) = Some(Instant::now());
    inner.authed_tx.send_replace(true);

    read_loop(&stream, &inner);

    // Cleanup this connection slot.
    {
        let mut active = inner.active_conn.lock().unwrap_or_else(|p| p.into_inner());
        if active.as_ref().is_some_and(|c| c.conn_id == conn_id) {
            *active = None;
        }
    }
    fail_all_pending(&inner, "agent control connection closed");
    if !inner.stopping.load(Ordering::Acquire) {
        notify_all_trees_lost(&inner, "agent control connection lost unexpectedly");
    }
}

fn read_loop(stream: &StdUnixStream, inner: &Arc<ControlInner>) {
    let sock_fd = stream.as_raw_fd();
    loop {
        if inner.stopping.load(Ordering::Acquire) {
            break;
        }
        // Allow up to SCM_MAX_FDS (253) so `Trees` can hand off live stdout/stderr FDs across
        // all retained trees while `validate_response` still enforces exact per-op counts.
        let (payload, fds) = match recv_frame_with_fds(sock_fd, 253) {
            Ok(pair) => pair,
            Err(err) => {
                if inner.stopping.load(Ordering::Acquire) {
                    break;
                }
                if err.kind() == io::ErrorKind::InvalidData {
                    emit_loss(
                        inner,
                        EnvironmentFailureCause::AgentProtocol,
                        None,
                        format!("control frame / SCM_RIGHTS protocol violation: {err}"),
                    );
                } else {
                    let pid1 = inner.container_pid1.load(Ordering::Acquire);
                    if pid1 != 0 && is_pid_dead(pid1) {
                        emit_loss(
                            inner,
                            EnvironmentFailureCause::Lost,
                            None,
                            format!(
                                "container PID {pid1} exited unexpectedly (control EOF: {err})"
                            ),
                        );
                    }
                }
                break;
            }
        };

        let msg: AgentMessage = match decode_frame(&payload) {
            Ok(m) => m,
            Err(err) => {
                drop(fds);
                emit_loss(
                    inner,
                    EnvironmentFailureCause::AgentProtocol,
                    None,
                    format!("malformed control frame JSON: {err}"),
                );
                break;
            }
        };

        match msg {
            AgentMessage::Heartbeat { .. } => {
                if !fds.is_empty() {
                    drop(fds);
                    emit_loss(
                        inner,
                        EnvironmentFailureCause::AgentProtocol,
                        None,
                        "agent sent unexpected SCM_RIGHTS descriptors with Heartbeat".to_owned(),
                    );
                    break;
                }
                *inner
                    .last_heartbeat
                    .lock()
                    .unwrap_or_else(|p| p.into_inner()) = Some(Instant::now());
            }
            AgentMessage::TreeExited {
                tree_id,
                code,
                signal,
                exit_reason,
            } => {
                if !fds.is_empty() {
                    drop(fds);
                    emit_loss(
                        inner,
                        EnvironmentFailureCause::AgentProtocol,
                        None,
                        "agent sent unexpected SCM_RIGHTS descriptors with TreeExited".to_owned(),
                    );
                    break;
                }
                let sender = inner
                    .tree_exits
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .remove(&tree_id);
                if let Some(tx) = sender {
                    let _ = tx.send(Some(TreeExitOutcome::Exited(ExitStatus {
                        code,
                        signal,
                        reason: exit_reason,
                    })));
                }
                if inner.agent_protocol_version.load(Ordering::Acquire) >= 2
                    && !inner.stopping.load(Ordering::Acquire)
                {
                    send_ack_exit_async(inner, tree_id);
                }
            }
            AgentMessage::Response {
                id,
                ok,
                payload,
                error_reason,
                error_message,
            } => {
                let pending = inner
                    .pending
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .remove(&id);
                let Some(req) = pending else {
                    drop(fds);
                    emit_loss(
                        inner,
                        EnvironmentFailureCause::AgentProtocol,
                        None,
                        format!("agent sent response for unknown request id {id}"),
                    );
                    break;
                };

                if !ok {
                    if !fds.is_empty() {
                        drop(fds);
                        emit_loss(
                            inner,
                            EnvironmentFailureCause::AgentProtocol,
                            None,
                            "agent sent SCM_RIGHTS descriptors on failed response".to_owned(),
                        );
                        let _ = req.tx.send(Err(Error::EnvironmentAgentProtocol {
                            reason: "agent sent SCM_RIGHTS descriptors on failed response"
                                .to_owned(),
                        }));
                        break;
                    }
                    let msg = error_message.unwrap_or_else(|| "agent request failed".to_owned());
                    let err = match error_reason.as_deref() {
                        Some("environment_cwd_invalid") => {
                            Error::EnvironmentCwdInvalid { cwd: msg }
                        }
                        _ => Error::ExecutionFailed { reason: msg },
                    };
                    let _ = req.tx.send(Err(err));
                    continue;
                }

                match validate_response(req.expected, payload, fds) {
                    Ok(outcome) => {
                        let _ = req.tx.send(Ok(outcome));
                    }
                    Err(proto_msg) => {
                        emit_loss(
                            inner,
                            EnvironmentFailureCause::AgentProtocol,
                            None,
                            proto_msg.clone(),
                        );
                        let _ = req
                            .tx
                            .send(Err(Error::EnvironmentAgentProtocol { reason: proto_msg }));
                        break;
                    }
                }
            }
        }
    }
}

fn validate_response(
    expected: ExpectedReplyKind,
    payload: Option<AgentResponsePayload>,
    fds: Vec<OwnedFd>,
) -> std::result::Result<ReplyOutcome, String> {
    match (expected, payload) {
        (ExpectedReplyKind::Validation, Some(AgentResponsePayload::Validation(report))) => {
            if !fds.is_empty() {
                drop(fds);
                return Err("unexpected SCM_RIGHTS descriptors on Validation response".to_owned());
            }
            Ok(ReplyOutcome::Validation(report))
        }
        (ExpectedReplyKind::Mounts, Some(AgentResponsePayload::Mounts { shares })) => {
            if !fds.is_empty() {
                drop(fds);
                return Err("unexpected SCM_RIGHTS descriptors on CheckMounts response".to_owned());
            }
            Ok(ReplyOutcome::Mounts(shares))
        }
        (ExpectedReplyKind::Trees, Some(AgentResponsePayload::Trees(resp))) => {
            let expected_fds: usize = resp
                .trees
                .iter()
                .map(|t| usize::from(t.has_stdout_fd) + usize::from(t.has_stderr_fd))
                .sum();
            if fds.len() != expected_fds {
                let got = fds.len();
                drop(fds);
                return Err(format!(
                    "Trees SCM_RIGHTS fd count mismatch: expected {expected_fds}, got {got}"
                ));
            }
            Ok(ReplyOutcome::Trees {
                trees: resp.trees,
                fds,
            })
        }
        (ExpectedReplyKind::Ack, Some(AgentResponsePayload::Ack)) => {
            if !fds.is_empty() {
                drop(fds);
                return Err("unexpected SCM_RIGHTS descriptors on Ack response".to_owned());
            }
            Ok(ReplyOutcome::Ack)
        }
        (
            ExpectedReplyKind::Spawn { tty, stdin },
            Some(AgentResponsePayload::Spawned {
                tree_id,
                init_pid,
                fd_count,
                ..
            }),
        ) => {
            let expected_fds = if tty {
                1
            } else if stdin {
                3
            } else {
                2
            };
            if fds.len() != expected_fds || fd_count != expected_fds {
                let got = fds.len();
                drop(fds);
                return Err(format!(
                    "spawn SCM_RIGHTS fd count mismatch: expected {expected_fds}, got {got} (reported {fd_count})"
                ));
            }
            if tty {
                if !sys_linux::is_tty(fds[0].as_raw_fd()) {
                    drop(fds);
                    return Err("spawn TTY response descriptor is not a terminal".to_owned());
                }
            } else {
                for (idx, fd) in fds.iter().enumerate() {
                    match sys_linux::is_fifo(fd.as_raw_fd()) {
                        Ok(true) => {}
                        Ok(false) => {
                            drop(fds);
                            return Err(format!("spawn pipe descriptor {idx} is not a FIFO"));
                        }
                        Err(err) => {
                            drop(fds);
                            return Err(format!("fstat failed on spawn descriptor {idx}: {err}"));
                        }
                    }
                }
            }
            Ok(ReplyOutcome::Spawned {
                tree_id,
                init_pid,
                fds,
            })
        }
        (_, other) => {
            drop(fds);
            Err(format!("unexpected agent response payload: {other:?}"))
        }
    }
}

async fn run_watchers(weak_handle: Weak<ControlHandle>) {
    let (cfg, share_checks) = {
        let Some(handle) = weak_handle.upgrade() else {
            return;
        };
        let cfg = handle.inner.watch_config;
        let checks = handle
            .inner
            .shares
            .iter()
            .map(|s| ShareCheckSpec {
                container_path: s.container_path.to_string_lossy().into_owned(),
                writable: s.writable,
                expected_identity: Some(s.identity_token.clone()),
            })
            .collect::<Vec<_>>();
        (cfg, checks)
    };

    let mut hb_tick = tokio::time::interval(cfg.heartbeat_interval);
    hb_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    // Consume immediate initial tick.
    hb_tick.tick().await;

    let mut mount_tick = tokio::time::interval(cfg.mount_check_interval);
    mount_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    mount_tick.tick().await;

    let hb_timeout = cfg
        .heartbeat_interval
        .saturating_mul(cfg.max_missed_heartbeats);

    loop {
        tokio::select! {
            _ = hb_tick.tick() => {
                let Some(handle) = weak_handle.upgrade() else {
                    break;
                };
                if handle.inner.stopping.load(Ordering::Acquire) || handle.inner.loss_tx.borrow().is_some() {
                    break;
                }
                let timed_out = {
                    let last = handle
                        .inner
                        .last_heartbeat
                        .lock()
                        .unwrap_or_else(|p| p.into_inner());
                    last.is_some_and(|t| t.elapsed() >= hb_timeout)
                };
                if timed_out {
                    emit_loss(
                        &handle.inner,
                        EnvironmentFailureCause::Lost,
                        None,
                        format!(
                            "agent missed heartbeats for >= {}s",
                            hb_timeout.as_secs()
                        ),
                    );
                    break;
                }
            }
            _ = mount_tick.tick() => {
                let Some(handle) = weak_handle.upgrade() else {
                    break;
                };
                if handle.inner.stopping.load(Ordering::Acquire) || handle.inner.loss_tx.borrow().is_some() {
                    break;
                }
                if share_checks.is_empty() {
                    continue;
                }
                let is_connected = handle
                    .inner
                    .active_conn
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .is_some();
                if !is_connected {
                    continue;
                }
                match handle.check_mounts(share_checks.clone()).await {
                    Ok(observed) => {
                        if let Err((check_name, msg)) =
                            validate_shares_observation(&handle.inner.shares, &observed)
                        {
                            emit_loss(
                                &handle.inner,
                                EnvironmentFailureCause::ValidationFailed,
                                Some(check_name),
                                msg,
                            );
                            break;
                        }
                    }
                    Err(err) => {
                        if handle.inner.loss_tx.borrow().is_some() {
                            break;
                        }
                        // If connection dropped mid-CheckMounts, heartbeat watcher handles Lost.
                        let _ = err;
                    }
                }
            }
        }
    }
}

/// Validate observed shares from `Validate` or `CheckMounts` against expected [`ShareSpec`]s
/// (checks 1 & 2).
pub fn validate_shares_observation(
    expected: &[ShareSpec],
    observed: &[ObservedShare],
) -> std::result::Result<Vec<ShareVerification>, (String, String)> {
    let mut verified = Vec::with_capacity(expected.len());
    for share in expected {
        let target = share.container_path.to_string_lossy();
        let Some(obs) = observed.iter().find(|o| o.container_path == target) else {
            return Err((
                "share_mount".to_owned(),
                format!("missing share observation for `{target}`"),
            ));
        };
        if !obs.exists || !obs.mount_found {
            return Err((
                "share_mount".to_owned(),
                format!("share `{target}` is missing or not mounted"),
            ));
        }
        if obs.identity_token.as_deref() != Some(share.identity_token.as_str()) {
            return Err((
                "share_identity".to_owned(),
                format!(
                    "share `{target}` identity mismatch: expected `{}`, got `{:?}`",
                    share.identity_token, obs.identity_token
                ),
            ));
        }
        if (!share.writable && !obs.read_only) || !obs.nodev || !obs.nosuid {
            return Err((
                "share_flags".to_owned(),
                format!(
                    "share `{target}` mount flags mismatch (ro={}, nodev={}, nosuid={})",
                    obs.read_only, obs.nodev, obs.nosuid
                ),
            ));
        }
        if !obs.unexpected_submounts.is_empty() {
            return Err((
                "share_submount".to_owned(),
                format!(
                    "share `{target}` has unexpected submounts: {:?}",
                    obs.unexpected_submounts
                ),
            ));
        }
        verified.push(ShareVerification {
            host_path: share.host_path.clone(),
            container_path: share.container_path.clone(),
            verified: true,
        });
    }
    Ok(verified)
}

fn emit_loss(
    inner: &ControlInner,
    cause: EnvironmentFailureCause,
    check: Option<String>,
    message: String,
) {
    let loss_msg = message.clone();
    let mut sent = false;
    inner.loss_tx.send_if_modified(|slot| {
        if slot.is_none() {
            *slot = Some(EnvironmentLoss {
                cause,
                check,
                message,
            });
            sent = true;
            true
        } else {
            false
        }
    });
    if sent {
        if let Some(conn) = inner
            .active_conn
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .take()
        {
            let _ = conn.writer.shutdown(Shutdown::Both);
        }
        fail_all_pending(inner, "environment lost");
        notify_all_trees_lost(inner, &loss_msg);
    }
}

fn loss_to_error(loss: EnvironmentLoss) -> Error {
    match loss.cause {
        EnvironmentFailureCause::AgentProtocol => Error::EnvironmentAgentProtocol {
            reason: loss.message,
        },
        EnvironmentFailureCause::ValidationFailed => Error::EnvironmentValidationFailed {
            check: loss.check.unwrap_or_else(|| "validation".to_owned()),
            reason: loss.message,
        },
        EnvironmentFailureCause::Lost => Error::ResourceUnavailable {
            reason: loss.message,
        },
        _ => Error::ExecutionFailed {
            reason: loss.message,
        },
    }
}

fn is_pid_dead(pid: u32) -> bool {
    let Ok(raw_pid) = libc::pid_t::try_from(pid) else {
        return true;
    };
    // SAFETY: `kill(pid, 0)` only probes process existence.
    let rc = unsafe { libc::kill(raw_pid, 0) };
    if rc == 0 {
        false
    } else {
        io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH)
    }
}

fn fail_all_pending(inner: &ControlInner, reason: &str) {
    let entries: Vec<PendingRequest> = inner
        .pending
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .drain()
        .map(|(_, v)| v)
        .collect();
    for req in entries {
        let _ = req.tx.send(Err(Error::ExecutionFailed {
            reason: reason.to_owned(),
        }));
    }
}

fn notify_all_trees_lost(inner: &ControlInner, reason: &str) {
    let entries: Vec<watch::Sender<Option<TreeExitOutcome>>> = inner
        .tree_exits
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .drain()
        .map(|(_, v)| v)
        .collect();
    for tx in entries {
        let _ = tx.send(Some(TreeExitOutcome::Lost(reason.to_owned())));
    }
}

fn wait_for_pid1(rx: &watch::Receiver<Option<u32>>, deadline: Instant) -> Option<u32> {
    loop {
        if let Some(pid) = *rx.borrow() {
            return Some(pid);
        }
        if Instant::now() >= deadline {
            return None;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
}

/// Partition kept trees reported by `Trees` into `(retained, unowned)` based on `restored_tree_ids`.
pub fn partition_kept_trees(
    trees: Vec<KeptTreeInfo>,
    restored_tree_ids: &HashSet<String>,
) -> (Vec<KeptTreeInfo>, Vec<KeptTreeInfo>) {
    let mut retained = Vec::new();
    let mut unowned = Vec::new();
    for tree in trees {
        if restored_tree_ids.contains(&tree.tree_id) {
            retained.push(tree);
        } else {
            unowned.push(tree);
        }
    }
    (retained, unowned)
}

fn send_ack_exit_async(inner: &Arc<ControlInner>, tree_id: String) {
    let Some(conn) = inner
        .active_conn
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .clone()
    else {
        return;
    };
    let id = inner.next_req_id.fetch_add(1, Ordering::Relaxed);
    let req = AgentRequest {
        id,
        op: AgentRequestOp::AckExit { tree_id },
    };
    let Ok(payload) = encode_payload(&req) else {
        return;
    };
    let (tx, _rx) = oneshot::channel();
    {
        let mut pending = inner.pending.lock().unwrap_or_else(|p| p.into_inner());
        pending.insert(
            id,
            PendingRequest {
                expected: ExpectedReplyKind::Ack,
                tx,
            },
        );
    }
    let inner_weak = Arc::downgrade(inner);
    let send_fn = move || {
        let res = {
            let _guard = conn.write_lock.lock().unwrap_or_else(|p| p.into_inner());
            send_frame_with_fds(conn.writer.as_raw_fd(), &payload, &[])
        };
        if res.is_err()
            && let Some(inner_ref) = inner_weak.upgrade()
        {
            inner_ref
                .pending
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .remove(&id);
        }
    };
    if let Some(handle) = &inner.runtime_handle {
        handle.spawn_blocking(send_fn);
    } else {
        let _ = std::thread::Builder::new()
            .name("axp-oci-ack-exit".to_owned())
            .spawn(send_fn);
    }
}

fn persist_agent_key(path: &Path, key: &[u8; 32]) -> io::Result<()> {
    let mut file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)?;
    file.write_all(hex_encode(key).as_bytes())?;
    file.sync_all()
}

#[cfg(test)]
mod tests {
    use super::*;
    use axp_env_agent::protocol::compute_agent_mac;
    use axp_env_agent::protocol::read_frame;
    use std::os::fd::FromRawFd;
    use tokio::io::AsyncReadExt;

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn control_provision_reconnect_wrong_mac_cap_and_extra_fds() {
        let dir = tempfile::tempdir().expect("tempdir");
        let sock_path = dir.path().join("control.sock");
        let key_path = dir.path().join("agent.key");

        let (_pid_tx, pid_rx) = watch::channel(Some(std::process::id()));
        let ctrl = ControlHandle::bind(
            sock_path.clone(),
            "env_test".to_owned(),
            1,
            Vec::new(),
            KeyProvisionMode::Initial {
                expected_pid1: pid_rx,
                key_file_path: Some(key_path.clone()),
            },
            WatchConfig {
                auth_timeout: Duration::from_secs(2),
                heartbeat_interval: Duration::from_secs(60),
                max_missed_heartbeats: 3,
                mount_check_interval: Duration::from_secs(60),
            },
        )
        .expect("bind control.sock");

        // 1. Initial ProvisionKey over SO_PEERCRED-verified PID 1 socket.
        let mut agent1 = StdUnixStream::connect(&sock_path).expect("connect agent1");
        write_frame(
            &mut agent1,
            &AgentHello {
                version: CONTROL_PROTOCOL_VERSION,
                environment_id: "env_test".to_owned(),
                generation: 1,
                boot_id_hex: None,
                agent_version: None,
            },
        )
        .expect("write hello");
        let auth_msg: RuntimeAuthMessage = read_frame(&mut agent1).expect("read ProvisionKey");
        let key = match auth_msg {
            RuntimeAuthMessage::ProvisionKey { key_hex } => {
                hex_decode_32(&key_hex).expect("valid 32-byte key hex")
            }
            other => panic!("expected ProvisionKey, got {other:?}"),
        };
        ctrl.wait_authenticated(Duration::from_secs(2))
            .await
            .expect("authenticated");
        assert_eq!(ctrl.provisioned_key(), Some(key));
        assert!(key_path.exists());

        // Drop first authenticated connection so agent can reconnect via HMAC.
        drop(agent1);
        tokio::time::sleep(Duration::from_millis(30)).await;

        // 2. Wrong-MAC rejection.
        let mut bad_agent = StdUnixStream::connect(&sock_path).expect("connect bad_agent");
        write_frame(
            &mut bad_agent,
            &AgentHello {
                version: CONTROL_PROTOCOL_VERSION,
                environment_id: "env_test".to_owned(),
                generation: 1,
                boot_id_hex: None,
                agent_version: None,
            },
        )
        .expect("write hello");
        let challenge: RuntimeAuthMessage = read_frame(&mut bad_agent).expect("read challenge");
        assert!(matches!(
            challenge,
            RuntimeAuthMessage::AuthChallenge { .. }
        ));
        write_frame(
            &mut bad_agent,
            &AgentAuthResponse {
                nonce_a_hex: hex_encode(&[7u8; 32]),
                mac_hex: hex_encode(&[0xabu8; 32]),
            },
        )
        .expect("send wrong mac");
        assert!(read_frame::<_, RuntimeAuthMessage>(&mut bad_agent).is_err());
        drop(bad_agent);

        // 3. 4-unauth-connection cap: hold 4 silent unauth connections, 5th is dropped immediately.
        let mut silent_conns = Vec::new();
        for _ in 0..MAX_UNAUTH_CONNECTIONS {
            silent_conns.push(StdUnixStream::connect(&sock_path).expect("silent connect"));
        }
        tokio::time::sleep(Duration::from_millis(40)).await;
        assert_eq!(ctrl.unauthenticated_count(), MAX_UNAUTH_CONNECTIONS);

        let mut fifth = tokio::net::UnixStream::connect(&sock_path)
            .await
            .expect("fifth connect");
        let mut buf = [0u8; 1];
        let n = tokio::time::timeout(Duration::from_millis(500), fifth.read(&mut buf))
            .await
            .expect("fifth closed promptly")
            .expect("fifth read ok");
        assert_eq!(n, 0, "5th unauth connection must be closed immediately");
        drop(fifth);
        drop(silent_conns);
        tokio::time::sleep(Duration::from_millis(40)).await;

        // 4. Valid HMAC reconnect auth.
        let mut agent2 = StdUnixStream::connect(&sock_path).expect("connect agent2");
        write_frame(
            &mut agent2,
            &AgentHello {
                version: CONTROL_PROTOCOL_VERSION,
                environment_id: "env_test".to_owned(),
                generation: 1,
                boot_id_hex: None,
                agent_version: None,
            },
        )
        .expect("write hello");
        let nonce_r = match read_frame(&mut agent2).expect("read challenge") {
            RuntimeAuthMessage::AuthChallenge { nonce_r_hex } => {
                hex_decode_32(&nonce_r_hex).expect("decode nonce_r")
            }
            other => panic!("expected AuthChallenge, got {other:?}"),
        };
        let nonce_a = [42u8; 32];
        let agent_mac = compute_agent_mac(&key, "env_test", 1, &nonce_r, &nonce_a);
        write_frame(
            &mut agent2,
            &AgentAuthResponse {
                nonce_a_hex: hex_encode(&nonce_a),
                mac_hex: hex_encode(&agent_mac),
            },
        )
        .expect("send agent auth");
        let ok_msg: RuntimeAuthMessage = read_frame(&mut agent2).expect("read AuthOk");
        assert!(matches!(ok_msg, RuntimeAuthMessage::AuthOk { .. }));

        // 5. Extra SCM_RIGHTS fd on Heartbeat triggers EnvironmentFailureCause::AgentProtocol loss.
        let mut loss_rx = ctrl.subscribe_loss();
        let mut pipe_fds = [-1i32; 2];
        // SAFETY: stack 2-element fd array for `pipe2`.
        assert_eq!(
            unsafe { libc::pipe2(pipe_fds.as_mut_ptr(), libc::O_CLOEXEC) },
            0
        );
        // SAFETY: `pipe2` returned valid descriptors.
        let _r = unsafe { OwnedFd::from_raw_fd(pipe_fds[0]) };
        // SAFETY: `pipe2` returned valid descriptors.
        let _w = unsafe { OwnedFd::from_raw_fd(pipe_fds[1]) };
        let hb_payload =
            encode_payload(&AgentMessage::Heartbeat { ts_millis: 1234 }).expect("encode hb");
        send_frame_with_fds(agent2.as_raw_fd(), &hb_payload, &[pipe_fds[0]])
            .expect("send hb with rogue fd");

        tokio::time::timeout(Duration::from_secs(2), loss_rx.wait_for(|v| v.is_some()))
            .await
            .expect("loss timeout")
            .expect("loss watch");
        let loss = loss_rx.borrow().clone().expect("loss set");
        assert_eq!(loss.cause, EnvironmentFailureCause::AgentProtocol);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn control_handle_drop_breaks_watcher_cycle_and_eof_resolves_tree_as_lost() {
        let dir = tempfile::tempdir().expect("tempdir");
        let sock_path = dir.path().join("control.sock");

        let (_pid_tx, pid_rx) = watch::channel(Some(std::process::id()));
        let ctrl = ControlHandle::bind(
            sock_path.clone(),
            "env_drop".to_owned(),
            1,
            Vec::new(),
            KeyProvisionMode::Initial {
                expected_pid1: pid_rx,
                key_file_path: None,
            },
            WatchConfig {
                auth_timeout: Duration::from_secs(2),
                heartbeat_interval: Duration::from_millis(50),
                max_missed_heartbeats: 3,
                mount_check_interval: Duration::from_secs(60),
            },
        )
        .expect("bind control.sock");

        ctrl.start_watchers();

        let mut agent = StdUnixStream::connect(&sock_path).expect("connect agent");
        write_frame(
            &mut agent,
            &AgentHello {
                version: CONTROL_PROTOCOL_VERSION,
                environment_id: "env_drop".to_owned(),
                generation: 1,
                boot_id_hex: None,
                agent_version: None,
            },
        )
        .expect("write hello");
        let _: RuntimeAuthMessage = read_frame(&mut agent).expect("read ProvisionKey");
        ctrl.wait_authenticated(Duration::from_secs(2))
            .await
            .expect("authenticated");

        // Register a pending tree exit and simulate unexpected EOF from the agent.
        let (exit_tx, mut exit_rx) = watch::channel(None);
        ctrl.inner
            .tree_exits
            .lock()
            .unwrap()
            .insert("tree-1".to_owned(), exit_tx);

        drop(agent);

        tokio::time::timeout(Duration::from_secs(2), exit_rx.wait_for(|v| v.is_some()))
            .await
            .expect("tree exit wait timeout")
            .expect("tree exit watch");
        assert!(matches!(
            exit_rx.borrow().as_ref(),
            Some(TreeExitOutcome::Lost(_))
        ));

        // Dropping the last Arc<ControlHandle> must drop the handle cleanly (no Arc cycle).
        let weak = Arc::downgrade(&ctrl);
        drop(ctrl);
        tokio::time::sleep(Duration::from_millis(80)).await;
        assert!(
            weak.upgrade().is_none(),
            "ControlHandle leaked due to Arc cycle"
        );
    }

    fn connect_and_auth_mock_agent(
        sock_path: &Path,
        env_id: &str,
        generation: u64,
        key: &[u8; 32],
        version: u32,
    ) -> StdUnixStream {
        let mut agent = StdUnixStream::connect(sock_path).expect("connect agent");
        write_frame(
            &mut agent,
            &AgentHello {
                version,
                environment_id: env_id.to_owned(),
                generation,
                boot_id_hex: None,
                agent_version: None,
            },
        )
        .expect("write hello");
        let nonce_r = match read_frame(&mut agent).expect("read challenge") {
            RuntimeAuthMessage::AuthChallenge { nonce_r_hex } => {
                hex_decode_32(&nonce_r_hex).expect("decode nonce_r")
            }
            other => panic!("expected AuthChallenge, got {other:?}"),
        };
        let nonce_a = [0x33u8; 32];
        let agent_mac = compute_agent_mac(key, env_id, generation, &nonce_r, &nonce_a);
        write_frame(
            &mut agent,
            &AgentAuthResponse {
                nonce_a_hex: hex_encode(&nonce_a),
                mac_hex: hex_encode(&agent_mac),
            },
        )
        .expect("write auth resp");
        let ok_msg: RuntimeAuthMessage = read_frame(&mut agent).expect("read AuthOk");
        assert!(matches!(ok_msg, RuntimeAuthMessage::AuthOk { .. }));
        agent
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn protocol_v1_agent_disables_reattach_and_uses_kill_all_trees_on_reconcile() {
        let dir = tempfile::tempdir().expect("tempdir");
        let sock_path = dir.path().join("control.sock");
        let key = [0x11u8; 32];

        let ctrl = ControlHandle::bind(
            sock_path.clone(),
            "env_v1".to_owned(),
            1,
            Vec::new(),
            KeyProvisionMode::ReconnectOnly { key },
            WatchConfig {
                auth_timeout: Duration::from_secs(2),
                heartbeat_interval: Duration::from_secs(60),
                max_missed_heartbeats: 3,
                mount_check_interval: Duration::from_secs(60),
            },
        )
        .expect("bind control.sock");

        let mut agent = connect_and_auth_mock_agent(&sock_path, "env_v1", 1, &key, 1);
        ctrl.wait_authenticated(Duration::from_secs(2))
            .await
            .expect("authenticated");

        assert_eq!(ctrl.agent_protocol_version(), 1);
        assert!(!ctrl.supports_reattach_trees());
        assert!(ctrl.list_kept_trees().await.unwrap().is_empty());

        let restored: HashSet<String> = ["t-kept".to_owned()].into_iter().collect();
        let ctrl_clone = Arc::clone(&ctrl);
        let reconcile_task = tokio::spawn(async move {
            ctrl_clone
                .reconcile_kept_trees(&restored)
                .await
                .expect("reconcile v1")
        });

        let req: AgentRequest = read_frame(&mut agent).expect("read KillAllTrees");
        assert!(matches!(req.op, AgentRequestOp::KillAllTrees));
        write_frame(
            &mut agent,
            &AgentMessage::Response {
                id: req.id,
                ok: true,
                payload: Some(AgentResponsePayload::Ack),
                error_reason: None,
                error_message: None,
            },
        )
        .expect("write Ack");

        let retained = reconcile_task.await.unwrap();
        assert!(retained.is_empty());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn protocol_v2_agent_supports_reattach_deadlines_and_adoption_filtering() {
        use axp_env_agent::protocol::TreesResponse;

        let dir = tempfile::tempdir().expect("tempdir");
        let sock_path = dir.path().join("control.sock");
        let key = [0x22u8; 32];

        let ctrl = ControlHandle::bind(
            sock_path.clone(),
            "env_v2".to_owned(),
            1,
            Vec::new(),
            KeyProvisionMode::ReconnectOnly { key },
            WatchConfig {
                auth_timeout: Duration::from_secs(2),
                heartbeat_interval: Duration::from_secs(60),
                max_missed_heartbeats: 3,
                mount_check_interval: Duration::from_secs(60),
            },
        )
        .expect("bind control.sock");

        let mut agent = connect_and_auth_mock_agent(&sock_path, "env_v2", 1, &key, 2);
        ctrl.wait_authenticated(Duration::from_secs(2))
            .await
            .expect("authenticated");

        assert_eq!(ctrl.agent_protocol_version(), 2);
        assert!(ctrl.supports_reattach_trees());

        let restored: HashSet<String> = ["t-kept-running".to_owned(), "t-kept-exited".to_owned()]
            .into_iter()
            .collect();
        let ctrl_clone = Arc::clone(&ctrl);
        let reconcile_task = tokio::spawn(async move {
            ctrl_clone
                .reconcile_kept_trees(&restored)
                .await
                .expect("reconcile v2")
        });

        // 1. Trees request
        let trees_req: AgentRequest = read_frame(&mut agent).expect("read Trees");
        assert!(matches!(trees_req.op, AgentRequestOp::Trees));
        write_frame(
            &mut agent,
            &AgentMessage::Response {
                id: trees_req.id,
                ok: true,
                payload: Some(AgentResponsePayload::Trees(TreesResponse {
                    trees: vec![
                        KeptTreeInfo {
                            tree_id: "t-kept-running".to_owned(),
                            running: true,
                            exit_code: None,
                            signal: None,
                            exit_reason: None,
                            has_stdout_fd: false,
                            has_stderr_fd: false,
                        },
                        KeptTreeInfo {
                            tree_id: "t-kept-exited".to_owned(),
                            running: false,
                            exit_code: Some(0),
                            signal: None,
                            exit_reason: None,
                            has_stdout_fd: false,
                            has_stderr_fd: false,
                        },
                        KeptTreeInfo {
                            tree_id: "t-orphan-running".to_owned(),
                            running: true,
                            exit_code: None,
                            signal: None,
                            exit_reason: None,
                            has_stdout_fd: false,
                            has_stderr_fd: false,
                        },
                        KeptTreeInfo {
                            tree_id: "t-orphan-exited".to_owned(),
                            running: false,
                            exit_code: Some(1),
                            signal: None,
                            exit_reason: None,
                            has_stdout_fd: false,
                            has_stderr_fd: false,
                        },
                    ],
                })),
                error_reason: None,
                error_message: None,
            },
        )
        .expect("write TreesResponse");

        // 2. Expect KillTree + AckExit for t-orphan-running, then AckExit for t-orphan-exited.
        let kill_req: AgentRequest = read_frame(&mut agent).expect("read KillTree");
        assert_eq!(
            kill_req.op,
            AgentRequestOp::KillTree {
                tree_id: "t-orphan-running".to_owned(),
            }
        );
        write_frame(
            &mut agent,
            &AgentMessage::Response {
                id: kill_req.id,
                ok: true,
                payload: Some(AgentResponsePayload::Ack),
                error_reason: None,
                error_message: None,
            },
        )
        .expect("write Ack");

        let ack_orphan_running: AgentRequest = read_frame(&mut agent).expect("read AckExit 1");
        assert_eq!(
            ack_orphan_running.op,
            AgentRequestOp::AckExit {
                tree_id: "t-orphan-running".to_owned(),
            }
        );
        write_frame(
            &mut agent,
            &AgentMessage::Response {
                id: ack_orphan_running.id,
                ok: true,
                payload: Some(AgentResponsePayload::Ack),
                error_reason: None,
                error_message: None,
            },
        )
        .expect("write Ack");

        let ack_orphan_exited: AgentRequest = read_frame(&mut agent).expect("read AckExit 2");
        assert_eq!(
            ack_orphan_exited.op,
            AgentRequestOp::AckExit {
                tree_id: "t-orphan-exited".to_owned(),
            }
        );
        write_frame(
            &mut agent,
            &AgentMessage::Response {
                id: ack_orphan_exited.id,
                ok: true,
                payload: Some(AgentResponsePayload::Ack),
                error_reason: None,
                error_message: None,
            },
        )
        .expect("write Ack");

        let retained = reconcile_task.await.unwrap();
        assert_eq!(retained.len(), 2);
        assert_eq!(retained[0].tree_id, "t-kept-running");
        assert_eq!(retained[1].tree_id, "t-kept-exited");

        // 3. update_tree_deadlines and ack_tree_exit
        let ctrl_dl = Arc::clone(&ctrl);
        let dl_task = tokio::spawn(async move {
            ctrl_dl
                .update_tree_deadlines("t-kept-running".to_owned(), Some(10_000), Some(20_000))
                .await
                .expect("update_tree_deadlines");
            ctrl_dl
                .ack_tree_exit("t-kept-exited".to_owned())
                .await
                .expect("ack_tree_exit");
        });

        let dl_req: AgentRequest = read_frame(&mut agent).expect("read Deadlines");
        assert_eq!(
            dl_req.op,
            AgentRequestOp::Deadlines {
                tree_id: "t-kept-running".to_owned(),
                session_expires_at_ms: Some(10_000),
                session_idle_deadline_ms: Some(20_000),
            }
        );
        write_frame(
            &mut agent,
            &AgentMessage::Response {
                id: dl_req.id,
                ok: true,
                payload: Some(AgentResponsePayload::Ack),
                error_reason: None,
                error_message: None,
            },
        )
        .expect("write Ack");

        let ack_req: AgentRequest = read_frame(&mut agent).expect("read AckExit 3");
        assert_eq!(
            ack_req.op,
            AgentRequestOp::AckExit {
                tree_id: "t-kept-exited".to_owned(),
            }
        );
        write_frame(
            &mut agent,
            &AgentMessage::Response {
                id: ack_req.id,
                ok: true,
                payload: Some(AgentResponsePayload::Ack),
                error_reason: None,
                error_message: None,
            },
        )
        .expect("write Ack");

        dl_task.await.unwrap();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn trees_accepts_matching_stream_fds_and_tree_exited_sends_ack_exit() {
        use axp_env_agent::protocol::TreesResponse;
        use std::os::fd::FromRawFd;

        let dir = tempfile::tempdir().expect("tempdir");
        let sock_path = dir.path().join("control.sock");
        let key = [0x44u8; 32];

        let ctrl = ControlHandle::bind(
            sock_path.clone(),
            "env_fds".to_owned(),
            1,
            Vec::new(),
            KeyProvisionMode::ReconnectOnly { key },
            WatchConfig {
                auth_timeout: Duration::from_secs(2),
                heartbeat_interval: Duration::from_secs(60),
                max_missed_heartbeats: 3,
                mount_check_interval: Duration::from_secs(60),
            },
        )
        .expect("bind control.sock");

        let mut agent = connect_and_auth_mock_agent(&sock_path, "env_fds", 1, &key, 2);
        ctrl.wait_authenticated(Duration::from_secs(2))
            .await
            .expect("authenticated");

        let mut pipe_out = [-1i32; 2];
        let mut pipe_err = [-1i32; 2];
        // SAFETY: stack 2-element arrays for `pipe2`.
        unsafe {
            assert_eq!(libc::pipe2(pipe_out.as_mut_ptr(), libc::O_CLOEXEC), 0);
            assert_eq!(libc::pipe2(pipe_err.as_mut_ptr(), libc::O_CLOEXEC), 0);
        }
        // SAFETY: `pipe2` returned valid descriptors.
        let out_r = unsafe { OwnedFd::from_raw_fd(pipe_out[0]) };
        let out_w = unsafe { OwnedFd::from_raw_fd(pipe_out[1]) };
        let err_r = unsafe { OwnedFd::from_raw_fd(pipe_err[0]) };
        let err_w = unsafe { OwnedFd::from_raw_fd(pipe_err[1]) };

        let restored: HashSet<String> = ["t-kept".to_owned()].into_iter().collect();
        let ctrl_clone = Arc::clone(&ctrl);
        let reconcile_task = tokio::spawn(async move {
            ctrl_clone
                .reconcile_kept_trees(&restored)
                .await
                .expect("reconcile v2 with fds")
        });

        let trees_req: AgentRequest = read_frame(&mut agent).expect("read Trees");
        assert!(matches!(trees_req.op, AgentRequestOp::Trees));
        let trees_payload = encode_payload(&AgentMessage::Response {
            id: trees_req.id,
            ok: true,
            payload: Some(AgentResponsePayload::Trees(TreesResponse {
                trees: vec![KeptTreeInfo {
                    tree_id: "t-kept".to_owned(),
                    running: true,
                    exit_code: None,
                    signal: None,
                    exit_reason: None,
                    has_stdout_fd: true,
                    has_stderr_fd: true,
                }],
            })),
            error_reason: None,
            error_message: None,
        })
        .expect("encode TreesResponse");
        send_frame_with_fds(
            agent.as_raw_fd(),
            &trees_payload,
            &[out_r.as_raw_fd(), err_r.as_raw_fd()],
        )
        .expect("send TreesResponse with fds");
        drop(out_r);
        drop(err_r);

        let retained = reconcile_task.await.unwrap();
        assert_eq!(retained.len(), 1);
        assert!(retained[0].has_stdout_fd && retained[0].has_stderr_fd);

        let (got_out, got_err) = ctrl.take_kept_tree_fds("t-kept").expect("retained fds");
        let got_out = got_out.expect("stdout fd");
        let got_err = got_err.expect("stderr fd");
        // SAFETY: writing to and reading from valid pipe fds owned by this test.
        unsafe {
            assert_eq!(libc::write(out_w.as_raw_fd(), b"OK".as_ptr().cast(), 2), 2);
            assert_eq!(libc::write(err_w.as_raw_fd(), b"ER".as_ptr().cast(), 2), 2);
            let mut buf = [0u8; 2];
            assert_eq!(
                libc::read(got_out.as_raw_fd(), buf.as_mut_ptr().cast(), 2),
                2
            );
            assert_eq!(&buf, b"OK");
            assert_eq!(
                libc::read(got_err.as_raw_fd(), buf.as_mut_ptr().cast(), 2),
                2
            );
            assert_eq!(&buf, b"ER");
        }

        // Emitting TreeExited on a v2 agent must automatically trigger an async AckExit.
        write_frame(
            &mut agent,
            &AgentMessage::TreeExited {
                tree_id: "t-kept".to_owned(),
                code: Some(0),
                signal: None,
                exit_reason: None,
            },
        )
        .expect("write TreeExited");
        let ack_req: AgentRequest = read_frame(&mut agent).expect("read auto AckExit");
        assert_eq!(
            ack_req.op,
            AgentRequestOp::AckExit {
                tree_id: "t-kept".to_owned(),
            }
        );
        write_frame(
            &mut agent,
            &AgentMessage::Response {
                id: ack_req.id,
                ok: true,
                payload: Some(AgentResponsePayload::Ack),
                error_reason: None,
                error_message: None,
            },
        )
        .expect("write Ack");

        // Mismatched FD count on Trees must trigger AgentProtocol loss.
        let mut loss_rx = ctrl.subscribe_loss();
        let ctrl_bad = Arc::clone(&ctrl);
        let bad_task = tokio::spawn(async move { ctrl_bad.list_kept_trees().await });
        let bad_req: AgentRequest = read_frame(&mut agent).expect("read second Trees");
        write_frame(
            &mut agent,
            &AgentMessage::Response {
                id: bad_req.id,
                ok: true,
                payload: Some(AgentResponsePayload::Trees(TreesResponse {
                    trees: vec![KeptTreeInfo {
                        tree_id: "t-missing-fd".to_owned(),
                        running: true,
                        exit_code: None,
                        signal: None,
                        exit_reason: None,
                        has_stdout_fd: true,
                        has_stderr_fd: false,
                    }],
                })),
                error_reason: None,
                error_message: None,
            },
        )
        .expect("write mismatched TreesResponse");

        assert!(bad_task.await.unwrap().is_err());
        tokio::time::timeout(Duration::from_secs(2), loss_rx.wait_for(|v| v.is_some()))
            .await
            .expect("loss timeout")
            .expect("loss watch");
        assert_eq!(
            loss_rx.borrow().as_ref().expect("loss").cause,
            EnvironmentFailureCause::AgentProtocol
        );
    }
}
