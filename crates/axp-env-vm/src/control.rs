//! Transport-agnostic host-side VM control, stream, and egress server plus
//! `EnvironmentHandle` / `EnvironmentProcess` implementations (RFC 0008 §§6, 10).

use std::collections::{HashMap, HashSet};
use std::io;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axp_core::egress::EgressProxyHandle;
use axp_core::environment::{
    BoxFuture, EnvironmentExec, EnvironmentHandle, EnvironmentLoss, EnvironmentProcess, ExitStatus,
    InstanceValidation, ProcessOutput, ProcessSignal, ShareSpec, TerminalSize,
};
use axp_core::{EnvironmentFailureCause, Error, Result};
use axp_env_agent::protocol::{
    AGENT_BINARY_VERSION, AgentAuthResponse, AgentHello, AgentMessage, AgentRequest,
    AgentRequestOp, AgentResponsePayload, AgentSignal, CONTROL_PROTOCOL_VERSION,
    MAX_CONTROL_FRAME_BYTES, MAX_UNAUTH_FRAME_BYTES, ObservedShare, RuntimeAuthMessage,
    ShareCheckSpec, StreamAuthFrame, StreamKind, StreamNonceSpec, ValidationReport,
    compute_runtime_mac, decode_frame, encode_frame, hex_decode_16, hex_decode_32, hex_encode,
    verify_agent_mac, verify_stream_mac,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::{Notify, mpsc, oneshot, watch};
use tokio::task::JoinHandle;

use crate::initramfs;
use crate::sys::SleepAwareClock;
use crate::validation::{
    ExpectedVmShare, VmValidationExpectations, validate_vm_instance_detailed,
    validate_vm_shares_observation,
};

/// Maximum concurrent unauthenticated connections on `VSOCK_CONTROL_PORT`.
pub const MAX_UNAUTH_CONTROL_CONNECTIONS: usize = 4;
/// Default timeout for unauthenticated control handshakes and stream auth frames.
pub const DEFAULT_AUTH_TIMEOUT: Duration = Duration::from_secs(5);
/// Default missed-heartbeat window before declaring `EnvironmentFailureCause::Lost` (3 × 10s).
pub const DEFAULT_HEARTBEAT_TIMEOUT: Duration = Duration::from_secs(30);
/// Default interval for repeating share mount/identity checks.
pub const DEFAULT_MOUNT_CHECK_INTERVAL: Duration = Duration::from_secs(60);

const STREAM_CHANNEL_CAPACITY: usize = 64;
const CONTROL_CHANNEL_CAPACITY: usize = 16;
const EGRESS_CHANNEL_CAPACITY: usize = 128;

/// Trait alias for any async duplex transport stream (vsock, Hyper-V socket, duplex).
pub trait VmStream: AsyncRead + AsyncWrite + Unpin + Send + 'static {}

impl<T> VmStream for T where T: AsyncRead + AsyncWrite + Unpin + Send + 'static {}

/// Boxed transport stream accepted by [`VmControlServer`].
pub type BoxedVmStream = Box<dyn VmStream>;

/// Optional async cleanup callback invoked when [`VmEnvironmentHandle::remove`] runs.
pub type RemoveHook = Arc<dyn Fn() -> BoxFuture<'static, Result<()>> + Send + Sync>;

/// Timing and limit parameters for [`VmControlServer`].
#[derive(Debug, Clone, Copy)]
pub struct VmWatchConfig {
    pub auth_timeout: Duration,
    pub heartbeat_timeout: Duration,
    pub stream_claim_timeout: Duration,
    pub mount_check_interval: Duration,
    pub max_unauth_connections: usize,
}

impl Default for VmWatchConfig {
    fn default() -> Self {
        Self {
            auth_timeout: DEFAULT_AUTH_TIMEOUT,
            heartbeat_timeout: DEFAULT_HEARTBEAT_TIMEOUT,
            stream_claim_timeout: DEFAULT_AUTH_TIMEOUT,
            mount_check_interval: DEFAULT_MOUNT_CHECK_INTERVAL,
            max_unauth_connections: MAX_UNAUTH_CONTROL_CONNECTIONS,
        }
    }
}

/// Construction parameters for [`VmControlServer`].
pub struct VmControlConfig {
    pub environment_id: String,
    pub generation: u64,
    /// Fresh 32-byte per-boot agent key (kept in memory only).
    pub key: [u8; 32],
    pub shares: Vec<ShareSpec>,
    pub share_identities: Vec<ExpectedVmShare>,
    pub has_network: bool,
    pub uid: u32,
    pub gid: u32,
    pub expected_proc_version: String,
    pub allowed_device_classes: Vec<String>,
    /// Path to `<env_state_dir>/boot.initramfs`, deleted on first authenticated connection.
    pub boot_initramfs_path: Option<PathBuf>,
    /// In-process egress proxy; when `None`, the egress port is disabled.
    pub egress_proxy: Option<Arc<EgressProxyHandle>>,
    pub watch_config: VmWatchConfig,
}

/// Sender endpoints fed by the hypervisor's vsock / Hyper-V socket accept loops.
#[derive(Clone)]
pub struct VmControlPorts {
    /// Control port (`0x41585001`).
    pub control_tx: mpsc::Sender<BoxedVmStream>,
    /// Tree streams port (`0x41585003`).
    pub stream_tx: mpsc::Sender<BoxedVmStream>,
    /// Egress port (`0x41585002`), present only when `egress_proxy` is `Some`.
    pub egress_tx: Option<mpsc::Sender<BoxedVmStream>>,
}

impl VmControlPorts {
    /// Forward an accepted control stream.
    pub async fn send_control<S: VmStream>(
        &self,
        stream: S,
    ) -> std::result::Result<(), mpsc::error::SendError<BoxedVmStream>> {
        self.control_tx.send(Box::new(stream)).await
    }

    /// Forward an accepted tree stream.
    pub async fn send_stream<S: VmStream>(
        &self,
        stream: S,
    ) -> std::result::Result<(), mpsc::error::SendError<BoxedVmStream>> {
        self.stream_tx.send(Box::new(stream)).await
    }

    /// Forward an accepted egress relay stream (returns `false` when egress is disabled).
    pub async fn send_egress<S: VmStream>(&self, stream: S) -> bool {
        let Some(tx) = &self.egress_tx else {
            return false;
        };
        tx.send(Box::new(stream)).await.is_ok()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum TreeExitOutcome {
    Exited(ExitStatus),
    Lost(String),
}

enum ExpectedReplyKind {
    Validation,
    Mounts,
    Spawn { tty: bool, stdin: bool },
    ProbeRoDisk,
    Ack,
}

enum ReplyOutcome {
    Validation(ValidationReport),
    Mounts(Vec<ObservedShare>),
    Spawned {
        tree_id: String,
        #[allow(dead_code)]
        init_pid: i32,
        streams: Vec<StreamNonceSpec>,
    },
    ProbeRoDisk {
        refused: bool,
    },
    Ack,
}

struct PendingRequest {
    expected: ExpectedReplyKind,
    tx: oneshot::Sender<Result<ReplyOutcome>>,
}

struct ExpectedStreamSlot {
    nonce: [u8; 16],
    claimed: bool,
    tx: Option<oneshot::Sender<BoxedVmStream>>,
}

enum PendingSpawnState {
    /// `Spawn` request has been sent, waiting for `Spawned` response with nonces.
    AwaitingReply,
    /// `Spawned` response arrived; waiting for stream connections carrying matching MACs.
    AwaitingStreams(HashMap<StreamKind, ExpectedStreamSlot>),
}

struct ActiveConnection {
    conn_id: u64,
    writer_tx: mpsc::Sender<Vec<u8>>,
}

struct Inner {
    environment_id: String,
    generation: u64,
    key: [u8; 32],
    shares: Vec<ShareSpec>,
    share_identities: Vec<ExpectedVmShare>,
    has_network: bool,
    uid: u32,
    gid: u32,
    expected_proc_version: String,
    allowed_device_classes: Vec<String>,
    boot_initramfs_path: Mutex<Option<PathBuf>>,
    watch_config: VmWatchConfig,

    stopping: AtomicBool,
    unauth_control_count: AtomicUsize,
    unauth_stream_count: AtomicUsize,
    pending_stream_slots: AtomicUsize,
    next_req_id: AtomicU64,
    next_conn_id: AtomicU64,
    next_tree_seq: AtomicU64,

    recorded_boot_id: Mutex<Option<[u8; 16]>>,
    active_conn: Mutex<Option<ActiveConnection>>,
    authed_tx: watch::Sender<bool>,
    pending: Mutex<HashMap<u64, PendingRequest>>,
    pending_spawns: Mutex<HashMap<String, PendingSpawnState>>,
    stream_notify: Notify,
    tree_exits: Mutex<HashMap<String, watch::Sender<Option<TreeExitOutcome>>>>,
    stream_cancels: Mutex<Vec<Arc<StreamCancelSignal>>>,
    last_heartbeat: Mutex<Option<SleepAwareClock>>,
    loss_tx: watch::Sender<Option<EnvironmentLoss>>,
}

struct UnauthSlotGuard<'a> {
    counter: &'a AtomicUsize,
    active: bool,
}

impl<'a> UnauthSlotGuard<'a> {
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

impl Drop for UnauthSlotGuard<'_> {
    fn drop(&mut self) {
        self.disarm();
    }
}

struct PendingStreamReservation<'a> {
    inner: &'a Inner,
    tree_id: String,
    remaining_slots: usize,
}

impl<'a> PendingStreamReservation<'a> {
    fn new(inner: &'a Inner, tree_id: String, slots: usize) -> Self {
        inner
            .pending_stream_slots
            .fetch_add(slots, Ordering::AcqRel);
        Self {
            inner,
            tree_id,
            remaining_slots: slots,
        }
    }

    fn mark_all_claimed(&mut self) {
        self.remaining_slots = 0;
    }
}

impl Drop for PendingStreamReservation<'_> {
    fn drop(&mut self) {
        if self.remaining_slots > 0 {
            let mut spawns = self
                .inner
                .pending_spawns
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            let unclaimed_in_map = match spawns.remove(&self.tree_id) {
                Some(PendingSpawnState::AwaitingStreams(map)) => {
                    map.values().filter(|s| !s.claimed).count()
                }
                _ => self.remaining_slots,
            };
            drop(spawns);
            if unclaimed_in_map > 0 {
                saturating_sub_atomic(&self.inner.pending_stream_slots, unclaimed_in_map);
            }
            self.inner.stream_notify.notify_waiters();
        }
    }
}

/// Transport-agnostic host-side server for VM control (`0x41585001`),
/// streams (`0x41585003`), and egress (`0x41585002`).
pub struct VmControlServer {
    inner: Arc<Inner>,
    tasks: Mutex<Vec<JoinHandle<()>>>,
}

impl VmControlServer {
    /// Start background accept loops and the sleep-aware heartbeat/mount watchers.
    pub fn start(config: VmControlConfig) -> (Arc<Self>, VmControlPorts) {
        let (control_tx, control_rx) = mpsc::channel(CONTROL_CHANNEL_CAPACITY);
        let (stream_tx, stream_rx) = mpsc::channel(STREAM_CHANNEL_CAPACITY);
        let (egress_tx, egress_rx) = if config.egress_proxy.is_some() {
            let (tx, rx) = mpsc::channel(EGRESS_CHANNEL_CAPACITY);
            (Some(tx), Some(rx))
        } else {
            (None, None)
        };

        let (authed_tx, _) = watch::channel(false);
        let (loss_tx, _) = watch::channel(None);

        let inner = Arc::new(Inner {
            environment_id: config.environment_id,
            generation: config.generation,
            key: config.key,
            shares: config.shares,
            share_identities: config.share_identities,
            has_network: config.has_network,
            uid: config.uid,
            gid: config.gid,
            expected_proc_version: config.expected_proc_version,
            allowed_device_classes: config.allowed_device_classes,
            boot_initramfs_path: Mutex::new(config.boot_initramfs_path),
            watch_config: config.watch_config,
            stopping: AtomicBool::new(false),
            unauth_control_count: AtomicUsize::new(0),
            unauth_stream_count: AtomicUsize::new(0),
            pending_stream_slots: AtomicUsize::new(0),
            next_req_id: AtomicU64::new(1),
            next_conn_id: AtomicU64::new(1),
            next_tree_seq: AtomicU64::new(1),
            recorded_boot_id: Mutex::new(None),
            active_conn: Mutex::new(None),
            authed_tx,
            pending: Mutex::new(HashMap::new()),
            pending_spawns: Mutex::new(HashMap::new()),
            stream_notify: Notify::new(),
            tree_exits: Mutex::new(HashMap::new()),
            stream_cancels: Mutex::new(Vec::new()),
            last_heartbeat: Mutex::new(None),
            loss_tx,
        });

        let mut tasks = Vec::new();
        tasks.push(tokio::spawn(control_accept_loop(
            control_rx,
            Arc::clone(&inner),
        )));
        tasks.push(tokio::spawn(stream_accept_loop(
            stream_rx,
            Arc::clone(&inner),
        )));
        tasks.push(tokio::spawn(watcher_loop(Arc::clone(&inner))));
        if let (Some(rx), Some(proxy)) = (egress_rx, config.egress_proxy) {
            tasks.push(tokio::spawn(egress_accept_loop(
                rx,
                proxy,
                Arc::clone(&inner),
            )));
        }

        let server = Arc::new(Self {
            inner,
            tasks: Mutex::new(tasks),
        });
        let ports = VmControlPorts {
            control_tx,
            stream_tx,
            egress_tx,
        };
        (server, ports)
    }

    /// Wait until the first authenticated control connection succeeds, `timeout` expires,
    /// or the environment fails/loses connection.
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
                        reason: "timed out waiting for VM agent authentication".to_owned(),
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

    /// Run full VM instance validation (V1–V4, share identity, RFC 0006 checks 2, 3, 6–10)
    /// against the connected guest agent.
    pub async fn validate_instance(&self) -> Result<InstanceValidation> {
        let report = self.fetch_validation_report().await?;
        self.validate_report(&report, &[])
    }

    /// Run [`Self::validate_instance`] on a probe VM, first recording each reported device
    /// class outside `allowed_device_classes` that `may_record` accepts.
    ///
    /// RFC 0008 §10 V1: the allow-list holds the configured classes plus any class the
    /// probe records on a test VM as one the hypervisor adds and AXP cannot remove. A class
    /// `may_record` refuses still fails V1. Returns the validation result and the recorded
    /// classes, sorted and deduplicated. The classes are returned when another check fails,
    /// and are `None` only when the guest sent no report.
    pub async fn validate_probe_instance(
        &self,
        may_record: impl Fn(&str) -> bool,
    ) -> (Result<InstanceValidation>, Option<Vec<String>>) {
        let report = match self.fetch_validation_report().await {
            Ok(report) => report,
            Err(err) => return (Err(err), None),
        };
        let mut recorded: Vec<String> = report
            .devices
            .iter()
            .flatten()
            .filter(|dev| {
                !self.inner.allowed_device_classes.contains(dev) && may_record(dev.as_str())
            })
            .cloned()
            .collect();
        recorded.sort();
        recorded.dedup();
        (self.validate_report(&report, &recorded), Some(recorded))
    }

    fn validate_report(
        &self,
        report: &ValidationReport,
        extra_device_classes: &[String],
    ) -> Result<InstanceValidation> {
        let mut allowed = self.inner.allowed_device_classes.clone();
        allowed.extend_from_slice(extra_device_classes);
        let expectations = VmValidationExpectations::new(
            &self.inner.expected_proc_version,
            allowed,
            self.inner.share_identities.clone(),
            self.inner.has_network,
            false,
        );
        validate_vm_instance_detailed(report, &expectations)
            .map_err(|(check, reason)| Error::EnvironmentValidationFailed { check, reason })
    }

    async fn fetch_validation_report(&self) -> Result<ValidationReport> {
        let share_checks = vm_share_check_specs(&self.inner.shares);

        let reply = self
            .send_request(
                AgentRequestOp::Validate {
                    shares: share_checks,
                    marker_path: String::new(),
                    share_socket_path: None,
                    has_network: self.inner.has_network,
                    uid: self.inner.uid,
                    gid: self.inner.gid,
                },
                ExpectedReplyKind::Validation,
                Duration::from_secs(30),
            )
            .await?;

        match reply {
            ReplyOutcome::Validation(r) => Ok(r),
            _ => Err(Error::EnvironmentAgentProtocol {
                reason: "unexpected reply kind for Validate".to_owned(),
            }),
        }
    }

    /// Wrap this validated control server in a [`VmEnvironmentHandle`] implementing
    /// [`EnvironmentHandle`].
    pub fn into_handle(
        self: Arc<Self>,
        validation: InstanceValidation,
        on_remove: Option<RemoveHook>,
    ) -> VmEnvironmentHandle {
        VmEnvironmentHandle {
            server: self,
            validation,
            on_remove,
            removed: AtomicBool::new(false),
        }
    }

    /// Notify that the hypervisor exited/stopped the VM unexpectedly, immediately emitting
    /// `EnvironmentFailureCause::Lost` (RFC 0008 §10).
    pub fn notify_hypervisor_stopped(&self, reason: impl Into<String>) {
        emit_loss(
            &self.inner,
            EnvironmentFailureCause::Lost,
            None,
            reason.into(),
        );
        self.shutdown();
    }

    /// Subscribe to asynchronous loss events.
    pub fn subscribe_loss(&self) -> watch::Receiver<Option<EnvironmentLoss>> {
        self.inner.loss_tx.subscribe()
    }

    /// Return current unauthenticated control connection count (for diagnostics/tests).
    pub fn unauthenticated_control_count(&self) -> usize {
        self.inner.unauth_control_count.load(Ordering::Acquire)
    }

    /// Return current unauthenticated stream connection count (for diagnostics/tests).
    pub fn unauthenticated_stream_count(&self) -> usize {
        self.inner.unauth_stream_count.load(Ordering::Acquire)
    }

    /// Return `true` when an authenticated control connection is currently active.
    pub fn is_connected(&self) -> bool {
        self.inner
            .active_conn
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .is_some()
    }

    /// Return the first recorded `boot_id` once authenticated.
    pub fn recorded_boot_id(&self) -> Option<[u8; 16]> {
        *self
            .inner
            .recorded_boot_id
            .lock()
            .unwrap_or_else(|p| p.into_inner())
    }

    /// Stop background tasks, drop active control connection, and fail pending RPCs/spawns.
    pub fn shutdown(&self) {
        self.inner.stopping.store(true, Ordering::Release);
        {
            let mut active = self
                .inner
                .active_conn
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            *active = None;
        }
        fail_all_pending(&self.inner, "environment stopped");
        fail_all_pending_spawns(&self.inner);
        notify_all_trees_lost(&self.inner, "environment stopped");
        let mut tasks = self.tasks.lock().unwrap_or_else(|p| p.into_inner());
        for task in tasks.drain(..) {
            task.abort();
        }
    }

    async fn send_request(
        &self,
        op: AgentRequestOp,
        expected: ExpectedReplyKind,
        timeout: Duration,
    ) -> Result<ReplyOutcome> {
        let writer_tx = {
            self.inner
                .active_conn
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .as_ref()
                .map(|c| c.writer_tx.clone())
        }
        .ok_or_else(|| Error::ResourceUnavailable {
            reason: "VM agent control connection is not active".to_owned(),
        })?;

        let id = self.inner.next_req_id.fetch_add(1, Ordering::Relaxed);
        let req = AgentRequest { id, op };
        let frame = encode_frame(&req).map_err(|e| Error::ExecutionFailed {
            reason: format!("failed to encode agent request: {e}"),
        })?;

        let (tx, rx) = oneshot::channel();
        {
            let mut pending = self.inner.pending.lock().unwrap_or_else(|p| p.into_inner());
            pending.insert(id, PendingRequest { expected, tx });
        }

        if writer_tx.send(frame).await.is_err() {
            self.inner
                .pending
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .remove(&id);
            return Err(Error::ResourceUnavailable {
                reason: "VM agent control connection closed while sending request".to_owned(),
            });
        }

        match tokio::time::timeout(timeout, rx).await {
            Ok(Ok(res)) => res,
            Ok(Err(_)) => Err(Error::ResourceUnavailable {
                reason: "VM agent control connection dropped before response".to_owned(),
            }),
            Err(_) => {
                self.inner
                    .pending
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .remove(&id);
                Err(Error::ExecutionFailed {
                    reason: format!(
                        "VM agent request {id} timed out after {}ms",
                        timeout.as_millis()
                    ),
                })
            }
        }
    }

    async fn spawn_tree(&self, exec: EnvironmentExec) -> Result<VmProcess> {
        if !self.is_connected() {
            return Err(Error::ResourceUnavailable {
                reason: "VM agent control connection is not active".to_owned(),
            });
        }

        let seq = self.inner.next_tree_seq.fetch_add(1, Ordering::Relaxed);
        let tree_id = format!("tree_{seq}");
        let expected_kinds = expected_stream_kinds(exec.tty, exec.stdin);

        let (exit_tx, exit_rx) = watch::channel(None);
        {
            self.inner
                .tree_exits
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .insert(tree_id.clone(), exit_tx);
        }

        let mut reservation =
            PendingStreamReservation::new(&self.inner, tree_id.clone(), expected_kinds.len());
        {
            self.inner
                .pending_spawns
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .insert(tree_id.clone(), PendingSpawnState::AwaitingReply);
        }

        let term_size = exec.terminal_size.map(|t| (t.cols, t.rows));
        let reply = self
            .send_request(
                AgentRequestOp::Spawn {
                    tree_id: tree_id.clone(),
                    argv: exec.argv,
                    env: exec.env,
                    cwd: exec.cwd.to_string_lossy().into_owned(),
                    tty: exec.tty,
                    terminal_size: term_size,
                    stdin: exec.stdin,
                    uid: self.inner.uid,
                    gid: self.inner.gid,
                    has_shares: !self.inner.shares.is_empty(),
                    reattach: false,
                    window_secs: None,
                    session_expires_at_ms: None,
                    session_idle_deadline_ms: None,
                    job_timeout_ms: None,
                },
                ExpectedReplyKind::Spawn {
                    tty: exec.tty,
                    stdin: exec.stdin,
                },
                Duration::from_secs(30),
            )
            .await;

        let streams_spec = match reply {
            Ok(ReplyOutcome::Spawned {
                tree_id: reply_tree_id,
                streams,
                ..
            }) if reply_tree_id == tree_id => streams,
            Ok(_) => {
                self.inner
                    .tree_exits
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .remove(&tree_id);
                return Err(Error::EnvironmentAgentProtocol {
                    reason: "unexpected Spawn reply tree_id or payload".to_owned(),
                });
            }
            Err(err) => {
                self.inner
                    .tree_exits
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .remove(&tree_id);
                return Err(err);
            }
        };

        let mut receivers: HashMap<StreamKind, oneshot::Receiver<BoxedVmStream>> = HashMap::new();
        let mut slots = HashMap::new();
        for spec in streams_spec {
            let nonce =
                hex_decode_16(&spec.nonce_hex).map_err(|e| Error::EnvironmentAgentProtocol {
                    reason: format!("invalid stream nonce from agent: {e}"),
                })?;
            let (tx, rx) = oneshot::channel();
            receivers.insert(spec.kind, rx);
            slots.insert(
                spec.kind,
                ExpectedStreamSlot {
                    nonce,
                    claimed: false,
                    tx: Some(tx),
                },
            );
        }

        {
            let mut spawns = self
                .inner
                .pending_spawns
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            spawns.insert(tree_id.clone(), PendingSpawnState::AwaitingStreams(slots));
        }
        self.inner.stream_notify.notify_waiters();

        // Wait up to stream_claim_timeout (5s) for all expected streams to arrive and auth.
        let claim_timeout = self.inner.watch_config.stream_claim_timeout;
        let deadline = tokio::time::Instant::now() + claim_timeout;
        let mut claimed_streams: HashMap<StreamKind, BoxedVmStream> =
            HashMap::with_capacity(expected_kinds.len());

        for kind in expected_kinds {
            let Some(rx) = receivers.remove(&kind) else {
                self.cleanup_failed_spawn(&tree_id, false).await;
                return Err(Error::EnvironmentAgentProtocol {
                    reason: format!("missing expected stream kind {kind:?} in Spawn reply"),
                });
            };
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            match tokio::time::timeout(remaining, rx).await {
                Ok(Ok(stream)) => {
                    claimed_streams.insert(kind, stream);
                }
                Ok(Err(_)) => {
                    self.cleanup_failed_spawn(&tree_id, false).await;
                    return Err(Error::ResourceUnavailable {
                        reason: "control connection dropped before tree stream arrived".to_owned(),
                    });
                }
                Err(_) => {
                    self.cleanup_failed_spawn(&tree_id, true).await;
                    return Err(Error::ExecutionFailed {
                        reason: format!(
                            "timed out after {}ms waiting for tree `{tree_id}` stream {kind:?}",
                            claim_timeout.as_millis()
                        ),
                    });
                }
            }
        }

        // All streams claimed; remove pending entry cleanly.
        {
            self.inner
                .pending_spawns
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .remove(&tree_id);
        }
        reservation.mark_all_claimed();

        let cancel_signal = Arc::new(StreamCancelSignal::new());
        {
            self.inner
                .stream_cancels
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .push(Arc::clone(&cancel_signal));
        }

        let (stdin, output): (Option<Pin<Box<dyn AsyncWrite + Send>>>, ProcessOutput) = if exec.tty
        {
            let pty_stream = claimed_streams.remove(&StreamKind::Pty).ok_or_else(|| {
                Error::EnvironmentAgentProtocol {
                    reason: "missing claimed PTY stream".to_owned(),
                }
            })?;
            let pty_stream = CancelableVmStream::new(pty_stream, Arc::clone(&cancel_signal));
            let (rd, wr) = tokio::io::split(pty_stream);
            (Some(Box::pin(wr)), ProcessOutput::Terminal(Box::pin(rd)))
        } else {
            let stdout_stream = claimed_streams.remove(&StreamKind::Stdout).ok_or_else(|| {
                Error::EnvironmentAgentProtocol {
                    reason: "missing claimed stdout stream".to_owned(),
                }
            })?;
            let stderr_stream = claimed_streams.remove(&StreamKind::Stderr).ok_or_else(|| {
                Error::EnvironmentAgentProtocol {
                    reason: "missing claimed stderr stream".to_owned(),
                }
            })?;
            let stdout_stream = CancelableVmStream::new(stdout_stream, Arc::clone(&cancel_signal));
            let stderr_stream = CancelableVmStream::new(stderr_stream, Arc::clone(&cancel_signal));
            let stdin_writer = claimed_streams.remove(&StreamKind::Stdin).map(|s| {
                Box::pin(CancelableVmStream::new(s, Arc::clone(&cancel_signal)))
                    as Pin<Box<dyn AsyncWrite + Send>>
            });
            (
                stdin_writer,
                ProcessOutput::Pipes {
                    stdout: Box::pin(stdout_stream),
                    stderr: Box::pin(stderr_stream),
                },
            )
        };

        Ok(VmProcess {
            tree_id,
            tty: exec.tty,
            stdin,
            output: Some(output),
            exit_rx,
            inner: Arc::clone(&self.inner),
        })
    }

    async fn cleanup_failed_spawn(&self, tree_id: &str, kill_remote: bool) {
        self.inner
            .tree_exits
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .remove(tree_id);
        if kill_remote {
            let _ = self
                .send_request(
                    AgentRequestOp::KillTree {
                        tree_id: tree_id.to_owned(),
                    },
                    ExpectedReplyKind::Ack,
                    Duration::from_secs(5),
                )
                .await;
        }
    }
}

impl Drop for VmControlServer {
    fn drop(&mut self) {
        self.shutdown();
    }
}

/// [`EnvironmentHandle`] backed by [`VmControlServer`].
pub struct VmEnvironmentHandle {
    server: Arc<VmControlServer>,
    validation: InstanceValidation,
    on_remove: Option<RemoveHook>,
    removed: AtomicBool,
}

impl VmEnvironmentHandle {
    /// Borrow the underlying [`VmControlServer`].
    pub fn control(&self) -> &Arc<VmControlServer> {
        &self.server
    }

    /// Probe whether a read-only block device refuses writes inside the guest.
    pub async fn probe_ro_disk(&self, device: &str) -> Result<bool> {
        match self
            .server
            .send_request(
                AgentRequestOp::ProbeRoDisk {
                    device: device.to_owned(),
                },
                ExpectedReplyKind::ProbeRoDisk,
                Duration::from_secs(10),
            )
            .await?
        {
            ReplyOutcome::ProbeRoDisk { refused } => Ok(refused),
            _ => Err(Error::EnvironmentAgentProtocol {
                reason: "unexpected reply outcome for ProbeRoDisk".to_owned(),
            }),
        }
    }
}

impl EnvironmentHandle for VmEnvironmentHandle {
    fn generation(&self) -> Option<u64> {
        Some(self.server.inner.generation)
    }

    fn validation(&self) -> &InstanceValidation {
        &self.validation
    }

    fn spawn(&self, spec: EnvironmentExec) -> BoxFuture<'_, Result<Box<dyn EnvironmentProcess>>> {
        Box::pin(async move {
            let proc = self.server.spawn_tree(spec).await?;
            Ok(Box::new(proc) as Box<dyn EnvironmentProcess>)
        })
    }

    fn lost(&self) -> BoxFuture<'_, EnvironmentLoss> {
        let mut rx = self.server.subscribe_loss();
        Box::pin(async move {
            if let Some(loss) = rx.borrow().clone() {
                return loss;
            }
            let _ = rx.wait_for(|v| v.is_some()).await;
            rx.borrow().clone().unwrap_or(EnvironmentLoss {
                cause: EnvironmentFailureCause::Lost,
                check: None,
                message: "VM environment control lost".to_owned(),
            })
        })
    }

    fn remove(&self) -> BoxFuture<'_, Result<()>> {
        Box::pin(async move {
            if self.removed.swap(true, Ordering::AcqRel) {
                return Ok(());
            }
            if self.server.is_connected() {
                let _ = self
                    .server
                    .send_request(
                        AgentRequestOp::Shutdown,
                        ExpectedReplyKind::Ack,
                        Duration::from_secs(5),
                    )
                    .await;
            }
            self.server.shutdown();
            if let Some(hook) = &self.on_remove {
                hook().await?;
            }
            Ok(())
        })
    }
}

/// [`EnvironmentProcess`] backed by VM control RPCs and `VSOCK_STREAM_PORT` streams.
pub struct VmProcess {
    tree_id: String,
    tty: bool,
    stdin: Option<Pin<Box<dyn AsyncWrite + Send>>>,
    output: Option<ProcessOutput>,
    exit_rx: watch::Receiver<Option<TreeExitOutcome>>,
    inner: Arc<Inner>,
}

impl EnvironmentProcess for VmProcess {
    fn input(&mut self) -> Option<Pin<Box<dyn AsyncWrite + Send>>> {
        self.stdin.take()
    }

    fn output(&mut self) -> ProcessOutput {
        if let Some(out) = self.output.take() {
            out
        } else if self.tty {
            ProcessOutput::Terminal(Box::pin(tokio::io::empty()))
        } else {
            ProcessOutput::Pipes {
                stdout: Box::pin(tokio::io::empty()),
                stderr: Box::pin(tokio::io::empty()),
            }
        }
    }

    fn resize(&self, size: TerminalSize) -> BoxFuture<'_, Result<()>> {
        if !self.tty {
            return Box::pin(async { Ok(()) });
        }
        let inner = Arc::clone(&self.inner);
        let tree_id = self.tree_id.clone();
        Box::pin(async move {
            send_request_inner(
                &inner,
                AgentRequestOp::Resize {
                    tree_id,
                    cols: size.cols,
                    rows: size.rows,
                },
                ExpectedReplyKind::Ack,
                Duration::from_secs(10),
            )
            .await
            .map(|_| ())
        })
    }

    fn signal(&self, signal: ProcessSignal) -> BoxFuture<'_, Result<()>> {
        let mapped = match signal {
            ProcessSignal::Interrupt => AgentSignal::Interrupt,
            ProcessSignal::Terminate => AgentSignal::Terminate,
            ProcessSignal::Hangup => AgentSignal::Hangup,
            ProcessSignal::Quit => AgentSignal::Quit,
            ProcessSignal::Kill => AgentSignal::Kill,
        };
        let inner = Arc::clone(&self.inner);
        let tree_id = self.tree_id.clone();
        Box::pin(async move {
            send_request_inner(
                &inner,
                AgentRequestOp::Signal {
                    tree_id,
                    signal: mapped,
                },
                ExpectedReplyKind::Ack,
                Duration::from_secs(10),
            )
            .await
            .map(|_| ())
        })
    }

    fn kill_tree(&self) -> BoxFuture<'_, Result<()>> {
        if self.exit_rx.borrow().is_some() {
            return Box::pin(async { Ok(()) });
        }
        let inner = Arc::clone(&self.inner);
        let tree_id = self.tree_id.clone();
        Box::pin(async move {
            send_request_inner(
                &inner,
                AgentRequestOp::KillTree { tree_id },
                ExpectedReplyKind::Ack,
                Duration::from_secs(10),
            )
            .await
            .map(|_| ())
        })
    }

    fn wait(&mut self) -> BoxFuture<'_, Result<ExitStatus>> {
        Box::pin(async move {
            if let Some(outcome) = self.exit_rx.borrow().clone() {
                return match outcome {
                    TreeExitOutcome::Exited(status) => Ok(status),
                    TreeExitOutcome::Lost(reason) => Err(Error::ResourceUnavailable { reason }),
                };
            }
            let _ = self.exit_rx.wait_for(|v| v.is_some()).await;
            match self.exit_rx.borrow().clone() {
                Some(TreeExitOutcome::Exited(status)) => Ok(status),
                Some(TreeExitOutcome::Lost(reason)) => Err(Error::ResourceUnavailable { reason }),
                None => Err(Error::ResourceUnavailable {
                    reason: "VM process wait channel closed unexpectedly".to_owned(),
                }),
            }
        })
    }
}

/// Build the agent's share checks for a VM guest.
///
/// The agent only checks mount presence, flags and submounts. Share identity is checked
/// on the host by [`validate_vm_shares_observation`] from the guest inode, because a guest
/// `st_dev` never equals a host volume id (RFC 0008 §8).
fn vm_share_check_specs(shares: &[ShareSpec]) -> Vec<ShareCheckSpec> {
    shares
        .iter()
        .map(|s| ShareCheckSpec {
            container_path: s.container_path.to_string_lossy().into_owned(),
            writable: s.writable,
            expected_identity: None,
        })
        .collect()
}

async fn send_request_inner(
    inner: &Inner,
    op: AgentRequestOp,
    expected: ExpectedReplyKind,
    timeout: Duration,
) -> Result<ReplyOutcome> {
    let writer_tx = {
        inner
            .active_conn
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .as_ref()
            .map(|c| c.writer_tx.clone())
    }
    .ok_or_else(|| Error::ResourceUnavailable {
        reason: "VM agent control connection is not active".to_owned(),
    })?;

    let id = inner.next_req_id.fetch_add(1, Ordering::Relaxed);
    let frame = encode_frame(&AgentRequest { id, op }).map_err(|e| Error::ExecutionFailed {
        reason: format!("failed to encode agent request: {e}"),
    })?;
    let (tx, rx) = oneshot::channel();
    {
        inner
            .pending
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .insert(id, PendingRequest { expected, tx });
    }
    if writer_tx.send(frame).await.is_err() {
        inner
            .pending
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .remove(&id);
        return Err(Error::ResourceUnavailable {
            reason: "VM agent control connection closed".to_owned(),
        });
    }
    match tokio::time::timeout(timeout, rx).await {
        Ok(Ok(res)) => res,
        Ok(Err(_)) => Err(Error::ResourceUnavailable {
            reason: "VM agent control connection dropped before response".to_owned(),
        }),
        Err(_) => {
            inner
                .pending
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .remove(&id);
            Err(Error::ExecutionFailed {
                reason: format!("VM agent request {id} timed out"),
            })
        }
    }
}

async fn control_accept_loop(mut rx: mpsc::Receiver<BoxedVmStream>, inner: Arc<Inner>) {
    while let Some(stream) = rx.recv().await {
        if inner.stopping.load(Ordering::Acquire) {
            break;
        }
        if !try_acquire_unauth_slot(
            &inner.unauth_control_count,
            inner.watch_config.max_unauth_connections,
        ) {
            drop(stream);
            continue;
        }
        let conn_inner = Arc::clone(&inner);
        tokio::spawn(async move {
            handle_control_connection(stream, conn_inner).await;
        });
    }
}

async fn handle_control_connection(mut stream: BoxedVmStream, inner: Arc<Inner>) {
    let mut unauth_guard = UnauthSlotGuard::new(&inner.unauth_control_count);
    let auth_timeout = inner.watch_config.auth_timeout;

    let hello: AgentHello = match tokio::time::timeout(
        auth_timeout,
        read_async_frame_capped(&mut stream, MAX_UNAUTH_FRAME_BYTES),
    )
    .await
    {
        Ok(Ok(h)) => h,
        _ => return,
    };

    if !(axp_env_agent::protocol::MIN_CONTROL_PROTOCOL_VERSION..=CONTROL_PROTOCOL_VERSION)
        .contains(&hello.version)
        || hello.environment_id != inner.environment_id
        || hello.generation != inner.generation
    {
        return;
    }

    if hello.agent_version.as_deref() != Some(AGENT_BINARY_VERSION) {
        emit_loss(
            &inner,
            EnvironmentFailureCause::AgentProtocol,
            None,
            format!(
                "agent version {:?} does not match runtime version `{AGENT_BINARY_VERSION}`",
                hello.agent_version
            ),
        );
        return;
    }

    let Some(boot_id_hex) = hello.boot_id_hex.as_deref() else {
        emit_loss(
            &inner,
            EnvironmentFailureCause::AgentProtocol,
            None,
            "VM agent hello missing boot_id_hex".to_owned(),
        );
        return;
    };
    let Ok(boot_id) = hex_decode_16(boot_id_hex) else {
        emit_loss(
            &inner,
            EnvironmentFailureCause::AgentProtocol,
            None,
            "VM agent hello has malformed boot_id_hex".to_owned(),
        );
        return;
    };

    // Mutual HMAC-SHA256 authentication with the in-memory key.
    let mut nonce_r = [0u8; 32];
    if getrandom::getrandom(&mut nonce_r).is_err() {
        return;
    }
    let challenge = RuntimeAuthMessage::AuthChallenge {
        nonce_r_hex: hex_encode(&nonce_r),
    };
    let Ok(challenge_frame) = encode_frame(&challenge) else {
        return;
    };
    if tokio::time::timeout(auth_timeout, stream.write_all(&challenge_frame))
        .await
        .is_err_and(|_| true)
    {
        return;
    }
    let _ = stream.flush().await;

    let resp: AgentAuthResponse = match tokio::time::timeout(
        auth_timeout,
        read_async_frame_capped(&mut stream, MAX_UNAUTH_FRAME_BYTES),
    )
    .await
    {
        Ok(Ok(r)) => r,
        _ => return,
    };
    let Ok(nonce_a) = hex_decode_32(&resp.nonce_a_hex) else {
        return;
    };
    let Ok(agent_mac) = hex_decode_32(&resp.mac_hex) else {
        return;
    };
    if !verify_agent_mac(
        &inner.key,
        &inner.environment_id,
        inner.generation,
        &nonce_r,
        &nonce_a,
        &agent_mac,
    ) {
        return;
    }

    // Verify boot_id matches first authenticated boot (or record on first auth).
    let first_boot = {
        let mut guard = inner
            .recorded_boot_id
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        match *guard {
            None => {
                *guard = Some(boot_id);
                true
            }
            Some(prev) if prev == boot_id => false,
            Some(_) => {
                drop(guard);
                emit_loss(
                    &inner,
                    EnvironmentFailureCause::Lost,
                    None,
                    "guest reset detected: agent reconnected with different boot_id".to_owned(),
                );
                return;
            }
        }
    };

    let runtime_mac = compute_runtime_mac(
        &inner.key,
        &inner.environment_id,
        inner.generation,
        &nonce_a,
        &nonce_r,
    );
    let ok_msg = RuntimeAuthMessage::AuthOk {
        mac_hex: hex_encode(&runtime_mac),
        utc_millis: Some(current_utc_millis()),
    };
    let Ok(ok_frame) = encode_frame(&ok_msg) else {
        return;
    };
    if !matches!(
        tokio::time::timeout(auth_timeout, stream.write_all(&ok_frame)).await,
        Ok(Ok(()))
    ) {
        return;
    }
    let _ = stream.flush().await;

    unauth_guard.disarm();

    if first_boot
        && let Some(path) = inner
            .boot_initramfs_path
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .take()
    {
        initramfs::remove_with_retry(path);
    }

    let (mut rd, mut wr) = tokio::io::split(stream);
    let (writer_tx, mut writer_rx) = mpsc::channel::<Vec<u8>>(64);
    let conn_id = inner.next_conn_id.fetch_add(1, Ordering::AcqRel);

    let mut registered = false;
    for attempt in 0..5 {
        let acquired = {
            let mut active = inner.active_conn.lock().unwrap_or_else(|p| p.into_inner());
            if active.is_none() {
                *active = Some(ActiveConnection {
                    conn_id,
                    writer_tx: writer_tx.clone(),
                });
                true
            } else {
                false
            }
        };
        if acquired {
            registered = true;
            break;
        }
        if attempt < 4 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }
    if !registered {
        return;
    }

    *inner
        .last_heartbeat
        .lock()
        .unwrap_or_else(|p| p.into_inner()) = Some(SleepAwareClock::now());
    inner.authed_tx.send_replace(true);

    let write_task = tokio::spawn(async move {
        while let Some(frame) = writer_rx.recv().await {
            if wr.write_all(&frame).await.is_err() {
                break;
            }
            let _ = wr.flush().await;
        }
        let _ = wr.shutdown().await;
    });

    control_read_loop(&mut rd, &writer_tx, &inner).await;

    write_task.abort();
    {
        let mut active = inner.active_conn.lock().unwrap_or_else(|p| p.into_inner());
        if active.as_ref().is_some_and(|c| c.conn_id == conn_id) {
            *active = None;
        }
    }
    fail_all_pending(&inner, "agent control connection closed");
    fail_all_pending_spawns(&inner);
    if !inner.stopping.load(Ordering::Acquire) {
        notify_all_trees_lost(&inner, "agent control connection dropped");
    }
}

async fn control_read_loop<R: AsyncRead + Unpin>(
    rd: &mut R,
    writer_tx: &mpsc::Sender<Vec<u8>>,
    inner: &Inner,
) {
    loop {
        if inner.stopping.load(Ordering::Acquire) {
            break;
        }
        let payload = match read_async_payload_capped(rd, MAX_CONTROL_FRAME_BYTES).await {
            Ok(p) => p,
            Err(err) => {
                if inner.stopping.load(Ordering::Acquire) {
                    break;
                }
                if err.kind() == io::ErrorKind::InvalidData {
                    emit_loss(
                        inner,
                        EnvironmentFailureCause::AgentProtocol,
                        None,
                        format!("control frame protocol error: {err}"),
                    );
                }
                break;
            }
        };

        let msg: AgentMessage = match decode_frame(&payload) {
            Ok(m) => m,
            Err(err) => {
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
                *inner
                    .last_heartbeat
                    .lock()
                    .unwrap_or_else(|p| p.into_inner()) = Some(SleepAwareClock::now());
                let ack = AgentRequest {
                    id: 0,
                    op: AgentRequestOp::HeartbeatAck {
                        utc_millis: current_utc_millis(),
                    },
                };
                if let Ok(frame) = encode_frame(&ack) {
                    let _ = writer_tx.try_send(frame);
                }
            }
            AgentMessage::TreeExited {
                tree_id,
                code,
                signal,
                exit_reason,
            } => {
                let tx = inner
                    .tree_exits
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .remove(&tree_id);
                if let Some(tx) = tx {
                    let _ = tx.send(Some(TreeExitOutcome::Exited(ExitStatus {
                        code,
                        signal,
                        reason: exit_reason,
                    })));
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
                    emit_loss(
                        inner,
                        EnvironmentFailureCause::AgentProtocol,
                        None,
                        format!("agent sent response for unknown request id {id}"),
                    );
                    break;
                };

                if !ok {
                    let msg = error_message.unwrap_or_else(|| "agent request failed".to_owned());
                    let err = match error_reason.as_deref() {
                        Some("environment_cwd_invalid") => {
                            Error::EnvironmentCwdInvalid { cwd: msg }
                        }
                        Some("environment_agent_protocol") => {
                            Error::EnvironmentAgentProtocol { reason: msg }
                        }
                        _ => Error::ExecutionFailed { reason: msg },
                    };
                    let _ = req.tx.send(Err(err));
                    continue;
                }

                match validate_vm_response(req.expected, payload) {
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

fn validate_vm_response(
    expected: ExpectedReplyKind,
    payload: Option<AgentResponsePayload>,
) -> std::result::Result<ReplyOutcome, String> {
    match (expected, payload) {
        (ExpectedReplyKind::Validation, Some(AgentResponsePayload::Validation(report))) => {
            Ok(ReplyOutcome::Validation(report))
        }
        (ExpectedReplyKind::Mounts, Some(AgentResponsePayload::Mounts { shares })) => {
            Ok(ReplyOutcome::Mounts(shares))
        }
        (ExpectedReplyKind::Ack, Some(AgentResponsePayload::Ack)) => Ok(ReplyOutcome::Ack),
        (
            ExpectedReplyKind::ProbeRoDisk,
            Some(AgentResponsePayload::ProbeRoDisk { refused, .. }),
        ) => Ok(ReplyOutcome::ProbeRoDisk { refused }),
        (
            ExpectedReplyKind::Spawn { tty, stdin },
            Some(AgentResponsePayload::Spawned {
                tree_id,
                init_pid,
                streams,
                ..
            }),
        ) => {
            let expected_kinds = expected_stream_kinds(tty, stdin);
            if streams.len() != expected_kinds.len() {
                return Err(format!(
                    "spawn stream spec count mismatch: expected {}, got {}",
                    expected_kinds.len(),
                    streams.len()
                ));
            }
            let mut seen = HashSet::new();
            for s in &streams {
                if !expected_kinds.contains(&s.kind) || !seen.insert(s.kind) {
                    return Err(format!(
                        "unexpected or duplicate stream kind {:?} in Spawned reply",
                        s.kind
                    ));
                }
            }
            Ok(ReplyOutcome::Spawned {
                tree_id,
                init_pid,
                streams,
            })
        }
        (_, other) => Err(format!("unexpected VM agent response payload: {other:?}")),
    }
}

async fn stream_accept_loop(mut rx: mpsc::Receiver<BoxedVmStream>, inner: Arc<Inner>) {
    while let Some(stream) = rx.recv().await {
        if inner.stopping.load(Ordering::Acquire) {
            break;
        }
        let max_unauth = inner.pending_stream_slots.load(Ordering::Acquire);
        if max_unauth == 0 || !try_acquire_unauth_slot(&inner.unauth_stream_count, max_unauth) {
            drop(stream);
            continue;
        }
        let stream_inner = Arc::clone(&inner);
        tokio::spawn(async move {
            handle_stream_connection(stream, stream_inner).await;
        });
    }
}

async fn handle_stream_connection(mut stream: BoxedVmStream, inner: Arc<Inner>) {
    let mut unauth_guard = UnauthSlotGuard::new(&inner.unauth_stream_count);
    let timeout = inner.watch_config.stream_claim_timeout;
    let deadline = tokio::time::Instant::now() + timeout;

    let auth_frame: StreamAuthFrame = match tokio::time::timeout(
        timeout,
        read_async_frame_capped(&mut stream, MAX_UNAUTH_FRAME_BYTES),
    )
    .await
    {
        Ok(Ok(f)) => f,
        _ => return,
    };

    let Ok(nonce) = hex_decode_16(&auth_frame.nonce_hex) else {
        return;
    };
    let Ok(mac) = hex_decode_32(&auth_frame.mac_hex) else {
        return;
    };
    if !verify_stream_mac(
        &inner.key,
        &inner.environment_id,
        inner.generation,
        &auth_frame.tree_id,
        auth_frame.kind,
        &nonce,
        &mac,
    ) {
        return;
    }

    loop {
        let notified = inner.stream_notify.notified();
        enum ClaimResult {
            Claimed(oneshot::Sender<BoxedVmStream>),
            WaitForReply,
            Reject,
        }
        let result = {
            let mut spawns = inner
                .pending_spawns
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            match spawns.get_mut(&auth_frame.tree_id) {
                Some(PendingSpawnState::AwaitingReply) => ClaimResult::WaitForReply,
                Some(PendingSpawnState::AwaitingStreams(slots)) => {
                    match slots.get_mut(&auth_frame.kind) {
                        Some(slot) if !slot.claimed && constant_time_eq_16(&slot.nonce, &nonce) => {
                            slot.claimed = true;
                            match slot.tx.take() {
                                Some(tx) => ClaimResult::Claimed(tx),
                                None => ClaimResult::Reject,
                            }
                        }
                        _ => ClaimResult::Reject,
                    }
                }
                None => ClaimResult::Reject,
            }
        };

        match result {
            ClaimResult::Claimed(tx) => {
                saturating_sub_atomic(&inner.pending_stream_slots, 1);
                unauth_guard.disarm();
                let _ = tx.send(stream);
                return;
            }
            ClaimResult::Reject => return,
            ClaimResult::WaitForReply => {
                let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
                if remaining.is_zero() || tokio::time::timeout(remaining, notified).await.is_err() {
                    return;
                }
            }
        }
    }
}

async fn egress_accept_loop(
    mut rx: mpsc::Receiver<BoxedVmStream>,
    proxy: Arc<EgressProxyHandle>,
    inner: Arc<Inner>,
) {
    while let Some(stream) = rx.recv().await {
        if inner.stopping.load(Ordering::Acquire) {
            break;
        }
        if !proxy.serve_stream(stream) {
            // Stream dropped by proxy at-accept limits or shutdown.
        }
    }
}

async fn watcher_loop(inner: Arc<Inner>) {
    let hb_timeout = inner.watch_config.heartbeat_timeout;
    let hb_poll = (hb_timeout / 10).clamp(Duration::from_millis(20), Duration::from_secs(1));
    let mut hb_tick = tokio::time::interval(hb_poll);
    hb_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    hb_tick.tick().await;

    let mount_interval = inner.watch_config.mount_check_interval;
    let check_mounts_enabled = !mount_interval.is_zero() && !inner.share_identities.is_empty();
    let mut mount_tick = tokio::time::interval(if check_mounts_enabled {
        mount_interval
    } else {
        Duration::from_secs(3600)
    });
    mount_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    mount_tick.tick().await;

    let share_checks = vm_share_check_specs(&inner.shares);

    loop {
        tokio::select! {
            _ = hb_tick.tick() => {
                if inner.stopping.load(Ordering::Acquire) || inner.loss_tx.borrow().is_some() {
                    break;
                }
                let timed_out = {
                    let guard = inner.last_heartbeat.lock().unwrap_or_else(|p| p.into_inner());
                    guard.is_some_and(|clock| clock.elapsed() >= hb_timeout)
                };
                if timed_out {
                    emit_loss(
                        &inner,
                        EnvironmentFailureCause::Lost,
                        None,
                        format!(
                            "VM agent missed heartbeats for >= {}ms",
                            hb_timeout.as_millis()
                        ),
                    );
                    break;
                }
            }
            _ = mount_tick.tick(), if check_mounts_enabled => {
                if inner.stopping.load(Ordering::Acquire) || inner.loss_tx.borrow().is_some() {
                    break;
                }
                let is_connected = inner
                    .active_conn
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .is_some();
                if !is_connected {
                    continue;
                }
                match send_request_inner(
                    &inner,
                    AgentRequestOp::CheckMounts {
                        shares: share_checks.clone(),
                    },
                    ExpectedReplyKind::Mounts,
                    Duration::from_secs(15),
                )
                .await
                {
                    Ok(ReplyOutcome::Mounts(observed)) => {
                        if let Err((check_name, msg)) =
                            validate_vm_shares_observation(&inner.share_identities, &observed)
                        {
                            emit_loss(
                                &inner,
                                EnvironmentFailureCause::ValidationFailed,
                                Some(check_name),
                                msg,
                            );
                            break;
                        }
                    }
                    Ok(_) => {}
                    Err(_) => {}
                }
            }
        }
    }
}

async fn read_async_payload_capped<R: AsyncRead + Unpin>(
    reader: &mut R,
    max_bytes: usize,
) -> io::Result<Vec<u8>> {
    let mut len_buf = [0u8; 4];
    reader.read_exact(&mut len_buf).await?;
    let len = u32::from_be_bytes(len_buf) as usize;
    if len > max_bytes {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("frame length {len} exceeds maximum {max_bytes}"),
        ));
    }
    let mut payload = vec![0u8; len];
    reader.read_exact(&mut payload).await?;
    Ok(payload)
}

async fn read_async_frame_capped<R: AsyncRead + Unpin, T: serde::de::DeserializeOwned>(
    reader: &mut R,
    max_bytes: usize,
) -> io::Result<T> {
    let payload = read_async_payload_capped(reader, max_bytes).await?;
    serde_json::from_slice(&payload).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
}

fn expected_stream_kinds(tty: bool, stdin: bool) -> Vec<StreamKind> {
    if tty {
        vec![StreamKind::Pty]
    } else if stdin {
        vec![StreamKind::Stdout, StreamKind::Stderr, StreamKind::Stdin]
    } else {
        vec![StreamKind::Stdout, StreamKind::Stderr]
    }
}

fn try_acquire_unauth_slot(counter: &AtomicUsize, limit: usize) -> bool {
    let mut current = counter.load(Ordering::Acquire);
    loop {
        if current >= limit {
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

fn saturating_sub_atomic(counter: &AtomicUsize, delta: usize) {
    let mut cur = counter.load(Ordering::Acquire);
    loop {
        let next = cur.saturating_sub(delta);
        match counter.compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => break,
            Err(actual) => cur = actual,
        }
    }
}

fn constant_time_eq_16(a: &[u8; 16], b: &[u8; 16]) -> bool {
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn current_utc_millis() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn emit_loss(
    inner: &Inner,
    cause: EnvironmentFailureCause,
    check: Option<String>,
    message: String,
) {
    inner.loss_tx.send_if_modified(|slot| {
        if slot.is_some() {
            return false;
        }
        *slot = Some(EnvironmentLoss {
            cause,
            check,
            message,
        });
        true
    });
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
        _ => Error::ExecutionFailed {
            reason: loss.message,
        },
    }
}

fn fail_all_pending(inner: &Inner, reason: &str) {
    let mut pending = inner.pending.lock().unwrap_or_else(|p| p.into_inner());
    for (_, req) in pending.drain() {
        let _ = req.tx.send(Err(Error::ResourceUnavailable {
            reason: reason.to_owned(),
        }));
    }
}

fn fail_all_pending_spawns(inner: &Inner) {
    let mut spawns = inner
        .pending_spawns
        .lock()
        .unwrap_or_else(|p| p.into_inner());
    spawns.clear();
    inner.pending_stream_slots.store(0, Ordering::Release);
    inner.stream_notify.notify_waiters();
}

fn notify_all_trees_lost(inner: &Inner, reason: &str) {
    let mut exits = inner.tree_exits.lock().unwrap_or_else(|p| p.into_inner());
    for (_, tx) in exits.drain() {
        let _ = tx.send(Some(TreeExitOutcome::Lost(reason.to_owned())));
    }
    let mut cancels = inner
        .stream_cancels
        .lock()
        .unwrap_or_else(|p| p.into_inner());
    for sig in cancels.drain(..) {
        sig.cancel();
    }
}

struct StreamCancelSignal {
    cancelled: AtomicBool,
    wakers: Mutex<Vec<std::task::Waker>>,
}

impl StreamCancelSignal {
    fn new() -> Self {
        Self {
            cancelled: AtomicBool::new(false),
            wakers: Mutex::new(Vec::new()),
        }
    }

    fn cancel(&self) {
        self.cancelled.store(true, Ordering::Release);
        let mut wakers = self.wakers.lock().unwrap_or_else(|p| p.into_inner());
        for w in wakers.drain(..) {
            w.wake();
        }
    }

    fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::Acquire)
    }

    fn register(&self, waker: &std::task::Waker) {
        let mut wakers = self.wakers.lock().unwrap_or_else(|p| p.into_inner());
        if !self.is_cancelled() {
            wakers.push(waker.clone());
        }
    }
}

struct CancelableVmStream {
    inner: BoxedVmStream,
    signal: Arc<StreamCancelSignal>,
}

impl CancelableVmStream {
    fn new(inner: BoxedVmStream, signal: Arc<StreamCancelSignal>) -> Self {
        Self { inner, signal }
    }
}

impl tokio::io::AsyncRead for CancelableVmStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        if self.signal.is_cancelled() {
            return std::task::Poll::Ready(Ok(()));
        }
        match Pin::new(&mut self.inner).poll_read(cx, buf) {
            std::task::Poll::Pending => {
                self.signal.register(cx.waker());
                if self.signal.is_cancelled() {
                    std::task::Poll::Ready(Ok(()))
                } else {
                    std::task::Poll::Pending
                }
            }
            other => other,
        }
    }
}

impl tokio::io::AsyncWrite for CancelableVmStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        if self.signal.is_cancelled() {
            return std::task::Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "control connection dropped",
            )));
        }
        match Pin::new(&mut self.inner).poll_write(cx, buf) {
            std::task::Poll::Pending => {
                self.signal.register(cx.waker());
                if self.signal.is_cancelled() {
                    std::task::Poll::Ready(Err(std::io::Error::new(
                        std::io::ErrorKind::BrokenPipe,
                        "control connection dropped",
                    )))
                } else {
                    std::task::Poll::Pending
                }
            }
            other => other,
        }
    }

    fn poll_flush(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        if self.signal.is_cancelled() {
            return std::task::Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "control connection dropped",
            )));
        }
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        if self.signal.is_cancelled() {
            return std::task::Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::validation::{ALLOWED_VM_TREE_DEV_NODES, LINUX_ENETUNREACH_ERRNO};
    use axp_env_agent::protocol::{compute_agent_mac, compute_stream_mac, verify_runtime_mac};
    use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};

    fn test_config(key: [u8; 32], watch_config: VmWatchConfig) -> VmControlConfig {
        VmControlConfig {
            environment_id: "env_vm_test".to_owned(),
            generation: 1,
            key,
            shares: Vec::new(),
            share_identities: Vec::new(),
            has_network: false,
            uid: 1000,
            gid: 1000,
            expected_proc_version: "Linux version 7.1.0-axp".to_owned(),
            allowed_device_classes: vec!["virtio0".to_owned()],
            boot_initramfs_path: None,
            egress_proxy: None,
            watch_config,
        }
    }

    async fn mock_agent_handshake(
        stream: &mut DuplexStream,
        env_id: &str,
        generation: u64,
        key: &[u8; 32],
        boot_id: [u8; 16],
        agent_version: &str,
    ) -> u64 {
        let hello = AgentHello {
            version: CONTROL_PROTOCOL_VERSION,
            environment_id: env_id.to_owned(),
            generation,
            boot_id_hex: Some(hex_encode(&boot_id)),
            agent_version: Some(agent_version.to_owned()),
        };
        stream
            .write_all(&encode_frame(&hello).unwrap())
            .await
            .unwrap();
        stream.flush().await.unwrap();

        let challenge: RuntimeAuthMessage = read_async_frame_capped(stream, MAX_UNAUTH_FRAME_BYTES)
            .await
            .unwrap();
        let nonce_r = match challenge {
            RuntimeAuthMessage::AuthChallenge { nonce_r_hex } => {
                hex_decode_32(&nonce_r_hex).unwrap()
            }
            other => panic!("expected AuthChallenge, got {other:?}"),
        };
        let nonce_a = [0x42u8; 32];
        let agent_mac = compute_agent_mac(key, env_id, generation, &nonce_r, &nonce_a);
        let resp = AgentAuthResponse {
            nonce_a_hex: hex_encode(&nonce_a),
            mac_hex: hex_encode(&agent_mac),
        };
        stream
            .write_all(&encode_frame(&resp).unwrap())
            .await
            .unwrap();
        stream.flush().await.unwrap();

        let ok_msg: RuntimeAuthMessage = read_async_frame_capped(stream, MAX_UNAUTH_FRAME_BYTES)
            .await
            .unwrap();
        match ok_msg {
            RuntimeAuthMessage::AuthOk {
                mac_hex,
                utc_millis,
            } => {
                let mac = hex_decode_32(&mac_hex).unwrap();
                assert!(verify_runtime_mac(
                    key, env_id, generation, &nonce_a, &nonce_r, &mac
                ));
                utc_millis.expect("AuthOk must include utc_millis")
            }
            other => panic!("expected AuthOk, got {other:?}"),
        }
    }

    fn ok_validation_report() -> ValidationReport {
        ValidationReport {
            pid1_ok: true,
            pid_ns_inode: None,
            shares: Vec::new(),
            lo_only: true,
            connect_errno: Some(LINUX_ENETUNREACH_ERRNO),
            marker_absent: true,
            tree_caps_zero: true,
            tree_no_new_privs: true,
            tree_pid_ns_isolated: true,
            tree_proc_masked: true,
            tree_seccomp_enforced: true,
            tree_unix_socket_blocked: true,
            tree_daemon_killed: true,
            tree_fds_clean: true,
            landlock_active: true,
            failed_check: None,
            devices: Some(vec!["virtio0".to_owned()]),
            kernel_version: Some("Linux version 7.1.0-axp".to_owned()),
            proc_modules_present: Some(false),
            agent_is_pid1: Some(true),
            tree_dev_entries: Some(
                ALLOWED_VM_TREE_DEV_NODES
                    .iter()
                    .map(|s| (*s).to_owned())
                    .collect(),
            ),
            tree_sys_empty: Some(true),
            tree_proc_cmdline_empty: Some(true),
        }
    }

    #[tokio::test]
    async fn e2e_handshake_validate_heartbeat_spawn_streams_and_reconnect() {
        let dir = tempfile::tempdir().unwrap();
        let boot_initramfs = dir.path().join("boot.initramfs");
        std::fs::write(&boot_initramfs, b"boot-cpio").unwrap();

        let key = [0x7Au8; 32];
        let mut cfg = test_config(
            key,
            VmWatchConfig {
                auth_timeout: Duration::from_secs(2),
                heartbeat_timeout: Duration::from_millis(500),
                stream_claim_timeout: Duration::from_secs(2),
                mount_check_interval: Duration::ZERO,
                max_unauth_connections: 4,
            },
        );
        cfg.boot_initramfs_path = Some(boot_initramfs.clone());
        let (server, ports) = VmControlServer::start(cfg);
        assert!(ports.egress_tx.is_none());

        let (mut agent_ctrl, host_ctrl) = tokio::io::duplex(64 * 1024);
        ports.send_control(host_ctrl).await.unwrap();

        let boot_id = [0x99u8; 16];
        let auth_fut = server.wait_authenticated(Duration::from_secs(2));
        let hs_fut = mock_agent_handshake(
            &mut agent_ctrl,
            "env_vm_test",
            1,
            &key,
            boot_id,
            AGENT_BINARY_VERSION,
        );
        let (auth_res, utc_ms) = tokio::join!(auth_fut, hs_fut);
        auth_res.unwrap();
        assert!(utc_ms > 0);
        assert_eq!(server.recorded_boot_id(), Some(boot_id));

        // Per-boot initramfs should be removed after first authenticated connection.
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert!(!boot_initramfs.exists());

        // Validate RPC
        let val_task = tokio::spawn({
            let srv = Arc::clone(&server);
            async move { srv.validate_instance().await }
        });
        let req: AgentRequest = read_async_frame_capped(&mut agent_ctrl, MAX_CONTROL_FRAME_BYTES)
            .await
            .unwrap();
        assert!(matches!(req.op, AgentRequestOp::Validate { .. }));
        let resp = AgentMessage::Response {
            id: req.id,
            ok: true,
            payload: Some(AgentResponsePayload::Validation(ok_validation_report())),
            error_reason: None,
            error_message: None,
        };
        agent_ctrl
            .write_all(&encode_frame(&resp).unwrap())
            .await
            .unwrap();
        let validation = val_task.await.unwrap().unwrap();
        assert!(
            validation
                .guarantees
                .contains(&"env.kernel_isolation".to_owned())
        );

        // Heartbeat -> HeartbeatAck
        let hb = AgentMessage::Heartbeat { ts_millis: 123 };
        agent_ctrl
            .write_all(&encode_frame(&hb).unwrap())
            .await
            .unwrap();
        let ack: AgentRequest = read_async_frame_capped(&mut agent_ctrl, MAX_CONTROL_FRAME_BYTES)
            .await
            .unwrap();
        assert!(matches!(ack.op, AgentRequestOp::HeartbeatAck { utc_millis } if utc_millis > 0));

        // Wrap in VmEnvironmentHandle & spawn a non-TTY process with stdout + stderr + stdin
        let handle = Arc::clone(&server).into_handle(validation, None);
        let exec = EnvironmentExec {
            argv: vec!["/bin/echo".to_owned(), "hi".to_owned()],
            env: Vec::new(),
            cwd: PathBuf::from("/"),
            tty: false,
            terminal_size: None,
            stdin: true,
            proxy_password: None,
        };
        let spawn_task = tokio::spawn(async move { handle.spawn(exec).await });

        let spawn_req: AgentRequest =
            read_async_frame_capped(&mut agent_ctrl, MAX_CONTROL_FRAME_BYTES)
                .await
                .unwrap();
        let tree_id = match &spawn_req.op {
            AgentRequestOp::Spawn { tree_id, .. } => tree_id.clone(),
            other => panic!("expected Spawn, got {other:?}"),
        };

        let n_out = [0x01u8; 16];
        let n_err = [0x02u8; 16];
        let n_in = [0x03u8; 16];
        let spawn_resp = AgentMessage::Response {
            id: spawn_req.id,
            ok: true,
            payload: Some(AgentResponsePayload::Spawned {
                tree_id: tree_id.clone(),
                init_pid: 42,
                fd_count: 0,
                streams: vec![
                    StreamNonceSpec {
                        kind: StreamKind::Stdout,
                        nonce_hex: hex_encode(&n_out),
                    },
                    StreamNonceSpec {
                        kind: StreamKind::Stderr,
                        nonce_hex: hex_encode(&n_err),
                    },
                    StreamNonceSpec {
                        kind: StreamKind::Stdin,
                        nonce_hex: hex_encode(&n_in),
                    },
                ],
            }),
            error_reason: None,
            error_message: None,
        };
        agent_ctrl
            .write_all(&encode_frame(&spawn_resp).unwrap())
            .await
            .unwrap();

        // Connect stream port for stdout, stderr, stdin.
        let mut s_out = connect_and_auth_stream(
            &ports,
            &key,
            "env_vm_test",
            1,
            &tree_id,
            StreamKind::Stdout,
            n_out,
        )
        .await;
        // Duplicate (tree_id, Stdout) claim must be rejected/closed!
        let mut dup_out = connect_and_auth_stream(
            &ports,
            &key,
            "env_vm_test",
            1,
            &tree_id,
            StreamKind::Stdout,
            n_out,
        )
        .await;
        let mut tmp_buf = [0u8; 8];
        assert_eq!(dup_out.read(&mut tmp_buf).await.unwrap(), 0);

        let mut s_err = connect_and_auth_stream(
            &ports,
            &key,
            "env_vm_test",
            1,
            &tree_id,
            StreamKind::Stderr,
            n_err,
        )
        .await;
        let mut s_in = connect_and_auth_stream(
            &ports,
            &key,
            "env_vm_test",
            1,
            &tree_id,
            StreamKind::Stdin,
            n_in,
        )
        .await;

        let mut proc = spawn_task.await.unwrap().unwrap();
        s_out.write_all(b"hello-out").await.unwrap();
        drop(s_out);
        s_err.write_all(b"hello-err").await.unwrap();
        drop(s_err);

        let mut stdin_wr = proc.input().unwrap();
        stdin_wr.write_all(b"hello-in").await.unwrap();
        drop(stdin_wr);

        let mut in_buf = Vec::new();
        s_in.read_to_end(&mut in_buf).await.unwrap();
        assert_eq!(in_buf, b"hello-in");

        match proc.output() {
            ProcessOutput::Pipes {
                mut stdout,
                mut stderr,
            } => {
                let mut o = Vec::new();
                let mut e = Vec::new();
                stdout.read_to_end(&mut o).await.unwrap();
                stderr.read_to_end(&mut e).await.unwrap();
                assert_eq!(o, b"hello-out");
                assert_eq!(e, b"hello-err");
            }
            ProcessOutput::Terminal(_) => panic!("expected pipes"),
        }

        // Control drop interrupts running tree, allows same-boot_id reconnect within heartbeat window.
        drop(agent_ctrl);
        let exit_err = proc.wait().await.unwrap_err();
        assert!(matches!(exit_err, Error::ResourceUnavailable { .. }));

        // Reconnect with same boot_id succeeds!
        let (mut agent_ctrl2, host_ctrl2) = tokio::io::duplex(64 * 1024);
        ports.send_control(host_ctrl2).await.unwrap();
        mock_agent_handshake(
            &mut agent_ctrl2,
            "env_vm_test",
            1,
            &key,
            boot_id,
            AGENT_BINARY_VERSION,
        )
        .await;
        assert!(server.is_connected());

        server.shutdown();
    }

    async fn connect_and_auth_stream(
        ports: &VmControlPorts,
        key: &[u8; 32],
        env_id: &str,
        generation: u64,
        tree_id: &str,
        kind: StreamKind,
        nonce: [u8; 16],
    ) -> DuplexStream {
        let (mut agent_s, host_s) = tokio::io::duplex(16 * 1024);
        ports.send_stream(host_s).await.unwrap();
        let mac = compute_stream_mac(key, env_id, generation, tree_id, kind, &nonce);
        let auth = StreamAuthFrame {
            tree_id: tree_id.to_owned(),
            kind,
            nonce_hex: hex_encode(&nonce),
            mac_hex: hex_encode(&mac),
        };
        agent_s
            .write_all(&encode_frame(&auth).unwrap())
            .await
            .unwrap();
        agent_s.flush().await.unwrap();
        agent_s
    }

    #[tokio::test]
    async fn rejects_boot_id_change_and_agent_version_mismatch() {
        // 1. Wrong agent version -> AgentProtocol loss immediately.
        let key = [0x33u8; 32];
        let (server, ports) = VmControlServer::start(test_config(key, VmWatchConfig::default()));
        let mut loss_rx = server.subscribe_loss();
        let (mut a1, h1) = tokio::io::duplex(4096);
        ports.send_control(h1).await.unwrap();
        let bad_hello = AgentHello {
            version: CONTROL_PROTOCOL_VERSION,
            environment_id: "env_vm_test".to_owned(),
            generation: 1,
            boot_id_hex: Some(hex_encode(&[1u8; 16])),
            agent_version: Some("0.0.0-wrong".to_owned()),
        };
        a1.write_all(&encode_frame(&bad_hello).unwrap())
            .await
            .unwrap();
        loss_rx.wait_for(|v| v.is_some()).await.unwrap();
        assert_eq!(
            loss_rx.borrow().as_ref().unwrap().cause,
            EnvironmentFailureCause::AgentProtocol
        );
        server.shutdown();

        // 2. Different boot_id on reconnect -> Lost immediately.
        let (server2, ports2) = VmControlServer::start(test_config(key, VmWatchConfig::default()));
        let mut loss_rx2 = server2.subscribe_loss();
        let (mut c1, hc1) = tokio::io::duplex(16 * 1024);
        ports2.send_control(hc1).await.unwrap();
        mock_agent_handshake(
            &mut c1,
            "env_vm_test",
            1,
            &key,
            [0x11u8; 16],
            AGENT_BINARY_VERSION,
        )
        .await;
        drop(c1);
        tokio::time::sleep(Duration::from_millis(20)).await;

        let (mut c2, hc2) = tokio::io::duplex(16 * 1024);
        ports2.send_control(hc2).await.unwrap();
        let hello2 = AgentHello {
            version: CONTROL_PROTOCOL_VERSION,
            environment_id: "env_vm_test".to_owned(),
            generation: 1,
            boot_id_hex: Some(hex_encode(&[0x22u8; 16])),
            agent_version: Some(AGENT_BINARY_VERSION.to_owned()),
        };
        c2.write_all(&encode_frame(&hello2).unwrap()).await.unwrap();
        let challenge: RuntimeAuthMessage =
            read_async_frame_capped(&mut c2, MAX_UNAUTH_FRAME_BYTES)
                .await
                .unwrap();
        let nonce_r = match challenge {
            RuntimeAuthMessage::AuthChallenge { nonce_r_hex } => {
                hex_decode_32(&nonce_r_hex).unwrap()
            }
            _ => panic!("expected challenge"),
        };
        let nonce_a = [0x55u8; 32];
        let mac = compute_agent_mac(&key, "env_vm_test", 1, &nonce_r, &nonce_a);
        c2.write_all(
            &encode_frame(&AgentAuthResponse {
                nonce_a_hex: hex_encode(&nonce_a),
                mac_hex: hex_encode(&mac),
            })
            .unwrap(),
        )
        .await
        .unwrap();

        loss_rx2.wait_for(|v| v.is_some()).await.unwrap();
        assert_eq!(
            loss_rx2.borrow().as_ref().unwrap().cause,
            EnvironmentFailureCause::Lost
        );
        server2.shutdown();
    }

    #[tokio::test]
    async fn unauth_control_cap_stream_cap_and_stream_timeout() {
        let key = [0x44u8; 32];
        let watch = VmWatchConfig {
            auth_timeout: Duration::from_secs(2),
            heartbeat_timeout: Duration::from_secs(10),
            stream_claim_timeout: Duration::from_millis(80),
            mount_check_interval: Duration::ZERO,
            max_unauth_connections: 4,
        };
        let (server, ports) = VmControlServer::start(test_config(key, watch));

        // No pending spawn -> stream connection dropped immediately.
        let (mut stray_s, host_stray) = tokio::io::duplex(1024);
        ports.send_stream(host_stray).await.unwrap();
        let mut buf = [0u8; 8];
        assert_eq!(stray_s.read(&mut buf).await.unwrap(), 0);

        // Hold 4 unauth control connections, 5th is dropped at once.
        let mut held_ctrl = Vec::new();
        for _ in 0..4 {
            let (a, h) = tokio::io::duplex(1024);
            ports.send_control(h).await.unwrap();
            held_ctrl.push(a);
        }
        tokio::time::sleep(Duration::from_millis(30)).await;
        assert_eq!(server.unauthenticated_control_count(), 4);

        let (mut fifth, host_fifth) = tokio::io::duplex(1024);
        ports.send_control(host_fifth).await.unwrap();
        assert_eq!(fifth.read(&mut buf).await.unwrap(), 0);

        // Drop one held unauth connection, connect real agent.
        held_ctrl.pop();
        tokio::time::sleep(Duration::from_millis(20)).await;
        let (mut agent_ctrl, host_ctrl) = tokio::io::duplex(16 * 1024);
        ports.send_control(host_ctrl).await.unwrap();
        mock_agent_handshake(
            &mut agent_ctrl,
            "env_vm_test",
            1,
            &key,
            [0xAAu8; 16],
            AGENT_BINARY_VERSION,
        )
        .await;

        // Spawn where stream never arrives -> fails after 80ms and sends KillTree!
        let handle = Arc::clone(&server).into_handle(InstanceValidation::default(), None);
        let spawn_task = tokio::spawn(async move {
            handle
                .spawn(EnvironmentExec {
                    argv: vec!["/bin/sleep".to_owned(), "10".to_owned()],
                    env: Vec::new(),
                    cwd: PathBuf::from("/"),
                    tty: false,
                    terminal_size: None,
                    stdin: false,
                    proxy_password: None,
                })
                .await
        });

        let req: AgentRequest = read_async_frame_capped(&mut agent_ctrl, MAX_CONTROL_FRAME_BYTES)
            .await
            .unwrap();
        let tree_id = match &req.op {
            AgentRequestOp::Spawn { tree_id, .. } => tree_id.clone(),
            _ => panic!("expected spawn"),
        };
        agent_ctrl
            .write_all(
                &encode_frame(&AgentMessage::Response {
                    id: req.id,
                    ok: true,
                    payload: Some(AgentResponsePayload::Spawned {
                        tree_id: tree_id.clone(),
                        init_pid: 99,
                        fd_count: 0,
                        streams: vec![
                            StreamNonceSpec {
                                kind: StreamKind::Stdout,
                                nonce_hex: hex_encode(&[0x10u8; 16]),
                            },
                            StreamNonceSpec {
                                kind: StreamKind::Stderr,
                                nonce_hex: hex_encode(&[0x20u8; 16]),
                            },
                        ],
                    }),
                    error_reason: None,
                    error_message: None,
                })
                .unwrap(),
            )
            .await
            .unwrap();

        let err = spawn_task
            .await
            .unwrap()
            .err()
            .expect("spawn must time out");
        assert!(err.to_string().contains("timed out"));

        // Verify KillTree was sent for the timed-out spawn.
        let kill_req: AgentRequest =
            read_async_frame_capped(&mut agent_ctrl, MAX_CONTROL_FRAME_BYTES)
                .await
                .unwrap();
        assert!(matches!(
            kill_req.op,
            AgentRequestOp::KillTree { tree_id: ref tid } if tid == &tree_id
        ));

        server.shutdown();
    }
}
