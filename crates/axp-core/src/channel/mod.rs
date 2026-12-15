//! Session-scoped, two-way ordered channels (RFC 0003 §§2–5, §7, §8, §10; RFC 0004).
//!
//! # Locking discipline
//!
//! A `std::sync` lock guard is **never** held across an `.await`. Every critical
//! section acquires its guard, performs only synchronous state transitions, and
//! drops the guard before any `.await`, notification, or external hook call.
//!
//! # Panic policy
//!
//! No `unwrap`, `expect`, or `panic!` in non-test code. Poisoned locks are
//! recovered with `unwrap_or_else(|p| p.into_inner())`.

mod attachment;
pub mod lease;
mod registry;
pub mod ring;
pub mod snapshot;
pub mod terminal;
#[cfg(test)]
mod tests;

use std::collections::{HashMap, VecDeque};
use std::pin::Pin;
use std::sync::Weak;
use std::sync::{
    Arc, Mutex, MutexGuard, RwLock,
    atomic::{AtomicBool, AtomicU64, Ordering},
};
use std::time::Duration;
use std::time::{SystemTime, UNIX_EPOCH};

use axp_proto::{
    ChannelAttachmentInfo, ChannelBindingSpec, ChannelCloseReason, ChannelControlFrame,
    ChannelDirections, ChannelId, ChannelLimits, ChannelOpenResponse, ChannelRole, ChannelState,
    ChannelStatusResponse, LeaseEndReason, LeaseId, LeaseOrigin, ResourceRef, SessionId,
    StateEntry, TerminalSignal,
};
use bytes::Bytes;
use tokio::sync::{Notify, mpsc, oneshot, watch};

use crate::keeper::protocol::{InputFence, QueuedInput};
use crate::state_store::WeakHostStateStore;
use crate::{AuditEventKind, CapabilitySet, Error, Result, RuntimeCapability, SessionStore};

pub use attachment::{
    AttachmentCommand, ChannelAttachment, ChannelDetachReason, ChannelUpWriter, DownEvent,
    HelloSnapshot, UpApplyOutcome, UpEnqueueOutcome, UpFrameError,
};
use lease::{HeldLease, LEASE_STATE_CONTENT_TYPE, LeaseTable};
pub use lease::{
    HeldLeaseSnapshot, LeaseTableSnapshot, PendingRequestSnapshot, ReturnStackEntrySnapshot,
    lease_uri, parse_lease_uri,
};
pub use registry::{ChannelRegistry, is_session_reachable};
pub use ring::{ChannelRingBuffer, DownFrame};
pub use snapshot::{
    CHANNEL_STATE_URI_PREFIX, TerminalScreenStore, parse_channel_state_uri, screen_uri,
};
pub use terminal::{DEFAULT_TERM, DEFAULT_TERMINAL_COLS, DEFAULT_TERMINAL_ROWS};

/// Default maximum payload length per sequenced frame (64 KiB).
pub const DEFAULT_MAX_FRAME_BYTES: u64 = 65_536;

/// Default per-attachment flow-control window in bytes (1 MiB).
pub const DEFAULT_WINDOW_BYTES: u64 = 1_048_576;

/// Default maximum number of queued/in-flight upstream frames per channel.
pub const DEFAULT_MAX_UP_FRAMES: u32 = 256;

/// Default per-channel downstream replay retention capacity in bytes (1 MiB).
pub const DEFAULT_REPLAY_BYTES: u64 = 1_048_576;

/// Default maximum concurrent observer attachments per channel.
pub const DEFAULT_MAX_OBSERVERS: u32 = 16;

/// Default maximum time in milliseconds a controller window may stay full before detachment.
pub const DEFAULT_CONTROLLER_STALL_MS: u64 = 30_000;

/// Default WebSocket keepalive ping interval in milliseconds.
pub const DEFAULT_PING_INTERVAL_MS: u64 = 15_000;

/// Default maximum simultaneously open channels per session.
pub const DEFAULT_MAX_OPEN_CHANNELS_PER_SESSION: usize = 16;

/// Default maximum total retained buffer budget in bytes across all channels in a session (16 MiB).
pub const DEFAULT_MAX_BUFFERED_BYTES_PER_SESSION: usize = 16 * 1024 * 1024;

/// Default per-attachment sequenced frame rate limit (frames per second).
pub const DEFAULT_MAX_FRAMES_PER_SEC: u32 = 1_000;

/// Default grace period in milliseconds between `SIGHUP` and `SIGKILL` on terminal close.
pub const DEFAULT_CLOSE_GRACE_MS: u64 = 2_000;

/// Default maximum control-lease TTL in milliseconds (5 minutes, RFC 0004 §7).
pub const DEFAULT_MAX_LEASE_TTL_MS: u64 = 300_000;

/// Default maximum lease depth (active holder + return stack, RFC 0004 §7).
pub const DEFAULT_MAX_LEASE_DEPTH: u32 = 4;

/// Default maximum pending lease requests per channel (RFC 0004 §7).
pub const DEFAULT_MAX_LEASE_REQUESTS: u32 = 8;

/// Default lifetime in milliseconds for a pending lease request (RFC 0004 §7).
pub const DEFAULT_LEASE_REQUEST_TIMEOUT_MS: u64 = 60_000;

/// Default maximum takeovers per session per minute (RFC 0004 §7).
pub const DEFAULT_MAX_TAKEOVERS_PER_MINUTE: u32 = 10;

/// Default WebSocket binding path returned by `channel.open`.
pub const DEFAULT_WS_BINDING_PATH: &str = "/channel/attach";

/// Configurable host policy governing channel limits, rate caps, and defaults (RFC 0003 §3, §7; RFC 0004 §7).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChannelLimitsPolicy {
    /// Maximum binary/data frame payload size in bytes.
    pub max_frame_bytes: u64,
    /// Flow-control credit window in bytes per attachment and direction.
    pub window_bytes: u64,
    /// Maximum number of queued/in-flight upstream frames per channel.
    pub max_up_frames: u32,
    /// Server-side downstream replay buffer capacity in bytes per channel.
    pub replay_bytes: u64,
    /// Maximum concurrent `observe` attachments per channel.
    pub max_observers: u32,
    /// Maximum time in milliseconds a controller's window may stay full before detachment.
    pub controller_stall_ms: u64,
    /// Keepalive ping interval in milliseconds (exposed to transport bindings).
    pub ping_interval_ms: u64,
    /// Maximum simultaneously open channels owned by a single session.
    pub max_open_channels_per_session: usize,
    /// Maximum total buffered/reserved bytes across all channels owned by a single session.
    pub max_buffered_bytes_per_session: usize,
    /// Per-attachment sequenced frame rate limit (exposed for transport rate limiting).
    pub max_frames_per_sec: u32,
    /// Grace period in milliseconds between `SIGHUP` and `SIGKILL` during terminal close.
    pub close_grace_ms: u64,
    /// Default command/shell argv when `terminal` `open` omits `params.argv`.
    pub default_shell: Vec<String>,
    /// Channel kinds forced to be lease-managed regardless of owner profiles (RFC 0004 §2).
    pub lease_managed_kinds: Vec<String>,
    /// Maximum lease TTL in milliseconds (RFC 0004 §7).
    pub max_lease_ttl_ms: u64,
    /// Maximum lease stack depth (holder + return stack, RFC 0004 §7).
    pub max_lease_depth: u32,
    /// Maximum pending lease requests per channel (RFC 0004 §7).
    pub max_lease_requests: u32,
    /// Pending lease request timeout in milliseconds (RFC 0004 §7).
    pub lease_request_timeout_ms: u64,
    /// Maximum takeovers per session per minute (RFC 0004 §7).
    pub max_takeovers_per_minute: u32,
}

impl Default for ChannelLimitsPolicy {
    fn default() -> Self {
        let default_shell = std::env::var("SHELL")
            .ok()
            .filter(|s| !s.is_empty() && std::path::Path::new(s).is_absolute())
            .map(|s| vec![s])
            .unwrap_or_else(|| vec!["/bin/sh".to_owned()]);
        Self {
            max_frame_bytes: DEFAULT_MAX_FRAME_BYTES,
            window_bytes: DEFAULT_WINDOW_BYTES,
            max_up_frames: DEFAULT_MAX_UP_FRAMES,
            replay_bytes: DEFAULT_REPLAY_BYTES,
            max_observers: DEFAULT_MAX_OBSERVERS,
            controller_stall_ms: DEFAULT_CONTROLLER_STALL_MS,
            ping_interval_ms: DEFAULT_PING_INTERVAL_MS,
            max_open_channels_per_session: DEFAULT_MAX_OPEN_CHANNELS_PER_SESSION,
            max_buffered_bytes_per_session: DEFAULT_MAX_BUFFERED_BYTES_PER_SESSION,
            max_frames_per_sec: DEFAULT_MAX_FRAMES_PER_SEC,
            close_grace_ms: DEFAULT_CLOSE_GRACE_MS,
            default_shell,
            lease_managed_kinds: vec!["terminal".to_owned()],
            max_lease_ttl_ms: DEFAULT_MAX_LEASE_TTL_MS,
            max_lease_depth: DEFAULT_MAX_LEASE_DEPTH,
            max_lease_requests: DEFAULT_MAX_LEASE_REQUESTS,
            lease_request_timeout_ms: DEFAULT_LEASE_REQUEST_TIMEOUT_MS,
            max_takeovers_per_minute: DEFAULT_MAX_TAKEOVERS_PER_MINUTE,
        }
    }
}

impl ChannelLimitsPolicy {
    /// Validate that this policy's limits are well-formed.
    ///
    /// Rejects `max_up_frames == 0`, `max_lease_depth == 0`, and
    /// `max_lease_ttl_ms < 3 * ping_interval_ms`.
    pub fn validate(&self) -> Result<()> {
        if self.max_up_frames == 0 {
            return Err(Error::InvalidParams {
                reason: "channel max_up_frames must be at least 1".to_owned(),
            });
        }
        if self.max_lease_depth == 0 {
            return Err(Error::InvalidParams {
                reason: "channel max_lease_depth must be at least 1".to_owned(),
            });
        }
        let min_lease_ttl = 3u64.saturating_mul(self.ping_interval_ms);
        if self.max_lease_ttl_ms < min_lease_ttl {
            return Err(Error::InvalidParams {
                reason: format!(
                    "channel max_lease_ttl_ms ({}) must be at least 3 * ping_interval_ms ({min_lease_ttl})",
                    self.max_lease_ttl_ms
                ),
            });
        }
        Ok(())
    }

    /// Convert this policy to the wire [`ChannelLimits`] reported in `channel.open` and `hello`,
    /// populating the RFC 0004 lease limits when `lease_managed` is `true`.
    #[must_use]
    pub fn to_proto_limits_for(&self, lease_managed: bool) -> ChannelLimits {
        ChannelLimits {
            max_frame_bytes: self.max_frame_bytes,
            window_bytes: self.window_bytes,
            max_up_frames: self.max_up_frames,
            replay_bytes: self.replay_bytes,
            max_observers: self.max_observers,
            controller_stall_ms: self.controller_stall_ms,
            ping_interval_ms: self.ping_interval_ms,
            max_lease_ttl_ms: lease_managed.then_some(self.max_lease_ttl_ms),
            max_lease_depth: lease_managed.then_some(self.max_lease_depth),
            max_lease_requests: lease_managed.then_some(self.max_lease_requests),
            lease_request_timeout_ms: lease_managed.then_some(self.lease_request_timeout_ms),
            max_takeovers_per_minute: lease_managed.then_some(self.max_takeovers_per_minute),
        }
    }

    /// Convert this policy to the wire [`ChannelLimits`] without lease limits.
    #[must_use]
    pub fn to_proto_limits(&self) -> ChannelLimits {
        self.to_proto_limits_for(false)
    }
}

/// Source control frame targeted at a `"terminal"` channel (`up` direction).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TerminalControl {
    /// Resize the PTY window (`TIOCSWINSZ` + `SIGWINCH`).
    Resize {
        /// New width in columns.
        cols: u16,
        /// New height in rows.
        rows: u16,
    },
    /// Deliver a POSIX signal to the terminal process group.
    Signal(TerminalSignal),
}

/// Callback invoked sequentially whenever a channel emits a `down` chunk.
///
/// Invoked outside the channel's state lock so consumers (such as a `vt100`
/// screen-snapshot emulator) may acquire their own locks freely.
pub type DownChunkHook = Arc<dyn Fn(&ChannelId, u64, &Bytes) + Send + Sync>;

/// Callback invoked whenever a terminal channel is resized.
pub type TerminalResizeHook = Arc<dyn Fn(&ChannelId, u16, u16) + Send + Sync>;

/// Callback invoked when a channel is opened (passing channel id, kind, initial cols, rows).
pub type ChannelOpenHook = Arc<dyn Fn(&ChannelId, &str, u16, u16) + Send + Sync>;

/// Callback invoked when a channel is removed from the registry (e.g. on owner session end).
pub type ChannelCloseHook = Arc<dyn Fn(&ChannelId) + Send + Sync>;

pub(crate) type SourceFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

pub(crate) trait ChannelSource: Send + Sync {
    fn write_all<'a>(&'a self, data: &'a [u8]) -> SourceFuture<'a, std::io::Result<()>>;
    fn apply_control<'a>(&'a self, ctrl: TerminalControl) -> SourceFuture<'a, std::io::Result<()>>;
    fn send_hup(&self);
}

/// The source of a channel restored after a restart: its process ended with
/// the previous host, so every write fails.
struct EndedSource;

impl ChannelSource for EndedSource {
    fn write_all<'a>(&'a self, _data: &'a [u8]) -> SourceFuture<'a, std::io::Result<()>> {
        Box::pin(async { Err(std::io::Error::other("the channel ended at a host restart")) })
    }

    fn apply_control<'a>(
        &'a self,
        _ctrl: TerminalControl,
    ) -> SourceFuture<'a, std::io::Result<()>> {
        Box::pin(async { Err(std::io::Error::other("the channel ended at a host restart")) })
    }

    fn send_hup(&self) {}
}

/// Placeholder [`ChannelSource`] for keeper-backed terminal channels whose I/O
/// is routed through [`KeeperChannelBridge`].
pub(crate) struct KeeperSource;

impl ChannelSource for KeeperSource {
    fn write_all<'a>(&'a self, _data: &'a [u8]) -> SourceFuture<'a, std::io::Result<()>> {
        Box::pin(async { Err(std::io::Error::other("keeper bridge not attached")) })
    }

    fn apply_control<'a>(
        &'a self,
        _ctrl: TerminalControl,
    ) -> SourceFuture<'a, std::io::Result<()>> {
        Box::pin(async { Err(std::io::Error::other("keeper bridge not attached")) })
    }

    fn send_hup(&self) {}
}

/// Acknowledgement outcome for an upstream terminal input frame forwarded to a keeper.
#[cfg_attr(not(unix), allow(dead_code))]
#[derive(Debug)]
pub(crate) enum KeeperUpAck {
    Written,
    Duplicate,
    FencedOrDiscarded,
    Rejected { up_next_seq: u64, reason: String },
    Io(std::io::Error),
}

/// Commands sent from a [`Channel`] to its keeper pump task.
#[cfg_attr(not(unix), allow(dead_code))]
pub(crate) enum KeeperChannelCmd {
    TerminalUp {
        seq: u64,
        control_epoch: u64,
        data: Bytes,
        ack_tx: oneshot::Sender<KeeperUpAck>,
    },
    Resize {
        seq: u64,
        control_epoch: u64,
        cols: u16,
        rows: u16,
        ack_tx: oneshot::Sender<std::io::Result<()>>,
    },
    Signal {
        seq: u64,
        control_epoch: u64,
        signal: TerminalSignal,
        ack_tx: oneshot::Sender<std::io::Result<()>>,
    },
    LeaseCommit {
        commit: lease::KeeperLeaseCommit,
        reply: oneshot::Sender<crate::error::Result<(u64, Option<u64>)>>,
    },
    Detach {
        ack_tx: oneshot::Sender<()>,
    },
}

/// Bridge handle connecting a [`Channel`] to a terminal keeper pump task.
#[derive(Clone)]
pub(crate) struct KeeperChannelBridge {
    tx: mpsc::UnboundedSender<KeeperChannelCmd>,
}

impl KeeperChannelBridge {
    pub(crate) fn new(tx: mpsc::UnboundedSender<KeeperChannelCmd>) -> Self {
        Self { tx }
    }

    pub(crate) fn send(&self, cmd: KeeperChannelCmd) -> bool {
        self.tx.send(cmd).is_ok()
    }

    /// Whether the keeper pump has ended.
    pub(crate) fn is_closed(&self) -> bool {
        self.tx.is_closed()
    }
}

#[derive(Debug, Clone, Copy)]
pub(crate) enum BackpressureAction {
    Proceed,
    Closed,
    WaitUntil(tokio::time::Instant),
}

pub(crate) fn now_millis() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

pub(crate) fn touch_session(sessions: &SessionStore, session_id: &SessionId) {
    if let Some(handle) = sessions.get(session_id) {
        handle.read().unwrap_or_else(|p| p.into_inner()).touch();
    }
}

pub(crate) fn record_session_audit(
    sessions: &SessionStore,
    session_id: &SessionId,
    kind: AuditEventKind,
) {
    if let Some(handle) = sessions.get(session_id) {
        handle
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .record_audit(kind);
    }
}

pub(crate) fn has_covering_grant(
    caps: &CapabilitySet,
    kind: &str,
    channel_id: &ChannelId,
    role: ChannelRole,
) -> bool {
    let requested = match role {
        ChannelRole::Control => RuntimeCapability::ChannelControl {
            kind: kind.to_owned(),
            channel_id: Some(channel_id.clone()),
        },
        ChannelRole::Observe => RuntimeCapability::ChannelObserve {
            kind: kind.to_owned(),
            channel_id: Some(channel_id.clone()),
        },
    };
    caps.permits(&requested)
}

pub(crate) fn required_grant_string(
    kind: &str,
    channel_id: &ChannelId,
    role: ChannelRole,
) -> String {
    match role {
        ChannelRole::Control => format!("channel.control({kind},{channel_id})"),
        ChannelRole::Observe => format!("channel.observe({kind},{channel_id})"),
    }
}

pub(crate) enum QueuedUpKind {
    Data(Bytes),
    Control(TerminalControl),
}

pub(crate) struct QueuedUpItem {
    pub(crate) seq: u64,
    #[allow(dead_code)]
    pub(crate) attachment_id: u64,
    pub(crate) kind: QueuedUpKind,
    pub(crate) payload_bytes: u64,
    pub(crate) ack_tx: oneshot::Sender<UpApplyOutcome>,
}

pub(crate) struct AttachmentState {
    pub(crate) id: u64,
    pub(crate) role: ChannelRole,
    pub(crate) attaching_session_id: SessionId,
    pub(crate) attached_at_millis: u64,
    pub(crate) cursor: u64,
    pub(crate) unacked_bytes: u64,
    pub(crate) last_sent_seq: Option<u64>,
    pub(crate) in_flight: VecDeque<(u64, u64)>,
    pub(crate) window_full_since: Option<tokio::time::Instant>,
    pub(crate) detach_tx: watch::Sender<Option<ChannelDetachReason>>,
    pub(crate) window_notify: Arc<Notify>,
    pub(crate) lease_aware: bool,
    pub(crate) hello_written: bool,
    pub(crate) attach_requested_role: ChannelRole,
    pub(crate) fenced_until_epoch: Option<u64>,
    pub(crate) up_ack_min_seq: u64,
    pub(crate) demoted_unstacked_since: Option<u64>,
    pub(crate) cmd_tx: mpsc::UnboundedSender<AttachmentCommand>,
}

pub(crate) struct ChannelStateInner {
    pub(crate) state: ChannelState,
    pub(crate) close_reason: Option<ChannelCloseReason>,
    pub(crate) detail: Option<serde_json::Value>,
    pub(crate) ring: ChannelRingBuffer,
    pub(crate) up_next_seq: u64,
    pub(crate) last_applied_seq: Option<u64>,
    pub(crate) in_flight_up_seq: Option<u64>,
    pub(crate) in_flight_up_seqs: VecDeque<u64>,
    pub(crate) up_queued_bytes: u64,
    pub(crate) up_queued_frames: u32,
    pub(crate) up_queue: VecDeque<QueuedUpItem>,
    pub(crate) controller: Option<AttachmentState>,
    pub(crate) observers: HashMap<u64, AttachmentState>,
    pub(crate) next_attachment_id: u64,
    pub(crate) next_unstack_seq: u64,
    pub(crate) lease: LeaseTable,
    /// Input the keeper still held when this runtime reattached it.
    pub(crate) restored_input: Option<QueuedInput>,
}

impl ChannelStateInner {
    fn restored_input_bytes(&self) -> u64 {
        self.restored_input.map_or(0, |r| r.bytes)
    }
}

pub(crate) struct PendingDetach {
    pub(crate) att: AttachmentState,
    pub(crate) was_controller: bool,
    pub(crate) reason: ChannelDetachReason,
    pub(crate) role: ChannelRole,
}

#[derive(Default)]
pub(crate) struct LeasePostActions {
    pub(crate) audits: Vec<(SessionId, AuditEventKind)>,
    pub(crate) commands: Vec<(mpsc::UnboundedSender<AttachmentCommand>, AttachmentCommand)>,
    pub(crate) detaches: Vec<PendingDetach>,
    pub(crate) discarded_up_items: Vec<QueuedUpItem>,
    pub(crate) wake_windows: Vec<Arc<Notify>>,
    pub(crate) wake_source: bool,
    pub(crate) wake_lease_timer: bool,
    pub(crate) wake_up_drain: bool,
    pub(crate) notify_state_rev: Option<u64>,
    pub(crate) notify_state_removed_rev: Option<u64>,
    pub(crate) added_leases: Vec<LeaseId>,
    pub(crate) removed_leases: Vec<LeaseId>,
    pub(crate) skip_keeper_commit: bool,
}

/// Live or retained-closed channel instance managed by [`ChannelRegistry`].
pub struct Channel {
    pub(crate) channel_id: ChannelId,
    pub(crate) kind: String,
    pub(crate) owner_session_id: SessionId,
    pub(crate) resource: Option<ResourceRef>,
    pub(crate) directions: ChannelDirections,
    pub(crate) binding: ChannelBindingSpec,
    pub(crate) limits: ChannelLimitsPolicy,
    state: Mutex<ChannelStateInner>,
    pub(crate) down_wake: Arc<Notify>,
    pub(crate) source_resume_notify: Arc<Notify>,
    pub(crate) up_wake: Arc<Notify>,
    pub(crate) up_drain_notify: Arc<Notify>,
    pub(crate) lease_timer_wake: Arc<Notify>,
    pub(crate) source: Arc<dyn ChannelSource>,
    pub(crate) sessions: SessionStore,
    down_chunk_hook: RwLock<Option<DownChunkHook>>,
    resize_hook: RwLock<Option<TerminalResizeHook>>,
    state_store: RwLock<Option<WeakHostStateStore>>,
    next_lease_id: RwLock<Arc<AtomicU64>>,
    lease_index: RwLock<Arc<RwLock<HashMap<LeaseId, ChannelId>>>>,
    pub(crate) shutdown_tx: watch::Sender<Option<ChannelCloseReason>>,
    source_finished: AtomicBool,
    closed_notify: Arc<Notify>,
    pub(crate) environment_binding: Option<(String, u64)>,
    environments: RwLock<Option<crate::environment::EnvironmentRegistry>>,
    keeper_bridge: RwLock<Option<KeeperChannelBridge>>,
    keeper_ref: RwLock<Option<crate::keeper::records::KeeperRef>>,
    /// The kept environment tree behind a keeper terminal (RFC 0009 §11).
    env_tree_id: RwLock<Option<String>>,
    pub(crate) keeper_lease_gate: Arc<tokio::sync::Mutex<()>>,
    /// Set on a restored channel until its keeper returned the lease table.
    /// The lease state of this channel is unknown until then.
    pub(crate) lease_table_pending: AtomicBool,
    detached_for_restart: AtomicBool,
    /// This channel, for tasks it starts that outlive a `&self` call.
    self_weak: Weak<Self>,
}

impl std::fmt::Debug for Channel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Channel")
            .field("channel_id", &self.channel_id)
            .field("kind", &self.kind)
            .field("owner_session_id", &self.owner_session_id)
            .field("state", &self.state())
            .finish()
    }
}

impl Channel {
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new(
        channel_id: ChannelId,
        kind: String,
        owner_session_id: SessionId,
        resource: Option<ResourceRef>,
        directions: ChannelDirections,
        binding: ChannelBindingSpec,
        limits: ChannelLimitsPolicy,
        source: Arc<dyn ChannelSource>,
        sessions: SessionStore,
        down_chunk_hook: Option<DownChunkHook>,
        resize_hook: Option<TerminalResizeHook>,
        has_background_source: bool,
        owner_has_lease_profile: bool,
    ) -> crate::Result<(Arc<Self>, watch::Receiver<Option<ChannelCloseReason>>)> {
        Self::new_with_environment(
            channel_id,
            kind,
            owner_session_id,
            resource,
            directions,
            binding,
            limits,
            source,
            sessions,
            down_chunk_hook,
            resize_hook,
            has_background_source,
            owner_has_lease_profile,
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new_with_environment(
        channel_id: ChannelId,
        kind: String,
        owner_session_id: SessionId,
        resource: Option<ResourceRef>,
        directions: ChannelDirections,
        binding: ChannelBindingSpec,
        limits: ChannelLimitsPolicy,
        source: Arc<dyn ChannelSource>,
        sessions: SessionStore,
        down_chunk_hook: Option<DownChunkHook>,
        resize_hook: Option<TerminalResizeHook>,
        has_background_source: bool,
        owner_has_lease_profile: bool,
        environment_binding: Option<(String, u64)>,
    ) -> crate::Result<(Arc<Self>, watch::Receiver<Option<ChannelCloseReason>>)> {
        limits.validate()?;
        let handle = tokio::runtime::Handle::try_current().map_err(|_| {
            crate::Error::ResourceUnavailable {
                reason: "channel requires an active Tokio runtime".to_owned(),
            }
        })?;
        let lease_managed =
            owner_has_lease_profile || limits.lease_managed_kinds.iter().any(|k| k == &kind);
        let (shutdown_tx, shutdown_rx) = watch::channel(None);
        let ring_cap = usize::try_from(limits.replay_bytes).unwrap_or(usize::MAX);
        let channel = Arc::new_cyclic(|self_weak| Self {
            channel_id,
            kind,
            owner_session_id,
            resource,
            directions,
            binding,
            limits,
            state: Mutex::new(ChannelStateInner {
                state: ChannelState::Open,
                close_reason: None,
                detail: None,
                ring: ChannelRingBuffer::new(ring_cap),
                up_next_seq: 0,
                last_applied_seq: None,
                in_flight_up_seq: None,
                in_flight_up_seqs: VecDeque::new(),
                up_queued_bytes: 0,
                up_queued_frames: 0,
                up_queue: VecDeque::new(),
                controller: None,
                observers: HashMap::new(),
                next_attachment_id: 1,
                next_unstack_seq: 1,
                lease: LeaseTable::new(lease_managed),
                restored_input: None,
            }),
            down_wake: Arc::new(Notify::new()),
            source_resume_notify: Arc::new(Notify::new()),
            up_wake: Arc::new(Notify::new()),
            up_drain_notify: Arc::new(Notify::new()),
            lease_timer_wake: Arc::new(Notify::new()),
            source,
            sessions,
            down_chunk_hook: RwLock::new(down_chunk_hook),
            resize_hook: RwLock::new(resize_hook),
            state_store: RwLock::new(None),
            next_lease_id: RwLock::new(Arc::new(AtomicU64::new(1))),
            lease_index: RwLock::new(Arc::new(RwLock::new(HashMap::new()))),
            shutdown_tx,
            source_finished: AtomicBool::new(!has_background_source),
            closed_notify: Arc::new(Notify::new()),
            environment_binding,
            environments: RwLock::new(None),
            keeper_bridge: RwLock::new(None),
            keeper_ref: RwLock::new(None),
            env_tree_id: RwLock::new(None),
            keeper_lease_gate: Arc::new(tokio::sync::Mutex::new(())),
            lease_table_pending: AtomicBool::new(false),
            detached_for_restart: AtomicBool::new(false),
            self_weak: self_weak.clone(),
        });

        // Spawn the channel-owned FIFO upstream writer task. It uses a `Weak`
        // reference so it never creates an `Arc` cycle, and it runs
        // independently of controller attachment lifetime so already-received
        // frames apply unless discarded on a hand-over to another session.
        let weak: Weak<Self> = Arc::downgrade(&channel);
        handle.spawn(async move {
            let mut pipelined_bytes: u64 = 0;
            let mut pending_acks: tokio::task::JoinSet<(
                u64,
                u64,
                oneshot::Sender<UpApplyOutcome>,
                KeeperUpAck,
            )> = tokio::task::JoinSet::new();

            loop {
                let wake = {
                    let Some(ch) = weak.upgrade() else {
                        break;
                    };
                    Arc::clone(&ch.up_wake)
                };
                let notified = wake.notified();
                tokio::pin!(notified);
                notified.as_mut().enable();

                enum PopDecision {
                    Closed,
                    Empty,
                    WaitInFlight,
                    Popped(QueuedUpItem, u64),
                }

                let has_bridge = {
                    let Some(ch) = weak.upgrade() else {
                        break;
                    };
                    ch.keeper_bridge().is_some()
                };

                let decision = {
                    let Some(ch) = weak.upgrade() else {
                        break;
                    };
                    let mut st = ch.lock_state();
                    if st.state == ChannelState::Closed {
                        PopDecision::Closed
                    } else if let Some(front) = st.up_queue.front() {
                        let can_pop = match &front.kind {
                            QueuedUpKind::Control(_) => pending_acks.is_empty(),
                            QueuedUpKind::Data(_) => {
                                let held =
                                    pipelined_bytes.saturating_add(st.restored_input_bytes());
                                !has_bridge
                                    || (pending_acks.is_empty() && st.restored_input.is_none())
                                    || held.saturating_add(front.payload_bytes)
                                        <= ch.limits.window_bytes
                            }
                        };
                        if can_pop {
                            if let Some(item) = st.up_queue.pop_front() {
                                st.in_flight_up_seqs.push_back(item.seq);
                                st.in_flight_up_seq = st.in_flight_up_seqs.back().copied();
                                PopDecision::Popped(item, st.lease.control_epoch)
                            } else {
                                PopDecision::Empty
                            }
                        } else {
                            PopDecision::WaitInFlight
                        }
                    } else {
                        PopDecision::Empty
                    }
                };

                match decision {
                    PopDecision::Closed => break,
                    PopDecision::Popped(item, control_epoch) => {
                        let Some(ch) = weak.upgrade() else {
                            break;
                        };
                        if !ch.is_open() {
                            let _ = item.ack_tx.send(UpApplyOutcome::Discarded);
                            break;
                        }
                        let bridge = ch.keeper_bridge();
                        match item.kind {
                            QueuedUpKind::Data(payload) => {
                                if let Some(bridge) = bridge {
                                    let (ack_tx, ack_rx) = oneshot::channel();
                                    let seq = item.seq;
                                    let payload_bytes = item.payload_bytes;
                                    if bridge.send(KeeperChannelCmd::TerminalUp {
                                        seq,
                                        control_epoch,
                                        data: payload,
                                        ack_tx,
                                    }) {
                                        pipelined_bytes =
                                            pipelined_bytes.saturating_add(payload_bytes);
                                        let item_ack_tx = item.ack_tx;
                                        pending_acks.spawn(async move {
                                            let ack = ack_rx.await.unwrap_or_else(|_| {
                                                KeeperUpAck::Io(std::io::Error::other(
                                                    "keeper channel closed",
                                                ))
                                            });
                                            (seq, payload_bytes, item_ack_tx, ack)
                                        });
                                        continue;
                                    }
                                    let outcome = ch
                                        .finish_keeper_up_ack(
                                            seq,
                                            payload_bytes,
                                            KeeperUpAck::Io(std::io::Error::other(
                                                "keeper channel closed",
                                            )),
                                        )
                                        .await;
                                    let _ = item.ack_tx.send(outcome);
                                    break;
                                }
                                let res = ch.source.write_all(&payload).await;
                                let outcome = ch
                                    .finish_up_apply_async(item.seq, item.payload_bytes, res, None)
                                    .await;
                                let is_err = matches!(outcome, UpApplyOutcome::SourceFailed { .. });
                                let _ = item.ack_tx.send(outcome);
                                if is_err {
                                    break;
                                }
                            }
                            QueuedUpKind::Control(ctrl) => {
                                let dims = match ctrl {
                                    TerminalControl::Resize { cols, rows } => Some((cols, rows)),
                                    TerminalControl::Signal(_) => None,
                                };
                                let res = if let Some(bridge) = bridge {
                                    let (ack_tx, ack_rx) = oneshot::channel();
                                    let sent = match ctrl {
                                        TerminalControl::Resize { cols, rows } => {
                                            bridge.send(KeeperChannelCmd::Resize {
                                                seq: item.seq,
                                                control_epoch,
                                                cols,
                                                rows,
                                                ack_tx,
                                            })
                                        }
                                        TerminalControl::Signal(signal) => {
                                            bridge.send(KeeperChannelCmd::Signal {
                                                seq: item.seq,
                                                control_epoch,
                                                signal,
                                                ack_tx,
                                            })
                                        }
                                    };
                                    if sent {
                                        ack_rx.await.unwrap_or_else(|_| {
                                            Err(std::io::Error::other("keeper channel closed"))
                                        })
                                    } else {
                                        Err(std::io::Error::other("keeper channel closed"))
                                    }
                                } else {
                                    ch.source.apply_control(ctrl).await
                                };
                                let outcome = ch
                                    .finish_up_apply_async(item.seq, item.payload_bytes, res, dims)
                                    .await;
                                let is_err = matches!(outcome, UpApplyOutcome::SourceFailed { .. });
                                let _ = item.ack_tx.send(outcome);
                                if is_err {
                                    break;
                                }
                            }
                        }
                    }
                    PopDecision::WaitInFlight => {
                        tokio::select! {
                            Some(joined) = pending_acks.join_next() => {
                                match joined {
                                    Ok((seq, payload_bytes, item_ack_tx, ack)) => {
                                        pipelined_bytes =
                                            pipelined_bytes.saturating_sub(payload_bytes);
                                        let Some(ch) = weak.upgrade() else {
                                            let _ = item_ack_tx.send(UpApplyOutcome::Discarded);
                                            break;
                                        };
                                        let outcome = ch
                                            .finish_keeper_up_ack(seq, payload_bytes, ack)
                                            .await;
                                        let is_err =
                                            matches!(outcome, UpApplyOutcome::SourceFailed { .. });
                                        let _ = item_ack_tx.send(outcome);
                                        if is_err {
                                            break;
                                        }
                                    }
                                    Err(_) => break,
                                }
                            }
                            _ = notified => {}
                        }
                    }
                    PopDecision::Empty => {
                        if pending_acks.is_empty() {
                            notified.await;
                        } else {
                            tokio::select! {
                                Some(joined) = pending_acks.join_next() => {
                                    match joined {
                                        Ok((seq, payload_bytes, item_ack_tx, ack)) => {
                                            pipelined_bytes =
                                                pipelined_bytes.saturating_sub(payload_bytes);
                                            let Some(ch) = weak.upgrade() else {
                                                let _ = item_ack_tx.send(UpApplyOutcome::Discarded);
                                                break;
                                            };
                                            let outcome = ch
                                                .finish_keeper_up_ack(seq, payload_bytes, ack)
                                                .await;
                                            let is_err = matches!(
                                                outcome,
                                                UpApplyOutcome::SourceFailed { .. }
                                            );
                                            let _ = item_ack_tx.send(outcome);
                                            if is_err {
                                                break;
                                            }
                                        }
                                        Err(_) => break,
                                    }
                                }
                                _ = notified => {}
                            }
                        }
                    }
                }
            }

            while let Some(joined) = pending_acks.join_next().await {
                if let Ok((seq, payload_bytes, item_ack_tx, ack)) = joined {
                    if matches!(ack, KeeperUpAck::Written)
                        && let Some(ch) = weak.upgrade()
                    {
                        let outcome = ch.finish_keeper_up_ack(seq, payload_bytes, ack).await;
                        let _ = item_ack_tx.send(outcome);
                    } else {
                        let _ = item_ack_tx.send(UpApplyOutcome::Discarded);
                    }
                }
            }
        });

        // Spawn the per-channel lease expiry / pending request timeout task when
        // this channel is lease-managed.
        if lease_managed {
            let weak_timer: Weak<Self> = Arc::downgrade(&channel);
            let mut timer_shutdown_rx = shutdown_rx.clone();
            handle.spawn(async move {
                loop {
                    let wake = {
                        let Some(ch) = weak_timer.upgrade() else {
                            break;
                        };
                        Arc::clone(&ch.lease_timer_wake)
                    };
                    let notified = wake.notified();
                    tokio::pin!(notified);
                    notified.as_mut().enable();

                    let deadline_ms = {
                        let Some(ch) = weak_timer.upgrade() else {
                            break;
                        };
                        if !ch.is_open() {
                            break;
                        }
                        ch.next_lease_deadline_millis()
                    };

                    match deadline_ms {
                        Some(dl_ms) => {
                            let now = now_millis();
                            if dl_ms <= now {
                                if let Some(ch) = weak_timer.upgrade() {
                                    ch.process_lease_timeouts_async(now).await;
                                } else {
                                    break;
                                }
                                continue;
                            }
                            let wait =
                                Duration::from_millis(dl_ms.saturating_sub(now).saturating_add(1));
                            tokio::select! {
                                _ = notified => {}
                                _ = tokio::time::sleep(wait) => {
                                    if let Some(ch) = weak_timer.upgrade() {
                                        ch.process_lease_timeouts_async(now_millis()).await;
                                    } else {
                                        break;
                                    }
                                }
                                _ = timer_shutdown_rx.changed() => {
                                    if timer_shutdown_rx.borrow().is_some() {
                                        break;
                                    }
                                }
                            }
                        }
                        None => {
                            tokio::select! {
                                _ = notified => {}
                                _ = timer_shutdown_rx.changed() => {
                                    if timer_shutdown_rx.borrow().is_some() {
                                        break;
                                    }
                                }
                            }
                        }
                    }
                }
            });
        }

        Ok((channel, shutdown_rx))
    }

    pub(crate) fn set_lease_context(
        &self,
        next_lease_id: Arc<AtomicU64>,
        state_store: Option<WeakHostStateStore>,
        lease_index: Arc<RwLock<HashMap<LeaseId, ChannelId>>>,
    ) {
        *self
            .next_lease_id
            .write()
            .unwrap_or_else(|p| p.into_inner()) = next_lease_id;
        *self.state_store.write().unwrap_or_else(|p| p.into_inner()) = state_store;
        *self.lease_index.write().unwrap_or_else(|p| p.into_inner()) = lease_index;
    }

    pub(crate) fn set_state_store(&self, state_store: Option<WeakHostStateStore>) {
        *self.state_store.write().unwrap_or_else(|p| p.into_inner()) = state_store;
    }

    pub(crate) fn environment_binding(&self) -> Option<(&str, u64)> {
        self.environment_binding
            .as_ref()
            .map(|(id, generation)| (id.as_str(), *generation))
    }

    pub(crate) fn set_environments(&self, envs: Option<crate::environment::EnvironmentRegistry>) {
        *self.environments.write().unwrap_or_else(|p| p.into_inner()) = envs;
    }

    pub(crate) fn can_session_hold_env_lease(&self, session_id: &SessionId) -> bool {
        let Some((env_id, _)) = self.environment_binding() else {
            return true;
        };
        let Some(env_reg) = self
            .environments
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
        else {
            return true;
        };
        let Some(handle) = self.sessions.get(session_id) else {
            return false;
        };
        let (caps, ws) = {
            let guard = handle.read().unwrap_or_else(|p| p.into_inner());
            if guard.closing || guard.is_expired() {
                return false;
            }
            (guard.capabilities.clone(), guard.workspace.clone())
        };
        env_reg
            .check_binding_invariant(env_id, session_id, &caps, ws.as_ref())
            .is_ok()
    }

    /// Claim the next lease id before taking the state lock. On a durable
    /// host the id is reserved in the store first, so the code under the lock
    /// never writes to disk. An unused claim leaves a gap in the numbers.
    ///
    /// # Errors
    ///
    /// Returns [`Error::DurableState`] when the reservation cannot be written.
    pub(crate) fn claim_lease_id(&self) -> Result<LeaseId> {
        let counter = self
            .next_lease_id
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .clone();
        let n = counter.fetch_add(1, Ordering::Relaxed);
        self.sessions
            .note_issued_id(crate::durable::IdKind::Lease, n)?;
        Ok(LeaseId(format!("l_{n}")))
    }

    pub(crate) fn raise_lease_id_floor(&self, min_next: u64) {
        self.next_lease_id
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .fetch_max(min_next, Ordering::SeqCst);
    }

    pub(crate) fn notify_lease_state_changed(&self, revision: u64) {
        let store = self
            .state_store
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .clone();
        if let Some(weak) = store
            && let Some(state) = weak.upgrade()
        {
            state.notify_changed(
                lease_uri(&self.channel_id),
                LEASE_STATE_CONTENT_TYPE,
                revision,
            );
        }
    }

    fn notify_lease_state_removed(&self, revision: u64) {
        let store = self
            .state_store
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .clone();
        if let Some(weak) = store
            && let Some(state) = weak.upgrade()
        {
            state.notify_removed(lease_uri(&self.channel_id), revision);
        }
    }

    pub(crate) fn lock_state(&self) -> MutexGuard<'_, ChannelStateInner> {
        self.state.lock().unwrap_or_else(|p| p.into_inner())
    }

    pub(crate) fn attachment_role(&self, attachment_id: u64) -> Option<ChannelRole> {
        let st = self.lock_state();
        if st
            .controller
            .as_ref()
            .is_some_and(|c| c.id == attachment_id)
        {
            return Some(ChannelRole::Control);
        }
        st.observers.get(&attachment_id).map(|obs| obs.role)
    }

    /// Whether this channel is lease-managed (RFC 0004 §2).
    #[must_use]
    pub fn is_lease_managed(&self) -> bool {
        self.lock_state().lease.enabled
    }

    /// Whether the lease state is unknown because the keeper has not answered.
    pub(crate) fn awaits_lease_table(&self) -> bool {
        self.lease_table_pending.load(Ordering::Acquire) && self.is_open()
    }

    pub(crate) fn lease_summary_meta(&self) -> (bool, bool, u64) {
        let st = self.lock_state();
        (
            st.state == ChannelState::Open,
            st.lease.enabled,
            st.lease.state_revision,
        )
    }

    pub(crate) fn read_lease_state_entry(&self, viewer: &SessionId) -> Option<StateEntry> {
        let st = self.lock_state();
        if st.state != ChannelState::Open || !st.lease.enabled {
            return None;
        }
        let view = st.lease.project_view(viewer);
        let value = serde_json::to_value(&view).ok()?;
        Some(StateEntry {
            uri: lease_uri(&self.channel_id),
            content_type: LEASE_STATE_CONTENT_TYPE.to_owned(),
            revision: st.lease.state_revision,
            value,
        })
    }

    fn remove_in_flight_seq_locked(st: &mut ChannelStateInner, seq: u64) {
        st.in_flight_up_seqs.retain(|&s| s != seq);
        st.in_flight_up_seq = st.in_flight_up_seqs.back().copied();
    }

    /// Commit the epoch that ended with its queued input. The table is read
    /// under the gate, so it never replaces one committed while this waited.
    async fn commit_drained_epoch(&self) {
        let _gate = Arc::clone(&self.keeper_lease_gate).lock_owned().await;
        let commit = self.lock_state().lease.keeper_commit();
        if let Ok(commit) = commit {
            let _ = self.commit_lease_to_keeper(commit).await;
        }
    }

    /// End a draining epoch when no input waits any more. Returns whether an
    /// epoch ended.
    fn maybe_finish_drain_locked(
        st: &mut ChannelStateInner,
        actions: &mut LeasePostActions,
    ) -> bool {
        if !Self::has_unapplied_input(st) {
            actions.wake_up_drain = true;
            if let Some(drain_epoch) = st.lease.draining_free_epoch.take() {
                st.lease.draining_free_session = None;
                let epoch_end_seq = st.last_applied_seq.map_or(0, |s| s.saturating_add(1));
                st.lease.record_epoch_end(drain_epoch, epoch_end_seq);
                st.lease.control_epoch = st.lease.control_epoch.saturating_add(1);
                st.lease.current_epoch_start_seq = st.up_next_seq;
                st.lease.state_revision = st.lease.state_revision.saturating_add(1);
                let new_epoch = st.lease.control_epoch;
                Self::finish_pending_drain_locked(st, new_epoch, epoch_end_seq, actions);
                if st.lease.enabled {
                    actions.notify_state_rev = Some(st.lease.state_revision);
                }
                return true;
            }
        }
        false
    }

    pub(crate) async fn finish_up_apply_async(
        &self,
        seq: u64,
        payload_bytes: u64,
        res: std::io::Result<()>,
        resize_dims: Option<(u16, u16)>,
    ) -> UpApplyOutcome {
        match res {
            Ok(()) => {
                let (mut actions, drained) = {
                    let mut st = self.lock_state();
                    st.up_queued_bytes = st.up_queued_bytes.saturating_sub(payload_bytes);
                    st.up_queued_frames = st.up_queued_frames.saturating_sub(1);
                    st.last_applied_seq = Some(st.last_applied_seq.map_or(seq, |p| p.max(seq)));
                    Self::remove_in_flight_seq_locked(&mut st, seq);
                    let mut actions = LeasePostActions::default();
                    let drained = Self::maybe_finish_drain_locked(&mut st, &mut actions);
                    (actions, drained)
                };
                if drained && self.keeper_bridge().is_some() {
                    self.commit_drained_epoch().await;
                    actions.skip_keeper_commit = true;
                }
                self.emit_post_actions(actions);
                if let Some((cols, rows)) = resize_dims {
                    let hook = self
                        .resize_hook
                        .read()
                        .unwrap_or_else(|p| p.into_inner())
                        .clone();
                    if let Some(hook) = hook {
                        hook(&self.channel_id, cols, rows);
                    }
                }
                UpApplyOutcome::Applied { seq }
            }
            Err(err) => {
                let last_applied_seq = {
                    let mut st = self.lock_state();
                    st.up_queued_bytes = st.up_queued_bytes.saturating_sub(payload_bytes);
                    st.up_queued_frames = st.up_queued_frames.saturating_sub(1);
                    Self::remove_in_flight_seq_locked(&mut st, seq);
                    st.last_applied_seq
                };

                self.transition_closed(
                    ChannelCloseReason::Error,
                    Some(serde_json::json!({
                        "last_applied_seq": last_applied_seq,
                        "error": err.to_string(),
                    })),
                );
                let _ = self.shutdown_tx.send(Some(ChannelCloseReason::Error));
                UpApplyOutcome::SourceFailed { last_applied_seq }
            }
        }
    }

    pub(crate) async fn finish_keeper_up_ack(
        &self,
        seq: u64,
        payload_bytes: u64,
        ack: KeeperUpAck,
    ) -> UpApplyOutcome {
        match ack {
            KeeperUpAck::Written => {
                self.finish_up_apply_async(seq, payload_bytes, Ok(()), None)
                    .await
            }
            KeeperUpAck::Duplicate => {
                let (mut actions, drained, ack_seq) = {
                    let mut st = self.lock_state();
                    st.up_queued_bytes = st.up_queued_bytes.saturating_sub(payload_bytes);
                    st.up_queued_frames = st.up_queued_frames.saturating_sub(1);
                    Self::remove_in_flight_seq_locked(&mut st, seq);
                    let mut actions = LeasePostActions::default();
                    let drained = Self::maybe_finish_drain_locked(&mut st, &mut actions);
                    (actions, drained, st.last_applied_seq)
                };
                if drained && self.keeper_bridge().is_some() {
                    self.commit_drained_epoch().await;
                    actions.skip_keeper_commit = true;
                }
                self.emit_post_actions(actions);
                UpApplyOutcome::Duplicate { ack_seq }
            }
            KeeperUpAck::FencedOrDiscarded => {
                let (mut actions, drained) = {
                    let mut st = self.lock_state();
                    st.up_queued_bytes = st.up_queued_bytes.saturating_sub(payload_bytes);
                    st.up_queued_frames = st.up_queued_frames.saturating_sub(1);
                    Self::remove_in_flight_seq_locked(&mut st, seq);
                    let mut actions = LeasePostActions::default();
                    let drained = Self::maybe_finish_drain_locked(&mut st, &mut actions);
                    (actions, drained)
                };
                if drained && self.keeper_bridge().is_some() {
                    self.commit_drained_epoch().await;
                    actions.skip_keeper_commit = true;
                }
                self.emit_post_actions(actions);
                UpApplyOutcome::Discarded
            }
            KeeperUpAck::Rejected {
                up_next_seq,
                reason,
            } => {
                let last_applied_seq = {
                    let mut st = self.lock_state();
                    st.up_queued_bytes = st.up_queued_bytes.saturating_sub(payload_bytes);
                    st.up_queued_frames = st.up_queued_frames.saturating_sub(1);
                    Self::remove_in_flight_seq_locked(&mut st, seq);
                    if up_next_seq > st.up_next_seq {
                        st.up_next_seq = up_next_seq;
                    }
                    st.last_applied_seq
                };
                self.transition_closed(
                    ChannelCloseReason::Error,
                    Some(serde_json::json!({
                        "last_applied_seq": last_applied_seq,
                        "up_next_seq": up_next_seq,
                        "error": format!("keeper rejected TerminalUp seq={seq}: {reason}"),
                    })),
                );
                let _ = self.shutdown_tx.send(Some(ChannelCloseReason::Error));
                UpApplyOutcome::SourceFailed { last_applied_seq }
            }
            KeeperUpAck::Io(err) => {
                self.finish_up_apply_async(seq, payload_bytes, Err(err), None)
                    .await
            }
        }
    }

    /// Channel identifier.
    #[must_use]
    pub fn id(&self) -> &ChannelId {
        &self.channel_id
    }

    /// Channel kind (e.g. `"terminal"`).
    #[must_use]
    pub fn kind(&self) -> &str {
        &self.kind
    }

    /// Session that opened and owns this channel.
    #[must_use]
    pub fn owner_session_id(&self) -> &SessionId {
        &self.owner_session_id
    }

    /// Optional bound resource associated with this channel.
    #[must_use]
    pub fn resource(&self) -> Option<&ResourceRef> {
        self.resource.as_ref()
    }

    /// Limits policy active for this channel.
    #[must_use]
    pub fn limits(&self) -> &ChannelLimitsPolicy {
        &self.limits
    }

    /// Current lifecycle state (`Open` or `Closed`).
    #[must_use]
    pub fn state(&self) -> ChannelState {
        self.lock_state().state
    }

    /// Returns `true` if this channel is currently `Open`.
    #[must_use]
    pub fn is_open(&self) -> bool {
        self.state() == ChannelState::Open
    }

    /// Install or replace the per-channel `on_down_chunk` hook.
    pub fn set_down_chunk_hook(&self, hook: Option<DownChunkHook>) {
        *self
            .down_chunk_hook
            .write()
            .unwrap_or_else(|p| p.into_inner()) = hook;
    }

    /// Install or replace the per-channel terminal resize hook.
    pub fn set_resize_hook(&self, hook: Option<TerminalResizeHook>) {
        *self.resize_hook.write().unwrap_or_else(|p| p.into_inner()) = hook;
    }

    /// Free the channel's retained downstream replay buffer.
    pub fn free_retention(&self) {
        let mut st = self.lock_state();
        st.ring.free_retention();
    }

    /// Retained byte budget currently attributed to this channel for session limits.
    pub(crate) fn retained_budget_bytes(&self) -> usize {
        let st = self.lock_state();
        if st.ring.is_retention_freed() {
            0
        } else {
            st.ring.byte_cap()
        }
    }

    /// Build a [`ChannelOpenResponse`] reflecting the channel's current state.
    #[must_use]
    pub fn open_response(&self) -> ChannelOpenResponse {
        let lease_managed = self.is_lease_managed();
        ChannelOpenResponse {
            channel_id: self.channel_id.clone(),
            kind: self.kind.clone(),
            state: self.state(),
            directions: self.directions.clone(),
            binding: self.binding.clone(),
            limits: self.limits.to_proto_limits_for(lease_managed),
        }
    }

    /// Build a [`ChannelStatusResponse`] snapshot of this channel projected for `viewer`.
    #[must_use]
    pub fn status_snapshot(&self, viewer: &SessionId) -> ChannelStatusResponse {
        let lease_known = !self.awaits_lease_table();
        let st = self.lock_state();
        let mut attachments =
            Vec::with_capacity(st.observers.len() + usize::from(st.controller.is_some()));
        if let Some(ctrl) = st.controller.as_ref() {
            attachments.push(ChannelAttachmentInfo {
                role: ctrl.role,
                attached_at_millis: ctrl.attached_at_millis,
            });
        }
        for obs in st.observers.values() {
            attachments.push(ChannelAttachmentInfo {
                role: obs.role,
                attached_at_millis: obs.attached_at_millis,
            });
        }
        attachments.sort_by_key(|a| a.attached_at_millis);
        let lease = (lease_known && st.lease.enabled).then(|| st.lease.project_view(viewer));
        ChannelStatusResponse {
            channel_id: self.channel_id.clone(),
            kind: self.kind.clone(),
            state: st.state,
            owner_session_id: self.owner_session_id.clone(),
            attachments,
            down_seq: st.ring.next_seq(),
            up_seq: st.up_next_seq,
            close_reason: st.close_reason,
            detail: st.detail.clone(),
            lease,
        }
    }

    pub(crate) fn source_resume_notify(&self) -> &Arc<Notify> {
        &self.source_resume_notify
    }

    /// Push a downstream chunk into the ring buffer, wake live attachments, and
    /// invoke any registered `down_chunk_hook` outside the state lock.
    pub(crate) fn set_keeper_bridge(&self, bridge: Option<KeeperChannelBridge>) {
        *self
            .keeper_bridge
            .write()
            .unwrap_or_else(|p| p.into_inner()) = bridge;
    }

    /// This channel as an `Arc`, unless it is being dropped.
    pub(crate) fn self_arc(&self) -> Option<Arc<Self>> {
        self.self_weak.upgrade()
    }

    pub(crate) fn keeper_bridge(&self) -> Option<KeeperChannelBridge> {
        self.keeper_bridge
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }

    pub(crate) fn set_env_tree_id(&self, tree_id: Option<String>) {
        *self.env_tree_id.write().unwrap_or_else(|p| p.into_inner()) = tree_id;
    }

    pub(crate) fn env_tree_id(&self) -> Option<String> {
        self.env_tree_id
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }

    pub(crate) fn set_keeper_ref(&self, kref: Option<crate::keeper::records::KeeperRef>) {
        *self.keeper_ref.write().unwrap_or_else(|p| p.into_inner()) = kref;
    }

    /// Return the keeper reference when this channel is supervised by a keeper.
    #[must_use]
    pub(crate) fn keeper_ref(&self) -> Option<crate::keeper::records::KeeperRef> {
        self.keeper_ref
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }

    pub(crate) fn mark_detached_for_restart(&self) {
        self.detached_for_restart.store(true, Ordering::Release);
    }

    pub(crate) fn is_detached_for_restart(&self) -> bool {
        self.detached_for_restart.load(Ordering::Acquire)
    }

    /// Record that the keeper wrote input up to `seq`. After a restart only
    /// the keeper knows this.
    /// Record what the keeper wrote, here or for a runtime before this one.
    pub(crate) fn note_up_written(&self, seq: u64) {
        let actions = {
            let mut st = self.lock_state();
            st.last_applied_seq = Some(st.last_applied_seq.map_or(seq, |p| p.max(seq)));
            if st.restored_input.is_none_or(|r| r.last_seq > seq) {
                return;
            }
            st.restored_input = None;
            let mut actions = LeasePostActions {
                wake_up_drain: true,
                ..Default::default()
            };
            // `emit_post_actions` commits the ended epoch in the background:
            // the caller is the task that reads the keeper's reply.
            let _ = Self::maybe_finish_drain_locked(&mut st, &mut actions);
            actions
        };
        self.up_wake.notify_waiters();
        self.emit_post_actions(actions);
    }

    /// Take over the input position of a reattached keeper.
    pub(crate) fn restore_input(
        &self,
        up_next_seq: u64,
        last_written_seq: Option<u64>,
        queued: Option<QueuedInput>,
    ) {
        let mut st = self.lock_state();
        st.up_next_seq = st.up_next_seq.max(up_next_seq);
        st.last_applied_seq = st.last_applied_seq.max(last_written_seq);
        st.restored_input = queued;
    }

    pub fn push_down_chunk(&self, payload: Bytes) -> u64 {
        let seq = {
            let mut st = self.lock_state();
            st.ring.push(payload.clone())
        };
        self.down_wake.notify_waiters();

        let hook = self
            .down_chunk_hook
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .clone();
        if let Some(hook) = hook {
            hook(&self.channel_id, seq, &payload);
        }
        seq
    }

    #[cfg_attr(not(unix), allow(dead_code))]
    pub(crate) fn push_down_chunk_at_seq(&self, seq: u64, payload: Bytes) -> Option<u64> {
        let assigned = {
            let mut st = self.lock_state();
            if seq < st.ring.next_seq() {
                return None;
            }
            if seq > st.ring.next_seq() {
                st.ring.advance_to(seq);
            }
            st.ring.push(payload.clone())
        };
        self.down_wake.notify_waiters();

        let hook = self
            .down_chunk_hook
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .clone();
        if let Some(hook) = hook {
            hook(&self.channel_id, assigned, &payload);
        }
        Some(assigned)
    }

    fn is_controller_backpressured(&self, st: &ChannelStateInner) -> bool {
        if st.state != ChannelState::Open {
            return false;
        }
        let Some(ctrl) = st.controller.as_ref() else {
            return false;
        };
        let unread = st.ring.unread_bytes_from(ctrl.cursor);
        let in_flight = ctrl.unacked_bytes.saturating_add(unread);
        in_flight >= self.limits.window_bytes
            || (unread > 0
                && unread.saturating_add(self.limits.max_frame_bytes) > self.limits.replay_bytes)
    }

    /// Inspect controller window state for source reader backpressure.
    ///
    /// If a controller's window has stayed full past `controller_stall_ms`,
    /// detaches the controller with [`ChannelDetachReason::SlowConsumer`] and
    /// returns [`BackpressureAction::Proceed`] so reading immediately resumes.
    /// Under an explicit lease, detaching preserves the held lease and arms its
    /// TTL timer (RFC 0004 §2).
    pub(crate) fn check_controller_backpressure(&self) -> BackpressureAction {
        let actions = {
            let mut st = self.lock_state();
            if st.state == ChannelState::Closed {
                return BackpressureAction::Closed;
            }
            if !self.is_controller_backpressured(&st) {
                if let Some(ctrl) = st.controller.as_mut() {
                    ctrl.window_full_since = None;
                }
                return BackpressureAction::Proceed;
            }

            let now = tokio::time::Instant::now();
            let Some(ctrl) = st.controller.as_mut() else {
                return BackpressureAction::Proceed;
            };
            let since = *ctrl.window_full_since.get_or_insert(now);
            let deadline = since + Duration::from_millis(self.limits.controller_stall_ms);
            if now < deadline {
                return BackpressureAction::WaitUntil(deadline);
            }

            let earliest_seq = st.ring.earliest_seq();
            let latest_seq = st.ring.latest_seq();
            st.controller.take().map(|att| {
                let reason = ChannelDetachReason::SlowConsumer {
                    earliest_seq,
                    latest_seq,
                };
                self.on_attachment_removed_locked(&mut st, att, true, reason)
            })
        };

        if let Some(actions) = actions {
            self.emit_post_actions(actions);
        }
        BackpressureAction::Proceed
    }

    pub(crate) fn is_controller_paused(&self) -> bool {
        let st = self.lock_state();
        self.is_controller_backpressured(&st)
    }

    /// Transition the channel from `Open` to `Closed` (idempotent: first transition wins).
    pub(crate) fn transition_closed(
        &self,
        reason: ChannelCloseReason,
        detail: Option<serde_json::Value>,
    ) -> bool {
        let post_actions = {
            let mut st = self.lock_state();
            if st.state == ChannelState::Closed {
                None
            } else {
                st.state = ChannelState::Closed;
                st.close_reason = Some(reason);
                st.detail = detail;
                Self::discard_up_queue_locked(&mut st);
                st.up_queued_bytes = 0;
                st.up_queued_frames = 0;

                let mut actions = LeasePostActions::default();
                actions.audits.push((
                    self.owner_session_id.clone(),
                    AuditEventKind::ChannelClosed {
                        channel_id: self.channel_id.clone(),
                        close_reason: reason,
                    },
                ));

                if st.lease.enabled {
                    st.lease.draining_free_epoch = None;
                    st.lease.draining_free_session = None;
                    st.lease.draining_finish = None;
                    st.lease.return_stack.clear();
                    if let Some(held) = st.lease.held.take() {
                        let end_reason = if reason == ChannelCloseReason::SessionEnded
                            && held.session_id == self.owner_session_id
                        {
                            LeaseEndReason::SessionEnded
                        } else {
                            LeaseEndReason::ChannelClosed
                        };
                        actions.removed_leases.push(held.lease_id.clone());
                        actions.audits.push((
                            held.session_id,
                            AuditEventKind::LeaseEnded {
                                channel_id: self.channel_id.clone(),
                                lease_id: held.lease_id,
                                end_reason,
                            },
                        ));
                    }
                    while let Some(req) = st.lease.pending.pop_front() {
                        let end_reason = if reason == ChannelCloseReason::SessionEnded
                            && req.session_id == self.owner_session_id
                        {
                            LeaseEndReason::SessionEnded
                        } else {
                            LeaseEndReason::ChannelClosed
                        };
                        actions.removed_leases.push(req.lease_id.clone());
                        actions.audits.push((
                            req.session_id,
                            AuditEventKind::LeaseEnded {
                                channel_id: self.channel_id.clone(),
                                lease_id: req.lease_id,
                                end_reason,
                            },
                        ));
                    }
                    st.lease.state_revision = st.lease.state_revision.saturating_add(1);
                    actions.notify_state_removed_rev = Some(st.lease.state_revision);
                }
                actions.wake_source = true;
                actions.wake_up_drain = true;
                actions.wake_lease_timer = true;
                Some(actions)
            }
        };

        if let Some(actions) = post_actions {
            self.persist_close();
            self.down_wake.notify_waiters();
            self.up_wake.notify_waiters();
            self.emit_post_actions(actions);
            true
        } else {
            false
        }
    }

    /// On a durable host, record how the channel closed, so a restart reports
    /// the same close reason (RFC 0003 host restart).
    pub(crate) fn persist_close(&self) {
        let Some(store) = self.sessions.durable_for(&self.owner_session_id) else {
            return;
        };
        let (reason, detail, down_seq, up_seq) = {
            let st = self.lock_state();
            let Some(reason) = st.close_reason else {
                return;
            };
            (
                reason,
                st.detail.clone(),
                st.ring.next_seq(),
                st.up_next_seq,
            )
        };
        if let Err(e) = store.close_channel(&self.channel_id, reason, detail, down_seq, up_seq) {
            crate::durable::log_line(&format!(
                "cannot record the close of channel `{}`: {e}",
                self.channel_id
            ));
        }
    }

    /// Rebuild a channel from its durable record after a restart. The channel
    /// is closed, has no source and holds no replay history. A channel that was
    /// open when the host stopped reports `close_reason: "interrupted"`.
    pub(crate) fn restored(
        record: crate::durable::ChannelRecord,
        base_limits: &ChannelLimitsPolicy,
        sessions: SessionStore,
    ) -> Arc<Self> {
        let wire = &record.open.limits;
        let lease_managed = wire.max_lease_ttl_ms.is_some();
        let limits = ChannelLimitsPolicy {
            max_frame_bytes: wire.max_frame_bytes,
            window_bytes: wire.window_bytes,
            max_up_frames: wire.max_up_frames,
            replay_bytes: wire.replay_bytes,
            max_observers: wire.max_observers,
            controller_stall_ms: wire.controller_stall_ms,
            ping_interval_ms: wire.ping_interval_ms,
            max_lease_ttl_ms: wire
                .max_lease_ttl_ms
                .unwrap_or(base_limits.max_lease_ttl_ms),
            max_lease_depth: wire.max_lease_depth.unwrap_or(base_limits.max_lease_depth),
            max_lease_requests: wire
                .max_lease_requests
                .unwrap_or(base_limits.max_lease_requests),
            lease_request_timeout_ms: wire
                .lease_request_timeout_ms
                .unwrap_or(base_limits.lease_request_timeout_ms),
            max_takeovers_per_minute: wire
                .max_takeovers_per_minute
                .unwrap_or(base_limits.max_takeovers_per_minute),
            ..base_limits.clone()
        };
        let (shutdown_tx, _) = watch::channel(None);
        let close_reason = record
            .close_reason
            .unwrap_or(ChannelCloseReason::Interrupted);
        let detail = if record.close_reason.is_some() {
            record.detail
        } else {
            None
        };
        Arc::new_cyclic(|self_weak| Self {
            channel_id: record.open.channel_id,
            kind: record.open.kind,
            owner_session_id: record.owner_session_id,
            resource: record.resource,
            directions: record.open.directions,
            binding: record.open.binding,
            limits,
            state: Mutex::new(ChannelStateInner {
                state: ChannelState::Closed,
                close_reason: Some(close_reason),
                detail,
                ring: ChannelRingBuffer::restored(record.down_seq),
                up_next_seq: record.up_seq,
                last_applied_seq: None,
                in_flight_up_seq: None,
                in_flight_up_seqs: VecDeque::new(),
                up_queued_bytes: 0,
                up_queued_frames: 0,
                up_queue: VecDeque::new(),
                controller: None,
                observers: HashMap::new(),
                next_attachment_id: 1,
                next_unstack_seq: 1,
                lease: LeaseTable::new(lease_managed),
                restored_input: None,
            }),
            down_wake: Arc::new(Notify::new()),
            source_resume_notify: Arc::new(Notify::new()),
            up_wake: Arc::new(Notify::new()),
            up_drain_notify: Arc::new(Notify::new()),
            lease_timer_wake: Arc::new(Notify::new()),
            source: Arc::new(EndedSource),
            sessions,
            down_chunk_hook: RwLock::new(None),
            resize_hook: RwLock::new(None),
            state_store: RwLock::new(None),
            next_lease_id: RwLock::new(Arc::new(AtomicU64::new(1))),
            lease_index: RwLock::new(Arc::new(RwLock::new(HashMap::new()))),
            shutdown_tx,
            source_finished: AtomicBool::new(true),
            closed_notify: Arc::new(Notify::new()),
            environment_binding: record.environment_binding,
            environments: RwLock::new(None),
            keeper_bridge: RwLock::new(None),
            keeper_ref: RwLock::new(record.keeper),
            env_tree_id: RwLock::new(record.env_tree_id),
            keeper_lease_gate: Arc::new(tokio::sync::Mutex::new(())),
            lease_table_pending: AtomicBool::new(false),
            detached_for_restart: AtomicBool::new(false),
            self_weak: self_weak.clone(),
        })
    }

    /// Rebuild an `Open` keeper-backed channel from its durable record after a
    /// restart so the background reconnect task can reattach it.
    pub(crate) fn restored_reattachable(
        record: crate::durable::ChannelRecord,
        base_limits: &ChannelLimitsPolicy,
        sessions: SessionStore,
        down_chunk_hook: Option<DownChunkHook>,
        resize_hook: Option<TerminalResizeHook>,
    ) -> crate::Result<(Arc<Self>, watch::Receiver<Option<ChannelCloseReason>>)> {
        let wire = &record.open.limits;
        let lease_managed = wire.max_lease_ttl_ms.is_some();
        let limits = ChannelLimitsPolicy {
            max_frame_bytes: wire.max_frame_bytes,
            window_bytes: wire.window_bytes,
            max_up_frames: wire.max_up_frames,
            replay_bytes: wire.replay_bytes,
            max_observers: wire.max_observers,
            controller_stall_ms: wire.controller_stall_ms,
            ping_interval_ms: wire.ping_interval_ms,
            max_lease_ttl_ms: wire
                .max_lease_ttl_ms
                .unwrap_or(base_limits.max_lease_ttl_ms),
            max_lease_depth: wire.max_lease_depth.unwrap_or(base_limits.max_lease_depth),
            max_lease_requests: wire
                .max_lease_requests
                .unwrap_or(base_limits.max_lease_requests),
            lease_request_timeout_ms: wire
                .lease_request_timeout_ms
                .unwrap_or(base_limits.lease_request_timeout_ms),
            max_takeovers_per_minute: wire
                .max_takeovers_per_minute
                .unwrap_or(base_limits.max_takeovers_per_minute),
            ..base_limits.clone()
        };
        let (ch, shutdown_rx) = Self::new_with_environment(
            record.open.channel_id,
            record.open.kind,
            record.owner_session_id,
            record.resource,
            record.open.directions,
            record.open.binding,
            limits,
            Arc::new(KeeperSource),
            sessions,
            down_chunk_hook,
            resize_hook,
            true,
            lease_managed,
            record.environment_binding,
        )?;
        ch.restore_input(record.up_seq, None, None);
        ch.set_keeper_ref(record.keeper);
        ch.set_env_tree_id(record.env_tree_id);
        Ok((ch, shutdown_rx))
    }

    pub(crate) fn mark_source_finished(&self) {
        self.source_finished.store(true, Ordering::Release);
        self.closed_notify.notify_waiters();
    }

    /// Initiate asynchronous close (`SIGHUP` -> grace -> `SIGKILL` via background pump)
    /// and wait for teardown completion.
    pub(crate) async fn close_and_wait(&self, reason: ChannelCloseReason) {
        if self.state() == ChannelState::Closed && self.source_finished.load(Ordering::Acquire) {
            return;
        }
        let _ = self.shutdown_tx.send(Some(reason));
        self.source_resume_notify.notify_waiters();
        self.down_wake.notify_waiters();

        while !self.source_finished.load(Ordering::Acquire) {
            let notified = self.closed_notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if self.source_finished.load(Ordering::Acquire) {
                break;
            }
            notified.await;
        }

        // Ensure channel is marked closed even for sources without a background task.
        self.transition_closed(reason, None);
    }

    /// Synchronously transition the channel to `Closed`, send `SIGHUP`, and
    /// signal the background pump for grace-period escalation.
    pub(crate) fn close_sync(&self, reason: ChannelCloseReason) {
        if self.is_detached_for_restart() {
            return;
        }
        self.transition_closed(reason, None);
        self.source.send_hup();
        let _ = self.shutdown_tx.send(Some(reason));
        self.source_resume_notify.notify_waiters();
    }

    // ── Lease engine helpers ─────────────────────────────────────────────────

    fn is_session_active_with_control(&self, session_id: &SessionId) -> bool {
        let Some(handle) = self.sessions.get(session_id) else {
            return false;
        };
        let guard = handle.read().unwrap_or_else(|p| p.into_inner());
        if guard.closing || guard.is_expired() {
            return false;
        }
        has_covering_grant(
            &guard.capabilities,
            &self.kind,
            &self.channel_id,
            ChannelRole::Control,
        )
    }

    pub(crate) fn discard_up_queue_locked(st: &mut ChannelStateInner) {
        while let Some(item) = st.up_queue.pop_front() {
            st.up_queued_bytes = st.up_queued_bytes.saturating_sub(item.payload_bytes);
            st.up_queued_frames = st.up_queued_frames.saturating_sub(1);
            let _ = item.ack_tx.send(UpApplyOutcome::Discarded);
        }
    }

    pub(crate) fn discard_up_queue_deferred_locked(
        st: &mut ChannelStateInner,
        actions: &mut LeasePostActions,
    ) {
        while let Some(item) = st.up_queue.pop_front() {
            st.up_queued_bytes = st.up_queued_bytes.saturating_sub(item.payload_bytes);
            st.up_queued_frames = st.up_queued_frames.saturating_sub(1);
            actions.discarded_up_items.push(item);
        }
    }

    pub(crate) fn restore_discarded_up_items_locked(
        st: &mut ChannelStateInner,
        items: Vec<QueuedUpItem>,
    ) {
        for item in items.into_iter().rev() {
            st.up_queued_bytes = st.up_queued_bytes.saturating_add(item.payload_bytes);
            st.up_queued_frames = st.up_queued_frames.saturating_add(1);
            st.up_queue.push_front(item);
        }
    }

    /// Whether input waits that the source did not take yet.
    pub(crate) fn has_unapplied_input(st: &ChannelStateInner) -> bool {
        !st.up_queue.is_empty() || !st.in_flight_up_seqs.is_empty() || st.restored_input.is_some()
    }

    /// Control passed to another session: no input before the current epoch
    /// applies any more.
    pub(crate) fn cut_input_locked(st: &mut ChannelStateInner) {
        st.lease.input = InputFence {
            epoch: st.lease.control_epoch,
            first_seq: st.up_next_seq,
        };
        st.restored_input = None;
    }

    pub(crate) fn compute_epoch_end_seq(st: &ChannelStateInner) -> u64 {
        st.in_flight_up_seq
            .or(st.last_applied_seq)
            .map_or(0, |s| s.saturating_add(1))
    }

    pub(crate) fn end_epoch_handover_locked(st: &mut ChannelStateInner) -> (u64, u64, u64) {
        Self::discard_up_queue_locked(st);
        let old_epoch = st.lease.control_epoch;
        let epoch_end_seq = Self::compute_epoch_end_seq(st);
        st.lease.record_epoch_end(old_epoch, epoch_end_seq);
        st.lease.control_epoch = st.lease.control_epoch.saturating_add(1);
        st.lease.current_epoch_start_seq = st.up_next_seq;
        Self::cut_input_locked(st);
        (old_epoch, st.lease.control_epoch, epoch_end_seq)
    }

    pub(crate) fn end_epoch_handover_deferred_locked(
        st: &mut ChannelStateInner,
        actions: &mut LeasePostActions,
    ) -> (u64, u64, u64) {
        Self::discard_up_queue_deferred_locked(st, actions);
        let old_epoch = st.lease.control_epoch;
        let epoch_end_seq = Self::compute_epoch_end_seq(st);
        st.lease.record_epoch_end(old_epoch, epoch_end_seq);
        st.lease.control_epoch = st.lease.control_epoch.saturating_add(1);
        st.lease.current_epoch_start_seq = st.up_next_seq;
        Self::cut_input_locked(st);
        (old_epoch, st.lease.control_epoch, epoch_end_seq)
    }

    fn is_attachment_stacked(st: &ChannelStateInner, att_id: u64) -> bool {
        st.lease
            .return_stack
            .iter()
            .any(|e| e.demoted_attachment_id == Some(att_id))
    }

    fn counted_observers_len(st: &ChannelStateInner) -> usize {
        st.observers
            .keys()
            .filter(|id| !Self::is_attachment_stacked(st, **id))
            .count()
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn record_detached_audit(
        &self,
        attaching_session_id: &SessionId,
        role: ChannelRole,
    ) {
        record_session_audit(
            &self.sessions,
            attaching_session_id,
            AuditEventKind::ChannelDetached {
                channel_id: self.channel_id.clone(),
                role,
                attaching_session_id: attaching_session_id.clone(),
            },
        );
    }

    /// Create a new [`ChannelAttachment`] after access checks have passed.
    pub(crate) async fn attach(
        self: &Arc<Self>,
        attaching_session_id: SessionId,
        role: ChannelRole,
        from_seq: Option<u64>,
        lease_aware: bool,
        prior_control_epoch: Option<u64>,
    ) -> Result<ChannelAttachment> {
        let attached_at_millis = now_millis();
        let claimed_lease = if role == ChannelRole::Control {
            Some(self.claim_lease_id()?)
        } else {
            None
        };
        let has_keeper = self.keeper_bridge().is_some();
        let _lease_gate = if role == ChannelRole::Control && has_keeper {
            Some(self.lock_keeper_lease().await?)
        } else {
            self.wait_lease_table().await?;
            None
        };
        let (
            id,
            initial_down_next_seq,
            initial_up_next_seq,
            detach_rx,
            window_notify,
            cmd_rx,
            mut post_actions,
            commit_snapshot,
        ) = {
            let mut st = self.lock_state();
            let mut actions = LeasePostActions::default();

            if st.lease.enabled
                && let Some(ce) = prior_control_epoch
                && ce > st.lease.control_epoch
            {
                return Err(Error::InvalidParams {
                    reason: format!(
                        "control_epoch ({ce}) exceeds current control_epoch ({})",
                        st.lease.control_epoch
                    ),
                });
            }

            match (st.state, role) {
                (ChannelState::Closed, ChannelRole::Control) => {
                    return Err(Error::ChannelClosed {
                        channel_id: self.channel_id.clone(),
                    });
                }
                (ChannelState::Open, ChannelRole::Control) => {
                    if st.lease.enabled {
                        if let Some(held) = st.lease.held.as_ref() {
                            if held.session_id != attaching_session_id || st.controller.is_some() {
                                let busy_at = st
                                    .controller
                                    .as_ref()
                                    .map_or(held.acquired_at_millis, |c| c.attached_at_millis);
                                return Err(Error::ChannelControllerBusy {
                                    channel_id: self.channel_id.clone(),
                                    attached_at_millis: busy_at,
                                    lease: Some(Box::new(
                                        st.lease.project_view(&attaching_session_id),
                                    )),
                                });
                            }
                        } else if let Some(existing) = st.controller.as_ref() {
                            return Err(Error::ChannelControllerBusy {
                                channel_id: self.channel_id.clone(),
                                attached_at_millis: existing.attached_at_millis,
                                lease: Some(Box::new(st.lease.project_view(&attaching_session_id))),
                            });
                        }
                    } else if let Some(existing) = st.controller.as_ref() {
                        return Err(Error::ChannelControllerBusy {
                            channel_id: self.channel_id.clone(),
                            attached_at_millis: existing.attached_at_millis,
                            lease: None,
                        });
                    }
                }
                (_, ChannelRole::Observe) => {
                    if Self::counted_observers_len(&st) >= self.limits.max_observers as usize {
                        return Err(Error::resource_limit(
                            "max_observers",
                            format!(
                                "max_observers ({}) exceeded for channel `{}`",
                                self.limits.max_observers, self.channel_id
                            ),
                        ));
                    }
                }
            }

            let start_cursor = match (st.state, from_seq) {
                (_, Some(seq)) => {
                    st.ring
                        .check_replay_start(seq)
                        .map_err(|(earliest_seq, latest_seq)| Error::ReplayGap {
                            earliest_seq,
                            latest_seq,
                        })?;
                    seq
                }
                (ChannelState::Closed, None) => {
                    if st.ring.is_retention_freed() {
                        return Err(Error::ReplayGap {
                            earliest_seq: st.ring.earliest_seq(),
                            latest_seq: st.ring.latest_seq(),
                        });
                    }
                    st.ring.earliest_seq()
                }
                (ChannelState::Open, None) => st.ring.next_seq(),
            };

            let id = st.next_attachment_id;
            st.next_attachment_id = st.next_attachment_id.saturating_add(1);

            let rollback_snap = if st.lease.enabled && role == ChannelRole::Control && has_keeper {
                Some(self.capture_lease_rollback_locked(&st))
            } else {
                None
            };

            if st.lease.enabled && role == ChannelRole::Control {
                if st.lease.held.is_none() {
                    Self::finalize_draining_epoch_deferred_locked(
                        &mut st,
                        &attaching_session_id,
                        &mut actions,
                    );
                    self.cancel_session_pending_locked(
                        &mut st,
                        &attaching_session_id,
                        LeaseEndReason::Cancelled,
                        &mut actions,
                    );
                    let Some(lease_id) = claimed_lease.clone() else {
                        return Err(Error::LeaseUnsupported {
                            channel_id: self.channel_id.clone(),
                        });
                    };
                    actions.added_leases.push(lease_id.clone());
                    st.lease.held = Some(HeldLease {
                        lease_id: lease_id.clone(),
                        session_id: attaching_session_id.clone(),
                        origin: LeaseOrigin::Implicit,
                        actor: None,
                        note: None,
                        ttl_ms: self.limits.max_lease_ttl_ms,
                        acquired_at_millis: attached_at_millis,
                        expires_at_millis: None,
                        implicit_attachment_id: Some(id),
                    });
                    st.lease.state_revision = st.lease.state_revision.saturating_add(1);
                    actions.notify_state_rev = Some(st.lease.state_revision);
                    actions.audits.push((
                        attaching_session_id.clone(),
                        AuditEventKind::LeaseAcquired {
                            channel_id: self.channel_id.clone(),
                            lease_id,
                            mode: None,
                            origin: LeaseOrigin::Implicit,
                            actor: None,
                        },
                    ));
                }
                actions.wake_lease_timer = true;
            }

            let (detach_tx, detach_rx) = watch::channel(None);
            let window_notify = Arc::new(Notify::new());
            let (cmd_tx, cmd_rx) = mpsc::unbounded_channel();
            let att_state = AttachmentState {
                id,
                role,
                attaching_session_id: attaching_session_id.clone(),
                attached_at_millis,
                cursor: start_cursor,
                unacked_bytes: 0,
                last_sent_seq: None,
                in_flight: VecDeque::new(),
                window_full_since: None,
                detach_tx,
                window_notify: Arc::clone(&window_notify),
                lease_aware,
                hello_written: false,
                attach_requested_role: role,
                fenced_until_epoch: None,
                up_ack_min_seq: if lease_aware {
                    st.lease.current_epoch_start_seq
                } else {
                    0
                },
                demoted_unstacked_since: None,
                cmd_tx,
            };
            match role {
                ChannelRole::Control => st.controller = Some(att_state),
                ChannelRole::Observe => {
                    st.observers.insert(id, att_state);
                }
            }
            actions.audits.push((
                attaching_session_id.clone(),
                AuditEventKind::ChannelAttached {
                    channel_id: self.channel_id.clone(),
                    role,
                    attaching_session_id: attaching_session_id.clone(),
                },
            ));
            let commit_info = if has_keeper && actions.notify_state_rev.is_some() {
                Some((st.lease.keeper_commit()?, rollback_snap))
            } else {
                None
            };
            (
                id,
                start_cursor,
                st.up_next_seq,
                detach_rx,
                window_notify,
                cmd_rx,
                actions,
                commit_info,
            )
        };

        if let Some((commit, rollback_snap)) = commit_snapshot {
            match self.commit_lease_to_keeper(commit).await {
                Ok((epoch, Some(end_seq))) => Self::reconcile_keeper_epoch_end_locked(
                    &mut self.lock_state(),
                    &mut post_actions,
                    epoch.saturating_sub(1),
                    end_seq,
                ),
                Ok((_, None)) => {}
                Err(err) => {
                    let mut st = self.lock_state();
                    st.controller = None;
                    if let Some(snap) = rollback_snap {
                        self.rollback_lease_locked(&mut st, snap, post_actions);
                    }
                    return Err(err);
                }
            }
            post_actions.skip_keeper_commit = true;
        }

        self.emit_post_actions(post_actions);

        Ok(ChannelAttachment {
            channel: Arc::clone(self),
            id,
            attach_requested_role: role,
            lease_aware,
            prior_control_epoch,
            attaching_session_id,
            attached_at_millis,
            initial_down_next_seq,
            initial_up_next_seq,
            detach_rx,
            window_notify,
            cmd_rx: Some(cmd_rx),
            detached: Arc::new(AtomicBool::new(false)),
            ended: false,
        })
    }
}
