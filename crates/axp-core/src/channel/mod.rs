//! Session-scoped, two-way ordered channels (RFC 0003 §§2–5, §7, §8, §10).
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

pub mod ring;
pub mod snapshot;
pub mod terminal;

use std::collections::{HashMap, HashSet, VecDeque};
use std::pin::Pin;
use std::sync::{
    Arc, Mutex, MutexGuard, RwLock, Weak,
    atomic::{AtomicBool, AtomicU64, Ordering},
};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axp_proto::{
    ChannelAttachmentInfo, ChannelBindingSpec, ChannelCloseReason, ChannelCloseResponse,
    ChannelControlFrame, ChannelDirections, ChannelId, ChannelLimits, ChannelListResponse,
    ChannelOpenResponse, ChannelRole, ChannelState, ChannelStatusResponse, EnforcementTier,
    ResourceRef, SessionId, TerminalSignal,
};
#[cfg(any(unix, test))]
use axp_proto::{ChannelDirectionSpec, DeliveryClass};
use bytes::Bytes;
use tokio::sync::{Notify, watch};

use crate::{
    AuditEventKind, CapabilitySet, Error, Result, RuntimeCapability, SessionStore, Workspace,
};

pub use ring::{ChannelRingBuffer, DownFrame};
pub use snapshot::{
    CHANNEL_STATE_URI_PREFIX, TerminalScreenStore, parse_channel_state_uri, screen_uri,
};
pub use terminal::{DEFAULT_TERM, DEFAULT_TERMINAL_COLS, DEFAULT_TERMINAL_ROWS};

/// Default maximum payload length per sequenced frame (64 KiB).
pub const DEFAULT_MAX_FRAME_BYTES: u64 = 65_536;

/// Default per-attachment flow-control window in bytes (1 MiB).
pub const DEFAULT_WINDOW_BYTES: u64 = 1_048_576;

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

/// Default WebSocket binding path returned by `channel.open`.
pub const DEFAULT_WS_BINDING_PATH: &str = "/channel/attach";

/// Configurable host policy governing channel limits, rate caps, and defaults (RFC 0003 §3, §7).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChannelLimitsPolicy {
    /// Maximum binary/data frame payload size in bytes.
    pub max_frame_bytes: u64,
    /// Flow-control credit window in bytes per attachment and direction.
    pub window_bytes: u64,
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
            replay_bytes: DEFAULT_REPLAY_BYTES,
            max_observers: DEFAULT_MAX_OBSERVERS,
            controller_stall_ms: DEFAULT_CONTROLLER_STALL_MS,
            ping_interval_ms: DEFAULT_PING_INTERVAL_MS,
            max_open_channels_per_session: DEFAULT_MAX_OPEN_CHANNELS_PER_SESSION,
            max_buffered_bytes_per_session: DEFAULT_MAX_BUFFERED_BYTES_PER_SESSION,
            max_frames_per_sec: DEFAULT_MAX_FRAMES_PER_SEC,
            close_grace_ms: DEFAULT_CLOSE_GRACE_MS,
            default_shell,
        }
    }
}

impl ChannelLimitsPolicy {
    /// Convert this policy to the wire [`ChannelLimits`] reported in `channel.open` and `hello`.
    #[must_use]
    pub fn to_proto_limits(&self) -> ChannelLimits {
        ChannelLimits {
            max_frame_bytes: self.max_frame_bytes,
            window_bytes: self.window_bytes,
            replay_bytes: self.replay_bytes,
            max_observers: self.max_observers,
            controller_stall_ms: self.controller_stall_ms,
            ping_interval_ms: self.ping_interval_ms,
        }
    }
}

/// Reason an active attachment was forcibly or explicitly detached.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChannelDetachReason {
    /// Grant or attaching session was revoked/closed (WebSocket close `1008`).
    Revoked,
    /// Consumer fell behind retention or stalled past `controller_stall_ms` (WebSocket close `1013`).
    SlowConsumer {
        /// Earliest sequence number still retained in the ring buffer.
        earliest_seq: u64,
        /// Latest sequence number emitted by the channel source.
        latest_seq: u64,
    },
    /// Controller window stayed full past `controller_stall_ms`.
    ControllerStalled,
    /// Attachment was explicitly detached or closed locally.
    Closed,
}

/// Next downstream event yielded by [`ChannelAttachment::next_down_frame`].
#[derive(Debug, Clone, PartialEq)]
pub enum DownEvent {
    /// A sequenced downstream data frame.
    Data(DownFrame),
    /// The channel reached its terminal closed state after all retained frames were delivered.
    End {
        /// Terminal reason the channel closed.
        close_reason: ChannelCloseReason,
        /// Optional kind-specific end detail (e.g. `{ "exit_code": 0 }`).
        detail: Option<serde_json::Value>,
    },
    /// The attachment was detached prior to normal channel end.
    Detached(ChannelDetachReason),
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

/// Outcome of applying an upstream frame to a channel source.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UpApplyOutcome {
    /// The frame was applied completely to the source; caller should send `ack(up, seq)`.
    Applied {
        /// Sequence number that was applied.
        seq: u64,
    },
    /// The frame was a duplicate (`seq < up_next_seq`) and was discarded idempotently.
    Duplicate {
        /// Cumulative applied sequence number (`up_next_seq - 1`).
        ack_seq: u64,
    },
    /// Applying the frame failed partway; the channel was closed with `Error` and
    /// `detail.last_applied_seq`.
    SourceFailed {
        /// Highest upstream sequence number fully applied before the failure, if any.
        last_applied_seq: Option<u64>,
    },
}

/// Protocol/validation error on an incoming upstream frame.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum UpFrameError {
    /// Frame violated reliable ordering or structural constraints (WebSocket close `1002`).
    #[error("malformed upstream frame: {reason}")]
    Malformed {
        /// Human-readable reason for rejection.
        reason: String,
    },
    /// Frame payload exceeded `max_frame_bytes` (WebSocket close `1009`).
    #[error("upstream frame payload ({len} bytes) exceeds max_frame_bytes ({max})")]
    TooLarge {
        /// Actual payload length in bytes.
        len: usize,
        /// Configured maximum frame length in bytes.
        max: u64,
    },
    /// An `observe` attachment attempted to send an upstream frame (WebSocket close `1008`).
    #[error("observer attachment cannot send upstream frames")]
    ReadOnly,
    /// The channel is already closed.
    #[error("channel is closed")]
    ChannelClosed,
    /// The attachment has already been detached.
    #[error("attachment is detached")]
    Detached,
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

#[cfg(unix)]
#[derive(Debug, Clone, Copy)]
pub(crate) enum BackpressureAction {
    Proceed,
    Closed,
    WaitUntil(tokio::time::Instant),
}

fn now_millis() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

fn touch_session(sessions: &SessionStore, session_id: &SessionId) {
    if let Some(handle) = sessions.get(session_id) {
        handle.read().unwrap_or_else(|p| p.into_inner()).touch();
    }
}

fn record_session_audit(sessions: &SessionStore, session_id: &SessionId, kind: AuditEventKind) {
    if let Some(handle) = sessions.get(session_id) {
        handle
            .write()
            .unwrap_or_else(|p| p.into_inner())
            .record_audit(kind);
    }
}

/// Returns `true` if `potential_ancestor` is a strict ancestor of `node` in the
/// session delegation tree.
fn is_strict_ancestor(
    sessions: &SessionStore,
    potential_ancestor: &SessionId,
    node: &SessionId,
) -> bool {
    let mut visited = HashSet::new();
    let mut current = node.clone();
    while visited.insert(current.clone()) {
        let Some(handle) = sessions.get(&current) else {
            return false;
        };
        let parent = {
            let guard = handle.read().unwrap_or_else(|p| p.into_inner());
            guard.parent_session_id.clone()
        };
        match parent {
            Some(p) if p == *potential_ancestor => return true,
            Some(p) => current = p,
            None => return false,
        }
    }
    false
}

/// Returns `true` if `caller` can reach channels owned by `owner` (RFC 0003 §4).
///
/// A session reaches channels owned by itself, its ancestor sessions, and its
/// descendant sessions, and never channels in sibling or unrelated sessions.
#[must_use]
pub fn is_session_reachable(
    sessions: &SessionStore,
    caller: &SessionId,
    owner: &SessionId,
) -> bool {
    if caller == owner {
        return true;
    }
    is_strict_ancestor(sessions, owner, caller) || is_strict_ancestor(sessions, caller, owner)
}

fn has_covering_grant(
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

fn required_grant_string(kind: &str, channel_id: &ChannelId, role: ChannelRole) -> String {
    match role {
        ChannelRole::Control => format!("channel.control({kind},{channel_id})"),
        ChannelRole::Observe => format!("channel.observe({kind},{channel_id})"),
    }
}

struct AttachmentState {
    id: u64,
    role: ChannelRole,
    attaching_session_id: SessionId,
    attached_at_millis: u64,
    cursor: u64,
    unacked_bytes: u64,
    last_sent_seq: Option<u64>,
    in_flight: VecDeque<(u64, u64)>,
    window_full_since: Option<tokio::time::Instant>,
    detach_tx: watch::Sender<Option<ChannelDetachReason>>,
    window_notify: Arc<Notify>,
}

struct ChannelStateInner {
    state: ChannelState,
    close_reason: Option<ChannelCloseReason>,
    detail: Option<serde_json::Value>,
    ring: ChannelRingBuffer,
    up_next_seq: u64,
    last_applied_seq: Option<u64>,
    controller: Option<AttachmentState>,
    observers: HashMap<u64, AttachmentState>,
    next_attachment_id: u64,
}

/// Live or retained-closed channel instance managed by [`ChannelRegistry`].
pub struct Channel {
    channel_id: ChannelId,
    kind: String,
    owner_session_id: SessionId,
    resource: Option<ResourceRef>,
    directions: ChannelDirections,
    binding: ChannelBindingSpec,
    limits: ChannelLimitsPolicy,
    state: Mutex<ChannelStateInner>,
    down_wake: Arc<Notify>,
    source_resume_notify: Arc<Notify>,
    up_apply_mutex: tokio::sync::Mutex<()>,
    source: Arc<dyn ChannelSource>,
    sessions: SessionStore,
    down_chunk_hook: RwLock<Option<DownChunkHook>>,
    resize_hook: RwLock<Option<TerminalResizeHook>>,
    shutdown_tx: watch::Sender<Option<ChannelCloseReason>>,
    source_finished: AtomicBool,
    closed_notify: Arc<Notify>,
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
    #[cfg(any(unix, test))]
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
    ) -> (Arc<Self>, watch::Receiver<Option<ChannelCloseReason>>) {
        let (shutdown_tx, shutdown_rx) = watch::channel(None);
        let ring_cap = usize::try_from(limits.replay_bytes).unwrap_or(usize::MAX);
        let channel = Arc::new(Self {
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
                controller: None,
                observers: HashMap::new(),
                next_attachment_id: 1,
            }),
            down_wake: Arc::new(Notify::new()),
            source_resume_notify: Arc::new(Notify::new()),
            up_apply_mutex: tokio::sync::Mutex::new(()),
            source,
            sessions,
            down_chunk_hook: RwLock::new(down_chunk_hook),
            resize_hook: RwLock::new(resize_hook),
            shutdown_tx,
            source_finished: AtomicBool::new(!has_background_source),
            closed_notify: Arc::new(Notify::new()),
        });
        (channel, shutdown_rx)
    }

    fn lock_state(&self) -> MutexGuard<'_, ChannelStateInner> {
        self.state.lock().unwrap_or_else(|p| p.into_inner())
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
        ChannelOpenResponse {
            channel_id: self.channel_id.clone(),
            kind: self.kind.clone(),
            state: self.state(),
            directions: self.directions.clone(),
            binding: self.binding.clone(),
            limits: self.limits.to_proto_limits(),
        }
    }

    /// Build a [`ChannelStatusResponse`] snapshot of this channel.
    #[must_use]
    pub fn status_snapshot(&self) -> ChannelStatusResponse {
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
        }
    }

    #[cfg(unix)]
    pub(crate) fn source_resume_notify(&self) -> &Arc<Notify> {
        &self.source_resume_notify
    }

    /// Push a downstream chunk into the ring buffer, wake live attachments, and
    /// invoke any registered `down_chunk_hook` outside the state lock.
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

    #[cfg(unix)]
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
    #[cfg(unix)]
    pub(crate) fn check_controller_backpressure(&self) -> BackpressureAction {
        let detached = {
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
            let removed = st.controller.take();
            removed.map(|att| (att, earliest_seq, latest_seq))
        };

        if let Some((att, earliest_seq, latest_seq)) = detached {
            let _ = att.detach_tx.send(Some(ChannelDetachReason::SlowConsumer {
                earliest_seq,
                latest_seq,
            }));
            att.window_notify.notify_waiters();
            self.record_detached_audit(&att.attaching_session_id, att.role);
        }
        BackpressureAction::Proceed
    }

    #[cfg(unix)]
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
        let transitioned = {
            let mut st = self.lock_state();
            if st.state == ChannelState::Closed {
                false
            } else {
                st.state = ChannelState::Closed;
                st.close_reason = Some(reason);
                st.detail = detail;
                true
            }
        };
        if transitioned {
            self.down_wake.notify_waiters();
            self.source_resume_notify.notify_waiters();
            record_session_audit(
                &self.sessions,
                &self.owner_session_id,
                AuditEventKind::ChannelClosed {
                    channel_id: self.channel_id.clone(),
                    close_reason: reason,
                },
            );
        }
        transitioned
    }

    #[cfg(unix)]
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
        self.transition_closed(reason, None);
        self.source.send_hup();
        let _ = self.shutdown_tx.send(Some(reason));
        self.source_resume_notify.notify_waiters();
    }

    /// Detach every live attachment held by `session_id` on this channel with `reason`.
    pub(crate) fn detach_session_attachments(
        &self,
        session_id: &SessionId,
        reason: ChannelDetachReason,
    ) {
        let mut detached_ctrl = false;
        let removed: Vec<AttachmentState> = {
            let mut st = self.lock_state();
            let mut list = Vec::new();
            if let Some(ctrl) = st
                .controller
                .take_if(|c| &c.attaching_session_id == session_id)
            {
                detached_ctrl = true;
                list.push(ctrl);
            }
            let obs_ids: Vec<u64> = st
                .observers
                .iter()
                .filter_map(|(&id, obs)| (&obs.attaching_session_id == session_id).then_some(id))
                .collect();
            for id in obs_ids {
                if let Some(obs) = st.observers.remove(&id) {
                    list.push(obs);
                }
            }
            list
        };

        if detached_ctrl {
            self.source_resume_notify.notify_waiters();
        }
        for att in removed {
            let _ = att.detach_tx.send(Some(reason.clone()));
            att.window_notify.notify_waiters();
            self.record_detached_audit(&att.attaching_session_id, att.role);
        }
    }

    fn record_detached_audit(&self, attaching_session_id: &SessionId, role: ChannelRole) {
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
    pub(crate) fn attach(
        self: &Arc<Self>,
        attaching_session_id: SessionId,
        role: ChannelRole,
        from_seq: Option<u64>,
    ) -> Result<ChannelAttachment> {
        let attached_at_millis = now_millis();
        let (id, initial_down_next_seq, initial_up_next_seq, detach_rx, window_notify) = {
            let mut st = self.lock_state();

            match (st.state, role) {
                (ChannelState::Closed, ChannelRole::Control) => {
                    return Err(Error::ChannelClosed {
                        channel_id: self.channel_id.clone(),
                    });
                }
                (ChannelState::Open, ChannelRole::Control) => {
                    if let Some(existing) = st.controller.as_ref() {
                        return Err(Error::ChannelControllerBusy {
                            channel_id: self.channel_id.clone(),
                            attached_at_millis: existing.attached_at_millis,
                        });
                    }
                }
                (_, ChannelRole::Observe) => {
                    if st.observers.len() >= self.limits.max_observers as usize {
                        return Err(Error::ResourceLimit {
                            reason: format!(
                                "max_observers ({}) exceeded for channel `{}`",
                                self.limits.max_observers, self.channel_id
                            ),
                        });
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
            let (detach_tx, detach_rx) = watch::channel(None);
            let window_notify = Arc::new(Notify::new());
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
            };
            match role {
                ChannelRole::Control => st.controller = Some(att_state),
                ChannelRole::Observe => {
                    st.observers.insert(id, att_state);
                }
            }
            (id, start_cursor, st.up_next_seq, detach_rx, window_notify)
        };

        record_session_audit(
            &self.sessions,
            &attaching_session_id,
            AuditEventKind::ChannelAttached {
                channel_id: self.channel_id.clone(),
                role,
                attaching_session_id: attaching_session_id.clone(),
            },
        );

        Ok(ChannelAttachment {
            channel: Arc::clone(self),
            id,
            role,
            attaching_session_id,
            attached_at_millis,
            initial_down_next_seq,
            initial_up_next_seq,
            detach_rx,
            window_notify,
            detached: Arc::new(AtomicBool::new(false)),
            ended: false,
        })
    }
}

/// Cloneable upstream writer handle derived from a [`ChannelAttachment`].
///
/// Allows a WebSocket or transport handler to apply upstream (`up`) data and
/// control frames on a dedicated worker task while the connection loop continues
/// servicing downstream frames, acks, and keepalive pings without blocking.
/// Dropping this handle does **not** detach the parent [`ChannelAttachment`].
#[derive(Clone)]
pub struct ChannelUpWriter {
    channel: Arc<Channel>,
    id: u64,
    role: ChannelRole,
    attaching_session_id: SessionId,
    detach_rx: watch::Receiver<Option<ChannelDetachReason>>,
    detached: Arc<AtomicBool>,
}

impl std::fmt::Debug for ChannelUpWriter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ChannelUpWriter")
            .field("channel_id", &self.channel.channel_id)
            .field("id", &self.id)
            .field("role", &self.role)
            .field("attaching_session_id", &self.attaching_session_id)
            .finish()
    }
}

impl ChannelUpWriter {
    fn is_detached(&self) -> bool {
        self.detached.load(Ordering::Acquire) || self.detach_rx.borrow().is_some()
    }

    fn touch_activity(&self) {
        touch_session(&self.channel.sessions, &self.attaching_session_id);
        if self.attaching_session_id != self.channel.owner_session_id {
            touch_session(&self.channel.sessions, &self.channel.owner_session_id);
        }
    }

    /// Apply a sequenced upstream data frame (`up` direction) in strict `seq` order.
    pub async fn apply_up_data(
        &self,
        seq: u64,
        payload: Bytes,
    ) -> std::result::Result<UpApplyOutcome, UpFrameError> {
        if self.role != ChannelRole::Control {
            return Err(UpFrameError::ReadOnly);
        }
        if self.is_detached() {
            return Err(UpFrameError::Detached);
        }
        if (payload.len() as u64) > self.channel.limits.max_frame_bytes {
            return Err(UpFrameError::TooLarge {
                len: payload.len(),
                max: self.channel.limits.max_frame_bytes,
            });
        }
        self.touch_activity();

        let _apply_guard = self.channel.up_apply_mutex.lock().await;
        let prep = self.prepare_up_seq(seq)?;
        if let Some(dup) = prep {
            return Ok(dup);
        }

        let res = self.channel.source.write_all(&payload).await;
        self.finish_up_apply(seq, res, None)
    }

    /// Apply a sequenced upstream source control frame (`resize` or `signal`) in
    /// the same sequence space as upstream data frames.
    pub async fn apply_up_control(
        &self,
        seq: u64,
        ctrl: TerminalControl,
    ) -> std::result::Result<UpApplyOutcome, UpFrameError> {
        if self.role != ChannelRole::Control {
            return Err(UpFrameError::ReadOnly);
        }
        if self.is_detached() {
            return Err(UpFrameError::Detached);
        }
        if matches!(
            ctrl,
            TerminalControl::Resize { cols: 0, .. } | TerminalControl::Resize { rows: 0, .. }
        ) {
            return Err(UpFrameError::Malformed {
                reason: "resize cols and rows must be greater than 0".to_owned(),
            });
        }
        self.touch_activity();

        let _apply_guard = self.channel.up_apply_mutex.lock().await;
        let prep = self.prepare_up_seq(seq)?;
        if let Some(dup) = prep {
            return Ok(dup);
        }

        let res = self.channel.source.apply_control(ctrl).await;
        let resize_dims = match ctrl {
            TerminalControl::Resize { cols, rows } => Some((cols, rows)),
            TerminalControl::Signal(_) => None,
        };
        self.finish_up_apply(seq, res, resize_dims)
    }

    fn prepare_up_seq(
        &self,
        seq: u64,
    ) -> std::result::Result<Option<UpApplyOutcome>, UpFrameError> {
        let mut st = self.channel.lock_state();
        if st.state == ChannelState::Closed {
            return Err(UpFrameError::ChannelClosed);
        }
        if !st.controller.as_ref().is_some_and(|c| c.id == self.id) {
            return Err(UpFrameError::Detached);
        }
        if seq > st.up_next_seq {
            return Err(UpFrameError::Malformed {
                reason: format!(
                    "upstream seq {seq} skips ahead of expected {}",
                    st.up_next_seq
                ),
            });
        }
        if seq < st.up_next_seq {
            return Ok(Some(UpApplyOutcome::Duplicate {
                ack_seq: st.up_next_seq.saturating_sub(1),
            }));
        }
        st.up_next_seq = st.up_next_seq.saturating_add(1);
        Ok(None)
    }

    fn finish_up_apply(
        &self,
        seq: u64,
        res: std::io::Result<()>,
        resize_dims: Option<(u16, u16)>,
    ) -> std::result::Result<UpApplyOutcome, UpFrameError> {
        match res {
            Ok(()) => {
                {
                    let mut st = self.channel.lock_state();
                    st.last_applied_seq = Some(seq);
                }
                if let Some((cols, rows)) = resize_dims {
                    let hook = self
                        .channel
                        .resize_hook
                        .read()
                        .unwrap_or_else(|p| p.into_inner())
                        .clone();
                    if let Some(hook) = hook {
                        hook(&self.channel.channel_id, cols, rows);
                    }
                }
                Ok(UpApplyOutcome::Applied { seq })
            }
            Err(err) => {
                let last_applied_seq = {
                    let st = self.channel.lock_state();
                    st.last_applied_seq
                };
                self.channel.transition_closed(
                    ChannelCloseReason::Error,
                    Some(serde_json::json!({
                        "last_applied_seq": last_applied_seq,
                        "error": err.to_string(),
                    })),
                );
                let _ = self
                    .channel
                    .shutdown_tx
                    .send(Some(ChannelCloseReason::Error));
                Ok(UpApplyOutcome::SourceFailed { last_applied_seq })
            }
        }
    }
}

/// Live data-plane attachment handle returned by [`AxpRuntime::attach_channel`](crate::AxpRuntime::attach_channel).
///
/// Dropping this handle automatically detaches it from the channel, immediately
/// freeing the controller slot (if `Control`), waking the source reader pump,
/// and recording [`AuditEventKind::ChannelDetached`].
pub struct ChannelAttachment {
    channel: Arc<Channel>,
    id: u64,
    role: ChannelRole,
    attaching_session_id: SessionId,
    attached_at_millis: u64,
    initial_down_next_seq: u64,
    initial_up_next_seq: u64,
    detach_rx: watch::Receiver<Option<ChannelDetachReason>>,
    window_notify: Arc<Notify>,
    detached: Arc<AtomicBool>,
    ended: bool,
}

impl std::fmt::Debug for ChannelAttachment {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ChannelAttachment")
            .field("channel_id", &self.channel.channel_id)
            .field("id", &self.id)
            .field("role", &self.role)
            .field("attaching_session_id", &self.attaching_session_id)
            .field("attached_at_millis", &self.attached_at_millis)
            .finish()
    }
}

impl ChannelAttachment {
    /// Identifier of the attached channel.
    #[must_use]
    pub fn channel_id(&self) -> &ChannelId {
        &self.channel.channel_id
    }

    /// Role fixed for the lifetime of this attachment (`Control` or `Observe`).
    #[must_use]
    pub fn role(&self) -> ChannelRole {
        self.role
    }

    /// Session that opened this attachment.
    #[must_use]
    pub fn attaching_session_id(&self) -> &SessionId {
        &self.attaching_session_id
    }

    /// Session that owns the underlying channel.
    #[must_use]
    pub fn owner_session_id(&self) -> &SessionId {
        &self.channel.owner_session_id
    }

    /// Unix timestamp in milliseconds when this attachment was established.
    #[must_use]
    pub fn attached_at_millis(&self) -> u64 {
        self.attached_at_millis
    }

    /// Policy limits governing this channel.
    #[must_use]
    pub fn limits(&self) -> &ChannelLimitsPolicy {
        &self.channel.limits
    }

    /// Wire [`ChannelLimits`] reported in `hello`.
    #[must_use]
    pub fn proto_limits(&self) -> ChannelLimits {
        self.channel.limits.to_proto_limits()
    }

    /// Initial `down_next_seq` reported in the `hello` handshake frame.
    #[must_use]
    pub fn down_next_seq(&self) -> u64 {
        self.initial_down_next_seq
    }

    /// Initial `up_next_seq` reported in the `hello` handshake frame.
    #[must_use]
    pub fn up_next_seq(&self) -> u64 {
        self.initial_up_next_seq
    }

    /// Construct the initial `hello` control frame for this attachment.
    #[must_use]
    pub fn hello_frame(&self) -> ChannelControlFrame {
        ChannelControlFrame::Hello {
            channel_id: self.channel.channel_id.clone(),
            role: self.role,
            down_next_seq: self.initial_down_next_seq,
            up_next_seq: self.initial_up_next_seq,
            limits: self.proto_limits(),
        }
    }

    /// Derive a cloneable upstream writer handle for applying `up` frames
    /// concurrently with downstream reads.
    #[must_use]
    pub fn up_writer(&self) -> ChannelUpWriter {
        ChannelUpWriter {
            channel: Arc::clone(&self.channel),
            id: self.id,
            role: self.role,
            attaching_session_id: self.attaching_session_id.clone(),
            detach_rx: self.detach_rx.clone(),
            detached: Arc::clone(&self.detached),
        }
    }

    /// Returns `true` if this attachment has been detached.
    #[must_use]
    pub fn is_detached(&self) -> bool {
        self.detached.load(Ordering::Acquire) || self.detach_rx.borrow().is_some()
    }

    /// Record live transport activity (e.g. WebSocket pong) on both the attaching
    /// session and the channel owner session (RFC 0003 §8).
    pub fn touch_activity(&self) {
        touch_session(&self.channel.sessions, &self.attaching_session_id);
        if self.attaching_session_id != self.channel.owner_session_id {
            touch_session(&self.channel.sessions, &self.channel.owner_session_id);
        }
    }

    /// Await the next downstream event (`Data`, `End`, or `Detached`).
    ///
    /// Enforces per-attachment `window_bytes` credit, `SlowConsumer` detachment
    /// when an observer falls behind the ring buffer's retention window, and
    /// `controller_stall_ms` detachment when a controller's window stays full.
    pub async fn next_down_frame(&mut self) -> DownEvent {
        if self.ended {
            let reason = self
                .detach_rx
                .borrow()
                .clone()
                .unwrap_or(ChannelDetachReason::Closed);
            return DownEvent::Detached(reason);
        }

        enum Step {
            Yield(DownEvent),
            WaitOpen,
            WaitWindow(Option<tokio::time::Instant>),
            DetachNow {
                reason: ChannelDetachReason,
                wake_source: bool,
                record_audit: bool,
            },
        }

        loop {
            if let Some(reason) = self.detach_rx.borrow_and_update().clone() {
                self.ended = true;
                return DownEvent::Detached(reason);
            }

            // Register race-free wakeups before acquiring the channel state lock.
            let down_notified = self.channel.down_wake.notified();
            tokio::pin!(down_notified);
            down_notified.as_mut().enable();

            let win_notified = self.window_notify.notified();
            tokio::pin!(win_notified);
            win_notified.as_mut().enable();

            let step = {
                let mut st = self.channel.lock_state();
                let earliest_seq = st.ring.earliest_seq();
                let latest_seq = st.ring.latest_seq();
                let next_seq = st.ring.next_seq();
                let chan_state = st.state;
                let close_reason = st.close_reason;
                let detail = st.detail.clone();

                let att_exists = match self.role {
                    ChannelRole::Control => st.controller.as_ref().is_some_and(|c| c.id == self.id),
                    ChannelRole::Observe => st.observers.contains_key(&self.id),
                };

                if !att_exists {
                    let reason = self
                        .detach_rx
                        .borrow()
                        .clone()
                        .unwrap_or(ChannelDetachReason::Closed);
                    Step::Yield(DownEvent::Detached(reason))
                } else {
                    let (cursor, unacked_bytes) = {
                        let att = match self.role {
                            ChannelRole::Control => st.controller.as_ref(),
                            ChannelRole::Observe => st.observers.get(&self.id),
                        };
                        match att {
                            Some(a) => (a.cursor, a.unacked_bytes),
                            None => (next_seq, 0),
                        }
                    };

                    if cursor < earliest_seq {
                        // Consumer fell behind retained ring window -> detach SlowConsumer.
                        let removed = match self.role {
                            ChannelRole::Control => st.controller.take(),
                            ChannelRole::Observe => st.observers.remove(&self.id),
                        };
                        if let Some(att) = removed {
                            let reason = ChannelDetachReason::SlowConsumer {
                                earliest_seq,
                                latest_seq,
                            };
                            let _ = att.detach_tx.send(Some(reason.clone()));
                            Step::DetachNow {
                                reason,
                                wake_source: self.role == ChannelRole::Control,
                                record_audit: true,
                            }
                        } else {
                            Step::Yield(DownEvent::Detached(ChannelDetachReason::SlowConsumer {
                                earliest_seq,
                                latest_seq,
                            }))
                        }
                    } else if cursor < next_seq {
                        if unacked_bytes < self.channel.limits.window_bytes {
                            match st.ring.read_one_from(cursor) {
                                Ok(Some(frame)) => {
                                    let frame_len = frame.payload.len() as u64;
                                    let att_opt = match self.role {
                                        ChannelRole::Control => st.controller.as_mut(),
                                        ChannelRole::Observe => st.observers.get_mut(&self.id),
                                    };
                                    if let Some(att) = att_opt {
                                        att.cursor = frame.seq.saturating_add(1);
                                        att.last_sent_seq = Some(frame.seq);
                                        att.unacked_bytes =
                                            att.unacked_bytes.saturating_add(frame_len);
                                        att.in_flight.push_back((frame.seq, frame_len));
                                        if att.unacked_bytes >= self.channel.limits.window_bytes {
                                            att.window_full_since
                                                .get_or_insert_with(tokio::time::Instant::now);
                                        }
                                    }
                                    Step::Yield(DownEvent::Data(frame))
                                }
                                Ok(None) => Step::WaitOpen,
                                Err((e_seq, l_seq)) => {
                                    let removed = match self.role {
                                        ChannelRole::Control => st.controller.take(),
                                        ChannelRole::Observe => st.observers.remove(&self.id),
                                    };
                                    let reason = ChannelDetachReason::SlowConsumer {
                                        earliest_seq: e_seq,
                                        latest_seq: l_seq,
                                    };
                                    if let Some(att) = removed {
                                        let _ = att.detach_tx.send(Some(reason.clone()));
                                        Step::DetachNow {
                                            reason,
                                            wake_source: self.role == ChannelRole::Control,
                                            record_audit: true,
                                        }
                                    } else {
                                        Step::Yield(DownEvent::Detached(reason))
                                    }
                                }
                            }
                        } else {
                            // Window is full with frames still waiting in ring buffer.
                            match self.role {
                                ChannelRole::Control => {
                                    let now = tokio::time::Instant::now();
                                    let deadline = st.controller.as_mut().map(|c| {
                                        let since = *c.window_full_since.get_or_insert(now);
                                        since
                                            + Duration::from_millis(
                                                self.channel.limits.controller_stall_ms,
                                            )
                                    });
                                    if let Some(dl) = deadline {
                                        if now >= dl {
                                            let reason = ChannelDetachReason::SlowConsumer {
                                                earliest_seq,
                                                latest_seq,
                                            };
                                            if let Some(att) = st.controller.take() {
                                                let _ = att.detach_tx.send(Some(reason.clone()));
                                                Step::DetachNow {
                                                    reason,
                                                    wake_source: true,
                                                    record_audit: true,
                                                }
                                            } else {
                                                Step::Yield(DownEvent::Detached(reason))
                                            }
                                        } else {
                                            Step::WaitWindow(Some(dl))
                                        }
                                    } else {
                                        Step::WaitWindow(None)
                                    }
                                }
                                ChannelRole::Observe => Step::WaitWindow(None),
                            }
                        }
                    } else if chan_state == ChannelState::Closed {
                        // All retained frames have been delivered and channel is closed.
                        Step::Yield(DownEvent::End {
                            close_reason: close_reason.unwrap_or(ChannelCloseReason::SourceEnded),
                            detail,
                        })
                    } else if self.role == ChannelRole::Control
                        && unacked_bytes >= self.channel.limits.window_bytes
                    {
                        // Live edge reached, but controller window is still full; enforce stall timer.
                        let now = tokio::time::Instant::now();
                        let deadline = st.controller.as_mut().map(|c| {
                            let since = *c.window_full_since.get_or_insert(now);
                            since + Duration::from_millis(self.channel.limits.controller_stall_ms)
                        });
                        if let Some(dl) = deadline {
                            if now >= dl {
                                let reason = ChannelDetachReason::SlowConsumer {
                                    earliest_seq,
                                    latest_seq,
                                };
                                if let Some(att) = st.controller.take() {
                                    let _ = att.detach_tx.send(Some(reason.clone()));
                                    Step::DetachNow {
                                        reason,
                                        wake_source: true,
                                        record_audit: true,
                                    }
                                } else {
                                    Step::Yield(DownEvent::Detached(reason))
                                }
                            } else {
                                Step::WaitWindow(Some(dl))
                            }
                        } else {
                            Step::WaitOpen
                        }
                    } else {
                        Step::WaitOpen
                    }
                }
            };

            match step {
                Step::Yield(ev) => {
                    if self.role == ChannelRole::Control && matches!(ev, DownEvent::Data(_)) {
                        self.channel.source_resume_notify.notify_waiters();
                    }
                    if matches!(ev, DownEvent::End { .. } | DownEvent::Detached(_)) {
                        self.ended = true;
                    }
                    return ev;
                }
                Step::DetachNow {
                    reason,
                    wake_source,
                    record_audit,
                } => {
                    self.detached.store(true, Ordering::Release);
                    self.ended = true;
                    if wake_source {
                        self.channel.source_resume_notify.notify_waiters();
                    }
                    if record_audit {
                        self.channel
                            .record_detached_audit(&self.attaching_session_id, self.role);
                    }
                    return DownEvent::Detached(reason);
                }
                Step::WaitOpen => {
                    tokio::select! {
                        _ = down_notified => {}
                        _ = self.detach_rx.changed() => {}
                    }
                }
                Step::WaitWindow(Some(deadline)) => {
                    tokio::select! {
                        _ = win_notified => {}
                        _ = down_notified => {}
                        _ = self.detach_rx.changed() => {}
                        _ = tokio::time::sleep_until(deadline) => {}
                    }
                }
                Step::WaitWindow(None) => {
                    tokio::select! {
                        _ = win_notified => {}
                        _ = down_notified => {}
                        _ = self.detach_rx.changed() => {}
                    }
                }
            }
        }
    }

    /// Process a client's cumulative `ack` for downstream frames up to `seq`.
    ///
    /// Validates `seq <= last_sent_seq` (returning `Err` on malformed acks so the
    /// transport closes with `1002`), releases acknowledged bytes from this
    /// attachment's flow-control window, wakes the source reader if this is the
    /// controller, and touches both the attaching and owner sessions.
    pub fn ack_down(&self, seq: u64) -> std::result::Result<(), String> {
        self.touch_activity();

        let (wake_window, wake_source) = {
            let mut st = self.channel.lock_state();
            let att_opt = match self.role {
                ChannelRole::Control => st.controller.as_mut().filter(|c| c.id == self.id),
                ChannelRole::Observe => st.observers.get_mut(&self.id),
            };
            let Some(att) = att_opt else {
                // Attachment already detached; let `next_down_frame` surface the detach reason.
                return Ok(());
            };

            let Some(last_sent) = att.last_sent_seq else {
                return Err(format!(
                    "ack seq {seq} received before any downstream frame was sent"
                ));
            };
            if seq > last_sent {
                return Err(format!(
                    "ack seq {seq} exceeds last sent downstream seq {last_sent}"
                ));
            }

            let mut released = 0u64;
            while let Some(&(frame_seq, frame_len)) = att.in_flight.front() {
                if frame_seq > seq {
                    break;
                }
                att.in_flight.pop_front();
                released = released.saturating_add(frame_len);
            }
            att.unacked_bytes = att.unacked_bytes.saturating_sub(released);
            let has_room = att.unacked_bytes < self.channel.limits.window_bytes;
            if has_room {
                att.window_full_since = None;
            }
            (has_room, has_room && self.role == ChannelRole::Control)
        };

        if wake_window {
            self.window_notify.notify_waiters();
        }
        if wake_source {
            self.channel.source_resume_notify.notify_waiters();
        }
        Ok(())
    }

    /// Apply a sequenced upstream data frame (`up` direction) in strict `seq` order.
    ///
    /// - Returns [`UpFrameError::ReadOnly`] if called on an `Observe` attachment.
    /// - Returns [`UpFrameError::TooLarge`] if `payload.len() > max_frame_bytes`.
    /// - Returns [`UpFrameError::Malformed`] if `seq > up_next_seq`.
    /// - Returns [`UpApplyOutcome::Duplicate`] if `seq < up_next_seq` (idempotent dedup).
    /// - On `seq == up_next_seq`, writes all bytes to the source before returning
    ///   [`UpApplyOutcome::Applied`]. If writing fails partway, closes the channel
    ///   with `Error` and `detail.last_applied_seq` and returns
    ///   [`UpApplyOutcome::SourceFailed`].
    pub async fn apply_up_data(
        &self,
        seq: u64,
        payload: Bytes,
    ) -> std::result::Result<UpApplyOutcome, UpFrameError> {
        self.up_writer().apply_up_data(seq, payload).await
    }

    /// Apply a sequenced upstream source control frame (`resize` or `signal`) in
    /// the same sequence space as upstream data frames.
    pub async fn apply_up_control(
        &self,
        seq: u64,
        ctrl: TerminalControl,
    ) -> std::result::Result<UpApplyOutcome, UpFrameError> {
        self.up_writer().apply_up_control(seq, ctrl).await
    }

    /// Explicitly detach this attachment, freeing the controller slot immediately,
    /// waking the source reader pump, and recording [`AuditEventKind::ChannelDetached`].
    pub fn detach(&self) {
        if self.detached.swap(true, Ordering::AcqRel) {
            return;
        }
        let removed = {
            let mut st = self.channel.lock_state();
            match self.role {
                ChannelRole::Control => st.controller.take_if(|c| c.id == self.id),
                ChannelRole::Observe => st.observers.remove(&self.id),
            }
        };
        if let Some(att) = removed {
            let _ = att.detach_tx.send(Some(ChannelDetachReason::Closed));
            att.window_notify.notify_waiters();
            if self.role == ChannelRole::Control {
                self.channel.source_resume_notify.notify_waiters();
            }
            self.channel
                .record_detached_audit(&self.attaching_session_id, self.role);
        }
    }
}

impl Drop for ChannelAttachment {
    fn drop(&mut self) {
        self.detach();
    }
}

struct OpenSlotGuard<'a> {
    reserved: &'a Mutex<HashMap<SessionId, (usize, usize)>>,
    session_id: SessionId,
    bytes: usize,
    armed: bool,
}

impl Drop for OpenSlotGuard<'_> {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        let mut map = self.reserved.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(entry) = map.get_mut(&self.session_id) {
            entry.0 = entry.0.saturating_sub(1);
            entry.1 = entry.1.saturating_sub(self.bytes);
            if entry.0 == 0 && entry.1 == 0 {
                map.remove(&self.session_id);
            }
        }
    }
}

/// Thread-safe registry of live and retained-closed [`Channel`] instances.
///
/// Cheap to clone — all clones share the same underlying map, policy, and hooks.
#[derive(Clone)]
pub struct ChannelRegistry {
    sessions: SessionStore,
    policy: Arc<RwLock<ChannelLimitsPolicy>>,
    channels: Arc<RwLock<HashMap<ChannelId, Arc<Channel>>>>,
    reserved: Arc<Mutex<HashMap<SessionId, (usize, usize)>>>,
    #[cfg_attr(not(unix), allow(dead_code))]
    counter: Arc<AtomicU64>,
    down_chunk_hook: Arc<RwLock<Option<DownChunkHook>>>,
    resize_hook: Arc<RwLock<Option<TerminalResizeHook>>>,
    open_hook: Arc<RwLock<Option<ChannelOpenHook>>>,
    close_hook: Arc<RwLock<Option<ChannelCloseHook>>>,
}

impl std::fmt::Debug for ChannelRegistry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let count = self
            .channels
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .len();
        f.debug_struct("ChannelRegistry")
            .field("channel_count", &count)
            .finish()
    }
}

impl ChannelRegistry {
    /// Create a new empty registry backed by `sessions` and `policy`.
    #[must_use]
    pub fn new(sessions: SessionStore, policy: ChannelLimitsPolicy) -> Self {
        Self {
            sessions,
            policy: Arc::new(RwLock::new(policy)),
            channels: Arc::new(RwLock::new(HashMap::new())),
            reserved: Arc::new(Mutex::new(HashMap::new())),
            counter: Arc::new(AtomicU64::new(1)),
            down_chunk_hook: Arc::new(RwLock::new(None)),
            resize_hook: Arc::new(RwLock::new(None)),
            open_hook: Arc::new(RwLock::new(None)),
            close_hook: Arc::new(RwLock::new(None)),
        }
    }

    /// Return a clone of the current [`ChannelLimitsPolicy`].
    #[must_use]
    pub fn policy(&self) -> ChannelLimitsPolicy {
        self.policy
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }

    /// Replace the active [`ChannelLimitsPolicy`] used for newly opened channels.
    pub fn set_policy(&self, policy: ChannelLimitsPolicy) {
        *self.policy.write().unwrap_or_else(|p| p.into_inner()) = policy;
    }

    /// Register a global `on_down_chunk` hook installed on newly opened channels.
    pub fn set_down_chunk_hook(&self, hook: Option<DownChunkHook>) {
        *self
            .down_chunk_hook
            .write()
            .unwrap_or_else(|p| p.into_inner()) = hook;
    }

    /// Register a global terminal resize hook installed on newly opened channels.
    pub fn set_resize_hook(&self, hook: Option<TerminalResizeHook>) {
        *self.resize_hook.write().unwrap_or_else(|p| p.into_inner()) = hook;
    }

    /// Register a global channel-open hook invoked when a channel opens.
    pub fn set_open_hook(&self, hook: Option<ChannelOpenHook>) {
        *self.open_hook.write().unwrap_or_else(|p| p.into_inner()) = hook;
    }

    /// Register a global channel-removal hook invoked when a channel is purged.
    pub fn set_close_hook(&self, hook: Option<ChannelCloseHook>) {
        *self.close_hook.write().unwrap_or_else(|p| p.into_inner()) = hook;
    }

    /// Weak owner-session lookup helper avoiding `Arc` cycles when captured by
    /// a [`ChannelOpenHook`] installed on this registry.
    pub(crate) fn weak_owner_lookup(
        &self,
    ) -> impl Fn(&ChannelId) -> Option<SessionId> + Send + Sync + 'static + use<> {
        let weak_channels: Weak<RwLock<HashMap<ChannelId, Arc<Channel>>>> =
            Arc::downgrade(&self.channels);
        move |channel_id: &ChannelId| {
            let map = weak_channels.upgrade()?;
            let guard = map.read().unwrap_or_else(|p| p.into_inner());
            guard
                .get(channel_id)
                .map(|ch| ch.owner_session_id().clone())
        }
    }

    #[cfg(unix)]
    fn next_channel_id(&self) -> ChannelId {
        let n = self.counter.fetch_add(1, Ordering::Relaxed);
        ChannelId(format!("c_{n}"))
    }

    /// Look up a channel by identifier without performing access checks.
    #[must_use]
    pub fn get(&self, channel_id: &ChannelId) -> Option<Arc<Channel>> {
        self.channels
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .get(channel_id)
            .cloned()
    }

    /// Returns `true` if `channel_id` exists and is reachable from `caller`.
    #[must_use]
    pub fn is_channel_reachable(
        &self,
        sessions: &SessionStore,
        caller: &SessionId,
        channel_id: &ChannelId,
    ) -> bool {
        let Some(ch) = self.get(channel_id) else {
            return false;
        };
        is_session_reachable(sessions, caller, ch.owner_session_id())
    }

    /// Returns `true` if `channel_id` exists, has kind `kind`, and is reachable from `caller`.
    #[must_use]
    pub fn is_channel_reachable_of_kind(
        &self,
        sessions: &SessionStore,
        caller: &SessionId,
        channel_id: &ChannelId,
        kind: &str,
    ) -> bool {
        let Some(ch) = self.get(channel_id) else {
            return false;
        };
        ch.kind() == kind && is_session_reachable(sessions, caller, ch.owner_session_id())
    }

    /// Returns `true` if `caller` is active, reaches `channel_id`, and holds a
    /// covering grant for `role` (`Observe` is satisfied by either `ChannelObserve`
    /// or `ChannelControl`).
    #[must_use]
    pub fn can_access_channel(
        &self,
        sessions: &SessionStore,
        caller: &SessionId,
        channel_id: &ChannelId,
        role: ChannelRole,
    ) -> bool {
        let Some(ch) = self.get(channel_id) else {
            return false;
        };
        if !is_session_reachable(sessions, caller, ch.owner_session_id()) {
            return false;
        }
        let Some(handle) = sessions.get(caller) else {
            return false;
        };
        let guard = handle.read().unwrap_or_else(|p| p.into_inner());
        if guard.closing || guard.is_expired() {
            return false;
        }
        has_covering_grant(&guard.capabilities, ch.kind(), channel_id, role)
    }

    fn reserve_session_slot<'a>(
        &'a self,
        session_id: &SessionId,
        policy: &ChannelLimitsPolicy,
    ) -> Result<OpenSlotGuard<'a>> {
        let new_bytes = usize::try_from(policy.replay_bytes).unwrap_or(usize::MAX);
        let channels_guard = self.channels.read().unwrap_or_else(|p| p.into_inner());
        let mut reserved_guard = self.reserved.lock().unwrap_or_else(|p| p.into_inner());

        let mut open_count = 0usize;
        let mut buffered_bytes = 0usize;
        for ch in channels_guard.values() {
            if ch.owner_session_id() == session_id {
                if ch.is_open() {
                    open_count = open_count.saturating_add(1);
                }
                buffered_bytes = buffered_bytes.saturating_add(ch.retained_budget_bytes());
            }
        }
        let (pending_count, pending_bytes) =
            reserved_guard.get(session_id).copied().unwrap_or((0, 0));

        if open_count.saturating_add(pending_count) >= policy.max_open_channels_per_session {
            return Err(Error::ResourceLimit {
                reason: format!(
                    "max_open_channels_per_session ({}) exceeded",
                    policy.max_open_channels_per_session
                ),
            });
        }
        if buffered_bytes
            .saturating_add(pending_bytes)
            .saturating_add(new_bytes)
            > policy.max_buffered_bytes_per_session
        {
            let mut closed_retained: Vec<(u64, &str, &Arc<Channel>, usize)> = channels_guard
                .values()
                .filter_map(|ch| {
                    if ch.owner_session_id() == session_id && !ch.is_open() {
                        let budget = ch.retained_budget_bytes();
                        if budget > 0 {
                            let seq = ch
                                .channel_id
                                .0
                                .strip_prefix("c_")
                                .and_then(|s| s.parse::<u64>().ok())
                                .unwrap_or(u64::MAX);
                            return Some((seq, ch.channel_id.0.as_str(), ch, budget));
                        }
                    }
                    None
                })
                .collect();
            closed_retained.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(b.1)));
            for (_, _, ch, budget) in closed_retained {
                if buffered_bytes
                    .saturating_add(pending_bytes)
                    .saturating_add(new_bytes)
                    <= policy.max_buffered_bytes_per_session
                {
                    break;
                }
                ch.free_retention();
                buffered_bytes = buffered_bytes.saturating_sub(budget);
            }
        }
        if buffered_bytes
            .saturating_add(pending_bytes)
            .saturating_add(new_bytes)
            > policy.max_buffered_bytes_per_session
        {
            return Err(Error::ResourceLimit {
                reason: format!(
                    "max_buffered_bytes_per_session ({}) exceeded",
                    policy.max_buffered_bytes_per_session
                ),
            });
        }

        let entry = reserved_guard.entry(session_id.clone()).or_insert((0, 0));
        entry.0 = entry.0.saturating_add(1);
        entry.1 = entry.1.saturating_add(new_bytes);
        drop(reserved_guard);
        drop(channels_guard);

        Ok(OpenSlotGuard {
            reserved: &self.reserved,
            session_id: session_id.clone(),
            bytes: new_bytes,
            armed: true,
        })
    }

    /// Open a `"terminal"` channel after caller/profile/grant/binding validation.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn open_terminal_channel(
        &self,
        session_id: &SessionId,
        workspace: &Workspace,
        tier: EnforcementTier,
        capabilities: &CapabilitySet,
        is_v0_2: bool,
        opaque_workspace: bool,
        resource: Option<ResourceRef>,
        params: Option<serde_json::Value>,
        selected_binding: ChannelBindingSpec,
    ) -> Result<ChannelOpenResponse> {
        let policy = self.policy();
        let validated =
            terminal::parse_terminal_params(params, &policy, workspace, opaque_workspace)?;
        let slot_guard = self.reserve_session_slot(session_id, &policy)?;

        #[cfg(not(unix))]
        {
            let _ = (
                tier,
                capabilities,
                is_v0_2,
                resource,
                selected_binding,
                validated,
                slot_guard,
            );
            Err(terminal::spawn_terminal_unsupported())
        }

        #[cfg(unix)]
        {
            let (source, pty_handle) =
                terminal::spawn_terminal_pty(workspace, tier, capabilities, is_v0_2, &validated)?;

            let channel_id = self.next_channel_id();
            let directions = ChannelDirections {
                down: Some(ChannelDirectionSpec {
                    delivery: DeliveryClass::reliable(),
                }),
                up: Some(ChannelDirectionSpec {
                    delivery: DeliveryClass::reliable(),
                }),
            };
            let down_hook = self
                .down_chunk_hook
                .read()
                .unwrap_or_else(|p| p.into_inner())
                .clone();
            let resize_hook = self
                .resize_hook
                .read()
                .unwrap_or_else(|p| p.into_inner())
                .clone();

            let (channel, shutdown_rx) = Channel::new(
                channel_id.clone(),
                "terminal".to_owned(),
                session_id.clone(),
                resource,
                directions,
                selected_binding,
                policy,
                source,
                self.sessions.clone(),
                down_hook,
                resize_hook,
                true,
            );

            // Insert channel into map and release the open reservation atomically.
            {
                let mut map = self.channels.write().unwrap_or_else(|p| p.into_inner());
                map.insert(channel_id.clone(), Arc::clone(&channel));
            }
            drop(slot_guard);

            let open_hook = self
                .open_hook
                .read()
                .unwrap_or_else(|p| p.into_inner())
                .clone();
            if let Some(hook) = open_hook {
                hook(&channel_id, "terminal", validated.cols, validated.rows);
            }

            record_session_audit(
                &self.sessions,
                session_id,
                AuditEventKind::ChannelOpened {
                    channel_id: channel_id.clone(),
                    kind: "terminal".to_owned(),
                },
            );

            let pump_channel = Arc::clone(&channel);
            tokio::spawn(async move {
                terminal::run_terminal_pump(pump_channel, pty_handle, shutdown_rx).await;
            });

            Ok(channel.open_response())
        }
    }

    fn lookup_checked(
        &self,
        caller: &SessionId,
        caller_caps: &CapabilitySet,
        channel_id: &ChannelId,
        required_role: ChannelRole,
    ) -> Result<Arc<Channel>> {
        let channel = self.get(channel_id).ok_or_else(|| Error::ChannelNotFound {
            channel_id: channel_id.clone(),
        })?;
        if !is_session_reachable(&self.sessions, caller, channel.owner_session_id()) {
            return Err(Error::ChannelNotFound {
                channel_id: channel_id.clone(),
            });
        }
        if !has_covering_grant(caller_caps, channel.kind(), channel_id, required_role) {
            return Err(Error::CapabilityDenied {
                required: required_grant_string(channel.kind(), channel_id, required_role),
            });
        }
        Ok(channel)
    }

    /// Return current status of `channel_id` if reachable and covered by
    /// `ChannelObserve` or `ChannelControl`.
    pub fn channel_status(
        &self,
        caller: &SessionId,
        caller_caps: &CapabilitySet,
        channel_id: &ChannelId,
    ) -> Result<ChannelStatusResponse> {
        let ch = self.lookup_checked(caller, caller_caps, channel_id, ChannelRole::Observe)?;
        Ok(ch.status_snapshot())
    }

    /// Return all reachable channels covered by `caller_caps` (`ChannelControl`
    /// or `ChannelObserve`), optionally filtered by `kind_filter`.
    pub fn list_channels(
        &self,
        caller: &SessionId,
        caller_caps: &CapabilitySet,
        kind_filter: Option<&str>,
    ) -> ChannelListResponse {
        let snapshot: Vec<Arc<Channel>> = {
            let map = self.channels.read().unwrap_or_else(|p| p.into_inner());
            map.values().cloned().collect()
        };
        let mut entries: Vec<ChannelStatusResponse> = snapshot
            .into_iter()
            .filter(|ch| {
                kind_filter.is_none_or(|k| ch.kind() == k)
                    && is_session_reachable(&self.sessions, caller, ch.owner_session_id())
                    && has_covering_grant(caller_caps, ch.kind(), ch.id(), ChannelRole::Observe)
            })
            .map(|ch| ch.status_snapshot())
            .collect();
        entries.sort_by(|a, b| a.channel_id.0.cmp(&b.channel_id.0));
        ChannelListResponse { entries }
    }

    /// Close `channel_id` (`ChannelCloseReason::Client`), sending `SIGHUP` -> grace -> `SIGKILL`.
    pub async fn close_channel(
        &self,
        caller: &SessionId,
        caller_caps: &CapabilitySet,
        channel_id: &ChannelId,
    ) -> Result<ChannelCloseResponse> {
        let ch = self.lookup_checked(caller, caller_caps, channel_id, ChannelRole::Control)?;
        ch.close_and_wait(ChannelCloseReason::Client).await;
        Ok(ChannelCloseResponse { ok: true })
    }

    /// Attach to `channel_id` as `role`, optionally replaying from `from_seq`.
    pub fn attach_channel(
        &self,
        caller: &SessionId,
        caller_caps: &CapabilitySet,
        channel_id: &ChannelId,
        role: ChannelRole,
        from_seq: Option<u64>,
    ) -> Result<ChannelAttachment> {
        let ch = self.lookup_checked(caller, caller_caps, channel_id, role)?;
        ch.attach(caller.clone(), role, from_seq)
    }

    /// Session teardown hook invoked from `AxpRuntime::close_session`:
    ///
    /// 1. Closes every channel owned by `session_id` with [`ChannelCloseReason::SessionEnded`],
    ///    triggers source teardown, and removes those channels from the registry.
    /// 2. Detaches every live attachment held by `session_id` on any other channel
    ///    with [`ChannelDetachReason::Revoked`].
    pub fn on_session_closed(&self, session_id: &SessionId) {
        let (owned, others): (Vec<Arc<Channel>>, Vec<Arc<Channel>>) = {
            let mut map = self.channels.write().unwrap_or_else(|p| p.into_inner());
            let mut owned = Vec::new();
            let mut others = Vec::new();
            let owned_ids: Vec<ChannelId> = map
                .iter()
                .filter(|(_, ch)| ch.owner_session_id() == session_id)
                .map(|(id, _)| id.clone())
                .collect();
            for id in owned_ids {
                if let Some(ch) = map.remove(&id) {
                    owned.push(ch);
                }
            }
            for ch in map.values() {
                others.push(Arc::clone(ch));
            }
            (owned, others)
        };

        let close_hook = self
            .close_hook
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .clone();

        for ch in owned {
            ch.close_sync(ChannelCloseReason::SessionEnded);
            if let Some(hook) = &close_hook {
                hook(ch.id());
            }
        }

        for ch in others {
            ch.detach_session_attachments(session_id, ChannelDetachReason::Revoked);
        }
    }

    /// Close all live channels across all sessions (used on runtime shutdown).
    pub fn close_all(&self, reason: ChannelCloseReason) {
        let all: Vec<Arc<Channel>> = {
            let mut map = self.channels.write().unwrap_or_else(|p| p.into_inner());
            map.drain().map(|(_, ch)| ch).collect()
        };
        let close_hook = self
            .close_hook
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .clone();
        for ch in all {
            ch.close_sync(reason);
            if let Some(hook) = &close_hook {
                hook(ch.id());
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::sync::atomic::AtomicUsize;

    use axp_proto::{Capability, NegotiatedProfile};

    use super::*;
    use crate::{AxpRuntime, SessionOptions};

    fn v0_2_terminal_options() -> SessionOptions {
        let mut profiles = BTreeMap::new();
        profiles.insert(
            axp_proto::PROFILE_CORE.to_owned(),
            NegotiatedProfile {
                version: "0.2".to_owned(),
                optional: Vec::new(),
            },
        );
        profiles.insert(
            axp_proto::PROFILE_CHANNEL.to_owned(),
            NegotiatedProfile {
                version: "0.1".to_owned(),
                optional: Vec::new(),
            },
        );
        profiles.insert(
            axp_proto::PROFILE_TERMINAL.to_owned(),
            NegotiatedProfile {
                version: "0.1".to_owned(),
                optional: Vec::new(),
            },
        );
        SessionOptions {
            protocol_version: axp_proto::PROTOCOL_VERSION.to_owned(),
            negotiated_profiles: profiles,
            ..SessionOptions::default()
        }
    }

    fn full_terminal_caps() -> CapabilitySet {
        CapabilitySet::new(vec![
            RuntimeCapability::ProcSpawn,
            RuntimeCapability::ChannelOpen {
                kind: "terminal".to_owned(),
            },
            RuntimeCapability::ChannelControl {
                kind: "terminal".to_owned(),
                channel_id: None,
            },
            RuntimeCapability::ChannelObserve {
                kind: "terminal".to_owned(),
                channel_id: None,
            },
        ])
    }

    fn make_workspace() -> (tempfile::TempDir, Workspace) {
        let dir = tempfile::tempdir().expect("tempdir");
        let ws = Workspace::new(dir.path()).expect("workspace");
        (dir, ws)
    }

    /// Deterministic in-memory mock source for testing `up` apply/dedup/failure,
    /// slow observer vs healthy controller, and stalled controller without PTY timing jitter.
    struct MockSource {
        written: Mutex<Vec<Vec<u8>>>,
        controls: Mutex<Vec<TerminalControl>>,
        fail_on_write: AtomicBool,
        hup_count: AtomicUsize,
    }

    impl MockSource {
        fn new() -> Arc<Self> {
            Arc::new(Self {
                written: Mutex::new(Vec::new()),
                controls: Mutex::new(Vec::new()),
                fail_on_write: AtomicBool::new(false),
                hup_count: AtomicUsize::new(0),
            })
        }
    }

    impl ChannelSource for MockSource {
        fn write_all<'a>(&'a self, data: &'a [u8]) -> SourceFuture<'a, std::io::Result<()>> {
            let owned = data.to_vec();
            Box::pin(async move {
                if self.fail_on_write.load(Ordering::Acquire) {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::BrokenPipe,
                        "mock write failure",
                    ));
                }
                self.written.lock().unwrap().push(owned);
                Ok(())
            })
        }

        fn apply_control<'a>(
            &'a self,
            ctrl: TerminalControl,
        ) -> SourceFuture<'a, std::io::Result<()>> {
            Box::pin(async move {
                self.controls.lock().unwrap().push(ctrl);
                Ok(())
            })
        }

        fn send_hup(&self) {
            self.hup_count.fetch_add(1, Ordering::Relaxed);
        }
    }

    fn make_mock_channel(
        sessions: SessionStore,
        owner: SessionId,
        policy: ChannelLimitsPolicy,
    ) -> (Arc<Channel>, Arc<MockSource>) {
        let source = MockSource::new();
        let (ch, _rx) = Channel::new(
            ChannelId("c_mock".to_owned()),
            "terminal".to_owned(),
            owner,
            None,
            ChannelDirections {
                down: Some(ChannelDirectionSpec {
                    delivery: DeliveryClass::reliable(),
                }),
                up: Some(ChannelDirectionSpec {
                    delivery: DeliveryClass::reliable(),
                }),
            },
            ChannelBindingSpec::ws(),
            policy,
            source.clone(),
            sessions,
            None,
            None,
            false,
        );
        (ch, source)
    }

    #[tokio::test]
    async fn up_apply_dedup_malformed_too_large_and_partial_failure() {
        let sessions = SessionStore::new();
        let owner = SessionId("s_1".to_owned());
        sessions
            .open(
                owner.clone(),
                None,
                EnforcementTier::DevNone,
                full_terminal_caps(),
                crate::CapToken::generate().expect("token"),
            )
            .expect("open session");

        let policy = ChannelLimitsPolicy {
            max_frame_bytes: 8,
            ..ChannelLimitsPolicy::default()
        };
        let (ch, src) = make_mock_channel(sessions, owner.clone(), policy);

        let ctl = ch
            .attach(owner.clone(), ChannelRole::Control, None)
            .expect("attach control");
        let obs = ch
            .attach(owner.clone(), ChannelRole::Observe, None)
            .expect("attach observe");

        // Observer cannot send up frames.
        assert_eq!(
            obs.apply_up_data(0, Bytes::from_static(b"hi")).await,
            Err(UpFrameError::ReadOnly)
        );

        // Oversized frame rejected with TooLarge.
        assert_eq!(
            ctl.apply_up_data(0, Bytes::from_static(b"123456789")).await,
            Err(UpFrameError::TooLarge { len: 9, max: 8 })
        );

        // Skipping seq ahead rejected with Malformed.
        assert!(matches!(
            ctl.apply_up_data(1, Bytes::from_static(b"hi")).await,
            Err(UpFrameError::Malformed { .. })
        ));

        // Seq 0 applies cleanly.
        assert_eq!(
            ctl.apply_up_data(0, Bytes::from_static(b"abc")).await,
            Ok(UpApplyOutcome::Applied { seq: 0 })
        );

        // Duplicate seq 0 discarded idempotently without re-writing to source.
        assert_eq!(
            ctl.apply_up_data(0, Bytes::from_static(b"abc")).await,
            Ok(UpApplyOutcome::Duplicate { ack_seq: 0 })
        );
        assert_eq!(src.written.lock().unwrap().len(), 1);

        // Source control shares the same up sequence (seq 1).
        assert_eq!(
            ctl.apply_up_control(
                1,
                TerminalControl::Resize {
                    cols: 100,
                    rows: 30
                }
            )
            .await,
            Ok(UpApplyOutcome::Applied { seq: 1 })
        );
        assert_eq!(
            *src.controls.lock().unwrap(),
            vec![TerminalControl::Resize {
                cols: 100,
                rows: 30
            }]
        );

        // Duplicate seq 1 discarded idempotently.
        assert_eq!(
            ctl.apply_up_control(1, TerminalControl::Signal(TerminalSignal::Int))
                .await,
            Ok(UpApplyOutcome::Duplicate { ack_seq: 1 })
        );
        assert_eq!(src.controls.lock().unwrap().len(), 1);

        // Write failure on seq 2 closes channel with Error and last_applied_seq = Some(1).
        src.fail_on_write.store(true, Ordering::Release);
        assert_eq!(
            ctl.apply_up_data(2, Bytes::from_static(b"boom")).await,
            Ok(UpApplyOutcome::SourceFailed {
                last_applied_seq: Some(1)
            })
        );
        let status = ch.status_snapshot();
        assert_eq!(status.state, ChannelState::Closed);
        assert_eq!(status.close_reason, Some(ChannelCloseReason::Error));
        assert_eq!(status.detail.as_ref().unwrap()["last_applied_seq"], 1);
    }

    #[tokio::test]
    async fn slow_observer_detaches_without_affecting_healthy_controller() {
        let sessions = SessionStore::new();
        let owner = SessionId("s_1".to_owned());
        sessions
            .open(
                owner.clone(),
                None,
                EnforcementTier::DevNone,
                full_terminal_caps(),
                crate::CapToken::generate().expect("token"),
            )
            .expect("open session");

        let policy = ChannelLimitsPolicy {
            window_bytes: 16,
            replay_bytes: 16,
            controller_stall_ms: 5_000,
            ..ChannelLimitsPolicy::default()
        };
        let (ch, _src) = make_mock_channel(sessions, owner.clone(), policy);

        let mut ctl = ch
            .attach(owner.clone(), ChannelRole::Control, Some(0))
            .expect("attach control");
        let mut obs = ch
            .attach(owner.clone(), ChannelRole::Observe, Some(0))
            .expect("attach observe");

        // Push 2 frames of 8 bytes -> fills observer window (16 bytes), observer never acks.
        ch.push_down_chunk(Bytes::from_static(b"aaaaaaaa")); // seq 0
        ch.push_down_chunk(Bytes::from_static(b"bbbbbbbb")); // seq 1

        // Both receive seq 0 and seq 1.
        for expected_seq in 0..=1 {
            match ctl.next_down_frame().await {
                DownEvent::Data(f) => {
                    assert_eq!(f.seq, expected_seq);
                    ctl.ack_down(f.seq).expect("controller ack");
                }
                other => panic!("unexpected controller event: {other:?}"),
            }
            match obs.next_down_frame().await {
                DownEvent::Data(f) => assert_eq!(f.seq, expected_seq),
                other => panic!("unexpected observer event: {other:?}"),
            }
        }

        // Now observer has cursor=2 and unacked=16 (window full).
        // Push 3 more 8-byte frames so seq 2 is evicted (ring retains seq 3, 4 -> earliest_seq=3).
        ch.push_down_chunk(Bytes::from_static(b"cccccccc")); // seq 2
        ch.push_down_chunk(Bytes::from_static(b"dddddddd")); // seq 3
        ch.push_down_chunk(Bytes::from_static(b"eeeeeeee")); // seq 4

        // Observer is detached with SlowConsumer { earliest_seq: 3, latest_seq: 4 }.
        assert_eq!(
            obs.next_down_frame().await,
            DownEvent::Detached(ChannelDetachReason::SlowConsumer {
                earliest_seq: 3,
                latest_seq: 4,
            })
        );

        // Controller (which acked) can still keep reading unaffected.
        // Note: controller already moved past seq 0,1 and ring holds 3,4; let's verify
        // controller reading when frames are pushed incrementally stays healthy!
        let mut ctl2 = {
            drop(ctl);
            ch.attach(owner.clone(), ChannelRole::Control, None)
                .expect("reattach controller")
        };
        ch.push_down_chunk(Bytes::from_static(b"ffffffff")); // seq 5
        match ctl2.next_down_frame().await {
            DownEvent::Data(f) => {
                assert_eq!(f.seq, 5);
                ctl2.ack_down(5).expect("ack 5");
            }
            other => panic!("expected live frame for healthy controller, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn ack_beyond_last_sent_is_rejected() {
        let sessions = SessionStore::new();
        let owner = SessionId("s_1".to_owned());
        sessions
            .open(
                owner.clone(),
                None,
                EnforcementTier::DevNone,
                full_terminal_caps(),
                crate::CapToken::generate().expect("token"),
            )
            .expect("open session");

        let (ch, _src) = make_mock_channel(sessions, owner.clone(), ChannelLimitsPolicy::default());
        let mut ctl = ch
            .attach(owner, ChannelRole::Control, Some(0))
            .expect("attach control");

        // Nothing sent yet -> ack(0) is malformed.
        assert!(ctl.ack_down(0).is_err());

        ch.push_down_chunk(Bytes::from_static(b"hi"));
        let DownEvent::Data(f) = ctl.next_down_frame().await else {
            panic!("expected data frame");
        };
        assert_eq!(f.seq, 0);
        // Ack beyond sent seq -> malformed.
        assert!(ctl.ack_down(1).is_err());
        // Valid ack succeeds and is idempotent.
        assert!(ctl.ack_down(0).is_ok());
        assert!(ctl.ack_down(0).is_ok());
    }

    #[tokio::test]
    async fn stalled_controller_detaches_and_frees_control_slot() {
        let sessions = SessionStore::new();
        let owner = SessionId("s_1".to_owned());
        sessions
            .open(
                owner.clone(),
                None,
                EnforcementTier::DevNone,
                full_terminal_caps(),
                crate::CapToken::generate().expect("token"),
            )
            .expect("open session");

        let policy = ChannelLimitsPolicy {
            window_bytes: 8,
            replay_bytes: 64,
            controller_stall_ms: 40,
            ..ChannelLimitsPolicy::default()
        };
        let (ch, _src) = make_mock_channel(sessions, owner.clone(), policy);
        let mut ctl = ch
            .attach(owner.clone(), ChannelRole::Control, Some(0))
            .expect("attach control");

        // Second controller immediately fails with ChannelControllerBusy.
        assert!(matches!(
            ch.attach(owner.clone(), ChannelRole::Control, None),
            Err(Error::ChannelControllerBusy { .. })
        ));

        ch.push_down_chunk(Bytes::from_static(b"12345678"));
        assert!(matches!(ctl.next_down_frame().await, DownEvent::Data(_)));

        // Controller does not ack; next_down_frame detaches after controller_stall_ms.
        let ev = tokio::time::timeout(Duration::from_secs(2), ctl.next_down_frame())
            .await
            .expect("stall detach did not time out");
        assert_eq!(
            ev,
            DownEvent::Detached(ChannelDetachReason::SlowConsumer {
                earliest_seq: 0,
                latest_seq: 0,
            })
        );

        // Control slot is now free for a new controller!
        let _ctl2 = ch
            .attach(owner, ChannelRole::Control, None)
            .expect("control slot should be free after stall detach");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn terminal_open_status_list_close_and_idempotency() {
        let (_dir, ws) = make_workspace();
        let runtime = AxpRuntime::new().with_channel_policy(ChannelLimitsPolicy {
            close_grace_ms: 200,
            max_observers: 2,
            max_open_channels_per_session: 4,
            ..ChannelLimitsPolicy::default()
        });
        let (sid, _tok) = runtime
            .open_session(
                Some(ws),
                EnforcementTier::DevNone,
                full_terminal_caps(),
                v0_2_terminal_options(),
            )
            .expect("open session");

        let params = serde_json::json!({
            "argv": ["/bin/sh", "-c", "printf 'hello-chan\\n'; sleep 30"],
            "cwd": "$workspace",
            "cols": 100,
            "rows": 30,
        });

        let open1 = runtime
            .open_channel(
                &sid,
                "terminal",
                None,
                Some(params.clone()),
                vec![ChannelBindingSpec::ws()],
                Some("idem-1"),
            )
            .await
            .expect("open terminal channel");
        assert_eq!(open1.kind, "terminal");
        assert_eq!(open1.state, ChannelState::Open);
        assert_eq!(open1.binding.binding, "ws");

        // Same idempotency key + same fingerprint returns same channel without spawning a second.
        let open2 = runtime
            .open_channel(
                &sid,
                "terminal",
                None,
                Some(params),
                vec![ChannelBindingSpec::ws()],
                Some("idem-1"),
            )
            .await
            .expect("idempotent retry");
        assert_eq!(open2.channel_id, open1.channel_id);

        // Different fingerprint with same idempotency key fails with IdempotencyConflict.
        let conflict = runtime
            .open_channel(
                &sid,
                "terminal",
                None,
                Some(serde_json::json!({ "argv": ["/bin/sh", "-c", "echo other"] })),
                vec![ChannelBindingSpec::ws()],
                Some("idem-1"),
            )
            .await;
        assert!(matches!(conflict, Err(Error::IdempotencyConflict)));

        // Status & list reflect the open channel.
        let status = runtime
            .channel_status(&sid, &open1.channel_id)
            .expect("channel_status");
        assert_eq!(status.state, ChannelState::Open);
        assert_eq!(status.owner_session_id, sid);

        let list = runtime
            .list_channels(&sid, Some("terminal"))
            .expect("list_channels");
        assert_eq!(list.entries.len(), 1);
        assert_eq!(list.entries[0].channel_id, open1.channel_id);

        // Attach controller + 2 observers; 2nd controller fails busy, 3rd observer fails ResourceLimit.
        let ctl = runtime
            .attach_channel(&sid, &open1.channel_id, ChannelRole::Control, Some(0))
            .expect("attach control");
        assert!(matches!(
            runtime.attach_channel(&sid, &open1.channel_id, ChannelRole::Control, None),
            Err(Error::ChannelControllerBusy { .. })
        ));
        let obs1 = runtime
            .attach_channel(&sid, &open1.channel_id, ChannelRole::Observe, None)
            .expect("attach obs1");
        let obs2 = runtime
            .attach_channel(&sid, &open1.channel_id, ChannelRole::Observe, None)
            .expect("attach obs2");
        assert!(matches!(
            runtime.attach_channel(&sid, &open1.channel_id, ChannelRole::Observe, None),
            Err(Error::ResourceLimit { .. })
        ));
        drop(ctl);
        drop(obs1);
        drop(obs2);

        // Close channel cleanly.
        let close_resp = runtime
            .close_channel(&sid, &open1.channel_id)
            .await
            .expect("close_channel");
        assert!(close_resp.ok);

        let closed_status = runtime
            .channel_status(&sid, &open1.channel_id)
            .expect("closed status");
        assert_eq!(closed_status.state, ChannelState::Closed);
        assert_eq!(closed_status.close_reason, Some(ChannelCloseReason::Client));

        // Idempotent retry AFTER close still returns the recorded channel (now Closed).
        let open_after_close = runtime
            .open_channel(
                &sid,
                "terminal",
                None,
                Some(serde_json::json!({
                    "argv": ["/bin/sh", "-c", "printf 'hello-chan\\n'; sleep 30"],
                    "cwd": "$workspace",
                    "cols": 100,
                    "rows": 30,
                })),
                vec![ChannelBindingSpec::ws()],
                Some("idem-1"),
            )
            .await
            .expect("idempotent retry after close");
        assert_eq!(open_after_close.channel_id, open1.channel_id);
        assert_eq!(open_after_close.state, ChannelState::Closed);

        // Control attach to closed channel fails with ChannelClosed; observe attach replays & ends.
        assert!(matches!(
            runtime.attach_channel(&sid, &open1.channel_id, ChannelRole::Control, None),
            Err(Error::ChannelClosed { .. })
        ));
        let mut closed_obs = runtime
            .attach_channel(&sid, &open1.channel_id, ChannelRole::Observe, None)
            .expect("observe closed channel");
        // Drain until End.
        let mut saw_end = false;
        for _ in 0..16 {
            match closed_obs.next_down_frame().await {
                DownEvent::Data(f) => {
                    closed_obs.ack_down(f.seq).expect("ack");
                }
                DownEvent::End { close_reason, .. } => {
                    assert_eq!(close_reason, ChannelCloseReason::Client);
                    saw_end = true;
                    break;
                }
                other => panic!("unexpected event on closed observe: {other:?}"),
            }
        }
        assert!(saw_end);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn session_close_closes_owned_channels_and_revokes_delegated_observer() {
        let (_dir, ws) = make_workspace();
        let runtime = AxpRuntime::new().with_channel_policy(ChannelLimitsPolicy {
            close_grace_ms: 150,
            ..ChannelLimitsPolicy::default()
        });
        let (parent_sid, _tok) = runtime
            .open_session(
                Some(ws),
                EnforcementTier::DevNone,
                full_terminal_caps(),
                v0_2_terminal_options(),
            )
            .expect("open parent");

        let ch = runtime
            .open_channel(
                &parent_sid,
                "terminal",
                None,
                Some(serde_json::json!({ "argv": ["/bin/sh", "-c", "sleep 30"] })),
                vec![ChannelBindingSpec::ws()],
                None,
            )
            .await
            .expect("open parent terminal");

        // Delegating an instance grant for a nonexistent channel fails with ChannelNotFound.
        let bad_delegate = runtime.delegate_session(
            &parent_sid,
            &[Capability("channel.observe(terminal,c_nonexistent)".into())],
            None,
            None,
        );
        assert!(matches!(bad_delegate, Err(Error::ChannelNotFound { .. })));

        // Delegating an instance grant for the reachable channel succeeds.
        let (child_sid, _tier, _child_tok) = runtime
            .delegate_session(
                &parent_sid,
                &[Capability(format!(
                    "channel.observe(terminal,{})",
                    ch.channel_id
                ))],
                None,
                None,
            )
            .expect("delegate observer child");

        let mut child_obs = runtime
            .attach_channel(&child_sid, &ch.channel_id, ChannelRole::Observe, None)
            .expect("child observe attach");

        // Closing the child session revokes its attachment immediately while parent channel stays open.
        runtime.close_session(&child_sid).expect("close child");
        let ev = tokio::time::timeout(Duration::from_secs(2), child_obs.next_down_frame())
            .await
            .expect("revocation wake");
        assert_eq!(ev, DownEvent::Detached(ChannelDetachReason::Revoked));
        assert_eq!(
            runtime
                .channel_status(&parent_sid, &ch.channel_id)
                .expect("parent channel still open")
                .state,
            ChannelState::Open
        );

        // Attach on parent, then close parent session -> owned channel closes with SessionEnded.
        let mut parent_obs = runtime
            .attach_channel(&parent_sid, &ch.channel_id, ChannelRole::Observe, None)
            .expect("parent observe attach");
        runtime.close_session(&parent_sid).expect("close parent");

        let end_ev = tokio::time::timeout(Duration::from_secs(2), parent_obs.next_down_frame())
            .await
            .expect("parent end wake");
        assert_eq!(
            end_ev,
            DownEvent::End {
                close_reason: ChannelCloseReason::SessionEnded,
                detail: None,
            }
        );
        assert!(runtime.channels().get(&ch.channel_id).is_none());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn pty_stalled_controller_detaches_and_source_resumes() {
        let (_dir, ws) = make_workspace();
        let runtime = AxpRuntime::new().with_channel_policy(ChannelLimitsPolicy {
            max_frame_bytes: 32,
            window_bytes: 16,
            replay_bytes: 256,
            controller_stall_ms: 80,
            close_grace_ms: 150,
            ..ChannelLimitsPolicy::default()
        });
        let (sid, _tok) = runtime
            .open_session(
                Some(ws),
                EnforcementTier::DevNone,
                full_terminal_caps(),
                v0_2_terminal_options(),
            )
            .expect("open session");

        let open = runtime
            .open_channel(
                &sid,
                "terminal",
                None,
                Some(serde_json::json!({
                    "argv": [
                        "/bin/sh",
                        "-c",
                        "printf 'FIRST_CHUNK_1234567890\\n'; sleep 0.2; printf 'SECOND_CHUNK_AFTER_RESUME\\n'"
                    ]
                })),
                vec![ChannelBindingSpec::ws()],
                None,
            )
            .await
            .expect("open terminal");

        let mut ctl = runtime
            .attach_channel(&sid, &open.channel_id, ChannelRole::Control, Some(0))
            .expect("attach control");

        // Read frames without acking until the 16-byte window is filled, then expect stall detach.
        let mut received_bytes = 0usize;
        let mut detached_event = None;
        for _ in 0..32 {
            let ev = tokio::time::timeout(Duration::from_secs(3), ctl.next_down_frame())
                .await
                .expect("controller frame or detach");
            match ev {
                DownEvent::Data(f) => {
                    received_bytes += f.payload.len();
                }
                DownEvent::Detached(reason) => {
                    detached_event = Some(reason);
                    break;
                }
                other => panic!("unexpected controller event: {other:?}"),
            }
        }
        assert!(
            received_bytes >= 16,
            "expected at least 16 bytes to fill window, got {received_bytes}"
        );
        assert!(matches!(
            detached_event,
            Some(ChannelDetachReason::SlowConsumer { .. })
        ));

        // Source resumed and runs to natural completion (`SourceEnded`, exit_code 0).
        let mut obs = runtime
            .attach_channel(&sid, &open.channel_id, ChannelRole::Observe, Some(0))
            .expect("attach observer after resume");
        let mut collected = Vec::new();
        let mut saw_source_ended = false;
        for _ in 0..32 {
            match tokio::time::timeout(Duration::from_secs(3), obs.next_down_frame())
                .await
                .expect("observer drain")
            {
                DownEvent::Data(f) => {
                    collected.extend_from_slice(&f.payload);
                    obs.ack_down(f.seq).expect("obs ack");
                }
                DownEvent::End {
                    close_reason,
                    detail,
                } => {
                    assert_eq!(close_reason, ChannelCloseReason::SourceEnded);
                    assert_eq!(detail.as_ref().unwrap()["exit_code"], 0);
                    saw_source_ended = true;
                    break;
                }
                other => panic!("unexpected event while draining resumed source: {other:?}"),
            }
        }
        assert!(saw_source_ended);
        let text = String::from_utf8_lossy(&collected);
        assert!(
            text.contains("SECOND_CHUNK_AFTER_RESUME"),
            "expected resumed output in {text:?}"
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn session_open_channel_and_buffer_limits_are_enforced() {
        let (_dir, ws) = make_workspace();
        let runtime = AxpRuntime::new().with_channel_policy(ChannelLimitsPolicy {
            replay_bytes: 512,
            max_open_channels_per_session: 2,
            max_buffered_bytes_per_session: 1024,
            close_grace_ms: 150,
            ..ChannelLimitsPolicy::default()
        });
        let (sid, _tok) = runtime
            .open_session(
                Some(ws),
                EnforcementTier::DevNone,
                full_terminal_caps(),
                v0_2_terminal_options(),
            )
            .expect("open session");

        let c1 = runtime
            .open_channel(
                &sid,
                "terminal",
                None,
                Some(serde_json::json!({ "argv": ["/bin/sh", "-c", "sleep 30"] })),
                vec![],
                None,
            )
            .await
            .expect("open c1");
        let c2 = runtime
            .open_channel(
                &sid,
                "terminal",
                None,
                Some(serde_json::json!({ "argv": ["/bin/sh", "-c", "sleep 30"] })),
                vec![],
                None,
            )
            .await
            .expect("open c2");

        // Third open exceeds max_open_channels_per_session (2).
        let third = runtime
            .open_channel(
                &sid,
                "terminal",
                None,
                Some(serde_json::json!({ "argv": ["/bin/sh", "-c", "sleep 30"] })),
                vec![],
                None,
            )
            .await;
        assert!(matches!(third, Err(Error::ResourceLimit { .. })));

        // Closing c1 lowers open count to 1; opening c3 exceeds max_buffered_bytes_per_session
        // (1024) unless c1's closed retention is automatically evicted oldest-first.
        runtime
            .close_channel(&sid, &c1.channel_id)
            .await
            .expect("close c1");
        let c3 = runtime
            .open_channel(
                &sid,
                "terminal",
                None,
                Some(serde_json::json!({ "argv": ["/bin/sh", "-c", "sleep 30"] })),
                vec![],
                None,
            )
            .await
            .expect("open c3 after evicting c1 closed retention");

        // Late observe attach to evicted closed channel c1 must fail with ReplayGap.
        let late_obs = runtime.attach_channel(&sid, &c1.channel_id, ChannelRole::Observe, Some(0));
        assert!(
            matches!(late_obs, Err(Error::ReplayGap { .. })),
            "expected ReplayGap for evicted closed channel, got {late_obs:?}"
        );

        runtime
            .close_channel(&sid, &c2.channel_id)
            .await
            .expect("close c2");
        runtime
            .close_channel(&sid, &c3.channel_id)
            .await
            .expect("close c3");
    }
}
