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

mod attachment;
mod registry;
pub mod ring;
pub mod snapshot;
pub mod terminal;
#[cfg(test)]
mod tests;

use std::collections::{HashMap, VecDeque};
use std::pin::Pin;
#[cfg(any(unix, test))]
use std::sync::Weak;
use std::sync::{
    Arc, Mutex, MutexGuard, RwLock,
    atomic::{AtomicBool, Ordering},
};
#[cfg(any(unix, test))]
use std::time::Duration;
use std::time::{SystemTime, UNIX_EPOCH};

use axp_proto::{
    ChannelAttachmentInfo, ChannelBindingSpec, ChannelCloseReason, ChannelDirections, ChannelId,
    ChannelLimits, ChannelOpenResponse, ChannelRole, ChannelState, ChannelStatusResponse,
    ResourceRef, SessionId, TerminalSignal,
};
use bytes::Bytes;
use tokio::sync::{Notify, mpsc, oneshot, watch};

use crate::{AuditEventKind, CapabilitySet, Error, Result, RuntimeCapability, SessionStore};

pub use attachment::{
    ChannelAttachment, ChannelDetachReason, ChannelUpWriter, DownEvent, UpApplyOutcome,
    UpEnqueueOutcome, UpFrameError,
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

/// Default WebSocket binding path returned by `channel.open`.
pub const DEFAULT_WS_BINDING_PATH: &str = "/channel/attach";

/// Configurable host policy governing channel limits, rate caps, and defaults (RFC 0003 §3, §7).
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
        }
    }
}

impl ChannelLimitsPolicy {
    /// Validate that this policy's limits are well-formed.
    ///
    /// Rejects `max_up_frames == 0`, which would reject every input frame.
    pub fn validate(&self) -> Result<()> {
        if self.max_up_frames == 0 {
            return Err(Error::InvalidParams {
                reason: "channel max_up_frames must be at least 1".to_owned(),
            });
        }
        Ok(())
    }

    /// Convert this policy to the wire [`ChannelLimits`] reported in `channel.open` and `hello`.
    #[must_use]
    pub fn to_proto_limits(&self) -> ChannelLimits {
        ChannelLimits {
            max_frame_bytes: self.max_frame_bytes,
            window_bytes: self.window_bytes,
            max_up_frames: self.max_up_frames,
            replay_bytes: self.replay_bytes,
            max_observers: self.max_observers,
            controller_stall_ms: self.controller_stall_ms,
            ping_interval_ms: self.ping_interval_ms,
            max_lease_ttl_ms: None,
            max_lease_depth: None,
            max_lease_requests: None,
            lease_request_timeout_ms: None,
            max_takeovers_per_minute: None,
        }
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
            .write()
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
}

pub(crate) struct ChannelStateInner {
    pub(crate) state: ChannelState,
    pub(crate) close_reason: Option<ChannelCloseReason>,
    pub(crate) detail: Option<serde_json::Value>,
    pub(crate) ring: ChannelRingBuffer,
    pub(crate) up_next_seq: u64,
    pub(crate) last_applied_seq: Option<u64>,
    pub(crate) up_queued_bytes: u64,
    pub(crate) up_queued_frames: u32,
    pub(crate) controller: Option<AttachmentState>,
    pub(crate) observers: HashMap<u64, AttachmentState>,
    pub(crate) next_attachment_id: u64,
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
    pub(crate) up_tx: mpsc::Sender<QueuedUpItem>,
    pub(crate) source: Arc<dyn ChannelSource>,
    pub(crate) sessions: SessionStore,
    down_chunk_hook: RwLock<Option<DownChunkHook>>,
    resize_hook: RwLock<Option<TerminalResizeHook>>,
    pub(crate) shutdown_tx: watch::Sender<Option<ChannelCloseReason>>,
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
    ) -> crate::Result<(Arc<Self>, watch::Receiver<Option<ChannelCloseReason>>)> {
        limits.validate()?;
        let handle = tokio::runtime::Handle::try_current().map_err(|_| {
            crate::Error::ResourceUnavailable {
                reason: "channel requires an active Tokio runtime".to_owned(),
            }
        })?;
        let (shutdown_tx, shutdown_rx) = watch::channel(None);
        let up_queue_cap = usize::try_from(limits.max_up_frames).unwrap_or(256).max(1);
        let (up_tx, mut up_rx) = mpsc::channel::<QueuedUpItem>(up_queue_cap);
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
                up_queued_bytes: 0,
                up_queued_frames: 0,
                controller: None,
                observers: HashMap::new(),
                next_attachment_id: 1,
            }),
            down_wake: Arc::new(Notify::new()),
            source_resume_notify: Arc::new(Notify::new()),
            up_tx,
            source,
            sessions,
            down_chunk_hook: RwLock::new(down_chunk_hook),
            resize_hook: RwLock::new(resize_hook),
            shutdown_tx,
            source_finished: AtomicBool::new(!has_background_source),
            closed_notify: Arc::new(Notify::new()),
        });

        // Spawn the channel-owned FIFO upstream writer task. It uses a `Weak`
        // reference so it never creates an `Arc` cycle, and it runs
        // independently of controller attachment lifetime so already-received
        // frames always apply even after a controller disconnects.
        let weak: Weak<Self> = Arc::downgrade(&channel);
        handle.spawn(async move {
            while let Some(item) = up_rx.recv().await {
                let Some(ch) = weak.upgrade() else {
                    break;
                };
                if !ch.is_open() {
                    break;
                }
                let (res, resize_dims) = match item.kind {
                    QueuedUpKind::Data(payload) => (ch.source.write_all(&payload).await, None),
                    QueuedUpKind::Control(ctrl) => {
                        let dims = match ctrl {
                            TerminalControl::Resize { cols, rows } => Some((cols, rows)),
                            TerminalControl::Signal(_) => None,
                        };
                        (ch.source.apply_control(ctrl).await, dims)
                    }
                };
                let outcome = ch.finish_up_apply(item.seq, item.payload_bytes, res, resize_dims);
                let is_err = matches!(outcome, UpApplyOutcome::SourceFailed { .. });
                let _ = item.ack_tx.send(outcome);
                if is_err {
                    break;
                }
            }
        });

        Ok((channel, shutdown_rx))
    }

    pub(crate) fn lock_state(&self) -> MutexGuard<'_, ChannelStateInner> {
        self.state.lock().unwrap_or_else(|p| p.into_inner())
    }

    pub(crate) fn finish_up_apply(
        &self,
        seq: u64,
        payload_bytes: u64,
        res: std::io::Result<()>,
        resize_dims: Option<(u16, u16)>,
    ) -> UpApplyOutcome {
        match res {
            Ok(()) => {
                {
                    let mut st = self.lock_state();
                    st.up_queued_bytes = st.up_queued_bytes.saturating_sub(payload_bytes);
                    st.up_queued_frames = st.up_queued_frames.saturating_sub(1);
                    st.last_applied_seq = Some(seq);
                }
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
            lease: None,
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
                st.up_queued_bytes = 0;
                st.up_queued_frames = 0;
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
                            lease: None,
                        });
                    }
                }
                (_, ChannelRole::Observe) => {
                    if st.observers.len() >= self.limits.max_observers as usize {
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
