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
#[cfg(any(unix, test))]
use std::sync::Weak;
use std::sync::{
    Arc, Mutex, MutexGuard, RwLock,
    atomic::{AtomicBool, AtomicU64, Ordering},
};
#[cfg(any(unix, test))]
use std::time::Duration;
use std::time::{SystemTime, UNIX_EPOCH};

use axp_proto::{
    ChannelAttachmentInfo, ChannelBindingSpec, ChannelCloseReason, ChannelControlFrame,
    ChannelDirections, ChannelId, ChannelLimits, ChannelOpenResponse, ChannelRole, ChannelState,
    ChannelStatusResponse, LeaseAcquireResponse, LeaseActor, LeaseEndReason, LeaseId, LeaseMode,
    LeaseOrigin, LeasePassReason, LeaseReleaseResponse, LeaseRenewResponse, LeaseRoleReason,
    LeaseState, ResourceRef, SessionId, StateEntry, TerminalSignal,
};
use bytes::Bytes;
use tokio::sync::{Notify, mpsc, oneshot, watch};

use crate::state_store::WeakHostStateStore;
use crate::{AuditEventKind, CapabilitySet, Error, Result, RuntimeCapability, SessionStore};

pub use attachment::{
    AttachmentCommand, ChannelAttachment, ChannelDetachReason, ChannelUpWriter, DownEvent,
    HelloSnapshot, UpApplyOutcome, UpEnqueueOutcome, UpFrameError,
};
use lease::{HeldLease, LEASE_STATE_CONTENT_TYPE, LeaseTable, PendingRequest, ReturnStackEntry};
pub use lease::{lease_uri, parse_lease_uri};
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

#[cfg(unix)]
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
    pub(crate) epoch: u64,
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
    pub(crate) in_flight_up_epoch: Option<u64>,
    pub(crate) up_queued_bytes: u64,
    pub(crate) up_queued_frames: u32,
    pub(crate) up_queue: VecDeque<QueuedUpItem>,
    pub(crate) controller: Option<AttachmentState>,
    pub(crate) observers: HashMap<u64, AttachmentState>,
    pub(crate) next_attachment_id: u64,
    pub(crate) next_unstack_seq: u64,
    pub(crate) lease: LeaseTable,
}

pub(crate) struct PendingDetach {
    pub(crate) detach_tx: watch::Sender<Option<ChannelDetachReason>>,
    pub(crate) reason: ChannelDetachReason,
    pub(crate) window_notify: Arc<Notify>,
    pub(crate) session_id: SessionId,
    pub(crate) role: ChannelRole,
}

#[derive(Default)]
pub(crate) struct LeasePostActions {
    pub(crate) audits: Vec<(SessionId, AuditEventKind)>,
    pub(crate) commands: Vec<(mpsc::UnboundedSender<AttachmentCommand>, AttachmentCommand)>,
    pub(crate) detaches: Vec<PendingDetach>,
    pub(crate) wake_windows: Vec<Arc<Notify>>,
    pub(crate) wake_source: bool,
    pub(crate) wake_lease_timer: bool,
    pub(crate) wake_up_drain: bool,
    pub(crate) notify_state_rev: Option<u64>,
    pub(crate) notify_state_removed_rev: Option<u64>,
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
        owner_has_lease_profile: bool,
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
                in_flight_up_seq: None,
                in_flight_up_epoch: None,
                up_queued_bytes: 0,
                up_queued_frames: 0,
                up_queue: VecDeque::new(),
                controller: None,
                observers: HashMap::new(),
                next_attachment_id: 1,
                next_unstack_seq: 1,
                lease: LeaseTable::new(lease_managed),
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
            shutdown_tx,
            source_finished: AtomicBool::new(!has_background_source),
            closed_notify: Arc::new(Notify::new()),
        });

        // Spawn the channel-owned FIFO upstream writer task. It uses a `Weak`
        // reference so it never creates an `Arc` cycle, and it runs
        // independently of controller attachment lifetime so already-received
        // frames apply unless discarded on a hand-over to another session.
        let weak: Weak<Self> = Arc::downgrade(&channel);
        handle.spawn(async move {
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

                let item = {
                    let Some(ch) = weak.upgrade() else {
                        break;
                    };
                    let mut st = ch.lock_state();
                    if st.state == ChannelState::Closed {
                        break;
                    }
                    if let Some(item) = st.up_queue.pop_front() {
                        st.in_flight_up_seq = Some(item.seq);
                        st.in_flight_up_epoch = Some(item.epoch);
                        Some(item)
                    } else {
                        None
                    }
                };
                let Some(item) = item else {
                    notified.await;
                    continue;
                };
                let Some(ch) = weak.upgrade() else {
                    break;
                };
                if !ch.is_open() {
                    let _ = item.ack_tx.send(UpApplyOutcome::Discarded);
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
                let outcome =
                    ch.finish_up_apply(item.seq, item.epoch, item.payload_bytes, res, resize_dims);
                let is_err = matches!(outcome, UpApplyOutcome::SourceFailed { .. });
                let _ = item.ack_tx.send(outcome);
                if is_err {
                    break;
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
                                    ch.process_lease_timeouts(now);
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
                                        ch.process_lease_timeouts(now_millis());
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
    ) {
        *self
            .next_lease_id
            .write()
            .unwrap_or_else(|p| p.into_inner()) = next_lease_id;
        *self.state_store.write().unwrap_or_else(|p| p.into_inner()) = state_store;
    }

    pub(crate) fn set_state_store(&self, state_store: Option<WeakHostStateStore>) {
        *self.state_store.write().unwrap_or_else(|p| p.into_inner()) = state_store;
    }

    fn alloc_lease_id(&self) -> LeaseId {
        let counter = self
            .next_lease_id
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .clone();
        let n = counter.fetch_add(1, Ordering::Relaxed);
        LeaseId(format!("l_{n}"))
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

    pub(crate) fn finish_up_apply(
        &self,
        seq: u64,
        epoch: u64,
        payload_bytes: u64,
        res: std::io::Result<()>,
        resize_dims: Option<(u16, u16)>,
    ) -> UpApplyOutcome {
        match res {
            Ok(()) => {
                let mut state_notify: Option<u64> = None;
                let mut wake_drain = false;
                {
                    let mut st = self.lock_state();
                    st.up_queued_bytes = st.up_queued_bytes.saturating_sub(payload_bytes);
                    st.up_queued_frames = st.up_queued_frames.saturating_sub(1);
                    st.last_applied_seq = Some(seq);
                    st.in_flight_up_seq = None;
                    st.in_flight_up_epoch = None;
                    if st.up_queue.is_empty() {
                        wake_drain = true;
                        if let Some(drain_epoch) = st.lease.draining_free_epoch.take() {
                            st.lease.draining_free_session = None;
                            let epoch_end_seq =
                                st.last_applied_seq.map_or(0, |s| s.saturating_add(1));
                            st.lease.record_epoch_end(drain_epoch, epoch_end_seq);
                            st.lease.control_epoch = st.lease.control_epoch.saturating_add(1);
                            st.lease.current_epoch_start_seq = st.up_next_seq;
                            st.lease.state_revision = st.lease.state_revision.saturating_add(1);
                            if st.lease.enabled {
                                state_notify = Some(st.lease.state_revision);
                            }
                        }
                    }
                    let _ = epoch;
                }
                if wake_drain {
                    self.up_drain_notify.notify_waiters();
                }
                if let Some(rev) = state_notify {
                    self.notify_lease_state_changed(rev);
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
                    st.in_flight_up_seq = None;
                    st.in_flight_up_epoch = None;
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
        let lease = st.lease.enabled.then(|| st.lease.project_view(viewer));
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
    /// Under an explicit lease, detaching preserves the held lease and arms its
    /// TTL timer (RFC 0004 §2).
    #[cfg(unix)]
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
                    st.lease.return_stack.clear();
                    if let Some(held) = st.lease.held.take() {
                        let end_reason = if reason == ChannelCloseReason::SessionEnded
                            && held.session_id == self.owner_session_id
                        {
                            LeaseEndReason::SessionEnded
                        } else {
                            LeaseEndReason::ChannelClosed
                        };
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
            self.down_wake.notify_waiters();
            self.up_wake.notify_waiters();
            self.emit_post_actions(actions);
            true
        } else {
            false
        }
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

    fn discard_up_queue_locked(st: &mut ChannelStateInner) {
        while let Some(item) = st.up_queue.pop_front() {
            st.up_queued_bytes = st.up_queued_bytes.saturating_sub(item.payload_bytes);
            st.up_queued_frames = st.up_queued_frames.saturating_sub(1);
            let _ = item.ack_tx.send(UpApplyOutcome::Discarded);
        }
    }

    fn compute_epoch_end_seq(st: &ChannelStateInner) -> u64 {
        st.in_flight_up_seq
            .or(st.last_applied_seq)
            .map_or(0, |s| s.saturating_add(1))
    }

    fn end_epoch_handover_locked(st: &mut ChannelStateInner) -> (u64, u64, u64) {
        Self::discard_up_queue_locked(st);
        let old_epoch = st.lease.control_epoch;
        let epoch_end_seq = Self::compute_epoch_end_seq(st);
        st.lease.record_epoch_end(old_epoch, epoch_end_seq);
        st.lease.control_epoch = st.lease.control_epoch.saturating_add(1);
        st.lease.current_epoch_start_seq = st.up_next_seq;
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
    fn demote_controller_locked(
        &self,
        st: &mut ChannelStateInner,
        reason: LeaseRoleReason,
        new_epoch: u64,
        epoch_end_seq: u64,
        actor: Option<LeaseActor>,
        unstacked: bool,
        actions: &mut LeasePostActions,
    ) -> Option<u64> {
        let mut ctrl = st.controller.take()?;
        if ctrl.lease_aware {
            let final_up_ack = if epoch_end_seq > ctrl.up_ack_min_seq {
                Some(epoch_end_seq.saturating_sub(1))
            } else {
                None
            };
            let att_id = ctrl.id;
            let hello_written = ctrl.hello_written;
            let cmd_tx = ctrl.cmd_tx.clone();
            let win_notify = Arc::clone(&ctrl.window_notify);
            ctrl.role = ChannelRole::Observe;
            ctrl.fenced_until_epoch = Some(new_epoch);
            ctrl.window_full_since = None;
            if unstacked {
                st.next_unstack_seq = st.next_unstack_seq.saturating_add(1);
                ctrl.demoted_unstacked_since = Some(st.next_unstack_seq);
            }
            st.observers.insert(att_id, ctrl);
            if hello_written {
                actions.commands.push((
                    cmd_tx,
                    AttachmentCommand::RoleChanged {
                        frame: ChannelControlFrame::Role {
                            role: ChannelRole::Observe,
                            reason,
                            control_epoch: new_epoch,
                            up_next_seq: st.up_next_seq,
                            epoch_end_seq: Some(epoch_end_seq),
                            lease_id: None,
                            actor,
                        },
                        final_up_ack,
                    },
                ));
            }
            actions.wake_windows.push(win_notify);
            actions.wake_source = true;
            Some(att_id)
        } else {
            let detach_reason = ChannelDetachReason::ControlTaken {
                control_epoch: new_epoch,
                epoch_end_seq,
            };
            actions.detaches.push(PendingDetach {
                detach_tx: ctrl.detach_tx,
                reason: detach_reason,
                window_notify: ctrl.window_notify,
                session_id: ctrl.attaching_session_id,
                role: ChannelRole::Control,
            });
            actions.commands.push((
                ctrl.cmd_tx,
                AttachmentCommand::ControlTaken {
                    control_epoch: new_epoch,
                    epoch_end_seq,
                },
            ));
            actions.wake_source = true;
            None
        }
    }

    fn unstack_and_evict_observers_locked(
        &self,
        st: &mut ChannelStateInner,
        actions: &mut LeasePostActions,
    ) {
        let mut newly_unstacked: Vec<u64> = st
            .observers
            .iter()
            .filter_map(|(&id, obs)| {
                (obs.attach_requested_role == ChannelRole::Control
                    && obs.demoted_unstacked_since.is_none()
                    && !Self::is_attachment_stacked(st, id))
                .then_some(id)
            })
            .collect();
        newly_unstacked.sort_unstable();
        for id in newly_unstacked {
            st.next_unstack_seq = st.next_unstack_seq.saturating_add(1);
            let seq = st.next_unstack_seq;
            if let Some(obs) = st.observers.get_mut(&id) {
                obs.demoted_unstacked_since = Some(seq);
            }
        }

        let mut counted = Self::counted_observers_len(st);
        let max_obs = self.limits.max_observers as usize;
        while counted > max_obs {
            let victim_id = st
                .observers
                .iter()
                .filter_map(|(&id, obs)| obs.demoted_unstacked_since.map(|seq| (seq, id)))
                .min()
                .map(|(_, id)| id);
            let Some(id) = victim_id else {
                break;
            };
            if let Some(obs) = st.observers.remove(&id) {
                counted = counted.saturating_sub(1);
                actions.detaches.push(PendingDetach {
                    detach_tx: obs.detach_tx,
                    reason: ChannelDetachReason::ObserverLimit,
                    window_notify: obs.window_notify,
                    session_id: obs.attaching_session_id,
                    role: obs.role,
                });
                actions
                    .commands
                    .push((obs.cmd_tx, AttachmentCommand::EvictObserver));
            } else {
                break;
            }
        }
    }

    fn pop_live_pending_locked(&self, st: &mut ChannelStateInner) -> Option<PendingRequest> {
        while let Some(req) = st.lease.pending.pop_front() {
            if self.is_session_active_with_control(&req.session_id) {
                return Some(req);
            }
        }
        None
    }

    fn pop_live_restore_locked(&self, st: &mut ChannelStateInner) -> Option<ReturnStackEntry> {
        while let Some(entry) = st.lease.return_stack.pop() {
            let implicit_ok = entry.origin != LeaseOrigin::Implicit
                || entry
                    .demoted_attachment_id
                    .is_some_and(|id| st.observers.contains_key(&id));
            if implicit_ok && self.is_session_active_with_control(&entry.session_id) {
                return Some(entry);
            }
        }
        None
    }

    fn notify_session_lease_granted_locked(
        st: &ChannelStateInner,
        session_id: &SessionId,
        lease_id: &LeaseId,
        control_epoch: u64,
        actions: &mut LeasePostActions,
    ) {
        let frame = ChannelControlFrame::LeaseGranted {
            lease_id: lease_id.clone(),
            control_epoch,
            up_next_seq: st.up_next_seq,
        };
        for obs in st.observers.values() {
            if &obs.attaching_session_id == session_id && obs.hello_written {
                actions.commands.push((
                    obs.cmd_tx.clone(),
                    AttachmentCommand::LeaseGranted(frame.clone()),
                ));
            }
        }
    }

    fn install_granted_request_locked(
        &self,
        st: &mut ChannelStateInner,
        req: PendingRequest,
        from_session: &SessionId,
        now: u64,
        actions: &mut LeasePostActions,
    ) {
        let new_epoch = st.lease.control_epoch;
        let expires_at = now.saturating_add(req.ttl_ms);
        let to_session = req.session_id.clone();
        let lease_id = req.lease_id.clone();
        st.lease.held = Some(HeldLease {
            lease_id: lease_id.clone(),
            session_id: to_session.clone(),
            origin: LeaseOrigin::Explicit,
            actor: req.actor,
            note: req.note,
            ttl_ms: req.ttl_ms,
            acquired_at_millis: now,
            expires_at_millis: Some(expires_at),
            implicit_attachment_id: None,
        });
        Self::notify_session_lease_granted_locked(st, &to_session, &lease_id, new_epoch, actions);
        actions.audits.push((
            from_session.clone(),
            AuditEventKind::LeasePassed {
                channel_id: self.channel_id.clone(),
                from_session_id: from_session.clone(),
                to_session_id: to_session.clone(),
                reason: LeasePassReason::Granted,
            },
        ));
        actions.audits.push((
            to_session,
            AuditEventKind::LeasePassed {
                channel_id: self.channel_id.clone(),
                from_session_id: from_session.clone(),
                to_session_id: req.session_id,
                reason: LeasePassReason::Granted,
            },
        ));
        actions.wake_lease_timer = true;
    }

    fn cancel_session_pending_locked(
        &self,
        st: &mut ChannelStateInner,
        session_id: &SessionId,
        end_reason: LeaseEndReason,
        actions: &mut LeasePostActions,
    ) -> bool {
        let mut removed_any = false;
        let mut i = 0;
        while i < st.lease.pending.len() {
            if &st.lease.pending[i].session_id == session_id {
                if let Some(req) = st.lease.pending.remove(i) {
                    removed_any = true;
                    actions.audits.push((
                        req.session_id,
                        AuditEventKind::LeaseEnded {
                            channel_id: self.channel_id.clone(),
                            lease_id: req.lease_id,
                            end_reason,
                        },
                    ));
                }
            } else {
                i += 1;
            }
        }
        removed_any
    }

    pub(crate) fn on_attachment_removed_locked(
        &self,
        st: &mut ChannelStateInner,
        att: AttachmentState,
        was_controller: bool,
        reason: ChannelDetachReason,
    ) -> LeasePostActions {
        let mut actions = LeasePostActions::default();
        let att_id = att.id;
        let att_role = if was_controller {
            ChannelRole::Control
        } else {
            att.role
        };
        let att_sid = att.attaching_session_id.clone();

        actions.detaches.push(PendingDetach {
            detach_tx: att.detach_tx,
            reason: reason.clone(),
            window_notify: att.window_notify,
            session_id: att_sid,
            role: att_role,
        });
        if was_controller {
            actions.wake_source = true;
        }

        if !st.lease.enabled || st.state == ChannelState::Closed {
            return actions;
        }

        let now = now_millis();

        // Remove any implicit return-stack entry bound to this attachment.
        let stack_before = st.lease.return_stack.len();
        st.lease.return_stack.retain(|e| {
            !(e.origin == LeaseOrigin::Implicit && e.demoted_attachment_id == Some(att_id))
        });
        let mut state_changed = st.lease.return_stack.len() != stack_before;

        if was_controller && let Some(held) = st.lease.held.as_mut() {
            match held.origin {
                LeaseOrigin::Explicit => {
                    // Explicit lease outlives detachment and starts/resets its TTL timer.
                    held.expires_at_millis = Some(now.saturating_add(held.ttl_ms));
                    actions.wake_lease_timer = true;
                    state_changed = true;
                }
                LeaseOrigin::Implicit => {
                    if held.implicit_attachment_id == Some(att_id)
                        || held.session_id == att.attaching_session_id
                    {
                        let ended_held = st.lease.held.take();
                        if let Some(ended) = ended_held {
                            let end_reason = match reason {
                                ChannelDetachReason::Revoked => LeaseEndReason::SessionEnded,
                                _ => LeaseEndReason::Released,
                            };
                            actions.audits.push((
                                ended.session_id.clone(),
                                AuditEventKind::LeaseEnded {
                                    channel_id: self.channel_id.clone(),
                                    lease_id: ended.lease_id,
                                    end_reason,
                                },
                            ));
                            // Implicit end acts as `restore: false`: clear stack.
                            st.lease.return_stack.clear();
                            self.unstack_and_evict_observers_locked(st, &mut actions);

                            if let Some(next_req) = self.pop_live_pending_locked(st) {
                                Self::end_epoch_handover_locked(st);
                                self.install_granted_request_locked(
                                    st,
                                    next_req,
                                    &ended.session_id,
                                    now,
                                    &mut actions,
                                );
                            } else if st.up_queue.is_empty() && st.in_flight_up_seq.is_none() {
                                let old_epoch = st.lease.control_epoch;
                                let epoch_end_seq = Self::compute_epoch_end_seq(st);
                                st.lease.record_epoch_end(old_epoch, epoch_end_seq);
                                st.lease.control_epoch = st.lease.control_epoch.saturating_add(1);
                                st.lease.current_epoch_start_seq = st.up_next_seq;
                            } else {
                                st.lease.draining_free_epoch = Some(st.lease.control_epoch);
                                st.lease.draining_free_session = Some(ended.session_id.clone());
                            }
                            state_changed = true;
                        }
                    }
                }
            }
        }

        if state_changed {
            st.lease.state_revision = st.lease.state_revision.saturating_add(1);
            actions.notify_state_rev = Some(st.lease.state_revision);
        }

        actions
    }

    pub(crate) fn emit_post_actions(&self, actions: LeasePostActions) {
        for (sid, kind) in actions.audits {
            record_session_audit(&self.sessions, &sid, kind);
        }
        for detach in actions.detaches {
            let _ = detach.detach_tx.send(Some(detach.reason));
            detach.window_notify.notify_waiters();
            self.record_detached_audit(&detach.session_id, detach.role);
        }
        for (cmd_tx, cmd) in actions.commands {
            let _ = cmd_tx.send(cmd);
        }
        for win in actions.wake_windows {
            win.notify_waiters();
        }
        if actions.wake_source {
            self.source_resume_notify.notify_waiters();
        }
        if actions.wake_lease_timer {
            self.lease_timer_wake.notify_waiters();
        }
        if actions.wake_up_drain {
            self.up_drain_notify.notify_waiters();
        }
        if let Some(rev) = actions.notify_state_rev {
            self.notify_lease_state_changed(rev);
        }
        if let Some(rev) = actions.notify_state_removed_rev {
            self.notify_lease_state_removed(rev);
        }
    }

    pub(crate) fn next_lease_deadline_millis(&self) -> Option<u64> {
        let st = self.lock_state();
        if st.state != ChannelState::Open || !st.lease.enabled {
            return None;
        }
        st.lease.earliest_deadline_millis(st.controller.is_some())
    }

    pub(crate) fn process_lease_timeouts(&self, now: u64) {
        let actions = {
            let mut st = self.lock_state();
            if st.state != ChannelState::Open || !st.lease.enabled {
                return;
            }
            let mut actions = LeasePostActions::default();
            let mut changed = false;

            // 1. Expire timed-out pending requests.
            let mut i = 0;
            while i < st.lease.pending.len() {
                if st.lease.pending[i].expires_at_millis <= now {
                    if let Some(req) = st.lease.pending.remove(i) {
                        changed = true;
                        actions.audits.push((
                            req.session_id,
                            AuditEventKind::LeaseEnded {
                                channel_id: self.channel_id.clone(),
                                lease_id: req.lease_id,
                                end_reason: LeaseEndReason::Expired,
                            },
                        ));
                    }
                } else {
                    i += 1;
                }
            }

            // 2. Expire held explicit lease if unattached and past deadline.
            let should_expire_held = st.controller.is_none()
                && st.lease.held.as_ref().is_some_and(|h| {
                    h.origin == LeaseOrigin::Explicit
                        && h.expires_at_millis.is_some_and(|exp| exp <= now)
                });
            if should_expire_held && let Some(held) = st.lease.held.take() {
                changed = true;
                actions.audits.push((
                    held.session_id.clone(),
                    AuditEventKind::LeaseEnded {
                        channel_id: self.channel_id.clone(),
                        lease_id: held.lease_id,
                        end_reason: LeaseEndReason::Expired,
                    },
                ));
                // Expiry acts as `restore: false`: clear return stack.
                st.lease.return_stack.clear();
                self.unstack_and_evict_observers_locked(&mut st, &mut actions);

                if let Some(next_req) = self.pop_live_pending_locked(&mut st) {
                    Self::end_epoch_handover_locked(&mut st);
                    self.install_granted_request_locked(
                        &mut st,
                        next_req,
                        &held.session_id,
                        now,
                        &mut actions,
                    );
                } else if st.up_queue.is_empty() && st.in_flight_up_seq.is_none() {
                    let old_epoch = st.lease.control_epoch;
                    let epoch_end_seq = Self::compute_epoch_end_seq(&st);
                    st.lease.record_epoch_end(old_epoch, epoch_end_seq);
                    st.lease.control_epoch = st.lease.control_epoch.saturating_add(1);
                    st.lease.current_epoch_start_seq = st.up_next_seq;
                } else {
                    st.lease.draining_free_epoch = Some(st.lease.control_epoch);
                    st.lease.draining_free_session = Some(held.session_id.clone());
                }
            }

            if !changed {
                return;
            }
            st.lease.state_revision = st.lease.state_revision.saturating_add(1);
            actions.notify_state_rev = Some(st.lease.state_revision);
            actions
        };

        self.emit_post_actions(actions);
    }

    pub(crate) fn on_non_owner_session_closed(&self, session_id: &SessionId) {
        let actions = {
            let mut st = self.lock_state();
            let mut actions = LeasePostActions::default();
            let mut lease_changed = false;

            // Remove any attachments owned by `session_id` without triggering implicit
            // re-handover per attachment before we tear down the session's leases cleanly.
            if let Some(ctrl) = st
                .controller
                .take_if(|c| &c.attaching_session_id == session_id)
            {
                actions.detaches.push(PendingDetach {
                    detach_tx: ctrl.detach_tx,
                    reason: ChannelDetachReason::Revoked,
                    window_notify: ctrl.window_notify,
                    session_id: ctrl.attaching_session_id,
                    role: ChannelRole::Control,
                });
                actions.wake_source = true;
            }
            let obs_ids: Vec<u64> = st
                .observers
                .iter()
                .filter_map(|(&id, obs)| (&obs.attaching_session_id == session_id).then_some(id))
                .collect();
            for id in obs_ids {
                if let Some(obs) = st.observers.remove(&id) {
                    actions.detaches.push(PendingDetach {
                        detach_tx: obs.detach_tx,
                        reason: ChannelDetachReason::Revoked,
                        window_notify: obs.window_notify,
                        session_id: obs.attaching_session_id,
                        role: obs.role,
                    });
                }
            }

            if st.lease.enabled && st.state == ChannelState::Open {
                let stack_before = st.lease.return_stack.len();
                st.lease
                    .return_stack
                    .retain(|e| &e.session_id != session_id);
                if st.lease.return_stack.len() != stack_before {
                    lease_changed = true;
                }
                if self.cancel_session_pending_locked(
                    &mut st,
                    session_id,
                    LeaseEndReason::SessionEnded,
                    &mut actions,
                ) {
                    lease_changed = true;
                }

                if st
                    .lease
                    .held
                    .as_ref()
                    .is_some_and(|h| &h.session_id == session_id)
                    && let Some(held) = st.lease.held.take()
                {
                    lease_changed = true;
                    actions.audits.push((
                        held.session_id.clone(),
                        AuditEventKind::LeaseEnded {
                            channel_id: self.channel_id.clone(),
                            lease_id: held.lease_id,
                            end_reason: LeaseEndReason::SessionEnded,
                        },
                    ));
                    // Session end acts as `restore: false`.
                    st.lease.return_stack.clear();

                    let now = now_millis();
                    if let Some(next_req) = self.pop_live_pending_locked(&mut st) {
                        Self::end_epoch_handover_locked(&mut st);
                        self.install_granted_request_locked(
                            &mut st,
                            next_req,
                            &held.session_id,
                            now,
                            &mut actions,
                        );
                    } else if st.up_queue.is_empty() && st.in_flight_up_seq.is_none() {
                        let old_epoch = st.lease.control_epoch;
                        let epoch_end_seq = Self::compute_epoch_end_seq(&st);
                        st.lease.record_epoch_end(old_epoch, epoch_end_seq);
                        st.lease.control_epoch = st.lease.control_epoch.saturating_add(1);
                        st.lease.current_epoch_start_seq = st.up_next_seq;
                    } else {
                        st.lease.draining_free_epoch = Some(st.lease.control_epoch);
                        st.lease.draining_free_session = Some(held.session_id.clone());
                    }
                }

                self.unstack_and_evict_observers_locked(&mut st, &mut actions);
                if lease_changed {
                    st.lease.state_revision = st.lease.state_revision.saturating_add(1);
                    actions.notify_state_rev = Some(st.lease.state_revision);
                }
            }

            actions
        };

        self.emit_post_actions(actions);
    }

    pub(crate) fn lease_acquire(
        &self,
        caller: &SessionId,
        mode: LeaseMode,
        ttl_ms: Option<u64>,
        actor: Option<LeaseActor>,
        note: Option<String>,
    ) -> Result<(LeaseAcquireResponse, bool)> {
        let now = now_millis();
        let (resp, consumed_takeover, actions) = {
            let mut st = self.lock_state();
            if !st.lease.enabled {
                return Err(Error::LeaseUnsupported {
                    channel_id: self.channel_id.clone(),
                });
            }
            if st.state == ChannelState::Closed {
                return Err(Error::ChannelClosed {
                    channel_id: self.channel_id.clone(),
                });
            }

            let min_ttl = 3u64.saturating_mul(self.limits.ping_interval_ms);
            let effective_ttl = ttl_ms
                .unwrap_or(self.limits.max_lease_ttl_ms)
                .clamp(min_ttl, self.limits.max_lease_ttl_ms);

            let mut actions = LeasePostActions::default();

            // 1. Caller already holds the lease.
            if st
                .lease
                .held
                .as_ref()
                .is_some_and(|h| &h.session_id == caller)
            {
                let control_epoch = st.lease.control_epoch;
                let depth = u32::try_from(st.lease.return_stack.len().saturating_add(1))
                    .unwrap_or(u32::MAX);
                let upgraded = if let Some(held) = st.lease.held.as_mut() {
                    if held.origin == LeaseOrigin::Implicit {
                        let expires_at = now.saturating_add(effective_ttl);
                        held.origin = LeaseOrigin::Explicit;
                        held.ttl_ms = effective_ttl;
                        held.expires_at_millis = Some(expires_at);
                        held.implicit_attachment_id = None;
                        if actor.is_some() {
                            held.actor = actor;
                        }
                        if note.is_some() {
                            held.note = note;
                        }
                        Some((held.lease_id.clone(), held.actor, Some(expires_at)))
                    } else {
                        None
                    }
                } else {
                    None
                };

                let resp = if let Some((lease_id, held_actor, expires_at)) = upgraded {
                    st.lease.state_revision = st.lease.state_revision.saturating_add(1);
                    actions.notify_state_rev = Some(st.lease.state_revision);
                    actions.wake_lease_timer = true;
                    actions.audits.push((
                        caller.clone(),
                        AuditEventKind::LeaseAcquired {
                            channel_id: self.channel_id.clone(),
                            lease_id: lease_id.clone(),
                            mode: Some(mode),
                            origin: LeaseOrigin::Explicit,
                            actor: held_actor,
                        },
                    ));
                    LeaseAcquireResponse {
                        lease_id,
                        state: LeaseState::Held,
                        channel_id: self.channel_id.clone(),
                        control_epoch,
                        depth: Some(depth),
                        expires_at_millis: expires_at,
                    }
                } else {
                    let (lease_id, expires_at) = st
                        .lease
                        .held
                        .as_ref()
                        .map(|h| (h.lease_id.clone(), h.expires_at_millis))
                        .unwrap_or_else(|| (LeaseId(String::new()), None));
                    LeaseAcquireResponse {
                        lease_id,
                        state: LeaseState::Held,
                        channel_id: self.channel_id.clone(),
                        control_epoch,
                        depth: Some(depth),
                        expires_at_millis: expires_at,
                    }
                };
                (resp, false, actions)
            } else if st.lease.held.is_none() {
                // 2. Lease is currently free (any mode acquires it immediately).
                if let Some(drain_epoch) = st.lease.draining_free_epoch.take() {
                    let same_session =
                        st.lease.draining_free_session.take().as_ref() == Some(caller);
                    if !same_session {
                        Self::discard_up_queue_locked(&mut st);
                        let epoch_end_seq = Self::compute_epoch_end_seq(&st);
                        st.lease.record_epoch_end(drain_epoch, epoch_end_seq);
                        st.lease.control_epoch = st.lease.control_epoch.saturating_add(1);
                        st.lease.current_epoch_start_seq = st.up_next_seq;
                    }
                    actions.wake_up_drain = true;
                } else {
                    Self::end_epoch_handover_locked(&mut st);
                }

                self.cancel_session_pending_locked(
                    &mut st,
                    caller,
                    LeaseEndReason::Cancelled,
                    &mut actions,
                );

                let lease_id = self.alloc_lease_id();
                let expires_at = now.saturating_add(effective_ttl);
                st.lease.held = Some(HeldLease {
                    lease_id: lease_id.clone(),
                    session_id: caller.clone(),
                    origin: LeaseOrigin::Explicit,
                    actor,
                    note,
                    ttl_ms: effective_ttl,
                    acquired_at_millis: now,
                    expires_at_millis: Some(expires_at),
                    implicit_attachment_id: None,
                });
                st.lease.state_revision = st.lease.state_revision.saturating_add(1);
                actions.notify_state_rev = Some(st.lease.state_revision);
                actions.wake_lease_timer = true;
                actions.audits.push((
                    caller.clone(),
                    AuditEventKind::LeaseAcquired {
                        channel_id: self.channel_id.clone(),
                        lease_id: lease_id.clone(),
                        mode: Some(mode),
                        origin: LeaseOrigin::Explicit,
                        actor,
                    },
                ));
                let resp = LeaseAcquireResponse {
                    lease_id,
                    state: LeaseState::Held,
                    channel_id: self.channel_id.clone(),
                    control_epoch: st.lease.control_epoch,
                    depth: Some(
                        u32::try_from(st.lease.return_stack.len().saturating_add(1))
                            .unwrap_or(u32::MAX),
                    ),
                    expires_at_millis: Some(expires_at),
                };
                (resp, mode == LeaseMode::Takeover, actions)
            } else {
                // 3. Lease is held by another session.
                match mode {
                    LeaseMode::IfFree => {
                        let attached_at_millis = st
                            .controller
                            .as_ref()
                            .map(|c| c.attached_at_millis)
                            .or_else(|| st.lease.held.as_ref().map(|h| h.acquired_at_millis))
                            .unwrap_or(now);
                        return Err(Error::ChannelControllerBusy {
                            channel_id: self.channel_id.clone(),
                            attached_at_millis,
                            lease: Some(Box::new(st.lease.project_view(caller))),
                        });
                    }
                    LeaseMode::Request => {
                        if let Some(existing) =
                            st.lease.pending.iter().find(|p| &p.session_id == caller)
                        {
                            return Ok((
                                LeaseAcquireResponse {
                                    lease_id: existing.lease_id.clone(),
                                    state: LeaseState::Pending,
                                    channel_id: self.channel_id.clone(),
                                    control_epoch: st.lease.control_epoch,
                                    depth: None,
                                    expires_at_millis: Some(existing.expires_at_millis),
                                },
                                false,
                            ));
                        }
                        if st.lease.pending.len() >= self.limits.max_lease_requests as usize {
                            return Err(Error::resource_limit(
                                "max_lease_requests",
                                format!(
                                    "max_lease_requests ({}) exceeded for channel `{}`",
                                    self.limits.max_lease_requests, self.channel_id
                                ),
                            ));
                        }
                        let lease_id = self.alloc_lease_id();
                        let req_expires_at =
                            now.saturating_add(self.limits.lease_request_timeout_ms);
                        let holder_sid = st.lease.held.as_ref().map(|h| h.session_id.clone());
                        st.lease.pending.push_back(PendingRequest {
                            lease_id: lease_id.clone(),
                            session_id: caller.clone(),
                            actor,
                            note: note.clone(),
                            ttl_ms: effective_ttl,
                            expires_at_millis: req_expires_at,
                        });
                        st.lease.state_revision = st.lease.state_revision.saturating_add(1);
                        actions.notify_state_rev = Some(st.lease.state_revision);
                        actions.wake_lease_timer = true;
                        if let Some(ctrl) = st.controller.as_ref()
                            && ctrl.hello_written
                        {
                            actions.commands.push((
                                ctrl.cmd_tx.clone(),
                                AttachmentCommand::LeaseRequest(
                                    ChannelControlFrame::LeaseRequest {
                                        actor,
                                        note,
                                        expires_at_millis: req_expires_at,
                                    },
                                ),
                            ));
                        }
                        actions.audits.push((
                            caller.clone(),
                            AuditEventKind::LeaseRequested {
                                channel_id: self.channel_id.clone(),
                                lease_id: lease_id.clone(),
                                actor,
                            },
                        ));
                        if let Some(hs) = holder_sid {
                            actions.audits.push((
                                hs,
                                AuditEventKind::LeaseRequested {
                                    channel_id: self.channel_id.clone(),
                                    lease_id: lease_id.clone(),
                                    actor,
                                },
                            ));
                        }
                        let resp = LeaseAcquireResponse {
                            lease_id,
                            state: LeaseState::Pending,
                            channel_id: self.channel_id.clone(),
                            control_epoch: st.lease.control_epoch,
                            depth: None,
                            expires_at_millis: Some(req_expires_at),
                        };
                        (resp, false, actions)
                    }
                    LeaseMode::Takeover => {
                        let Some(prev_held) = st.lease.held.take() else {
                            return Err(Error::ChannelClosed {
                                channel_id: self.channel_id.clone(),
                            });
                        };

                        self.cancel_session_pending_locked(
                            &mut st,
                            caller,
                            LeaseEndReason::Cancelled,
                            &mut actions,
                        );

                        let (_, new_epoch, epoch_end_seq) =
                            Self::end_epoch_handover_locked(&mut st);
                        let demoted_att_id = self.demote_controller_locked(
                            &mut st,
                            LeaseRoleReason::Takeover,
                            new_epoch,
                            epoch_end_seq,
                            actor,
                            false,
                            &mut actions,
                        );

                        // Remove any duplicate entry of the taking session before pushing.
                        st.lease.return_stack.retain(|e| &e.session_id != caller);

                        let push_entry = !(prev_held.origin == LeaseOrigin::Implicit
                            && demoted_att_id.is_none());
                        let max_stack = (self.limits.max_lease_depth as usize).saturating_sub(1);
                        if push_entry && max_stack > 0 {
                            while st.lease.return_stack.len() >= max_stack {
                                st.lease.return_stack.remove(0);
                            }
                            st.lease.return_stack.push(ReturnStackEntry {
                                session_id: prev_held.session_id.clone(),
                                origin: prev_held.origin,
                                actor: prev_held.actor,
                                note: prev_held.note,
                                ttl_ms: prev_held.ttl_ms,
                                demoted_attachment_id: demoted_att_id,
                            });
                        }

                        self.unstack_and_evict_observers_locked(&mut st, &mut actions);

                        let lease_id = self.alloc_lease_id();
                        let expires_at = now.saturating_add(effective_ttl);
                        st.lease.held = Some(HeldLease {
                            lease_id: lease_id.clone(),
                            session_id: caller.clone(),
                            origin: LeaseOrigin::Explicit,
                            actor,
                            note,
                            ttl_ms: effective_ttl,
                            acquired_at_millis: now,
                            expires_at_millis: Some(expires_at),
                            implicit_attachment_id: None,
                        });
                        st.lease.state_revision = st.lease.state_revision.saturating_add(1);
                        actions.notify_state_rev = Some(st.lease.state_revision);
                        actions.wake_lease_timer = true;

                        actions.audits.push((
                            caller.clone(),
                            AuditEventKind::LeaseAcquired {
                                channel_id: self.channel_id.clone(),
                                lease_id: lease_id.clone(),
                                mode: Some(LeaseMode::Takeover),
                                origin: LeaseOrigin::Explicit,
                                actor,
                            },
                        ));
                        let taken_event = AuditEventKind::LeaseTaken {
                            channel_id: self.channel_id.clone(),
                            lease_id: lease_id.clone(),
                            taker_session_id: caller.clone(),
                            previous_holder_session_id: prev_held.session_id.clone(),
                            actor,
                        };
                        actions.audits.push((caller.clone(), taken_event.clone()));
                        actions.audits.push((prev_held.session_id, taken_event));

                        let resp = LeaseAcquireResponse {
                            lease_id,
                            state: LeaseState::Held,
                            channel_id: self.channel_id.clone(),
                            control_epoch: new_epoch,
                            depth: Some(
                                u32::try_from(st.lease.return_stack.len().saturating_add(1))
                                    .unwrap_or(u32::MAX),
                            ),
                            expires_at_millis: Some(expires_at),
                        };
                        (resp, true, actions)
                    }
                }
            }
        };

        self.emit_post_actions(actions);
        Ok((resp, consumed_takeover))
    }

    pub(crate) fn has_lease_id(&self, lease_id: &LeaseId) -> bool {
        let st = self.lock_state();
        st.lease
            .held
            .as_ref()
            .is_some_and(|h| &h.lease_id == lease_id)
            || st.lease.pending.iter().any(|p| &p.lease_id == lease_id)
    }

    pub(crate) fn is_held_by(&self, session_id: &SessionId) -> bool {
        let st = self.lock_state();
        st.lease
            .held
            .as_ref()
            .is_some_and(|h| &h.session_id == session_id)
    }

    pub(crate) fn lease_renew(
        &self,
        caller: &SessionId,
        lease_id: &LeaseId,
        ttl_ms: Option<u64>,
    ) -> Result<LeaseRenewResponse> {
        let now = now_millis();
        let (resp, actions) = {
            let mut st = self.lock_state();
            if !st.lease.enabled {
                return Err(Error::LeaseUnsupported {
                    channel_id: self.channel_id.clone(),
                });
            }
            if st.state == ChannelState::Closed {
                return Err(Error::LeaseNotFound {
                    lease_id: lease_id.clone(),
                });
            }
            if let Some(pending) = st.lease.pending.iter().find(|p| &p.lease_id == lease_id) {
                if &pending.session_id == caller {
                    return Err(Error::LeaseNotHeld {
                        lease_id: lease_id.clone(),
                    });
                }
                return Err(Error::LeaseNotFound {
                    lease_id: lease_id.clone(),
                });
            }
            let Some(held) = st.lease.held.as_mut() else {
                return Err(Error::LeaseNotFound {
                    lease_id: lease_id.clone(),
                });
            };
            if &held.lease_id != lease_id || &held.session_id != caller {
                return Err(Error::LeaseNotFound {
                    lease_id: lease_id.clone(),
                });
            }
            let min_ttl = 3u64.saturating_mul(self.limits.ping_interval_ms);
            let effective_ttl = ttl_ms
                .unwrap_or(held.ttl_ms)
                .clamp(min_ttl, self.limits.max_lease_ttl_ms);
            let new_expires = now.saturating_add(effective_ttl);
            let mut actions = LeasePostActions::default();
            if held.origin == LeaseOrigin::Explicit {
                held.ttl_ms = effective_ttl;
                held.expires_at_millis = Some(new_expires);
                st.lease.state_revision = st.lease.state_revision.saturating_add(1);
                actions.notify_state_rev = Some(st.lease.state_revision);
                actions.wake_lease_timer = true;
            }
            (
                LeaseRenewResponse {
                    lease_id: lease_id.clone(),
                    expires_at_millis: new_expires,
                },
                actions,
            )
        };
        self.emit_post_actions(actions);
        Ok(resp)
    }

    pub(crate) async fn lease_release(
        &self,
        caller: &SessionId,
        lease_id: &LeaseId,
        restore: bool,
    ) -> Result<LeaseReleaseResponse> {
        enum ReleaseOutcome {
            Done(LeaseReleaseResponse, LeasePostActions),
            DrainToFree {
                drain_epoch: u64,
                demoted_id: Option<u64>,
                demoted_lease_aware: bool,
                demoted_up_ack_min_seq: u64,
                initial_actions: LeasePostActions,
            },
        }

        let outcome = {
            let mut st = self.lock_state();
            if !st.lease.enabled {
                return Err(Error::LeaseUnsupported {
                    channel_id: self.channel_id.clone(),
                });
            }
            if st.state == ChannelState::Closed {
                return Err(Error::LeaseNotFound {
                    lease_id: lease_id.clone(),
                });
            }

            if let Some(pos) = st
                .lease
                .pending
                .iter()
                .position(|p| &p.lease_id == lease_id)
            {
                let req = match st.lease.pending.get(pos) {
                    Some(p) if &p.session_id == caller => st.lease.pending.remove(pos),
                    _ => {
                        return Err(Error::LeaseNotFound {
                            lease_id: lease_id.clone(),
                        });
                    }
                };
                let mut actions = LeasePostActions::default();
                if let Some(req) = req {
                    actions.audits.push((
                        req.session_id,
                        AuditEventKind::LeaseEnded {
                            channel_id: self.channel_id.clone(),
                            lease_id: req.lease_id,
                            end_reason: LeaseEndReason::Cancelled,
                        },
                    ));
                    st.lease.state_revision = st.lease.state_revision.saturating_add(1);
                    actions.notify_state_rev = Some(st.lease.state_revision);
                    actions.wake_lease_timer = true;
                }
                ReleaseOutcome::Done(
                    LeaseReleaseResponse {
                        ok: true,
                        control_epoch: st.lease.control_epoch,
                    },
                    actions,
                )
            } else {
                let held_matches = st
                    .lease
                    .held
                    .as_ref()
                    .is_some_and(|h| &h.lease_id == lease_id && &h.session_id == caller);
                if !held_matches {
                    return Err(Error::LeaseNotFound {
                        lease_id: lease_id.clone(),
                    });
                }
                let Some(held) = st.lease.held.take() else {
                    return Err(Error::LeaseNotFound {
                        lease_id: lease_id.clone(),
                    });
                };

                let mut actions = LeasePostActions::default();
                actions.audits.push((
                    held.session_id.clone(),
                    AuditEventKind::LeaseEnded {
                        channel_id: self.channel_id.clone(),
                        lease_id: held.lease_id,
                        end_reason: LeaseEndReason::Released,
                    },
                ));

                let allow_restore = restore && held.origin == LeaseOrigin::Explicit;
                let restore_target = if allow_restore {
                    self.pop_live_restore_locked(&mut st)
                } else {
                    st.lease.return_stack.clear();
                    None
                };
                let pending_target = if restore_target.is_none() {
                    self.pop_live_pending_locked(&mut st)
                } else {
                    None
                };

                let now = now_millis();

                if restore_target.is_some() || pending_target.is_some() {
                    // Hand-over to another session: discard queued input immediately.
                    let (_, new_epoch, epoch_end_seq) = Self::end_epoch_handover_locked(&mut st);
                    let target_actor = restore_target
                        .as_ref()
                        .and_then(|e| e.actor)
                        .or_else(|| pending_target.as_ref().and_then(|p| p.actor));

                    self.demote_controller_locked(
                        &mut st,
                        LeaseRoleReason::Released,
                        new_epoch,
                        epoch_end_seq,
                        target_actor,
                        true,
                        &mut actions,
                    );

                    if let Some(entry) = restore_target {
                        self.cancel_session_pending_locked(
                            &mut st,
                            &entry.session_id,
                            LeaseEndReason::Cancelled,
                            &mut actions,
                        );
                        let new_lease_id = self.alloc_lease_id();
                        let (expires_at, implicit_att_id) = match entry.origin {
                            LeaseOrigin::Explicit => (Some(now.saturating_add(entry.ttl_ms)), None),
                            LeaseOrigin::Implicit => (None, entry.demoted_attachment_id),
                        };
                        st.lease.held = Some(HeldLease {
                            lease_id: new_lease_id.clone(),
                            session_id: entry.session_id.clone(),
                            origin: entry.origin,
                            actor: entry.actor,
                            note: entry.note,
                            ttl_ms: entry.ttl_ms,
                            acquired_at_millis: now,
                            expires_at_millis: expires_at,
                            implicit_attachment_id: implicit_att_id,
                        });

                        let upgraded = entry
                            .demoted_attachment_id
                            .and_then(|id| st.observers.remove(&id));
                        if let Some(mut obs) = upgraded {
                            let hello_written = obs.hello_written;
                            let cmd_tx = obs.cmd_tx.clone();
                            let win_notify = Arc::clone(&obs.window_notify);
                            obs.role = ChannelRole::Control;
                            obs.fenced_until_epoch = Some(new_epoch);
                            obs.demoted_unstacked_since = None;
                            obs.window_full_since = if obs.unacked_bytes >= self.limits.window_bytes
                            {
                                Some(tokio::time::Instant::now())
                            } else {
                                None
                            };
                            st.controller = Some(obs);
                            if hello_written {
                                actions.commands.push((
                                    cmd_tx,
                                    AttachmentCommand::RoleChanged {
                                        frame: ChannelControlFrame::Role {
                                            role: ChannelRole::Control,
                                            reason: LeaseRoleReason::Restored,
                                            control_epoch: new_epoch,
                                            up_next_seq: st.up_next_seq,
                                            epoch_end_seq: None,
                                            lease_id: Some(new_lease_id),
                                            actor: entry.actor,
                                        },
                                        final_up_ack: None,
                                    },
                                ));
                            }
                            actions.wake_windows.push(win_notify);
                            actions.wake_source = true;
                        } else {
                            Self::notify_session_lease_granted_locked(
                                &st,
                                &entry.session_id,
                                &new_lease_id,
                                new_epoch,
                                &mut actions,
                            );
                        }

                        actions.audits.push((
                            held.session_id.clone(),
                            AuditEventKind::LeasePassed {
                                channel_id: self.channel_id.clone(),
                                from_session_id: held.session_id.clone(),
                                to_session_id: entry.session_id.clone(),
                                reason: LeasePassReason::Restored,
                            },
                        ));
                        actions.audits.push((
                            entry.session_id.clone(),
                            AuditEventKind::LeasePassed {
                                channel_id: self.channel_id.clone(),
                                from_session_id: held.session_id,
                                to_session_id: entry.session_id,
                                reason: LeasePassReason::Restored,
                            },
                        ));
                        actions.wake_lease_timer = true;
                    } else if let Some(req) = pending_target {
                        self.install_granted_request_locked(
                            &mut st,
                            req,
                            &held.session_id,
                            now,
                            &mut actions,
                        );
                    }

                    self.unstack_and_evict_observers_locked(&mut st, &mut actions);
                    st.lease.state_revision = st.lease.state_revision.saturating_add(1);
                    actions.notify_state_rev = Some(st.lease.state_revision);
                    ReleaseOutcome::Done(
                        LeaseReleaseResponse {
                            ok: true,
                            control_epoch: new_epoch,
                        },
                        actions,
                    )
                } else if st.up_queue.is_empty() && st.in_flight_up_seq.is_none() {
                    // Release to free with nothing queued: finalize immediately.
                    let old_epoch = st.lease.control_epoch;
                    let epoch_end_seq = Self::compute_epoch_end_seq(&st);
                    st.lease.record_epoch_end(old_epoch, epoch_end_seq);
                    st.lease.control_epoch = st.lease.control_epoch.saturating_add(1);
                    let new_epoch = st.lease.control_epoch;

                    self.demote_controller_locked(
                        &mut st,
                        LeaseRoleReason::Released,
                        new_epoch,
                        epoch_end_seq,
                        None,
                        true,
                        &mut actions,
                    );
                    self.unstack_and_evict_observers_locked(&mut st, &mut actions);
                    st.lease.state_revision = st.lease.state_revision.saturating_add(1);
                    actions.notify_state_rev = Some(st.lease.state_revision);
                    actions.wake_lease_timer = true;
                    ReleaseOutcome::Done(
                        LeaseReleaseResponse {
                            ok: true,
                            control_epoch: new_epoch,
                        },
                        actions,
                    )
                } else {
                    // Release to free with queued/in-flight input: fence/demote controller
                    // immediately, then drain `up_queue` before ending the epoch.
                    let drain_epoch = st.lease.control_epoch;
                    st.lease.draining_free_epoch = Some(drain_epoch);
                    st.lease.draining_free_session = Some(caller.clone());
                    let mut demoted_id = None;
                    let mut demoted_lease_aware = false;
                    let mut demoted_up_ack_min_seq = 0;

                    if let Some(mut ctrl) = st.controller.take() {
                        demoted_id = Some(ctrl.id);
                        demoted_lease_aware = ctrl.lease_aware;
                        demoted_up_ack_min_seq = ctrl.up_ack_min_seq;
                        let win_notify = Arc::clone(&ctrl.window_notify);
                        ctrl.role = ChannelRole::Observe;
                        ctrl.fenced_until_epoch = Some(drain_epoch);
                        ctrl.window_full_since = None;
                        st.next_unstack_seq = st.next_unstack_seq.saturating_add(1);
                        ctrl.demoted_unstacked_since = Some(st.next_unstack_seq);
                        st.observers.insert(ctrl.id, ctrl);
                        actions.wake_windows.push(win_notify);
                        actions.wake_source = true;
                    }

                    self.unstack_and_evict_observers_locked(&mut st, &mut actions);
                    st.lease.state_revision = st.lease.state_revision.saturating_add(1);
                    actions.notify_state_rev = Some(st.lease.state_revision);
                    actions.wake_lease_timer = true;

                    ReleaseOutcome::DrainToFree {
                        drain_epoch,
                        demoted_id,
                        demoted_lease_aware,
                        demoted_up_ack_min_seq,
                        initial_actions: actions,
                    }
                }
            }
        };

        match outcome {
            ReleaseOutcome::Done(resp, actions) => {
                self.emit_post_actions(actions);
                Ok(resp)
            }
            ReleaseOutcome::DrainToFree {
                drain_epoch,
                demoted_id,
                demoted_lease_aware,
                demoted_up_ack_min_seq,
                initial_actions,
            } => {
                self.emit_post_actions(initial_actions);
                loop {
                    let notified = self.up_drain_notify.notified();
                    tokio::pin!(notified);
                    notified.as_mut().enable();

                    let finished = {
                        let mut st = self.lock_state();
                        if st.lease.draining_free_epoch != Some(drain_epoch) {
                            let epoch_end_seq = st
                                .lease
                                .find_epoch_end(drain_epoch)
                                .unwrap_or_else(|| Self::compute_epoch_end_seq(&st));
                            let finalized_epoch = drain_epoch.saturating_add(1);
                            let mut actions = LeasePostActions::default();

                            if let Some(att_id) = demoted_id {
                                if demoted_lease_aware {
                                    if let Some(obs) = st.observers.get_mut(&att_id) {
                                        if obs.fenced_until_epoch == Some(drain_epoch) {
                                            obs.fenced_until_epoch = Some(finalized_epoch);
                                        }
                                        if obs.hello_written {
                                            let final_up_ack =
                                                if epoch_end_seq > demoted_up_ack_min_seq {
                                                    Some(epoch_end_seq.saturating_sub(1))
                                                } else {
                                                    None
                                                };
                                            actions.commands.push((
                                                obs.cmd_tx.clone(),
                                                AttachmentCommand::RoleChanged {
                                                    frame: ChannelControlFrame::Role {
                                                        role: ChannelRole::Observe,
                                                        reason: LeaseRoleReason::Released,
                                                        control_epoch: finalized_epoch,
                                                        up_next_seq: st.up_next_seq,
                                                        epoch_end_seq: Some(epoch_end_seq),
                                                        lease_id: None,
                                                        actor: None,
                                                    },
                                                    final_up_ack,
                                                },
                                            ));
                                        }
                                    }
                                } else if let Some(obs) = st.observers.remove(&att_id) {
                                    actions.detaches.push(PendingDetach {
                                        detach_tx: obs.detach_tx,
                                        reason: ChannelDetachReason::ControlTaken {
                                            control_epoch: finalized_epoch,
                                            epoch_end_seq,
                                        },
                                        window_notify: obs.window_notify,
                                        session_id: obs.attaching_session_id,
                                        role: ChannelRole::Control,
                                    });
                                    actions.commands.push((
                                        obs.cmd_tx,
                                        AttachmentCommand::ControlTaken {
                                            control_epoch: finalized_epoch,
                                            epoch_end_seq,
                                        },
                                    ));
                                }
                            }

                            self.unstack_and_evict_observers_locked(&mut st, &mut actions);
                            let resp_epoch = if st.state == ChannelState::Closed {
                                st.lease.control_epoch
                            } else {
                                finalized_epoch
                            };
                            Some((
                                LeaseReleaseResponse {
                                    ok: true,
                                    control_epoch: resp_epoch,
                                },
                                actions,
                            ))
                        } else {
                            None
                        }
                    };

                    if let Some((resp, actions)) = finished {
                        self.emit_post_actions(actions);
                        return Ok(resp);
                    }
                    notified.await;
                }
            }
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
        lease_aware: bool,
        prior_control_epoch: Option<u64>,
    ) -> Result<ChannelAttachment> {
        let attached_at_millis = now_millis();
        let (
            id,
            initial_down_next_seq,
            initial_up_next_seq,
            detach_rx,
            window_notify,
            cmd_rx,
            post_actions,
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

            if st.lease.enabled && role == ChannelRole::Control {
                if st.lease.held.is_none() {
                    if let Some(drain_epoch) = st.lease.draining_free_epoch.take() {
                        let same_session = st.lease.draining_free_session.take().as_ref()
                            == Some(&attaching_session_id);
                        if !same_session {
                            Self::discard_up_queue_locked(&mut st);
                            let epoch_end_seq = Self::compute_epoch_end_seq(&st);
                            st.lease.record_epoch_end(drain_epoch, epoch_end_seq);
                            st.lease.control_epoch = st.lease.control_epoch.saturating_add(1);
                            st.lease.current_epoch_start_seq = st.up_next_seq;
                        }
                        actions.wake_up_drain = true;
                    } else {
                        Self::end_epoch_handover_locked(&mut st);
                    }
                    self.cancel_session_pending_locked(
                        &mut st,
                        &attaching_session_id,
                        LeaseEndReason::Cancelled,
                        &mut actions,
                    );
                    let lease_id = self.alloc_lease_id();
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
            (
                id,
                start_cursor,
                st.up_next_seq,
                detach_rx,
                window_notify,
                cmd_rx,
                actions,
            )
        };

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
