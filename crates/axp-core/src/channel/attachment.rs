//! Channel attachment handles, upstream writer, and data-plane event types.

use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use std::time::Duration;

use axp_proto::{
    ChannelCloseReason, ChannelControlFrame, ChannelId, ChannelLimits, ChannelRole, ChannelState,
    SessionId,
};
use bytes::Bytes;
use tokio::sync::{Notify, mpsc, oneshot, watch};

use super::{
    Channel, ChannelLimitsPolicy, DownFrame, QueuedUpItem, QueuedUpKind, TerminalControl,
    touch_session,
};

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
    /// Non-lease-aware controller was displaced by a lease change (WebSocket close `1008`).
    ControlTaken {
        /// New control epoch after the hand-over.
        control_epoch: u64,
        /// One past the highest upstream sequence number applied in the prior epoch.
        epoch_end_seq: u64,
    },
    /// Unstacked demoted attachment evicted to enforce `max_observers` (WebSocket close `1008`).
    ObserverLimit,
    /// Attachment was explicitly detached or closed locally.
    Closed,
}

/// Asynchronous host-to-attachment command delivered to a live attachment's transport task.
#[derive(Debug, Clone, PartialEq)]
pub enum AttachmentCommand {
    /// Attachment's role changed in place (`control` <-> `observe`); transport
    /// should flush `final_up_ack` (if `Some`) before sending `frame`, then
    /// enforce the `role_ack` timeout.
    RoleChanged {
        /// The `role` control frame to deliver on the WebSocket.
        frame: ChannelControlFrame,
        /// Final `ack(up, seq)` to emit before the `role` frame when downgrading.
        final_up_ack: Option<u64>,
    },
    /// Notification to the current controller that another session requested control.
    LeaseRequest(ChannelControlFrame),
    /// Notification to an observer attachment that its session now holds the lease.
    LeaseGranted(ChannelControlFrame),
    /// Non-lease-aware controller was displaced; send `control_taken` error and close `1008`.
    ControlTaken {
        /// New control epoch after the hand-over.
        control_epoch: u64,
        /// One past the highest upstream sequence number applied in the prior epoch.
        epoch_end_seq: u64,
    },
    /// Unstacked demoted attachment exceeded `max_observers`; send `resource_limit` and close `1008`.
    EvictObserver,
}

/// Snapshot produced by [`ChannelAttachment::build_and_mark_hello`].
#[derive(Debug, Clone, PartialEq)]
pub struct HelloSnapshot {
    /// Initial `hello` control frame constructed from live channel state.
    pub frame: ChannelControlFrame,
    /// Whether `frame.role` differs from the attach-requested role, requiring
    /// `role_ack` for `control_epoch` within `2 * ping_interval_ms`.
    pub needs_role_ack: bool,
    /// Current `control_epoch` at the moment `hello` was built (`0` if not lease-managed).
    pub control_epoch: u64,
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
        /// Highest sequence number fully applied to the source within this attachment's
        /// current epoch/ack scope, if any.
        ack_seq: Option<u64>,
    },
    /// The frame arrived while the attachment was fenced pending `role_ack` and was
    /// silently discarded without advancing `up_next_seq` or sending an `ack`.
    Fenced,
    /// The queued frame was discarded on a hand-over to another session before reaching the source.
    Discarded,
    /// Applying the frame failed partway; the channel was closed with `Error` and
    /// `detail.last_applied_seq`.
    SourceFailed {
        /// Highest upstream sequence number fully applied before the failure, if any.
        last_applied_seq: Option<u64>,
    },
}

/// Result of validating and enqueueing an upstream frame onto a channel's FIFO writer.
#[derive(Debug)]
pub enum UpEnqueueOutcome {
    /// Frame was accepted and queued on the channel's FIFO `up` writer;
    /// await the receiver to observe the apply outcome.
    Queued(oneshot::Receiver<UpApplyOutcome>),
    /// Frame had `seq < up_next_seq` and was already received; acknowledge
    /// `ack_seq` (if `Some`) without re-applying.
    Duplicate {
        /// Highest sequence number fully applied to the source within this attachment's
        /// current epoch/ack scope, if any.
        ack_seq: Option<u64>,
    },
    /// Frame arrived while the attachment was fenced pending `role_ack` and was
    /// silently discarded.
    Fenced,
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
    /// Upstream queue or input window is full (WebSocket close `1013`).
    #[error("upstream input window or queue is full (up_next_seq={up_next_seq})")]
    UpWindowFull {
        /// Next upstream sequence number the server expects on reconnect.
        up_next_seq: u64,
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
    attaching_session_id: SessionId,
    detach_rx: watch::Receiver<Option<ChannelDetachReason>>,
    detached: Arc<AtomicBool>,
}

impl std::fmt::Debug for ChannelUpWriter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ChannelUpWriter")
            .field("channel_id", &self.channel.channel_id)
            .field("id", &self.id)
            .field("role", &self.current_role())
            .field("attaching_session_id", &self.attaching_session_id)
            .finish()
    }
}

impl ChannelUpWriter {
    fn is_detached(&self) -> bool {
        self.detached.load(Ordering::Acquire) || self.detach_rx.borrow().is_some()
    }

    /// Current live role of this attachment (`Control` or `Observe`).
    #[must_use]
    pub fn current_role(&self) -> ChannelRole {
        self.channel
            .attachment_role(self.id)
            .unwrap_or(ChannelRole::Observe)
    }

    fn touch_activity(&self) {
        touch_session(&self.channel.sessions, &self.attaching_session_id);
        if self.attaching_session_id != self.channel.owner_session_id {
            touch_session(&self.channel.sessions, &self.channel.owner_session_id);
        }
    }

    /// Synchronously validate and enqueue a sequenced upstream data frame (`up`
    /// direction) onto the channel's FIFO writer without blocking.
    ///
    /// Advances `up_next_seq` atomically on enqueue so that once accepted, the
    /// frame is guaranteed to apply even if this controller disconnects before
    /// the source write completes (unless discarded on a hand-over to another
    /// session). Returns [`UpFrameError::UpWindowFull`] without advancing
    /// `up_next_seq` if the input window or queue is full.
    pub fn try_enqueue_up_data(
        &self,
        seq: u64,
        payload: Bytes,
    ) -> std::result::Result<UpEnqueueOutcome, UpFrameError> {
        if self.is_detached() {
            return Err(UpFrameError::Detached);
        }
        let payload_bytes = payload.len() as u64;
        if payload_bytes > self.channel.limits.max_frame_bytes {
            return Err(UpFrameError::TooLarge {
                len: payload.len(),
                max: self.channel.limits.max_frame_bytes,
            });
        }
        self.try_enqueue_up_item(seq, QueuedUpKind::Data(payload), payload_bytes)
    }

    /// Synchronously validate and enqueue a sequenced upstream source control
    /// frame (`resize` or `signal`) onto the channel's FIFO writer without
    /// blocking.
    pub fn try_enqueue_up_control(
        &self,
        seq: u64,
        ctrl: TerminalControl,
    ) -> std::result::Result<UpEnqueueOutcome, UpFrameError> {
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
        self.try_enqueue_up_item(seq, QueuedUpKind::Control(ctrl), 0)
    }

    fn try_enqueue_up_item(
        &self,
        seq: u64,
        kind: QueuedUpKind,
        payload_bytes: u64,
    ) -> std::result::Result<UpEnqueueOutcome, UpFrameError> {
        let outcome = {
            let mut st = self.channel.lock_state();
            if st.state == ChannelState::Closed {
                return Err(UpFrameError::ChannelClosed);
            }

            if let Some(ctrl) = st.controller.as_ref().filter(|c| c.id == self.id) {
                if ctrl.fenced_until_epoch.is_some() {
                    return Ok(UpEnqueueOutcome::Fenced);
                }
                let up_ack_min_seq = ctrl.up_ack_min_seq;
                if seq > st.up_next_seq {
                    return Err(UpFrameError::Malformed {
                        reason: format!(
                            "upstream seq {seq} skips ahead of expected {}",
                            st.up_next_seq
                        ),
                    });
                }
                if seq < st.up_next_seq {
                    let ack_seq = st.last_applied_seq.filter(|&s| s >= up_ack_min_seq);
                    return Ok(UpEnqueueOutcome::Duplicate { ack_seq });
                }
                let queued_bytes = st.up_queued_bytes.saturating_add(st.restored_input_bytes());
                if st.up_queued_frames >= self.channel.limits.max_up_frames
                    || (queued_bytes > 0
                        && queued_bytes.saturating_add(payload_bytes)
                            > self.channel.limits.window_bytes)
                {
                    return Err(UpFrameError::UpWindowFull {
                        up_next_seq: st.up_next_seq,
                    });
                }
                st.up_next_seq = st.up_next_seq.saturating_add(1);
                st.up_queued_bytes = st.up_queued_bytes.saturating_add(payload_bytes);
                st.up_queued_frames = st.up_queued_frames.saturating_add(1);
                let (ack_tx, ack_rx) = oneshot::channel();
                st.up_queue.push_back(QueuedUpItem {
                    seq,
                    attachment_id: self.id,
                    kind,
                    payload_bytes,
                    ack_tx,
                });
                Ok(UpEnqueueOutcome::Queued(ack_rx))
            } else if let Some(obs) = st.observers.get(&self.id) {
                if obs.fenced_until_epoch.is_some() {
                    return Ok(UpEnqueueOutcome::Fenced);
                }
                return Err(UpFrameError::ReadOnly);
            } else {
                return Err(UpFrameError::Detached);
            }
        };

        self.channel.up_wake.notify_one();
        if matches!(outcome, Ok(UpEnqueueOutcome::Queued(_))) {
            self.touch_activity();
        }
        outcome
    }

    /// Apply a sequenced upstream data frame (`up` direction) in strict `seq` order.
    pub async fn apply_up_data(
        &self,
        seq: u64,
        payload: Bytes,
    ) -> std::result::Result<UpApplyOutcome, UpFrameError> {
        match self.try_enqueue_up_data(seq, payload)? {
            UpEnqueueOutcome::Duplicate { ack_seq } => Ok(UpApplyOutcome::Duplicate { ack_seq }),
            UpEnqueueOutcome::Fenced => Ok(UpApplyOutcome::Fenced),
            UpEnqueueOutcome::Queued(ack_rx) => {
                ack_rx.await.map_err(|_| UpFrameError::ChannelClosed)
            }
        }
    }

    /// Apply a sequenced upstream source control frame (`resize` or `signal`) in
    /// the same sequence space as upstream data frames.
    pub async fn apply_up_control(
        &self,
        seq: u64,
        ctrl: TerminalControl,
    ) -> std::result::Result<UpApplyOutcome, UpFrameError> {
        match self.try_enqueue_up_control(seq, ctrl)? {
            UpEnqueueOutcome::Duplicate { ack_seq } => Ok(UpApplyOutcome::Duplicate { ack_seq }),
            UpEnqueueOutcome::Fenced => Ok(UpApplyOutcome::Fenced),
            UpEnqueueOutcome::Queued(ack_rx) => {
                ack_rx.await.map_err(|_| UpFrameError::ChannelClosed)
            }
        }
    }
}

/// Live data-plane attachment handle returned by [`AxpRuntime::attach_channel`](crate::AxpRuntime::attach_channel).
///
/// Dropping this handle automatically detaches it from the channel, immediately
/// freeing the controller slot (if `Control` on an unmanaged or implicit lease),
/// waking the source reader pump, and recording [`AuditEventKind::ChannelDetached`].
pub struct ChannelAttachment {
    pub(crate) channel: Arc<Channel>,
    pub(crate) id: u64,
    pub(crate) attach_requested_role: ChannelRole,
    pub(crate) lease_aware: bool,
    pub(crate) prior_control_epoch: Option<u64>,
    pub(crate) attaching_session_id: SessionId,
    pub(crate) attached_at_millis: u64,
    pub(crate) initial_down_next_seq: u64,
    pub(crate) initial_up_next_seq: u64,
    pub(crate) detach_rx: watch::Receiver<Option<ChannelDetachReason>>,
    pub(crate) window_notify: Arc<Notify>,
    pub(crate) cmd_rx: Option<mpsc::UnboundedReceiver<AttachmentCommand>>,
    pub(crate) detached: Arc<AtomicBool>,
    pub(crate) ended: bool,
}

impl std::fmt::Debug for ChannelAttachment {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ChannelAttachment")
            .field("channel_id", &self.channel.channel_id)
            .field("id", &self.id)
            .field("role", &self.current_role())
            .field("lease_aware", &self.lease_aware)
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

    /// Current live role of this attachment (`Control` or `Observe`).
    #[must_use]
    pub fn role(&self) -> ChannelRole {
        self.current_role()
    }

    /// Current live role of this attachment (`Control` or `Observe`).
    #[must_use]
    pub fn current_role(&self) -> ChannelRole {
        self.channel
            .attachment_role(self.id)
            .unwrap_or(self.attach_requested_role)
    }

    /// Whether the attaching session negotiated `axp.lease`.
    #[must_use]
    pub fn is_lease_aware(&self) -> bool {
        self.lease_aware
    }

    /// Whether the underlying channel is lease-managed.
    #[must_use]
    pub fn is_lease_managed(&self) -> bool {
        self.channel.is_lease_managed()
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
        self.channel
            .limits
            .to_proto_limits_for(self.channel.is_lease_managed())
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

    /// Current `up_next_seq` on the channel.
    #[must_use]
    pub fn current_up_next_seq(&self) -> u64 {
        self.channel.lock_state().up_next_seq
    }

    /// Build the initial `hello` control frame from live channel state, mark
    /// `hello_written = true` so subsequent transitions deliver [`AttachmentCommand`]s,
    /// and report whether `role_ack` is required (when pre-`hello` takeovers changed
    /// the attachment's role relative to attach).
    #[must_use]
    pub fn build_and_mark_hello(&self, prior_control_epoch: Option<u64>) -> HelloSnapshot {
        let mut st = self.channel.lock_state();
        let lease_managed = st.lease.enabled;
        let control_epoch = st.lease.control_epoch;
        let up_next_seq = st.up_next_seq;
        let (prior_epoch_end_seq, prior_epoch_unknown) = if lease_managed {
            match prior_control_epoch {
                Some(pe) if pe < control_epoch => match st.lease.find_epoch_end(pe) {
                    Some(end_seq) => (Some(end_seq), None),
                    None => (None, Some(true)),
                },
                _ => (None, None),
            }
        } else {
            (None, None)
        };

        let epoch_start_seq = st.lease.current_epoch_start_seq;
        let (actual_role, down_next_seq, needs_role_ack) =
            if let Some(ctrl) = st.controller.as_mut().filter(|c| c.id == self.id) {
                ctrl.hello_written = true;
                let mismatch = lease_managed && ChannelRole::Control != ctrl.attach_requested_role;
                if mismatch {
                    ctrl.fenced_until_epoch = Some(control_epoch);
                } else {
                    ctrl.fenced_until_epoch = None;
                    ctrl.up_ack_min_seq = if ctrl.lease_aware { epoch_start_seq } else { 0 };
                }
                (ChannelRole::Control, ctrl.cursor, mismatch)
            } else if let Some(obs) = st.observers.get_mut(&self.id) {
                obs.hello_written = true;
                let mismatch = lease_managed && ChannelRole::Observe != obs.attach_requested_role;
                if mismatch {
                    obs.fenced_until_epoch = Some(control_epoch);
                } else {
                    obs.fenced_until_epoch = None;
                    obs.up_ack_min_seq = if obs.lease_aware { epoch_start_seq } else { 0 };
                }
                (ChannelRole::Observe, obs.cursor, mismatch)
            } else {
                (
                    self.attach_requested_role,
                    self.initial_down_next_seq,
                    false,
                )
            };

        let (lease_id, pending) = if lease_managed && actual_role == ChannelRole::Control {
            (
                st.lease.held.as_ref().map(|h| h.lease_id.clone()),
                Some(st.lease.project_pending(&self.attaching_session_id)),
            )
        } else {
            (None, None)
        };

        let frame = ChannelControlFrame::Hello {
            channel_id: self.channel.channel_id.clone(),
            role: actual_role,
            down_next_seq,
            up_next_seq,
            limits: self.channel.limits.to_proto_limits_for(lease_managed),
            control_epoch: lease_managed.then_some(control_epoch),
            prior_epoch_end_seq,
            prior_epoch_unknown,
            lease_id,
            pending,
        };

        HelloSnapshot {
            frame,
            needs_role_ack,
            control_epoch: if lease_managed { control_epoch } else { 0 },
        }
    }

    /// Construct the initial `hello` control frame for this attachment using the
    /// `control_epoch` supplied at attach time.
    #[must_use]
    pub fn hello_frame(&self) -> ChannelControlFrame {
        self.build_and_mark_hello(self.prior_control_epoch).frame
    }

    /// Acknowledge a role transition (or changed `hello`) for `control_epoch`.
    ///
    /// Clears `fenced_until_epoch` when `control_epoch` matches the pending fence
    /// and resets `up_ack_min_seq` to `up_next_seq` when currently `Control`.
    /// Returns `true` if a matching pending fence was cleared; stale or unmatched
    /// epochs are ignored and return `false`.
    pub fn ack_role(&self, control_epoch: u64) -> bool {
        let mut st = self.channel.lock_state();
        let up_next_seq = st.up_next_seq;
        if let Some(ctrl) = st.controller.as_mut().filter(|c| c.id == self.id) {
            if ctrl.fenced_until_epoch != Some(control_epoch) {
                return false;
            }
            ctrl.fenced_until_epoch = None;
            ctrl.up_ack_min_seq = up_next_seq;
            return true;
        }
        if let Some(obs) = st.observers.get_mut(&self.id) {
            if obs.fenced_until_epoch != Some(control_epoch) {
                return false;
            }
            obs.fenced_until_epoch = None;
            return true;
        }
        false
    }

    /// Take ownership of the host-to-attachment command receiver so callers can
    /// poll it independently of `&mut self` (e.g. alongside `next_down_frame`).
    pub fn take_command_rx(&mut self) -> Option<mpsc::UnboundedReceiver<AttachmentCommand>> {
        self.cmd_rx.take()
    }

    /// Receive the next host-to-attachment command (`RoleChanged`, `LeaseRequest`,
    /// `LeaseGranted`, `ControlTaken`, or `EvictObserver`).
    pub async fn recv_command(&mut self) -> Option<AttachmentCommand> {
        self.cmd_rx.as_mut()?.recv().await
    }

    /// Derive a cloneable upstream writer handle for applying `up` frames
    /// concurrently with downstream reads.
    #[must_use]
    pub fn up_writer(&self) -> ChannelUpWriter {
        ChannelUpWriter {
            channel: Arc::clone(&self.channel),
            id: self.id,
            attaching_session_id: self.attaching_session_id.clone(),
            detach_rx: self.detach_rx.clone(),
            detached: Arc::clone(&self.detached),
        }
    }

    /// Synchronously validate and enqueue a sequenced upstream data frame (`up`
    /// direction) onto the channel's FIFO writer without blocking.
    pub fn try_enqueue_up_data(
        &self,
        seq: u64,
        payload: Bytes,
    ) -> std::result::Result<UpEnqueueOutcome, UpFrameError> {
        self.up_writer().try_enqueue_up_data(seq, payload)
    }

    /// Synchronously validate and enqueue a sequenced upstream source control
    /// frame (`resize` or `signal`) onto the channel's FIFO writer without
    /// blocking.
    pub fn try_enqueue_up_control(
        &self,
        seq: u64,
        ctrl: TerminalControl,
    ) -> std::result::Result<UpEnqueueOutcome, UpFrameError> {
        self.up_writer().try_enqueue_up_control(seq, ctrl)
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
            Yield {
                event: DownEvent,
                wake_source: bool,
            },
            WaitOpen,
            WaitWindow(Option<tokio::time::Instant>),
            DetachNow {
                reason: ChannelDetachReason,
                actions: super::LeasePostActions,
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

                let is_ctrl = if st.controller.as_ref().is_some_and(|c| c.id == self.id) {
                    Some(true)
                } else if st.observers.contains_key(&self.id) {
                    Some(false)
                } else {
                    None
                };

                if let Some(is_ctrl) = is_ctrl {
                    let (cursor, unacked_bytes) = {
                        let att = if is_ctrl {
                            st.controller.as_ref()
                        } else {
                            st.observers.get(&self.id)
                        };
                        match att {
                            Some(a) => (a.cursor, a.unacked_bytes),
                            None => (next_seq, 0),
                        }
                    };

                    if cursor < earliest_seq {
                        let removed = if is_ctrl {
                            st.controller.take()
                        } else {
                            st.observers.remove(&self.id)
                        };
                        if let Some(att) = removed {
                            let reason = ChannelDetachReason::SlowConsumer {
                                earliest_seq,
                                latest_seq,
                            };
                            let actions = self.channel.on_attachment_removed_locked(
                                &mut st,
                                att,
                                is_ctrl,
                                reason.clone(),
                            );
                            Step::DetachNow { reason, actions }
                        } else {
                            Step::Yield {
                                event: DownEvent::Detached(ChannelDetachReason::SlowConsumer {
                                    earliest_seq,
                                    latest_seq,
                                }),
                                wake_source: false,
                            }
                        }
                    } else if cursor < next_seq {
                        if unacked_bytes < self.channel.limits.window_bytes {
                            match st.ring.read_one_from(cursor) {
                                Ok(Some(frame)) => {
                                    let frame_len = frame.payload.len() as u64;
                                    let att_opt = if is_ctrl {
                                        st.controller.as_mut()
                                    } else {
                                        st.observers.get_mut(&self.id)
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
                                    Step::Yield {
                                        event: DownEvent::Data(frame),
                                        wake_source: is_ctrl,
                                    }
                                }
                                Ok(None) => Step::WaitOpen,
                                Err((e_seq, l_seq)) => {
                                    let removed = if is_ctrl {
                                        st.controller.take()
                                    } else {
                                        st.observers.remove(&self.id)
                                    };
                                    let reason = ChannelDetachReason::SlowConsumer {
                                        earliest_seq: e_seq,
                                        latest_seq: l_seq,
                                    };
                                    if let Some(att) = removed {
                                        let actions = self.channel.on_attachment_removed_locked(
                                            &mut st,
                                            att,
                                            is_ctrl,
                                            reason.clone(),
                                        );
                                        Step::DetachNow { reason, actions }
                                    } else {
                                        Step::Yield {
                                            event: DownEvent::Detached(reason),
                                            wake_source: false,
                                        }
                                    }
                                }
                            }
                        } else if is_ctrl {
                            let now = tokio::time::Instant::now();
                            let deadline = st.controller.as_mut().map(|c| {
                                let since = *c.window_full_since.get_or_insert(now);
                                since
                                    + Duration::from_millis(self.channel.limits.controller_stall_ms)
                            });
                            if let Some(dl) = deadline {
                                if now >= dl {
                                    let reason = ChannelDetachReason::SlowConsumer {
                                        earliest_seq,
                                        latest_seq,
                                    };
                                    if let Some(att) = st.controller.take() {
                                        let actions = self.channel.on_attachment_removed_locked(
                                            &mut st,
                                            att,
                                            true,
                                            reason.clone(),
                                        );
                                        Step::DetachNow { reason, actions }
                                    } else {
                                        Step::Yield {
                                            event: DownEvent::Detached(reason),
                                            wake_source: false,
                                        }
                                    }
                                } else {
                                    Step::WaitWindow(Some(dl))
                                }
                            } else {
                                Step::WaitWindow(None)
                            }
                        } else {
                            Step::WaitWindow(None)
                        }
                    } else if chan_state == ChannelState::Closed {
                        Step::Yield {
                            event: DownEvent::End {
                                close_reason: close_reason
                                    .unwrap_or(ChannelCloseReason::SourceEnded),
                                detail,
                            },
                            wake_source: false,
                        }
                    } else if is_ctrl && unacked_bytes >= self.channel.limits.window_bytes {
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
                                    let actions = self.channel.on_attachment_removed_locked(
                                        &mut st,
                                        att,
                                        true,
                                        reason.clone(),
                                    );
                                    Step::DetachNow { reason, actions }
                                } else {
                                    Step::Yield {
                                        event: DownEvent::Detached(reason),
                                        wake_source: false,
                                    }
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
                } else {
                    let reason = self
                        .detach_rx
                        .borrow()
                        .clone()
                        .unwrap_or(ChannelDetachReason::Closed);
                    Step::Yield {
                        event: DownEvent::Detached(reason),
                        wake_source: false,
                    }
                }
            };

            match step {
                Step::Yield { event, wake_source } => {
                    if wake_source && matches!(event, DownEvent::Data(_)) {
                        self.channel.source_resume_notify.notify_waiters();
                    }
                    if matches!(event, DownEvent::End { .. } | DownEvent::Detached(_)) {
                        self.ended = true;
                    }
                    return event;
                }
                Step::DetachNow { reason, actions } => {
                    self.detached.store(true, Ordering::Release);
                    self.ended = true;
                    self.channel.emit_post_actions(actions);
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
            let (att_opt, is_ctrl) =
                if let Some(ctrl) = st.controller.as_mut().filter(|c| c.id == self.id) {
                    (Some(ctrl), true)
                } else {
                    (st.observers.get_mut(&self.id), false)
                };
            let Some(att) = att_opt else {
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
            (has_room, has_room && is_ctrl)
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

    /// Explicitly detach this attachment, freeing the controller slot (unless
    /// backed by an explicit lease, which keeps control until TTL expiry), waking
    /// the source reader pump, and recording [`AuditEventKind::ChannelDetached`].
    pub fn detach(&self) {
        if self.detached.swap(true, Ordering::AcqRel) {
            return;
        }
        let actions = {
            let mut st = self.channel.lock_state();
            if let Some(ctrl) = st.controller.take_if(|c| c.id == self.id) {
                Some(self.channel.on_attachment_removed_locked(
                    &mut st,
                    ctrl,
                    true,
                    ChannelDetachReason::Closed,
                ))
            } else {
                st.observers.remove(&self.id).map(|obs| {
                    self.channel.on_attachment_removed_locked(
                        &mut st,
                        obs,
                        false,
                        ChannelDetachReason::Closed,
                    )
                })
            }
        };
        if let Some(actions) = actions {
            self.channel.emit_post_actions(actions);
        }
    }
}

impl Drop for ChannelAttachment {
    fn drop(&mut self) {
        self.detach();
    }
}
