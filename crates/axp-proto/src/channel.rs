//! Channel and terminal profile wire-protocol payload types (RFC 0003).
use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::{
    ChannelId, ErrorDetail, LeaseActor, LeaseId, LeaseRoleReason, LeaseStateView, PendingLeaseView,
    ResourceRef, SessionId,
};

/// Length in bytes of the big-endian `u64` sequence header on binary channel frames.
pub const BINARY_FRAME_HEADER_LEN: usize = 8;

/// Role requested or granted when attaching to a channel.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "rkyv", allow(unsafe_code))]
#[cfg_attr(
    feature = "rkyv",
    derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)
)]
#[serde(rename_all = "snake_case")]
pub enum ChannelRole {
    /// Read-only observer attachment.
    Observe,
    /// Interactive controller attachment.
    Control,
}

/// Lifecycle state of a channel.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "rkyv", allow(unsafe_code))]
#[cfg_attr(
    feature = "rkyv",
    derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)
)]
#[serde(rename_all = "snake_case")]
pub enum ChannelState {
    /// Channel is open and accepting attachments.
    Open,
    /// Channel is closed.
    Closed,
}

/// Terminal reason explaining why a channel closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "rkyv", allow(unsafe_code))]
#[cfg_attr(
    feature = "rkyv",
    derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)
)]
#[serde(rename_all = "snake_case")]
pub enum ChannelCloseReason {
    /// Closed explicitly by a client request.
    Client,
    /// Underlying source ended normally (e.g. PTY process exited).
    SourceEnded,
    /// Owning session ended.
    SessionEnded,
    /// Authority was revoked.
    Revoked,
    /// Host or runtime was interrupted.
    Interrupted,
    /// Channel terminated due to an error.
    Error,
}

/// Direction of data flow on a channel.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "rkyv", allow(unsafe_code))]
#[cfg_attr(
    feature = "rkyv",
    derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)
)]
#[serde(rename_all = "snake_case")]
pub enum ChannelDirection {
    /// Server-to-client stream.
    Down,
    /// Client-to-server stream.
    Up,
}

/// Delivery semantics for a channel direction (`"reliable"` or `"latest"`).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "rkyv", allow(unsafe_code))]
#[cfg_attr(
    feature = "rkyv",
    derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)
)]
pub struct DeliveryClass(pub String);

impl DeliveryClass {
    /// Reliable, ordered delivery (`"reliable"`).
    #[must_use]
    pub fn reliable() -> Self {
        Self("reliable".to_owned())
    }

    /// Latest-value / lossy delivery (`"latest"`).
    #[must_use]
    pub fn latest() -> Self {
        Self("latest".to_owned())
    }

    /// Borrow the delivery class as a string slice.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Returns `true` if this delivery class is `"reliable"`.
    pub fn is_reliable(&self) -> bool {
        self.0 == "reliable"
    }

    /// Returns `true` if this delivery class is `"latest"`.
    pub fn is_latest(&self) -> bool {
        self.0 == "latest"
    }
}

/// Delivery specification for one channel direction.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "rkyv", allow(unsafe_code))]
#[cfg_attr(
    feature = "rkyv",
    derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)
)]
pub struct ChannelDirectionSpec {
    /// Delivery class for this direction.
    pub delivery: DeliveryClass,
}

/// Supported directions for a channel.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "rkyv", allow(unsafe_code))]
#[cfg_attr(
    feature = "rkyv",
    derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)
)]
pub struct ChannelDirections {
    /// Downstream (server-to-client) direction specification, if enabled.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub down: Option<ChannelDirectionSpec>,
    /// Upstream (client-to-server) direction specification, if enabled.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub up: Option<ChannelDirectionSpec>,
}

/// Transport binding offered or selected for a channel data plane.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "rkyv", allow(unsafe_code))]
#[cfg_attr(
    feature = "rkyv",
    derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)
)]
pub struct ChannelBindingSpec {
    /// Binding identifier (e.g. `"ws"`).
    pub binding: String,
    /// Optional HTTP path for the binding endpoint.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    /// Optional binding-specific parameters.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "rkyv", rkyv(with = crate::job::rkyv_json_opt::JsonOpt))]
    pub params: Option<serde_json::Value>,
}

impl ChannelBindingSpec {
    /// Convenience constructor for the WebSocket channel binding (`"ws"`).
    #[must_use]
    pub fn ws() -> Self {
        Self {
            binding: "ws".to_owned(),
            path: None,
            params: None,
        }
    }
}

/// Flow-control and liveness limits negotiated for a channel.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "rkyv", allow(unsafe_code))]
#[cfg_attr(
    feature = "rkyv",
    derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)
)]
pub struct ChannelLimits {
    /// Maximum binary frame payload size in bytes.
    pub max_frame_bytes: u64,
    /// Flow-control credit window in bytes.
    pub window_bytes: u64,
    /// Maximum number of queued/in-flight upstream frames.
    pub max_up_frames: u32,
    /// Server-side replay buffer capacity in bytes.
    pub replay_bytes: u64,
    /// Maximum concurrent observer attachments.
    pub max_observers: u32,
    /// Maximum time in milliseconds a controller may stall before disconnect.
    pub controller_stall_ms: u64,
    /// Keepalive ping interval in milliseconds.
    pub ping_interval_ms: u64,
    /// Maximum control-lease TTL in milliseconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_lease_ttl_ms: Option<u64>,
    /// Maximum control-lease stack depth.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_lease_depth: Option<u32>,
    /// Maximum concurrent pending lease requests.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_lease_requests: Option<u32>,
    /// Timeout in milliseconds for pending lease requests.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lease_request_timeout_ms: Option<u64>,
    /// Maximum lease takeovers allowed per minute.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_takeovers_per_minute: Option<u32>,
}

/// Metadata describing an active channel attachment.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "rkyv", allow(unsafe_code))]
#[cfg_attr(
    feature = "rkyv",
    derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)
)]
pub struct ChannelAttachmentInfo {
    /// Role of this attachment.
    pub role: ChannelRole,
    /// Milliseconds since the Unix epoch when the attachment was established.
    pub attached_at_millis: u64,
}

/// `channel.open` request.
#[derive(Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "rkyv", allow(unsafe_code))]
#[cfg_attr(
    feature = "rkyv",
    derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)
)]
pub struct ChannelOpenRequest {
    /// The session opening the channel.
    pub session_id: SessionId,
    /// Opaque capability token proving authority over the session.
    #[serde(default)]
    pub cap_token: String,
    /// Channel kind (e.g. `"terminal"`).
    pub kind: String,
    /// Optional target resource reference.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource: Option<ResourceRef>,
    /// Optional kind-specific parameters.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "rkyv", rkyv(with = crate::job::rkyv_json_opt::JsonOpt))]
    pub params: Option<serde_json::Value>,
    /// Preferred data-plane transport bindings in priority order.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub bindings: Vec<ChannelBindingSpec>,
    /// Optional client-supplied idempotency key scoped to `session_id`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub idempotency_key: Option<String>,
}

impl std::fmt::Debug for ChannelOpenRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ChannelOpenRequest")
            .field("session_id", &self.session_id)
            .field("cap_token", &"[REDACTED]")
            .field("kind", &self.kind)
            .field("resource", &self.resource)
            .field("params", &self.params)
            .field("bindings", &self.bindings)
            .field("idempotency_key", &self.idempotency_key)
            .finish()
    }
}

/// `channel.open` response.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "rkyv", allow(unsafe_code))]
#[cfg_attr(
    feature = "rkyv",
    derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)
)]
pub struct ChannelOpenResponse {
    /// Assigned channel identifier.
    pub channel_id: ChannelId,
    /// Channel kind (e.g. `"terminal"`).
    pub kind: String,
    /// Current channel state.
    pub state: ChannelState,
    /// Enabled directions and their delivery classes.
    pub directions: ChannelDirections,
    /// Selected data-plane transport binding.
    pub binding: ChannelBindingSpec,
    /// Negotiated flow-control and liveness limits.
    pub limits: ChannelLimits,
}

/// `channel.status` request.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "rkyv", allow(unsafe_code))]
#[cfg_attr(
    feature = "rkyv",
    derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)
)]
pub struct ChannelStatusRequest {
    /// The session querying channel status.
    pub session_id: SessionId,
    /// Opaque capability token proving authority over the session.
    #[serde(default)]
    pub cap_token: String,
    /// The channel to inspect.
    pub channel_id: ChannelId,
}

impl std::fmt::Debug for ChannelStatusRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ChannelStatusRequest")
            .field("session_id", &self.session_id)
            .field("cap_token", &"[REDACTED]")
            .field("channel_id", &self.channel_id)
            .finish()
    }
}

/// `channel.status` response (also used as an entry in `channel.list`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "rkyv", allow(unsafe_code))]
#[cfg_attr(
    feature = "rkyv",
    derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)
)]
pub struct ChannelStatusResponse {
    /// The channel identifier.
    pub channel_id: ChannelId,
    /// Channel kind (e.g. `"terminal"`).
    pub kind: String,
    /// Current channel state.
    pub state: ChannelState,
    /// Session that owns the channel.
    pub owner_session_id: SessionId,
    /// Currently active attachments.
    #[serde(default)]
    pub attachments: Vec<ChannelAttachmentInfo>,
    /// Latest downstream sequence number.
    pub down_seq: u64,
    /// Latest upstream sequence number.
    pub up_seq: u64,
    /// Terminal close reason when `state == ChannelState::Closed`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub close_reason: Option<ChannelCloseReason>,
    /// Optional kind-specific status detail.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "rkyv", rkyv(with = crate::job::rkyv_json_opt::JsonOpt))]
    pub detail: Option<serde_json::Value>,
    /// Current control-lease state, if `axp.lease` is active.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lease: Option<LeaseStateView>,
}

/// `channel.list` request.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "rkyv", allow(unsafe_code))]
#[cfg_attr(
    feature = "rkyv",
    derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)
)]
pub struct ChannelListRequest {
    /// The session listing channels.
    pub session_id: SessionId,
    /// Opaque capability token proving authority over the session.
    #[serde(default)]
    pub cap_token: String,
    /// Optional channel kind filter.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
}

impl std::fmt::Debug for ChannelListRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ChannelListRequest")
            .field("session_id", &self.session_id)
            .field("cap_token", &"[REDACTED]")
            .field("kind", &self.kind)
            .finish()
    }
}

/// `channel.list` response.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "rkyv", allow(unsafe_code))]
#[cfg_attr(
    feature = "rkyv",
    derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)
)]
pub struct ChannelListResponse {
    /// Matching channels visible to the session.
    #[serde(default)]
    pub entries: Vec<ChannelStatusResponse>,
}

/// `channel.close` request.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "rkyv", allow(unsafe_code))]
#[cfg_attr(
    feature = "rkyv",
    derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)
)]
pub struct ChannelCloseRequest {
    /// The session closing the channel.
    pub session_id: SessionId,
    /// Opaque capability token proving authority over the session.
    #[serde(default)]
    pub cap_token: String,
    /// The channel to close.
    pub channel_id: ChannelId,
}

impl std::fmt::Debug for ChannelCloseRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ChannelCloseRequest")
            .field("session_id", &self.session_id)
            .field("cap_token", &"[REDACTED]")
            .field("channel_id", &self.channel_id)
            .finish()
    }
}

/// `channel.close` response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "rkyv", allow(unsafe_code))]
#[cfg_attr(
    feature = "rkyv",
    derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)
)]
pub struct ChannelCloseResponse {
    /// Whether the channel is closed.
    pub ok: bool,
}

/// `channel.attach_ticket` request: mint a short-lived, single-use data-plane attach ticket.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "rkyv", allow(unsafe_code))]
#[cfg_attr(
    feature = "rkyv",
    derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)
)]
pub struct ChannelAttachTicketRequest {
    /// The session requesting the attach ticket.
    pub session_id: SessionId,
    /// Opaque capability token proving authority over the session.
    #[serde(default)]
    pub cap_token: String,
    /// The channel to attach to.
    pub channel_id: ChannelId,
    /// Requested attachment role (`observe` or `control`).
    pub role: ChannelRole,
}

impl std::fmt::Debug for ChannelAttachTicketRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ChannelAttachTicketRequest")
            .field("session_id", &self.session_id)
            .field("cap_token", &"[REDACTED]")
            .field("channel_id", &self.channel_id)
            .field("role", &self.role)
            .finish()
    }
}

/// `channel.attach_ticket` response.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "rkyv", allow(unsafe_code))]
#[cfg_attr(
    feature = "rkyv",
    derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)
)]
pub struct ChannelAttachTicketResponse {
    /// Opaque single-use attach ticket.
    pub ticket: String,
    /// Milliseconds since the Unix epoch when the ticket expires.
    pub expires_at_millis: u64,
}

impl std::fmt::Debug for ChannelAttachTicketResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ChannelAttachTicketResponse")
            .field("ticket", &"[REDACTED]")
            .field("expires_at_millis", &self.expires_at_millis)
            .finish()
    }
}

/// Encode a binary channel frame with an 8-byte big-endian sequence number prefix.
#[must_use]
pub fn encode_binary_frame(seq: u64, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(BINARY_FRAME_HEADER_LEN + payload.len());
    out.extend_from_slice(&seq.to_be_bytes());
    out.extend_from_slice(payload);
    out
}

/// Decode a binary channel frame into `(seq, payload)`. Returns `None` if `frame.len() < 8`.
#[must_use]
pub fn decode_binary_frame(frame: &[u8]) -> Option<(u64, &[u8])> {
    if frame.len() < BINARY_FRAME_HEADER_LEN {
        return None;
    }
    let (header, payload) = frame.split_at(BINARY_FRAME_HEADER_LEN);
    let seq = u64::from_be_bytes(header.try_into().ok()?);
    Some((seq, payload))
}

/// POSIX signal name sent over a terminal channel control frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "rkyv", allow(unsafe_code))]
#[cfg_attr(
    feature = "rkyv",
    derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)
)]
#[serde(rename_all = "UPPERCASE")]
pub enum TerminalSignal {
    /// `SIGINT`
    Int,
    /// `SIGTERM`
    Term,
    /// `SIGHUP`
    Hup,
    /// `SIGQUIT`
    Quit,
    /// `SIGKILL`
    Kill,
}

/// JSON text control frame exchanged over a channel data-plane connection.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "rkyv", allow(unsafe_code))]
#[cfg_attr(
    feature = "rkyv",
    derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)
)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ChannelControlFrame {
    /// Initial handshake frame sent by the server upon attachment.
    Hello {
        /// The attached channel identifier.
        channel_id: ChannelId,
        /// The granted attachment role.
        role: ChannelRole,
        /// Next downstream sequence number the server will send.
        down_next_seq: u64,
        /// Next upstream sequence number the server expects.
        up_next_seq: u64,
        /// Negotiated flow-control and liveness limits.
        limits: ChannelLimits,
        /// Current control epoch, if `axp.lease` is active.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        control_epoch: Option<u64>,
        /// Last upstream sequence number from the prior control epoch.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        prior_epoch_end_seq: Option<u64>,
        /// Whether the prior epoch's end sequence is unknown.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        prior_epoch_unknown: Option<bool>,
        /// Active lease identifier for this attachment, if any.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        lease_id: Option<LeaseId>,
        /// Pending lease requests on this channel.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pending: Option<Vec<PendingLeaseView>>,
    },
    /// Flow-control acknowledgement for a direction up to `seq`.
    Ack {
        /// Direction being acknowledged.
        dir: ChannelDirection,
        /// Cumulative acknowledged sequence number.
        seq: u64,
    },
    /// Terminal end-of-channel notification.
    End {
        /// Reason the channel ended.
        close_reason: ChannelCloseReason,
        /// Optional kind-specific end detail.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[cfg_attr(feature = "rkyv", rkyv(with = crate::job::rkyv_json_opt::JsonOpt))]
        detail: Option<serde_json::Value>,
    },
    /// Structured protocol error frame.
    Error(ErrorDetail),
    /// Terminal resize control message (controller -> server).
    Resize {
        /// Upstream sequence number for ordering.
        seq: u64,
        /// New terminal width in columns.
        cols: u16,
        /// New terminal height in rows.
        rows: u16,
    },
    /// Terminal signal control message (controller -> server).
    Signal {
        /// Upstream sequence number for ordering.
        seq: u64,
        /// Signal name to deliver.
        name: TerminalSignal,
    },
    /// Role change notification sent by the server when control-lease ownership shifts.
    Role {
        /// New attachment role.
        role: ChannelRole,
        /// Reason for the role change.
        reason: LeaseRoleReason,
        /// New monotonic control epoch.
        control_epoch: u64,
        /// Next upstream sequence number expected in the new epoch.
        up_next_seq: u64,
        /// Final upstream sequence number of the previous epoch, if known.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        epoch_end_seq: Option<u64>,
        /// Lease identifier associated with the new role, if any.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        lease_id: Option<LeaseId>,
        /// Actor kind associated with the new holder, if any.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        actor: Option<LeaseActor>,
    },
    /// Client acknowledgement of a `Role` transition.
    RoleAck {
        /// Control epoch being acknowledged.
        control_epoch: u64,
    },
    /// Notification to the current controller that another session requested control.
    LeaseRequest {
        /// Optional actor kind of the requester.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        actor: Option<LeaseActor>,
        /// Optional human-readable note from the requester.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        note: Option<String>,
        /// Expiration timestamp of the request in milliseconds since the Unix epoch.
        expires_at_millis: u64,
    },
    /// Notification to a pending requester that its lease was granted.
    LeaseGranted {
        /// Granted lease identifier.
        lease_id: LeaseId,
        /// Control epoch for the granted lease.
        control_epoch: u64,
        /// Next upstream sequence number expected from the new controller.
        up_next_seq: u64,
    },
    /// Forward-compatible catch-all for unknown control frame types.
    #[serde(other)]
    Unknown,
}

/// Optional parameters for opening a `"terminal"` channel (`axp.terminal` profile).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "rkyv", allow(unsafe_code))]
#[cfg_attr(
    feature = "rkyv",
    derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)
)]
pub struct TerminalOpenParams {
    /// Command and arguments to spawn in the PTY; defaults to the session shell if omitted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub argv: Option<Vec<String>>,
    /// Working directory within the workspace.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cwd: Option<String>,
    /// Additional environment variables for the PTY process.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub env: Option<BTreeMap<String, String>>,
    /// Initial terminal width in columns.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cols: Option<u16>,
    /// Initial terminal height in rows.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rows: Option<u16>,
    /// `TERM` environment variable value (e.g. `"xterm-256color"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub term: Option<String>,
}

/// Cursor position and visibility in a terminal screen snapshot.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "rkyv", allow(unsafe_code))]
#[cfg_attr(
    feature = "rkyv",
    derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)
)]
pub struct TerminalCursor {
    /// Zero-based cursor row.
    pub row: u16,
    /// Zero-based cursor column.
    pub col: u16,
    /// Whether the cursor is currently visible.
    pub visible: bool,
}

/// Rendered terminal screen snapshot (`axp.terminal` profile).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "rkyv", allow(unsafe_code))]
#[cfg_attr(
    feature = "rkyv",
    derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)
)]
pub struct TerminalScreenSnapshot {
    /// Terminal width in columns.
    pub cols: u16,
    /// Terminal height in rows.
    pub rows: u16,
    /// Current cursor state.
    pub cursor: TerminalCursor,
    /// Whether the terminal is currently on the alternate screen buffer.
    pub alternate_screen: bool,
    /// Visible screen lines (top to bottom).
    pub lines: Vec<String>,
    /// Optional window title set by escape sequences.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    /// Downstream sequence number reflected by this snapshot.
    pub down_seq: u64,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ErrorKind;

    #[test]
    fn binary_frame_encode_decode_round_trips() {
        let encoded = encode_binary_frame(42, b"hello");
        assert_eq!(encoded.len(), BINARY_FRAME_HEADER_LEN + 5);
        assert_eq!(&encoded[..8], &42u64.to_be_bytes());
        assert_eq!(
            decode_binary_frame(&encoded),
            Some((42, b"hello".as_slice()))
        );

        let empty = encode_binary_frame(0, b"");
        assert_eq!(decode_binary_frame(&empty), Some((0, b"".as_slice())));
    }

    #[test]
    fn binary_frame_decode_rejects_short_frames() {
        assert_eq!(decode_binary_frame(&[]), None);
        assert_eq!(decode_binary_frame(&[1, 2, 3, 4, 5, 6, 7]), None);
    }

    #[test]
    fn terminal_signal_serializes_uppercase() {
        assert_eq!(
            serde_json::to_string(&TerminalSignal::Int).unwrap(),
            r#""INT""#
        );
        assert_eq!(
            serde_json::to_string(&TerminalSignal::Term).unwrap(),
            r#""TERM""#
        );
        assert_eq!(
            serde_json::to_string(&TerminalSignal::Hup).unwrap(),
            r#""HUP""#
        );
        assert_eq!(
            serde_json::to_string(&TerminalSignal::Quit).unwrap(),
            r#""QUIT""#
        );
        assert_eq!(
            serde_json::to_string(&TerminalSignal::Kill).unwrap(),
            r#""KILL""#
        );
        let parsed: TerminalSignal = serde_json::from_str(r#""INT""#).unwrap();
        assert_eq!(parsed, TerminalSignal::Int);
    }

    #[test]
    fn channel_control_frame_round_trips_and_handles_error_and_unknown() {
        let limits = ChannelLimits {
            max_frame_bytes: 65_536,
            window_bytes: 262_144,
            max_up_frames: 256,
            replay_bytes: 1_048_576,

            max_observers: 4,
            controller_stall_ms: 10_000,
            ping_interval_ms: 15_000,
            max_lease_ttl_ms: Some(60_000),
            max_lease_depth: Some(4),
            max_lease_requests: Some(2),
            lease_request_timeout_ms: Some(15_000),
            max_takeovers_per_minute: Some(3),
        };
        let frames = [
            ChannelControlFrame::Hello {
                channel_id: ChannelId("ch_1".into()),
                role: ChannelRole::Control,
                down_next_seq: 1,
                up_next_seq: 1,
                limits,
                control_epoch: Some(1),
                prior_epoch_end_seq: Some(0),
                prior_epoch_unknown: Some(false),
                lease_id: Some(LeaseId("l_1".into())),
                pending: Some(vec![]),
            },
            ChannelControlFrame::Ack {
                dir: ChannelDirection::Down,
                seq: 10,
            },
            ChannelControlFrame::End {
                close_reason: ChannelCloseReason::SourceEnded,
                detail: Some(serde_json::json!({"exit_code": 0})),
            },
            ChannelControlFrame::Resize {
                seq: 2,
                cols: 120,
                rows: 40,
            },
            ChannelControlFrame::Signal {
                seq: 3,
                name: TerminalSignal::Int,
            },
            ChannelControlFrame::Role {
                role: ChannelRole::Observe,
                reason: LeaseRoleReason::Takeover,
                control_epoch: 2,
                up_next_seq: 1,
                epoch_end_seq: Some(3),
                lease_id: Some(LeaseId("l_2".into())),
                actor: Some(LeaseActor::Human),
            },
            ChannelControlFrame::RoleAck { control_epoch: 2 },
            ChannelControlFrame::LeaseRequest {
                actor: Some(LeaseActor::Human),
                note: Some("need control".into()),
                expires_at_millis: 20_000,
            },
            ChannelControlFrame::LeaseGranted {
                lease_id: LeaseId("l_3".into()),
                control_epoch: 3,
                up_next_seq: 1,
            },
        ];

        for frame in frames {
            let json = serde_json::to_string(&frame).unwrap();
            let back: ChannelControlFrame = serde_json::from_str(&json).unwrap();
            assert_eq!(frame, back);
        }

        let err_frame = ChannelControlFrame::Error(ErrorDetail {
            kind: ErrorKind::Forbidden,
            retryable: false,
            retry_after_ms: None,
            field_path: None,
            details: Some(serde_json::json!({"reason": "read_only"})),
        });
        let err_json = serde_json::to_string(&err_frame).unwrap();
        let err_val: serde_json::Value = serde_json::from_str(&err_json).unwrap();
        assert_eq!(err_val["type"], "error");
        assert_eq!(err_val["kind"], "forbidden");
        let err_back: ChannelControlFrame = serde_json::from_str(&err_json).unwrap();
        assert_eq!(err_frame, err_back);

        let unknown: ChannelControlFrame =
            serde_json::from_str(r#"{"type":"future_control","foo":123}"#).unwrap();
        assert_eq!(unknown, ChannelControlFrame::Unknown);
    }

    #[test]
    fn debug_redacts_cap_token_and_ticket() {
        let open_req = ChannelOpenRequest {
            session_id: SessionId("s_1".into()),
            cap_token: "secret_cap_1".into(),
            kind: "terminal".into(),
            resource: None,
            params: None,
            bindings: vec![ChannelBindingSpec::ws()],
            idempotency_key: None,
        };
        let s = format!("{open_req:?}");
        assert!(s.contains("[REDACTED]"));
        assert!(!s.contains("secret_cap_1"));

        let status_req = ChannelStatusRequest {
            session_id: SessionId("s_1".into()),
            cap_token: "secret_cap_2".into(),
            channel_id: ChannelId("ch_1".into()),
        };
        let s = format!("{status_req:?}");
        assert!(s.contains("[REDACTED]"));
        assert!(!s.contains("secret_cap_2"));

        let list_req = ChannelListRequest {
            session_id: SessionId("s_1".into()),
            cap_token: "secret_cap_3".into(),
            kind: Some("terminal".into()),
        };
        let s = format!("{list_req:?}");
        assert!(s.contains("[REDACTED]"));
        assert!(!s.contains("secret_cap_3"));

        let close_req = ChannelCloseRequest {
            session_id: SessionId("s_1".into()),
            cap_token: "secret_cap_4".into(),
            channel_id: ChannelId("ch_1".into()),
        };
        let s = format!("{close_req:?}");
        assert!(s.contains("[REDACTED]"));
        assert!(!s.contains("secret_cap_4"));

        let ticket_req = ChannelAttachTicketRequest {
            session_id: SessionId("s_1".into()),
            cap_token: "secret_cap_5".into(),
            channel_id: ChannelId("ch_1".into()),
            role: ChannelRole::Observe,
        };
        let s = format!("{ticket_req:?}");
        assert!(s.contains("[REDACTED]"));
        assert!(!s.contains("secret_cap_5"));

        let ticket_resp = ChannelAttachTicketResponse {
            ticket: "secret_ticket_6".into(),
            expires_at_millis: 1_700_000_030_000,
        };
        let s = format!("{ticket_resp:?}");
        assert!(s.contains("[REDACTED]"));
        assert!(!s.contains("secret_ticket_6"));
    }
}
