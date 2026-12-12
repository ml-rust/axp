//! Control-lease profile wire-protocol payload types (`axp.lease`, RFC 0004).
use serde::{Deserialize, Serialize};

use crate::{ChannelId, LeaseId, SessionId};

/// Mode requested when acquiring a control lease.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "rkyv", allow(unsafe_code))]
#[cfg_attr(
    feature = "rkyv",
    derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)
)]
#[serde(rename_all = "snake_case")]
pub enum LeaseMode {
    /// Acquire only if the channel currently has no active lease.
    IfFree,
    /// Request control from the current holder (may enter `Pending`).
    Request,
    /// Forcibly take control from the current holder.
    Takeover,
}

/// Lifecycle state of a control lease.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "rkyv", allow(unsafe_code))]
#[cfg_attr(
    feature = "rkyv",
    derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)
)]
#[serde(rename_all = "snake_case")]
pub enum LeaseState {
    /// The lease is currently held.
    Held,
    /// The lease request is pending handoff from the current holder.
    Pending,
    /// The lease has ended.
    Ended,
}

/// Summary status of a channel's control lease.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "rkyv", allow(unsafe_code))]
#[cfg_attr(
    feature = "rkyv",
    derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)
)]
#[serde(rename_all = "snake_case")]
pub enum LeaseStatus {
    /// No active lease is held on the channel.
    Free,
    /// An active lease is held on the channel.
    Held,
}

/// How a control lease was established.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "rkyv", allow(unsafe_code))]
#[cfg_attr(
    feature = "rkyv",
    derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)
)]
#[serde(rename_all = "snake_case")]
pub enum LeaseOrigin {
    /// Acquired via an explicit `lease.acquire` call.
    Explicit,
    /// Established implicitly (e.g. upon channel open/attach).
    Implicit,
}

/// Kind of actor holding or requesting a control lease.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "rkyv", allow(unsafe_code))]
#[cfg_attr(
    feature = "rkyv",
    derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)
)]
#[serde(rename_all = "snake_case")]
pub enum LeaseActor {
    /// Human operator.
    Human,
    /// Automated agent.
    Agent,
}

/// Reason a control lease ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "rkyv", allow(unsafe_code))]
#[cfg_attr(
    feature = "rkyv",
    derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)
)]
#[serde(rename_all = "snake_case")]
pub enum LeaseEndReason {
    /// Explicitly released by the holder.
    Released,
    /// Lease TTL elapsed without renewal.
    Expired,
    /// Taken over by another session.
    Taken,
    /// Holder session ended.
    SessionEnded,
    /// Underlying channel closed.
    ChannelClosed,
    /// Pending lease request was cancelled.
    Cancelled,
}

/// Reason a channel attachment's role changed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "rkyv", allow(unsafe_code))]
#[cfg_attr(
    feature = "rkyv",
    derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)
)]
#[serde(rename_all = "snake_case")]
pub enum LeaseRoleReason {
    /// Role changed due to a lease takeover.
    Takeover,
    /// Role changed because the lease was released.
    Released,
    /// Role restored to a prior holder.
    Restored,
}

/// Reason a control lease was passed between sessions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "rkyv", allow(unsafe_code))]
#[cfg_attr(
    feature = "rkyv",
    derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)
)]
#[serde(rename_all = "snake_case")]
pub enum LeasePassReason {
    /// Control was restored to a prior holder.
    Restored,
    /// Control was granted to a pending requester.
    Granted,
}

/// Relation of a lease holder or requester to the viewing session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "rkyv", allow(unsafe_code))]
#[cfg_attr(
    feature = "rkyv",
    derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)
)]
#[serde(rename_all = "snake_case")]
pub enum LeaseHolderRelation {
    /// The viewing session itself.
    #[serde(rename = "self")]
    SelfHolder,
    /// Another session.
    Other,
}

/// Public view of a pending lease request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "rkyv", allow(unsafe_code))]
#[cfg_attr(
    feature = "rkyv",
    derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)
)]
pub struct PendingLeaseView {
    /// Relation of the requester to the viewing session.
    pub holder: LeaseHolderRelation,
    /// Optional actor kind of the requester.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actor: Option<LeaseActor>,
    /// Optional human-readable note.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    /// Expiration timestamp in milliseconds since the Unix epoch.
    pub expires_at_millis: u64,
}

/// Public view of a channel's current control-lease state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "rkyv", allow(unsafe_code))]
#[cfg_attr(
    feature = "rkyv",
    derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)
)]
pub struct LeaseStateView {
    /// Whether the channel is free or held.
    pub status: LeaseStatus,
    /// Current monotonic control epoch.
    pub control_epoch: u64,
    /// Relation of the current holder to the viewing session, if held.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub holder: Option<LeaseHolderRelation>,
    /// Optional actor kind of the current holder.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actor: Option<LeaseActor>,
    /// Optional human-readable note.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    /// How the current lease was established.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub origin: Option<LeaseOrigin>,
    /// Acquisition timestamp in milliseconds since the Unix epoch.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub acquired_at_millis: Option<u64>,
    /// Expiration timestamp in milliseconds since the Unix epoch.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at_millis: Option<u64>,
    /// Current lease stack depth.
    pub depth: u32,
    /// Pending lease requests.
    #[serde(default)]
    pub pending: Vec<PendingLeaseView>,
}

/// `lease.acquire` request.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "rkyv", allow(unsafe_code))]
#[cfg_attr(
    feature = "rkyv",
    derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)
)]
pub struct LeaseAcquireRequest {
    /// The session acquiring the lease.
    pub session_id: SessionId,
    /// Optional capability token proving authority over `session_id`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cap_token: Option<String>,
    /// Target channel identifier.
    pub channel_id: ChannelId,
    /// Acquisition mode.
    pub mode: LeaseMode,
    /// Requested lease TTL in milliseconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ttl_ms: Option<u64>,
    /// Optional actor kind.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actor: Option<LeaseActor>,
    /// Optional human-readable note.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

impl std::fmt::Debug for LeaseAcquireRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LeaseAcquireRequest")
            .field("session_id", &self.session_id)
            .field("cap_token", &self.cap_token.as_ref().map(|_| "[REDACTED]"))
            .field("channel_id", &self.channel_id)
            .field("mode", &self.mode)
            .field("ttl_ms", &self.ttl_ms)
            .field("actor", &self.actor)
            .field("note", &self.note)
            .finish()
    }
}

/// `lease.acquire` response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "rkyv", allow(unsafe_code))]
#[cfg_attr(
    feature = "rkyv",
    derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)
)]
pub struct LeaseAcquireResponse {
    /// Assigned lease identifier.
    pub lease_id: LeaseId,
    /// Resulting lease state.
    pub state: LeaseState,
    /// Target channel identifier.
    pub channel_id: ChannelId,
    /// Control epoch associated with the lease.
    pub control_epoch: u64,
    /// Current lease stack depth, if applicable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub depth: Option<u32>,
    /// Expiration timestamp in milliseconds since the Unix epoch, if applicable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at_millis: Option<u64>,
}

/// `lease.renew` request.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "rkyv", allow(unsafe_code))]
#[cfg_attr(
    feature = "rkyv",
    derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)
)]
pub struct LeaseRenewRequest {
    /// The session renewing the lease.
    pub session_id: SessionId,
    /// Optional capability token proving authority over `session_id`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cap_token: Option<String>,
    /// Lease identifier to renew.
    pub lease_id: LeaseId,
    /// Requested new TTL in milliseconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ttl_ms: Option<u64>,
}

impl std::fmt::Debug for LeaseRenewRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LeaseRenewRequest")
            .field("session_id", &self.session_id)
            .field("cap_token", &self.cap_token.as_ref().map(|_| "[REDACTED]"))
            .field("lease_id", &self.lease_id)
            .field("ttl_ms", &self.ttl_ms)
            .finish()
    }
}

/// `lease.renew` response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "rkyv", allow(unsafe_code))]
#[cfg_attr(
    feature = "rkyv",
    derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)
)]
pub struct LeaseRenewResponse {
    /// Renewed lease identifier.
    pub lease_id: LeaseId,
    /// Updated expiration timestamp in milliseconds since the Unix epoch.
    pub expires_at_millis: u64,
}

/// `lease.release` request.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "rkyv", allow(unsafe_code))]
#[cfg_attr(
    feature = "rkyv",
    derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)
)]
pub struct LeaseReleaseRequest {
    /// The session releasing the lease.
    pub session_id: SessionId,
    /// Optional capability token proving authority over `session_id`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cap_token: Option<String>,
    /// Lease identifier to release.
    pub lease_id: LeaseId,
    /// Whether to restore control to the previous holder on the lease stack.
    #[serde(default)]
    pub restore: bool,
}

impl std::fmt::Debug for LeaseReleaseRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LeaseReleaseRequest")
            .field("session_id", &self.session_id)
            .field("cap_token", &self.cap_token.as_ref().map(|_| "[REDACTED]"))
            .field("lease_id", &self.lease_id)
            .field("restore", &self.restore)
            .finish()
    }
}

/// `lease.release` response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "rkyv", allow(unsafe_code))]
#[cfg_attr(
    feature = "rkyv",
    derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)
)]
pub struct LeaseReleaseResponse {
    /// Whether the release succeeded.
    pub ok: bool,
    /// Resulting control epoch.
    pub control_epoch: u64,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lease_holder_relation_wire_names() {
        assert_eq!(
            serde_json::to_string(&LeaseHolderRelation::SelfHolder).unwrap(),
            "\"self\""
        );
        assert_eq!(
            serde_json::to_string(&LeaseHolderRelation::Other).unwrap(),
            "\"other\""
        );
        assert_eq!(
            serde_json::from_str::<LeaseHolderRelation>("\"self\"").unwrap(),
            LeaseHolderRelation::SelfHolder
        );
        assert_eq!(
            serde_json::from_str::<LeaseHolderRelation>("\"other\"").unwrap(),
            LeaseHolderRelation::Other
        );
    }

    #[test]
    fn lease_request_debug_redacts_cap_token() {
        let acq = LeaseAcquireRequest {
            session_id: SessionId("s_1".into()),
            cap_token: Some("secret_tok".into()),
            channel_id: ChannelId("ch_1".into()),
            mode: LeaseMode::Takeover,
            ttl_ms: Some(30_000),
            actor: Some(LeaseActor::Human),
            note: Some("debugging".into()),
        };
        let acq_dbg = format!("{acq:?}");
        assert!(!acq_dbg.contains("secret_tok"));
        assert!(acq_dbg.contains("[REDACTED]"));

        let ren = LeaseRenewRequest {
            session_id: SessionId("s_1".into()),
            cap_token: Some("secret_tok".into()),
            lease_id: LeaseId("l_1".into()),
            ttl_ms: Some(60_000),
        };
        let ren_dbg = format!("{ren:?}");
        assert!(!ren_dbg.contains("secret_tok"));
        assert!(ren_dbg.contains("[REDACTED]"));

        let rel = LeaseReleaseRequest {
            session_id: SessionId("s_1".into()),
            cap_token: Some("secret_tok".into()),
            lease_id: LeaseId("l_1".into()),
            restore: false,
        };
        let rel_dbg = format!("{rel:?}");
        assert!(!rel_dbg.contains("secret_tok"));
        assert!(rel_dbg.contains("[REDACTED]"));
    }

    #[test]
    fn lease_release_request_restore_defaults_false() {
        let json = r#"{"session_id":"s_1","lease_id":"l_1"}"#;
        let req: LeaseReleaseRequest = serde_json::from_str(json).unwrap();
        assert!(!req.restore);
        assert_eq!(req.cap_token, None);
    }

    #[test]
    fn lease_types_serde_round_trip() {
        let state_view = LeaseStateView {
            status: LeaseStatus::Held,
            control_epoch: 3,
            holder: Some(LeaseHolderRelation::SelfHolder),
            actor: Some(LeaseActor::Agent),
            note: Some("running".into()),
            origin: Some(LeaseOrigin::Explicit),
            acquired_at_millis: Some(1_000),
            expires_at_millis: Some(31_000),
            depth: 1,
            pending: vec![PendingLeaseView {
                holder: LeaseHolderRelation::Other,
                actor: Some(LeaseActor::Human),
                note: Some("need access".into()),
                expires_at_millis: 15_000,
            }],
        };
        let json = serde_json::to_string(&state_view).unwrap();
        let back: LeaseStateView = serde_json::from_str(&json).unwrap();
        assert_eq!(state_view, back);

        let acq_resp = LeaseAcquireResponse {
            lease_id: LeaseId("l_1".into()),
            state: LeaseState::Held,
            channel_id: ChannelId("ch_1".into()),
            control_epoch: 1,
            depth: Some(1),
            expires_at_millis: Some(30_000),
        };
        let json = serde_json::to_string(&acq_resp).unwrap();
        let back: LeaseAcquireResponse = serde_json::from_str(&json).unwrap();
        assert_eq!(acq_resp, back);

        let ren_resp = LeaseRenewResponse {
            lease_id: LeaseId("l_1".into()),
            expires_at_millis: 60_000,
        };
        let json = serde_json::to_string(&ren_resp).unwrap();
        let back: LeaseRenewResponse = serde_json::from_str(&json).unwrap();
        assert_eq!(ren_resp, back);

        let rel_resp = LeaseReleaseResponse {
            ok: true,
            control_epoch: 2,
        };
        let json = serde_json::to_string(&rel_resp).unwrap();
        let back: LeaseReleaseResponse = serde_json::from_str(&json).unwrap();
        assert_eq!(rel_resp, back);
    }
}
