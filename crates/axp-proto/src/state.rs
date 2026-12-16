//! Read-only host state request, response, subscription, and presence types
//! (`state.list`, `state.read`, `state.read_batch`, `state.subscribe`).
use serde::{Deserialize, Serialize};

use crate::SessionId;

/// Well-known host state URI for cooperative desktop/UI presence.
///
/// Hosts publish a [`HostPresence`] JSON payload here so agents can observe
/// when a human is actively interacting with the shared UI and yield writes.
pub const HOST_PRESENCE_URI: &str = "state://host/presence";

/// Metadata summary for one host state resource returned by `state.list`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "rkyv", allow(unsafe_code))]
#[cfg_attr(
    feature = "rkyv",
    derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)
)]
#[non_exhaustive]
pub struct StateSummary {
    /// Unique resource URI (e.g. `"state://project/mesh"`).
    pub uri: String,
    /// Media type of the serialized state payload (e.g. `"application/json"`).
    pub content_type: String,
    /// Monotonic revision number incremented on each state update.
    pub revision: u64,
}

impl StateSummary {
    #[must_use]
    pub fn new(uri: impl Into<String>, content_type: impl Into<String>, revision: u64) -> Self {
        Self {
            uri: uri.into(),
            content_type: content_type.into(),
            revision,
        }
    }
}

/// Full host state entry returned by `state.read`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct StateEntry {
    /// Unique resource URI.
    pub uri: String,
    /// Media type of the serialized state payload.
    pub content_type: String,
    /// Monotonic revision number incremented on each state update.
    pub revision: u64,
    /// JSON value stored for this resource.
    pub value: serde_json::Value,
}

impl StateEntry {
    #[must_use]
    pub fn new(
        uri: impl Into<String>,
        content_type: impl Into<String>,
        revision: u64,
        value: serde_json::Value,
    ) -> Self {
        Self {
            uri: uri.into(),
            content_type: content_type.into(),
            revision,
            value,
        }
    }
}

/// `state.list` request — session-scoped, optionally filtered by URI prefix.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "rkyv", allow(unsafe_code))]
#[cfg_attr(
    feature = "rkyv",
    derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)
)]
#[non_exhaustive]
pub struct StateListRequest {
    /// Live session identifier.
    pub session_id: SessionId,
    /// Opaque capability token proving authority over the session.
    pub cap_token: String,
    /// Optional URI prefix filter.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prefix: Option<String>,
}

impl StateListRequest {
    #[must_use]
    pub fn new(session_id: SessionId, cap_token: impl Into<String>) -> Self {
        Self {
            session_id,
            cap_token: cap_token.into(),
            prefix: None,
        }
    }

    #[must_use]
    pub fn with_prefix(mut self, prefix: impl Into<String>) -> Self {
        self.prefix = Some(prefix.into());
        self
    }
}

impl std::fmt::Debug for StateListRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StateListRequest")
            .field("session_id", &self.session_id)
            .field("cap_token", &"[REDACTED]")
            .field("prefix", &self.prefix)
            .finish()
    }
}

/// `state.list` response containing matching state summaries.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "rkyv", allow(unsafe_code))]
#[cfg_attr(
    feature = "rkyv",
    derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)
)]
#[non_exhaustive]
pub struct StateListResponse {
    /// State summaries ordered by URI.
    pub entries: Vec<StateSummary>,
}

impl StateListResponse {
    #[must_use]
    pub fn new(entries: Vec<StateSummary>) -> Self {
        Self { entries }
    }
}

/// `state.read` request — reads one host state entry by URI.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "rkyv", allow(unsafe_code))]
#[cfg_attr(
    feature = "rkyv",
    derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)
)]
#[non_exhaustive]
pub struct StateReadRequest {
    /// Live session identifier.
    pub session_id: SessionId,
    /// Opaque capability token proving authority over the session.
    pub cap_token: String,
    /// Resource URI to read.
    pub uri: String,
}

impl StateReadRequest {
    #[must_use]
    pub fn new(
        session_id: SessionId,
        cap_token: impl Into<String>,
        uri: impl Into<String>,
    ) -> Self {
        Self {
            session_id,
            cap_token: cap_token.into(),
            uri: uri.into(),
        }
    }
}

impl std::fmt::Debug for StateReadRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StateReadRequest")
            .field("session_id", &self.session_id)
            .field("cap_token", &"[REDACTED]")
            .field("uri", &self.uri)
            .finish()
    }
}

/// `state.read` response is the full [`StateEntry`].
pub type StateReadResponse = StateEntry;

/// `state.read_batch` request — reads multiple host state entries by URI.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "rkyv", allow(unsafe_code))]
#[cfg_attr(
    feature = "rkyv",
    derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)
)]
#[non_exhaustive]
pub struct StateReadBatchRequest {
    /// Live session identifier.
    pub session_id: SessionId,
    /// Opaque capability token proving authority over the session.
    pub cap_token: String,
    /// Resource URIs to read.
    pub uris: Vec<String>,
}

impl StateReadBatchRequest {
    #[must_use]
    pub fn new(session_id: SessionId, cap_token: impl Into<String>, uris: Vec<String>) -> Self {
        Self {
            session_id,
            cap_token: cap_token.into(),
            uris,
        }
    }
}

impl std::fmt::Debug for StateReadBatchRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StateReadBatchRequest")
            .field("session_id", &self.session_id)
            .field("cap_token", &"[REDACTED]")
            .field("uris", &self.uris)
            .finish()
    }
}

/// `state.read_batch` response — state entries keyed by URI.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct StateReadBatchResponse {
    /// Full state entries keyed by resource URI.
    pub entries: std::collections::BTreeMap<String, StateReadResponse>,
}

impl StateReadBatchResponse {
    #[must_use]
    pub fn new(entries: std::collections::BTreeMap<String, StateReadResponse>) -> Self {
        Self { entries }
    }
}

/// Active actor reported on [`HOST_PRESENCE_URI`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "rkyv", allow(unsafe_code))]
#[cfg_attr(
    feature = "rkyv",
    derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)
)]
#[non_exhaustive]
#[serde(rename_all = "snake_case")]
pub enum HostActor {
    /// A human user is actively interacting with the host application.
    Human,
    /// An agent is executing a foreground action on the host application.
    Agent,
    /// Neither a human nor an agent is actively manipulating the host.
    Idle,
    /// Unrecognized actor from a newer protocol version.
    #[serde(other)]
    Unknown,
}

/// Cooperative host presence snapshot stored at [`HOST_PRESENCE_URI`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "rkyv", allow(unsafe_code))]
#[cfg_attr(
    feature = "rkyv",
    derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)
)]
#[non_exhaustive]
pub struct HostPresence {
    /// Currently active actor (`human`, `agent`, or `idle`).
    pub actor: HostActor,
    /// Whether the host is currently busy with an active interaction.
    pub busy: bool,
    /// Milliseconds since the Unix epoch when presence last changed.
    pub updated_at_millis: u64,
    /// Optional short human-readable reason (e.g. `"dragging slider"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

impl HostPresence {
    #[must_use]
    pub fn new(actor: HostActor, busy: bool, updated_at_millis: u64) -> Self {
        Self {
            actor,
            busy,
            updated_at_millis,
            reason: None,
        }
    }

    #[must_use]
    pub fn with_reason(mut self, reason: impl Into<String>) -> Self {
        self.reason = Some(reason.into());
        self
    }
}

/// Kind of mutation emitted on a `state.subscribe` SSE stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "rkyv", allow(unsafe_code))]
#[cfg_attr(
    feature = "rkyv",
    derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)
)]
#[non_exhaustive]
#[serde(rename_all = "snake_case")]
pub enum StateChangeKind {
    /// A state URI was inserted or updated.
    Updated,
    /// A state URI was removed.
    Removed,
    /// Unrecognized state change kind from a newer protocol version.
    #[serde(other)]
    Unknown,
}

/// Monotonically sequenced state change notification emitted on `GET <base>/state/subscribe`.
///
/// Carries metadata (`seq`, `uri`, `revision`, `kind`) rather than full state payloads so
/// streams remain compact; subscribers pull full values on demand via `state.read`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "rkyv", allow(unsafe_code))]
#[cfg_attr(
    feature = "rkyv",
    derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)
)]
#[non_exhaustive]
pub struct StateChangeEvent {
    /// Strictly monotonic per-runtime sequence number (also sent as SSE `id:`).
    pub seq: u64,
    /// Resource URI that changed.
    pub uri: String,
    /// Media type of the updated resource (`None` when `kind == Removed`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content_type: Option<String>,
    /// Per-URI revision after this change.
    pub revision: u64,
    /// Whether the resource was updated or removed.
    pub kind: StateChangeKind,
    /// Milliseconds since the Unix epoch when the change occurred.
    pub ts_millis: u64,
}

impl StateChangeEvent {
    #[must_use]
    pub fn new(
        seq: u64,
        uri: impl Into<String>,
        revision: u64,
        kind: StateChangeKind,
        ts_millis: u64,
    ) -> Self {
        Self {
            seq,
            uri: uri.into(),
            content_type: None,
            revision,
            kind,
            ts_millis,
        }
    }

    #[must_use]
    pub fn with_content_type(mut self, content_type: impl Into<String>) -> Self {
        self.content_type = Some(content_type.into());
        self
    }
}

/// `state.subscribe` SSE request parameters — session-scoped, optionally filtered by URI prefix.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "rkyv", allow(unsafe_code))]
#[cfg_attr(
    feature = "rkyv",
    derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)
)]
#[non_exhaustive]
pub struct StateSubscribeRequest {
    /// The session authorizing the subscription.
    pub session_id: SessionId,
    /// Opaque capability token proving authority over the session (from `session.open`).
    pub cap_token: String,
    /// Optional URI prefix filter; when absent, all state changes are streamed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prefix: Option<String>,
    /// Inclusive sequence cursor to resume from (defaults to `0`, i.e. replay buffered events).
    #[serde(default)]
    pub from_seq: u64,
}

impl StateSubscribeRequest {
    #[must_use]
    pub fn new(session_id: SessionId, cap_token: impl Into<String>) -> Self {
        Self {
            session_id,
            cap_token: cap_token.into(),
            prefix: None,
            from_seq: 0,
        }
    }

    #[must_use]
    pub fn with_prefix(mut self, prefix: impl Into<String>) -> Self {
        self.prefix = Some(prefix.into());
        self
    }

    #[must_use]
    pub fn with_from_seq(mut self, from_seq: u64) -> Self {
        self.from_seq = from_seq;
        self
    }
}

impl std::fmt::Debug for StateSubscribeRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StateSubscribeRequest")
            .field("session_id", &self.session_id)
            .field("cap_token", &"[REDACTED]")
            .field("prefix", &self.prefix)
            .field("from_seq", &self.from_seq)
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn assert_debug_redacts_token<T: std::fmt::Debug>(val: &T, raw_token: &str) {
        let dbg = format!("{val:?}");
        assert!(dbg.contains("[REDACTED]"), "missing [REDACTED] in: {dbg}");
        assert!(!dbg.contains(raw_token), "raw token leaked in: {dbg}");
    }

    #[test]
    fn state_change_event_subscribe_and_presence_round_trip() {
        let evt = StateChangeEvent {
            seq: 42,
            uri: HOST_PRESENCE_URI.into(),
            content_type: Some("application/json".into()),
            revision: 3,
            kind: StateChangeKind::Updated,
            ts_millis: 1_733_520_000_000,
        };
        let val = serde_json::to_value(&evt).unwrap();
        assert_eq!(val["kind"], "updated");
        assert_eq!(val["seq"], 42);
        let back: StateChangeEvent = serde_json::from_value(val).unwrap();
        assert_eq!(evt, back);

        let req = StateSubscribeRequest {
            session_id: SessionId("s_1".into()),
            cap_token: "ct_super_secret".into(),
            prefix: Some("state://".into()),
            from_seq: 10,
        };
        assert_debug_redacts_token(&req, "ct_super_secret");
        let req_back: StateSubscribeRequest =
            serde_json::from_value(serde_json::to_value(&req).unwrap()).unwrap();
        assert_eq!(req, req_back);

        let presence = HostPresence {
            actor: HostActor::Human,
            busy: true,
            updated_at_millis: 1_733_520_000_123,
            reason: Some("dragging slider".into()),
        };
        let p_val = serde_json::to_value(&presence).unwrap();
        assert_eq!(p_val["actor"], "human");
        let p_back: HostPresence = serde_json::from_value(p_val).unwrap();
        assert_eq!(presence, p_back);
    }

    #[test]
    fn state_list_request_and_response_round_trip() {
        let req = StateListRequest {
            session_id: SessionId("s_1".into()),
            cap_token: "ct_secret".into(),
            prefix: Some("state://mesh/".into()),
        };
        let val = serde_json::to_value(&req).unwrap();
        assert_eq!(val["prefix"], "state://mesh/");
        let req2: StateListRequest = serde_json::from_value(val).unwrap();
        assert_eq!(req, req2);

        let min_req: StateListRequest = serde_json::from_value(serde_json::json!({
            "session_id": "s_1",
            "cap_token": "ct_secret"
        }))
        .unwrap();
        assert_eq!(min_req.prefix, None);

        let resp = StateListResponse {
            entries: vec![StateSummary {
                uri: "state://mesh/a".into(),
                content_type: "application/json".into(),
                revision: 2,
            }],
        };
        let json = serde_json::to_string(&resp).unwrap();
        let resp2: StateListResponse = serde_json::from_str(&json).unwrap();
        assert_eq!(resp, resp2);
    }

    #[test]
    fn state_read_request_and_response_round_trip() {
        let req = StateReadRequest {
            session_id: SessionId("s_1".into()),
            cap_token: "ct_secret".into(),
            uri: "state://mesh/a".into(),
        };
        let json = serde_json::to_string(&req).unwrap();
        let req2: StateReadRequest = serde_json::from_str(&json).unwrap();
        assert_eq!(req, req2);

        let resp: StateReadResponse = StateEntry {
            uri: "state://mesh/a".into(),
            content_type: "application/json".into(),
            revision: 3,
            value: serde_json::json!({ "nodes": 42 }),
        };
        let json = serde_json::to_string(&resp).unwrap();
        let resp2: StateReadResponse = serde_json::from_str(&json).unwrap();
        assert_eq!(resp, resp2);
    }

    #[test]
    fn state_read_batch_request_and_response_round_trip() {
        let req = StateReadBatchRequest {
            session_id: SessionId("s_1".into()),
            cap_token: "ct_secret".into(),
            uris: vec!["state://mesh/a".into(), "state://solver/tol".into()],
        };
        let json = serde_json::to_string(&req).unwrap();
        let req2: StateReadBatchRequest = serde_json::from_str(&json).unwrap();
        assert_eq!(req, req2);

        let mut entries = std::collections::BTreeMap::new();
        entries.insert(
            "state://mesh/a".into(),
            StateEntry {
                uri: "state://mesh/a".into(),
                content_type: "application/json".into(),
                revision: 3,
                value: serde_json::json!({ "nodes": 42 }),
            },
        );
        let resp = StateReadBatchResponse { entries };
        let json = serde_json::to_string(&resp).unwrap();
        let resp2: StateReadBatchResponse = serde_json::from_str(&json).unwrap();
        assert_eq!(resp, resp2);
    }

    #[test]
    fn state_requests_redact_cap_tokens_in_debug() {
        let secret = "ct_secret_state_token";
        assert_debug_redacts_token(
            &StateListRequest {
                session_id: SessionId("s_1".into()),
                cap_token: secret.into(),
                prefix: Some("state://".into()),
            },
            secret,
        );
        assert_debug_redacts_token(
            &StateReadRequest {
                session_id: SessionId("s_1".into()),
                cap_token: secret.into(),
                uri: "state://a".into(),
            },
            secret,
        );
        assert_debug_redacts_token(
            &StateReadBatchRequest {
                session_id: SessionId("s_1".into()),
                cap_token: secret.into(),
                uris: vec!["state://a".into()],
            },
            secret,
        );
    }

    #[test]
    fn unknown_host_actor_and_state_change_kind_deserialize_to_unknown() {
        let actor: HostActor = serde_json::from_str(r#""copilot""#).unwrap();
        assert_eq!(actor, HostActor::Unknown);
        let kind: StateChangeKind = serde_json::from_str(r#""renamed""#).unwrap();
        assert_eq!(kind, StateChangeKind::Unknown);
    }
}
