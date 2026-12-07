//! Read-only host state request and response types (`state.list`, `state.read`, `state.read_batch`).
use serde::{Deserialize, Serialize};

use crate::SessionId;

/// Metadata summary for one host state resource returned by `state.list`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "rkyv", allow(unsafe_code))]
#[cfg_attr(
    feature = "rkyv",
    derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)
)]
pub struct StateSummary {
    /// Unique resource URI (e.g. `"state://project/mesh"`).
    pub uri: String,
    /// Media type of the serialized state payload (e.g. `"application/json"`).
    pub content_type: String,
    /// Monotonic revision number incremented on each state update.
    pub revision: u64,
}

/// Full host state entry returned by `state.read`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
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

/// `state.list` request — session-scoped, optionally filtered by URI prefix.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "rkyv", allow(unsafe_code))]
#[cfg_attr(
    feature = "rkyv",
    derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)
)]
pub struct StateListRequest {
    /// Live session identifier.
    pub session_id: SessionId,
    /// Opaque capability token proving authority over the session.
    pub cap_token: String,
    /// Optional URI prefix filter.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prefix: Option<String>,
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
pub struct StateListResponse {
    /// State summaries ordered by URI.
    pub entries: Vec<StateSummary>,
}

/// `state.read` request — reads one host state entry by URI.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "rkyv", allow(unsafe_code))]
#[cfg_attr(
    feature = "rkyv",
    derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)
)]
pub struct StateReadRequest {
    /// Live session identifier.
    pub session_id: SessionId,
    /// Opaque capability token proving authority over the session.
    pub cap_token: String,
    /// Resource URI to read.
    pub uri: String,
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
pub struct StateReadBatchRequest {
    /// Live session identifier.
    pub session_id: SessionId,
    /// Opaque capability token proving authority over the session.
    pub cap_token: String,
    /// Resource URIs to read.
    pub uris: Vec<String>,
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
pub struct StateReadBatchResponse {
    /// Full state entries keyed by resource URI.
    pub entries: std::collections::BTreeMap<String, StateReadResponse>,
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
}
