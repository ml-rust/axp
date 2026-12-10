//! Session lifecycle request, response, and audit event types.
use serde::{Deserialize, Serialize};

use crate::{ApprovalDecision, Capability, EnforcementTier, JobId, JobStatusProto, SessionId};

/// `session.open` request: open an isolated session over a workspace at a declared tier.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "rkyv", allow(unsafe_code))]
#[cfg_attr(
    feature = "rkyv",
    derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)
)]
pub struct SessionOpenRequest {
    /// Filesystem path to the isolated workspace root; when omitted, uses server default if configured.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workspace: Option<String>,
    /// Requested sandbox enforcement tier; when omitted, uses server default if configured.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sandbox_tier: Option<EnforcementTier>,
    /// Requested capability grants (least-privilege, attenuable).
    ///
    /// `None` (omitted on the wire) uses server-configured default capabilities when present,
    /// otherwise empty grants. `Some(vec![])` explicitly requests zero capabilities and NEVER
    /// substitutes server defaults.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub capabilities: Option<Vec<Capability>>,
    /// Optional AXP protocol version requested by the client.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protocol_version: Option<String>,
    /// Optional v0.1 feature identifiers requested by the client.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub features: Vec<String>,
}

impl SessionOpenRequest {
    /// Convenience constructor for explicit workspace, tier, and capability grants.
    #[must_use]
    pub fn new(
        workspace: impl Into<String>,
        sandbox_tier: EnforcementTier,
        capabilities: Vec<Capability>,
    ) -> Self {
        Self {
            workspace: Some(workspace.into()),
            sandbox_tier: Some(sandbox_tier),
            capabilities: Some(capabilities),
            protocol_version: None,
            features: Vec::new(),
        }
    }
}

/// `session.open` response.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "rkyv", allow(unsafe_code))]
#[cfg_attr(
    feature = "rkyv",
    derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)
)]
pub struct SessionOpenResponse {
    /// The assigned session identifier.
    pub session_id: SessionId,
    /// The enforcement tier actually granted (may be stronger-or-equal to requested; never silently weaker).
    pub granted_tier: EnforcementTier,
    /// Opaque object-capability token for subsequent calls.
    pub cap_token: String,
    /// Negotiated AXP protocol version reported by the server.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protocol_version: Option<String>,
    /// Negotiated v0.1 feature identifiers enabled for this session.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub features: Vec<String>,
}

impl std::fmt::Debug for SessionOpenResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SessionOpenResponse")
            .field("session_id", &self.session_id)
            .field("granted_tier", &self.granted_tier)
            .field("cap_token", &"[REDACTED]")
            .field("protocol_version", &self.protocol_version)
            .field("features", &self.features)
            .finish()
    }
}

/// `session.delegate` request: mint an attenuated child session linked to a parent session.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "rkyv", allow(unsafe_code))]
#[cfg_attr(
    feature = "rkyv",
    derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)
)]
pub struct SessionDelegateRequest {
    /// Parent session identifier to delegate from.
    pub session_id: SessionId,
    /// Opaque capability token proving authority over the parent session.
    pub cap_token: String,
    /// Requested capability grants for the child session (empty grants zero capabilities).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub capabilities: Vec<Capability>,
    /// Optional lifetime in seconds from delegation time (capped by parent expiration).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ttl_secs: Option<u64>,
    /// Optional override for in-process provider execution (cannot widen parent `false` to `true`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allow_in_process_providers: Option<bool>,
}

impl std::fmt::Debug for SessionDelegateRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SessionDelegateRequest")
            .field("session_id", &self.session_id)
            .field("cap_token", &"[REDACTED]")
            .field("capabilities", &self.capabilities)
            .field("ttl_secs", &self.ttl_secs)
            .field(
                "allow_in_process_providers",
                &self.allow_in_process_providers,
            )
            .finish()
    }
}

/// `session.delegate` response.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "rkyv", allow(unsafe_code))]
#[cfg_attr(
    feature = "rkyv",
    derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)
)]
pub struct SessionDelegateResponse {
    /// The assigned child session identifier.
    pub session_id: SessionId,
    /// The enforcement tier inherited from the parent session.
    pub granted_tier: EnforcementTier,
    /// Opaque object-capability token for the delegated child session.
    pub cap_token: String,
}

impl std::fmt::Debug for SessionDelegateResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SessionDelegateResponse")
            .field("session_id", &self.session_id)
            .field("granted_tier", &self.granted_tier)
            .field("cap_token", &"[REDACTED]")
            .finish()
    }
}

/// `session.close` request: close a live session and revoke its capability token.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "rkyv", allow(unsafe_code))]
#[cfg_attr(
    feature = "rkyv",
    derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)
)]
pub struct SessionCloseRequest {
    /// The session to close.
    pub session_id: SessionId,
    /// Opaque capability token proving authority over the session.
    pub cap_token: String,
}

impl std::fmt::Debug for SessionCloseRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SessionCloseRequest")
            .field("session_id", &self.session_id)
            .field("cap_token", &"[REDACTED]")
            .finish()
    }
}

/// `session.close` response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "rkyv", allow(unsafe_code))]
#[cfg_attr(
    feature = "rkyv",
    derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)
)]
pub struct SessionCloseResponse {
    /// True when the session was closed.
    pub ok: bool,
}

/// `session.audit` request: read audit events for a live session.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "rkyv", allow(unsafe_code))]
#[cfg_attr(
    feature = "rkyv",
    derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)
)]
pub struct SessionAuditRequest {
    /// The live session to read audit events from.
    pub session_id: SessionId,
    /// Opaque capability token proving authority over the session.
    pub cap_token: String,
}

impl std::fmt::Debug for SessionAuditRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SessionAuditRequest")
            .field("session_id", &self.session_id)
            .field("cap_token", &"[REDACTED]")
            .finish()
    }
}

/// `session.audit` response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "rkyv", allow(unsafe_code))]
#[cfg_attr(
    feature = "rkyv",
    derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)
)]
pub struct SessionAuditResponse {
    /// Ordered audit events recorded for the live session.
    pub events: Vec<SessionAuditEvent>,
}

/// A serializable audit event recorded for a session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "rkyv", allow(unsafe_code))]
#[cfg_attr(
    feature = "rkyv",
    derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)
)]
pub struct SessionAuditEvent {
    /// Milliseconds since the Unix epoch when the event was recorded.
    pub ts_millis: u64,
    /// Event-specific payload.
    #[serde(flatten)]
    pub kind: SessionAuditEventKind,
}

/// Serializable audit event payloads.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "rkyv", allow(unsafe_code))]
#[cfg_attr(
    feature = "rkyv",
    derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)
)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum SessionAuditEventKind {
    /// The session was opened.
    SessionOpened,
    /// The session was closed.
    SessionClosed,
    /// A job was started in this session.
    JobStarted {
        /// The id of the job that started.
        job_id: JobId,
    },
    /// A job reached a terminal status in this session.
    JobFinished {
        /// The id of the job that finished.
        job_id: JobId,
        /// The terminal status reached by the job.
        status: JobStatusProto,
    },
    /// A job paused and requested human or host approval.
    ApprovalRequested {
        /// The id of the job requesting approval.
        job_id: JobId,
        /// The approval prompt identifier.
        approval_id: String,
        /// Short summary of the pending action.
        summary: String,
    },
    /// An approval prompt was resolved via `job.respond`.
    ApprovalResponded {
        /// The id of the job that received the response.
        job_id: JobId,
        /// The resolved approval prompt identifier.
        approval_id: String,
        /// Decision recorded (`approve` or `reject`).
        decision: ApprovalDecision,
    },
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn session_open_request_round_trips() {
        let req = SessionOpenRequest {
            workspace: Some("/proj".into()),
            sandbox_tier: Some(EnforcementTier::KernelLsm),
            capabilities: Some(vec![
                Capability("fs.read(/proj)".into()),
                Capability("proc.spawn".into()),
            ]),
            protocol_version: Some("0.1.0".into()),
            features: vec!["delegation".into(), "state".into()],
        };
        let json = serde_json::to_string(&req).unwrap();
        let req2: SessionOpenRequest = serde_json::from_str(&json).unwrap();
        assert_eq!(req, req2);
    }

    #[test]
    fn session_open_request_json_shape() {
        let req = SessionOpenRequest {
            workspace: Some("/proj".into()),
            sandbox_tier: Some(EnforcementTier::KernelLsm),
            capabilities: Some(vec![
                Capability("fs.read(/proj)".into()),
                Capability("proc.spawn".into()),
            ]),
            protocol_version: None,
            features: vec![],
        };
        let value = serde_json::to_value(&req).unwrap();
        assert_eq!(
            value,
            serde_json::json!({
                "workspace": "/proj",
                "sandbox_tier": "kernel-lsm",
                "capabilities": ["fs.read(/proj)", "proc.spawn"]
            })
        );
    }

    #[test]
    fn omitted_vs_explicit_empty_capabilities_are_distinguishable_on_wire() {
        let omitted = SessionOpenRequest::default();
        let omitted_val = serde_json::to_value(&omitted).unwrap();
        let omitted_obj = omitted_val.as_object().unwrap();
        assert!(omitted_obj.is_empty());
        assert_eq!(
            serde_json::from_value::<SessionOpenRequest>(omitted_val).unwrap(),
            omitted
        );

        let explicit_empty = SessionOpenRequest::new("/proj", EnforcementTier::KernelLsm, vec![]);
        let explicit_val = serde_json::to_value(&explicit_empty).unwrap();
        assert_eq!(explicit_val["capabilities"], serde_json::json!([]));
        assert_eq!(
            serde_json::from_value::<SessionOpenRequest>(explicit_val)
                .unwrap()
                .capabilities,
            Some(vec![])
        );
    }

    #[test]
    fn session_open_response_round_trips() {
        let resp = SessionOpenResponse {
            session_id: SessionId("s_91".into()),
            granted_tier: EnforcementTier::KernelLsm,
            cap_token: "tok_abc".into(),
            protocol_version: Some("0.1.0".into()),
            features: vec!["structured-frames".into(), "state".into()],
        };
        let json = serde_json::to_string(&resp).unwrap();
        let resp2: SessionOpenResponse = serde_json::from_str(&json).unwrap();
        assert_eq!(resp, resp2);
    }

    #[test]
    fn session_delegate_request_and_response_round_trip() {
        let req = SessionDelegateRequest {
            session_id: SessionId("s_91".into()),
            cap_token: "ct_parent".into(),
            capabilities: vec![Capability("tool:git_diff".into())],
            ttl_secs: Some(300),
            allow_in_process_providers: Some(false),
        };
        let val = serde_json::to_value(&req).unwrap();
        assert_eq!(val["ttl_secs"], 300);
        assert_eq!(val["allow_in_process_providers"], false);
        let req2: SessionDelegateRequest = serde_json::from_value(val).unwrap();
        assert_eq!(req, req2);

        let minimal: SessionDelegateRequest = serde_json::from_value(serde_json::json!({
            "session_id": "s_91",
            "cap_token": "ct_parent"
        }))
        .unwrap();
        assert!(minimal.capabilities.is_empty());
        assert_eq!(minimal.ttl_secs, None);
        assert_eq!(minimal.allow_in_process_providers, None);

        let resp = SessionDelegateResponse {
            session_id: SessionId("s_92".into()),
            granted_tier: EnforcementTier::KernelLsm,
            cap_token: "ct_child".into(),
        };
        let json = serde_json::to_string(&resp).unwrap();
        let resp2: SessionDelegateResponse = serde_json::from_str(&json).unwrap();
        assert_eq!(resp, resp2);
    }

    #[test]
    fn session_close_request_round_trips() {
        let req = SessionCloseRequest {
            session_id: SessionId("s_91".into()),
            cap_token: "tok_abc".into(),
        };
        let json = serde_json::to_string(&req).unwrap();
        let req2: SessionCloseRequest = serde_json::from_str(&json).unwrap();
        assert_eq!(req, req2);
    }

    #[test]
    fn session_close_response_json_shape() {
        let resp = SessionCloseResponse { ok: true };
        let value = serde_json::to_value(&resp).unwrap();
        assert_eq!(value, serde_json::json!({ "ok": true }));
    }

    #[test]
    fn session_audit_request_round_trips() {
        let req = SessionAuditRequest {
            session_id: SessionId("s_91".into()),
            cap_token: "tok_abc".into(),
        };
        let json = serde_json::to_string(&req).unwrap();
        let req2: SessionAuditRequest = serde_json::from_str(&json).unwrap();
        assert_eq!(req, req2);
    }

    #[test]
    fn session_audit_event_json_shape() {
        let event = SessionAuditEvent {
            ts_millis: 1_700_000_000_000,
            kind: SessionAuditEventKind::JobFinished {
                job_id: JobId("j_1".into()),
                status: JobStatusProto::Exited { code: 0 },
            },
        };
        let value = serde_json::to_value(&event).unwrap();
        assert_eq!(
            value,
            serde_json::json!({
                "ts_millis": 1_700_000_000_000u64,
                "event": "job_finished",
                "job_id": "j_1",
                "status": {
                    "status": "exited",
                    "code": 0
                }
            })
        );
        let event2: SessionAuditEvent = serde_json::from_value(value).unwrap();
        assert_eq!(event, event2);
    }

    #[test]
    fn session_audit_approval_events_round_trip() {
        let requested = SessionAuditEvent {
            ts_millis: 10,
            kind: SessionAuditEventKind::ApprovalRequested {
                job_id: JobId("j_1".into()),
                approval_id: "apr_1".into(),
                summary: "Write mesh".into(),
            },
        };
        let req_val = serde_json::to_value(&requested).unwrap();
        assert_eq!(req_val["event"], "approval_requested");
        let req_back: SessionAuditEvent = serde_json::from_value(req_val).unwrap();
        assert_eq!(requested, req_back);

        let responded = SessionAuditEvent {
            ts_millis: 20,
            kind: SessionAuditEventKind::ApprovalResponded {
                job_id: JobId("j_1".into()),
                approval_id: "apr_1".into(),
                decision: ApprovalDecision::Approve,
            },
        };
        let resp_val = serde_json::to_value(&responded).unwrap();
        assert_eq!(resp_val["event"], "approval_responded");
        assert_eq!(resp_val["decision"], "approve");
        let resp_back: SessionAuditEvent = serde_json::from_value(resp_val).unwrap();
        assert_eq!(responded, resp_back);
    }

    #[test]
    fn session_audit_response_round_trips() {
        let resp = SessionAuditResponse {
            events: vec![SessionAuditEvent {
                ts_millis: 1,
                kind: SessionAuditEventKind::SessionOpened,
            }],
        };
        let json = serde_json::to_string(&resp).unwrap();
        let resp2: SessionAuditResponse = serde_json::from_str(&json).unwrap();
        assert_eq!(resp, resp2);
    }

    fn assert_debug_redacts_token<T: std::fmt::Debug>(val: &T, raw_token: &str) {
        let dbg = format!("{val:?}");
        assert!(dbg.contains("[REDACTED]"), "missing [REDACTED] in: {dbg}");
        assert!(!dbg.contains(raw_token), "raw token leaked in: {dbg}");
    }

    #[test]
    fn session_cap_tokens_are_redacted_in_debug() {
        let secret = "ct_secret_session_token";
        assert_debug_redacts_token(
            &SessionOpenResponse {
                session_id: SessionId("s_1".into()),
                granted_tier: EnforcementTier::DevNone,
                cap_token: secret.into(),
                protocol_version: Some("0.1.0".into()),
                features: vec!["state".into()],
            },
            secret,
        );
        assert_debug_redacts_token(
            &SessionDelegateRequest {
                session_id: SessionId("s_1".into()),
                cap_token: secret.into(),
                capabilities: vec![],
                ttl_secs: Some(60),
                allow_in_process_providers: None,
            },
            secret,
        );
        assert_debug_redacts_token(
            &SessionDelegateResponse {
                session_id: SessionId("s_2".into()),
                granted_tier: EnforcementTier::DevNone,
                cap_token: secret.into(),
            },
            secret,
        );
        assert_debug_redacts_token(
            &SessionCloseRequest {
                session_id: SessionId("s_1".into()),
                cap_token: secret.into(),
            },
            secret,
        );
        assert_debug_redacts_token(
            &SessionAuditRequest {
                session_id: SessionId("s_1".into()),
                cap_token: secret.into(),
            },
            secret,
        );
    }
}
