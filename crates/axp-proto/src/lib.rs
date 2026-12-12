//! `axp-proto` — AXP wire-protocol payload types.
//!
//! This crate contains pure serde data types (no IO, no async) that define the
//! AXP protocol wire format. It is the lowest-level crate in the workspace and
//! has no internal AXP dependencies.
//!
//! All public types are re-exported at the crate root so they are reachable as
//! `axp_proto::TypeName`.

mod capability;
mod discovery;
mod ids;
mod job;
mod session;
mod state;
mod tier;
mod version;

pub use capability::*;
pub use discovery::*;
pub use ids::*;
pub use job::*;
pub use session::*;
pub use state::*;
pub use tier::*;
pub use version::{
    PROFILE_ARTIFACT, PROFILE_CORE, PROFILE_EXECUTION, PROFILE_STATE, PROTOCOL_VERSION,
    PROTOCOL_VERSION_0_1, SUPPORTED_FEATURES, SUPPORTED_PROFILES, SUPPORTED_PROTOCOL_VERSIONS,
};

#[cfg(all(test, feature = "rkyv"))]
mod rkyv_tests {
    use rkyv::rancor::Error;

    use super::*;

    #[test]
    fn fixed_schema_types_round_trip_with_rkyv() {
        let frame = LogEventFrame {
            job_id: JobId("j_1".into()),
            seq: 7,
            stream: LogStreamProto::Stdout,
            data: b"hello\n".to_vec(),
            ts_millis: 1_700_000_000_000,
        };
        let frame_bytes = rkyv::to_bytes::<Error>(&frame).expect("serialize LogEventFrame");
        let frame_archived = rkyv::access::<ArchivedLogEventFrame, Error>(&frame_bytes)
            .expect("access LogEventFrame");
        let frame_back: LogEventFrame = rkyv::deserialize::<LogEventFrame, Error>(frame_archived)
            .expect("deserialize LogEventFrame");
        assert_eq!(frame, frame_back);

        let meta = ArtifactMeta {
            id: "a".repeat(64),
            media_type: "application/octet-stream".into(),
            byte_len: 128,
            filename: Some("mesh.step".into()),
        };
        let meta_bytes = rkyv::to_bytes::<Error>(&meta).expect("serialize ArtifactMeta");
        let meta_archived =
            rkyv::access::<ArchivedArtifactMeta, Error>(&meta_bytes).expect("access ArtifactMeta");
        let meta_back: ArtifactMeta = rkyv::deserialize::<ArtifactMeta, Error>(meta_archived)
            .expect("deserialize ArtifactMeta");
        assert_eq!(meta, meta_back);

        for open_req in [
            SessionOpenRequest::default(),
            SessionOpenRequest::new("/proj", EnforcementTier::KernelLsm, vec![]),
            SessionOpenRequest {
                workspace: Some("/proj".into()),
                sandbox_tier: Some(EnforcementTier::KernelLsm),
                capabilities: Some(vec![Capability("fs.read($workspace)".into())]),
                protocol_version: Some(PROTOCOL_VERSION.into()),
                features: vec![],
                resources: Some(vec![ResourceRef {
                    host: Some("host_1".into()),
                    kind: "workspace".into(),
                    id: "ws_1".into(),
                }]),
                profiles: Some(std::collections::BTreeMap::from([(
                    PROFILE_CORE.into(),
                    vec![PROTOCOL_VERSION.into()],
                )])),
                required_profiles: Some(vec![PROFILE_CORE.into()]),
                required_guarantees: Some(vec!["fs.confined".into()]),
            },
        ] {
            let bytes = rkyv::to_bytes::<Error>(&open_req).expect("serialize SessionOpenRequest");
            let archived = rkyv::access::<ArchivedSessionOpenRequest, Error>(&bytes)
                .expect("access SessionOpenRequest");
            let back: SessionOpenRequest = rkyv::deserialize::<SessionOpenRequest, Error>(archived)
                .expect("deserialize SessionOpenRequest");
            assert_eq!(open_req, back);
        }

        let open_resp = SessionOpenResponse {
            session_id: SessionId("s_1".into()),
            granted_tier: EnforcementTier::KernelLsm,
            cap_token: "tok".into(),
            protocol_version: Some(PROTOCOL_VERSION.into()),
            features: vec![],
            host_id: Some("host_1".into()),
            resources: Some(vec![ResourceRef {
                host: None,
                kind: "workspace".into(),
                id: "ws_1".into(),
            }]),
            profiles: Some(std::collections::BTreeMap::from([(
                PROFILE_CORE.into(),
                NegotiatedProfile {
                    version: PROTOCOL_VERSION.into(),
                    optional: vec![],
                },
            )])),
            grants: Some(vec![GrantReport {
                grant: Capability("fs.read($workspace)".into()),
                enforced_by: EnforcedBy::Os,
                guarantees: vec!["fs.confined".into()],
            }]),
            lifecycle: Some(SessionLifecycle {
                durable: true,
                idle_timeout_ms: Some(30_000),
                reattach_running: Some(false),
            }),
        };
        let resp_bytes =
            rkyv::to_bytes::<Error>(&open_resp).expect("serialize SessionOpenResponse");
        let resp_archived = rkyv::access::<ArchivedSessionOpenResponse, Error>(&resp_bytes)
            .expect("access SessionOpenResponse");
        let resp_back: SessionOpenResponse =
            rkyv::deserialize::<SessionOpenResponse, Error>(resp_archived)
                .expect("deserialize SessionOpenResponse");
        assert_eq!(open_resp, resp_back);

        let del_resp = SessionDelegateResponse {
            session_id: SessionId("s_2".into()),
            granted_tier: EnforcementTier::KernelLsm,
            cap_token: "tok_child".into(),
            resources: Some(vec![ResourceRef {
                host: None,
                kind: "workspace".into(),
                id: "ws_1".into(),
            }]),
            grants: Some(vec![GrantReport {
                grant: Capability("fs.read($workspace)".into()),
                enforced_by: EnforcedBy::Runtime,
                guarantees: vec![],
            }]),
        };
        let del_bytes =
            rkyv::to_bytes::<Error>(&del_resp).expect("serialize SessionDelegateResponse");
        let del_archived = rkyv::access::<ArchivedSessionDelegateResponse, Error>(&del_bytes)
            .expect("access SessionDelegateResponse");
        let del_back: SessionDelegateResponse =
            rkyv::deserialize::<SessionDelegateResponse, Error>(del_archived)
                .expect("deserialize SessionDelegateResponse");
        assert_eq!(del_resp, del_back);

        for status in [
            JobStatusProto::Pending,
            JobStatusProto::Running,
            JobStatusProto::AwaitingApproval {
                approval_id: "apr_1".into(),
                summary: "Write output".into(),
            },
            JobStatusProto::Exited { code: 0 },
            JobStatusProto::Killed,
            JobStatusProto::Interrupted,
            JobStatusProto::Failed {
                reason: "oom".into(),
                detail: None,
            },
            JobStatusProto::Failed {
                reason: "denied".into(),
                detail: Some(ErrorDetail {
                    kind: ErrorKind::Forbidden,
                    retryable: false,
                    retry_after_ms: None,
                    field_path: Some("/foo".into()),
                    details: Some(serde_json::json!({"reason": "grant_unenforced"})),
                }),
            },
        ] {
            let bytes = rkyv::to_bytes::<Error>(&status).expect("serialize JobStatusProto");
            let archived = rkyv::access::<ArchivedJobStatusProto, Error>(&bytes)
                .expect("access JobStatusProto");
            let back: JobStatusProto = rkyv::deserialize::<JobStatusProto, Error>(archived)
                .expect("deserialize JobStatusProto");
            assert_eq!(status, back);
        }

        for kind in [
            SessionAuditEventKind::SessionOpened,
            SessionAuditEventKind::SessionClosed,
            SessionAuditEventKind::JobStarted {
                job_id: JobId("j_2".into()),
            },
            SessionAuditEventKind::JobFinished {
                job_id: JobId("j_2".into()),
                status: JobStatusProto::Exited { code: 0 },
            },
            SessionAuditEventKind::ApprovalRequested {
                job_id: JobId("j_3".into()),
                approval_id: "apr_2".into(),
                summary: "Apply patch".into(),
            },
            SessionAuditEventKind::ApprovalResponded {
                job_id: JobId("j_3".into()),
                approval_id: "apr_2".into(),
                decision: ApprovalDecision::Approve,
            },
        ] {
            let event = SessionAuditEvent {
                ts_millis: 1_700_000_000_123,
                kind,
            };
            let bytes = rkyv::to_bytes::<Error>(&event).expect("serialize SessionAuditEvent");
            let archived = rkyv::access::<ArchivedSessionAuditEvent, Error>(&bytes)
                .expect("access SessionAuditEvent");
            let back: SessionAuditEvent = rkyv::deserialize::<SessionAuditEvent, Error>(archived)
                .expect("deserialize SessionAuditEvent");
            assert_eq!(event, back);
        }

        let index_req = IndexRequest {
            session_id: SessionId("s_1".into()),
            cap_token: "ct_tok".into(),
            namespace: Some("native".into()),
            query: Some("diff".into()),
            limit: Some(25),
            cursor: Some("0".into()),
        };
        let req_bytes = rkyv::to_bytes::<Error>(&index_req).expect("serialize IndexRequest");
        let req_archived =
            rkyv::access::<ArchivedIndexRequest, Error>(&req_bytes).expect("access IndexRequest");
        let req_back: IndexRequest = rkyv::deserialize::<IndexRequest, Error>(req_archived)
            .expect("deserialize IndexRequest");
        assert_eq!(index_req, req_back);

        for target in [
            AttachTicketTarget::Job {
                job_id: JobId("j_1".into()),
            },
            AttachTicketTarget::StateSubscribe {
                prefix: Some("ui/".into()),
            },
            AttachTicketTarget::StateSubscribe { prefix: None },
        ] {
            let ticket_req = JobAttachTicketRequest {
                session_id: SessionId("s_1".into()),
                cap_token: "ct_tok".into(),
                target,
            };
            let bytes =
                rkyv::to_bytes::<Error>(&ticket_req).expect("serialize JobAttachTicketRequest");
            let archived = rkyv::access::<ArchivedJobAttachTicketRequest, Error>(&bytes)
                .expect("access JobAttachTicketRequest");
            let back: JobAttachTicketRequest =
                rkyv::deserialize::<JobAttachTicketRequest, Error>(archived)
                    .expect("deserialize JobAttachTicketRequest");
            assert_eq!(ticket_req, back);
        }

        let ticket_resp = JobAttachTicketResponse {
            ticket: "ct_ticket".into(),
            expires_at_millis: 1_700_000_030_000,
        };
        let bytes =
            rkyv::to_bytes::<Error>(&ticket_resp).expect("serialize JobAttachTicketResponse");
        let archived = rkyv::access::<ArchivedJobAttachTicketResponse, Error>(&bytes)
            .expect("access JobAttachTicketResponse");
        let back: JobAttachTicketResponse =
            rkyv::deserialize::<JobAttachTicketResponse, Error>(archived)
                .expect("deserialize JobAttachTicketResponse");
        assert_eq!(ticket_resp, back);
    }
}
