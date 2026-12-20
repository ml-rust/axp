//! `axp-proto` — AXP wire-protocol payload types.
//!
//! This crate contains pure serde data types (no IO, no async) that define the
//! AXP protocol wire format. It is the lowest-level crate in the workspace and
//! has no internal AXP dependencies.
//!
//! All public types are re-exported at the crate root so they are reachable as
//! `axp_proto::TypeName`.

mod capability;
#[cfg(feature = "preview")]
mod channel;
mod discovery;
#[cfg(feature = "preview")]
mod environment;
mod ids;
mod job;
#[cfg(feature = "preview")]
mod lease;
mod session;
mod state;
mod tier;
mod version;

pub use capability::*;
#[cfg(feature = "preview")]
pub use channel::*;
pub use discovery::*;
#[cfg(feature = "preview")]
pub use environment::*;
pub use ids::*;
pub use job::*;
#[cfg(feature = "preview")]
pub use lease::*;
pub use session::*;
pub use state::*;
pub use tier::*;
pub use version::{
    MAX_SAFE_INTEGER, MAX_V1_MINOR, PREVIEW_PROFILES, PROFILE_ARTIFACT, PROFILE_CHANNEL,
    PROFILE_CODE, PROFILE_CORE, PROFILE_ENVIRONMENT, PROFILE_EXECUTION, PROFILE_LEASE,
    PROFILE_STATE, PROFILE_TERMINAL, PROTOCOL_VERSION, PROTOCOL_VERSION_0_1, PROTOCOL_VERSION_0_2,
    PROTOCOL_VERSION_1_0, STABLE_PROFILES, SUPPORTED_FEATURES, SUPPORTED_PROFILES,
    SUPPORTED_PROTOCOL_VERSIONS, is_preview_profile, is_stable_profile, is_v1_version,
    is_vendor_profile, matches_stable_profile_request, negotiate_protocol_version, parse_v1_minor,
    profile_version, profile_version_for_protocol, supported_versions_for_min,
    validate_min_protocol_version,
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
            SessionAuditEventKind::SessionRestored,
            SessionAuditEventKind::GrantAclPartial {
                grant: "fs.read(/proj)".into(),
                skipped_hard_links: 1,
                skipped_reparse_points: 2,
                labelled: 5,
            },
            SessionAuditEventKind::JobStarted {
                job_id: JobId("j_2".into()),
            },
            SessionAuditEventKind::JobDenied {
                required: "proc.spawn".into(),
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
            #[cfg(feature = "preview")]
            SessionAuditEventKind::ChannelOpened {
                channel_id: ChannelId("ch_1".into()),
                kind: "terminal".into(),
            },
            #[cfg(feature = "preview")]
            SessionAuditEventKind::ChannelAttached {
                channel_id: ChannelId("ch_1".into()),
                role: ChannelRole::Control,
                attaching_session_id: SessionId("s_1".into()),
            },
            #[cfg(feature = "preview")]
            SessionAuditEventKind::ChannelDetached {
                channel_id: ChannelId("ch_1".into()),
                role: ChannelRole::Observe,
                attaching_session_id: SessionId("s_2".into()),
            },
            #[cfg(feature = "preview")]
            SessionAuditEventKind::ChannelClosed {
                channel_id: ChannelId("ch_1".into()),
                close_reason: ChannelCloseReason::Client,
            },
            SessionAuditEventKind::AuditTruncated,
        ] {
            let event = SessionAuditEvent::new(1_700_000_000_123, kind).with_seq(7);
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
            #[cfg(feature = "preview")]
            AttachTicketTarget::Channel {
                channel_id: ChannelId("ch_1".into()),
                role: ChannelRole::Control,
            },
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

        #[cfg(feature = "preview")]
        {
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

            let ch_open_req = ChannelOpenRequest {
                session_id: SessionId("s_1".into()),
                cap_token: "ct_tok".into(),
                kind: "terminal".into(),
                resource: Some(ResourceRef::workspace("ws_1")),
                params: Some(serde_json::json!({"cols": 80, "rows": 24})),
                bindings: vec![ChannelBindingSpec {
                    binding: "ws".into(),
                    path: Some("/channel/attach".into()),
                    params: Some(serde_json::json!({"subprotocol": "axp.channel.v1"})),
                }],
                idempotency_key: Some("idem_1".into()),
            };
            let bytes =
                rkyv::to_bytes::<Error>(&ch_open_req).expect("serialize ChannelOpenRequest");
            let archived = rkyv::access::<ArchivedChannelOpenRequest, Error>(&bytes)
                .expect("access ChannelOpenRequest");
            let back: ChannelOpenRequest = rkyv::deserialize::<ChannelOpenRequest, Error>(archived)
                .expect("deserialize ChannelOpenRequest");
            assert_eq!(ch_open_req, back);

            let ch_open_resp = ChannelOpenResponse {
                channel_id: ChannelId("ch_1".into()),
                kind: "terminal".into(),
                state: ChannelState::Open,
                directions: ChannelDirections {
                    down: Some(ChannelDirectionSpec {
                        delivery: DeliveryClass::reliable(),
                    }),
                    up: Some(ChannelDirectionSpec {
                        delivery: DeliveryClass::reliable(),
                    }),
                },
                binding: ChannelBindingSpec::ws(),
                limits: limits.clone(),
            };
            let bytes =
                rkyv::to_bytes::<Error>(&ch_open_resp).expect("serialize ChannelOpenResponse");
            let archived = rkyv::access::<ArchivedChannelOpenResponse, Error>(&bytes)
                .expect("access ChannelOpenResponse");
            let back: ChannelOpenResponse =
                rkyv::deserialize::<ChannelOpenResponse, Error>(archived)
                    .expect("deserialize ChannelOpenResponse");
            assert_eq!(ch_open_resp, back);

            let ch_status_resp = ChannelStatusResponse {
                channel_id: ChannelId("ch_1".into()),
                kind: "terminal".into(),
                state: ChannelState::Closed,
                owner_session_id: SessionId("s_1".into()),
                attachments: vec![ChannelAttachmentInfo {
                    role: ChannelRole::Control,
                    attached_at_millis: 1_700_000_000_000,
                }],
                down_seq: 12,
                up_seq: 4,
                close_reason: Some(ChannelCloseReason::SourceEnded),
                detail: Some(serde_json::json!({"exit_code": 0})),
                lease: Some(LeaseStateView {
                    status: LeaseStatus::Held,
                    control_epoch: 1,
                    holder: Some(LeaseHolderRelation::SelfHolder),
                    actor: Some(LeaseActor::Agent),
                    note: Some("active".into()),
                    origin: Some(LeaseOrigin::Explicit),
                    acquired_at_millis: Some(1_700_000_000_000),
                    expires_at_millis: Some(1_700_000_060_000),
                    depth: 1,
                    pending: vec![PendingLeaseView {
                        holder: LeaseHolderRelation::Other,
                        actor: Some(LeaseActor::Human),
                        note: Some("takeover".into()),
                        expires_at_millis: 1_700_000_015_000,
                    }],
                }),
            };
            let bytes =
                rkyv::to_bytes::<Error>(&ch_status_resp).expect("serialize ChannelStatusResponse");
            let archived = rkyv::access::<ArchivedChannelStatusResponse, Error>(&bytes)
                .expect("access ChannelStatusResponse");
            let back: ChannelStatusResponse =
                rkyv::deserialize::<ChannelStatusResponse, Error>(archived)
                    .expect("deserialize ChannelStatusResponse");
            assert_eq!(ch_status_resp, back);

            let ch_ticket_req = ChannelAttachTicketRequest {
                session_id: SessionId("s_1".into()),
                cap_token: "ct_tok".into(),
                channel_id: ChannelId("ch_1".into()),
                role: ChannelRole::Observe,
            };
            let bytes = rkyv::to_bytes::<Error>(&ch_ticket_req)
                .expect("serialize ChannelAttachTicketRequest");
            let archived = rkyv::access::<ArchivedChannelAttachTicketRequest, Error>(&bytes)
                .expect("access ChannelAttachTicketRequest");
            let back: ChannelAttachTicketRequest =
                rkyv::deserialize::<ChannelAttachTicketRequest, Error>(archived)
                    .expect("deserialize ChannelAttachTicketRequest");
            assert_eq!(ch_ticket_req, back);

            let ch_ticket_resp = ChannelAttachTicketResponse {
                ticket: "ct_ch_ticket".into(),
                expires_at_millis: 1_700_000_030_000,
            };
            let bytes = rkyv::to_bytes::<Error>(&ch_ticket_resp)
                .expect("serialize ChannelAttachTicketResponse");
            let archived = rkyv::access::<ArchivedChannelAttachTicketResponse, Error>(&bytes)
                .expect("access ChannelAttachTicketResponse");
            let back: ChannelAttachTicketResponse =
                rkyv::deserialize::<ChannelAttachTicketResponse, Error>(archived)
                    .expect("deserialize ChannelAttachTicketResponse");
            assert_eq!(ch_ticket_resp, back);

            for ctrl in [
                ChannelControlFrame::Hello {
                    channel_id: ChannelId("ch_1".into()),
                    role: ChannelRole::Control,
                    down_next_seq: 1,
                    up_next_seq: 1,
                    limits: limits.clone(),
                    control_epoch: Some(1),
                    prior_epoch_end_seq: Some(0),
                    prior_epoch_unknown: Some(false),
                    lease_id: Some(LeaseId("l_1".into())),
                    pending: Some(vec![PendingLeaseView {
                        holder: LeaseHolderRelation::Other,
                        actor: Some(LeaseActor::Human),
                        note: Some("takeover".into()),
                        expires_at_millis: 1_700_000_015_000,
                    }]),
                },
                ChannelControlFrame::Ack {
                    dir: ChannelDirection::Down,
                    seq: 5,
                },
                ChannelControlFrame::End {
                    close_reason: ChannelCloseReason::Client,
                    detail: Some(serde_json::json!({"ok": true})),
                },
                ChannelControlFrame::Error(ErrorDetail {
                    kind: ErrorKind::Forbidden,
                    retryable: false,
                    retry_after_ms: None,
                    field_path: None,
                    details: None,
                }),
                ChannelControlFrame::Resize {
                    seq: 2,
                    cols: 120,
                    rows: 40,
                },
                ChannelControlFrame::Signal {
                    seq: 3,
                    name: TerminalSignal::Term,
                },
                ChannelControlFrame::Unknown,
            ] {
                let bytes = rkyv::to_bytes::<Error>(&ctrl).expect("serialize ChannelControlFrame");
                let archived = rkyv::access::<ArchivedChannelControlFrame, Error>(&bytes)
                    .expect("access ChannelControlFrame");
                let back: ChannelControlFrame =
                    rkyv::deserialize::<ChannelControlFrame, Error>(archived)
                        .expect("deserialize ChannelControlFrame");
                assert_eq!(ctrl, back);
            }

            let term_params = TerminalOpenParams {
                argv: Some(vec!["/bin/sh".into()]),
                cwd: Some("/workspace".into()),
                env: Some(std::collections::BTreeMap::from([(
                    "COLORTERM".into(),
                    "truecolor".into(),
                )])),
                cols: Some(120),
                rows: Some(40),
                term: Some("xterm-256color".into()),
            };
            let bytes =
                rkyv::to_bytes::<Error>(&term_params).expect("serialize TerminalOpenParams");
            let archived = rkyv::access::<ArchivedTerminalOpenParams, Error>(&bytes)
                .expect("access TerminalOpenParams");
            let back: TerminalOpenParams = rkyv::deserialize::<TerminalOpenParams, Error>(archived)
                .expect("deserialize TerminalOpenParams");
            assert_eq!(term_params, back);

            let term_snap = TerminalScreenSnapshot {
                cols: 80,
                rows: 24,
                cursor: TerminalCursor {
                    row: 1,
                    col: 4,
                    visible: true,
                },
                alternate_screen: false,
                lines: vec!["$ ls".into(), "README.md".into()],
                title: Some("sh".into()),
                down_seq: 9,
            };
            let bytes =
                rkyv::to_bytes::<Error>(&term_snap).expect("serialize TerminalScreenSnapshot");
            let archived = rkyv::access::<ArchivedTerminalScreenSnapshot, Error>(&bytes)
                .expect("access TerminalScreenSnapshot");
            let back: TerminalScreenSnapshot =
                rkyv::deserialize::<TerminalScreenSnapshot, Error>(archived)
                    .expect("deserialize TerminalScreenSnapshot");
            assert_eq!(term_snap, back);

            let lease_id = LeaseId("l_1".into());
            let bytes = rkyv::to_bytes::<Error>(&lease_id).expect("serialize LeaseId");
            let archived = rkyv::access::<ArchivedLeaseId, Error>(&bytes).expect("access LeaseId");
            let back: LeaseId =
                rkyv::deserialize::<LeaseId, Error>(archived).expect("deserialize LeaseId");
            assert_eq!(lease_id, back);

            let lease_acq_req = LeaseAcquireRequest {
                session_id: SessionId("s_1".into()),
                cap_token: Some("ct_tok".into()),
                channel_id: ChannelId("ch_1".into()),
                mode: LeaseMode::Request,
                ttl_ms: Some(30_000),
                actor: Some(LeaseActor::Human),
                note: Some("need control".into()),
            };
            let bytes =
                rkyv::to_bytes::<Error>(&lease_acq_req).expect("serialize LeaseAcquireRequest");
            let archived = rkyv::access::<ArchivedLeaseAcquireRequest, Error>(&bytes)
                .expect("access LeaseAcquireRequest");
            let back: LeaseAcquireRequest =
                rkyv::deserialize::<LeaseAcquireRequest, Error>(archived)
                    .expect("deserialize LeaseAcquireRequest");
            assert_eq!(lease_acq_req, back);

            let lease_acq_resp = LeaseAcquireResponse {
                lease_id: LeaseId("l_1".into()),
                state: LeaseState::Pending,
                channel_id: ChannelId("ch_1".into()),
                control_epoch: 2,
                depth: Some(1),
                expires_at_millis: Some(1_700_000_030_000),
            };
            let bytes =
                rkyv::to_bytes::<Error>(&lease_acq_resp).expect("serialize LeaseAcquireResponse");
            let archived = rkyv::access::<ArchivedLeaseAcquireResponse, Error>(&bytes)
                .expect("access LeaseAcquireResponse");
            let back: LeaseAcquireResponse =
                rkyv::deserialize::<LeaseAcquireResponse, Error>(archived)
                    .expect("deserialize LeaseAcquireResponse");
            assert_eq!(lease_acq_resp, back);

            let lease_ren_req = LeaseRenewRequest {
                session_id: SessionId("s_1".into()),
                cap_token: Some("ct_tok".into()),
                lease_id: LeaseId("l_1".into()),
                ttl_ms: Some(60_000),
            };
            let bytes =
                rkyv::to_bytes::<Error>(&lease_ren_req).expect("serialize LeaseRenewRequest");
            let archived = rkyv::access::<ArchivedLeaseRenewRequest, Error>(&bytes)
                .expect("access LeaseRenewRequest");
            let back: LeaseRenewRequest = rkyv::deserialize::<LeaseRenewRequest, Error>(archived)
                .expect("deserialize LeaseRenewRequest");
            assert_eq!(lease_ren_req, back);

            let lease_ren_resp = LeaseRenewResponse {
                lease_id: LeaseId("l_1".into()),
                expires_at_millis: 1_700_000_060_000,
            };
            let bytes =
                rkyv::to_bytes::<Error>(&lease_ren_resp).expect("serialize LeaseRenewResponse");
            let archived = rkyv::access::<ArchivedLeaseRenewResponse, Error>(&bytes)
                .expect("access LeaseRenewResponse");
            let back: LeaseRenewResponse = rkyv::deserialize::<LeaseRenewResponse, Error>(archived)
                .expect("deserialize LeaseRenewResponse");
            assert_eq!(lease_ren_resp, back);

            let lease_rel_req = LeaseReleaseRequest {
                session_id: SessionId("s_1".into()),
                cap_token: Some("ct_tok".into()),
                lease_id: LeaseId("l_1".into()),
                restore: true,
            };
            let bytes =
                rkyv::to_bytes::<Error>(&lease_rel_req).expect("serialize LeaseReleaseRequest");
            let archived = rkyv::access::<ArchivedLeaseReleaseRequest, Error>(&bytes)
                .expect("access LeaseReleaseRequest");
            let back: LeaseReleaseRequest =
                rkyv::deserialize::<LeaseReleaseRequest, Error>(archived)
                    .expect("deserialize LeaseReleaseRequest");
            assert_eq!(lease_rel_req, back);

            let lease_rel_resp = LeaseReleaseResponse {
                ok: true,
                control_epoch: 3,
            };
            let bytes =
                rkyv::to_bytes::<Error>(&lease_rel_resp).expect("serialize LeaseReleaseResponse");
            let archived = rkyv::access::<ArchivedLeaseReleaseResponse, Error>(&bytes)
                .expect("access LeaseReleaseResponse");
            let back: LeaseReleaseResponse =
                rkyv::deserialize::<LeaseReleaseResponse, Error>(archived)
                    .expect("deserialize LeaseReleaseResponse");
            assert_eq!(lease_rel_resp, back);

            let lease_frames = [
                ChannelControlFrame::Hello {
                    channel_id: ChannelId("ch_1".into()),
                    role: ChannelRole::Control,
                    down_next_seq: 1,
                    up_next_seq: 1,
                    limits: limits.clone(),
                    control_epoch: Some(1),
                    prior_epoch_end_seq: Some(0),
                    prior_epoch_unknown: Some(false),
                    lease_id: Some(LeaseId("l_1".into())),
                    pending: Some(vec![]),
                },
                ChannelControlFrame::Role {
                    role: ChannelRole::Observe,
                    reason: LeaseRoleReason::Restored,
                    control_epoch: 2,
                    up_next_seq: 1,
                    epoch_end_seq: Some(4),
                    lease_id: Some(LeaseId("l_2".into())),
                    actor: Some(LeaseActor::Agent),
                },
                ChannelControlFrame::RoleAck { control_epoch: 2 },
                ChannelControlFrame::LeaseRequest {
                    actor: Some(LeaseActor::Human),
                    note: Some("takeover".into()),
                    expires_at_millis: 1_700_000_015_000,
                },
                ChannelControlFrame::LeaseGranted {
                    lease_id: LeaseId("l_3".into()),
                    control_epoch: 3,
                    up_next_seq: 1,
                },
            ];
            for frame in lease_frames {
                let bytes = rkyv::to_bytes::<Error>(&frame).expect("serialize ChannelControlFrame");
                let archived = rkyv::access::<ArchivedChannelControlFrame, Error>(&bytes)
                    .expect("access ChannelControlFrame");
                let back: ChannelControlFrame =
                    rkyv::deserialize::<ChannelControlFrame, Error>(archived)
                        .expect("deserialize ChannelControlFrame");
                assert_eq!(frame, back);
            }

            let lease_events = [
                SessionAuditEventKind::LeaseAcquired {
                    channel_id: ChannelId("ch_1".into()),
                    lease_id: LeaseId("l_1".into()),
                    mode: Some(LeaseMode::IfFree),
                    origin: LeaseOrigin::Implicit,
                    actor: Some(LeaseActor::Agent),
                },
                SessionAuditEventKind::LeaseRequested {
                    channel_id: ChannelId("ch_1".into()),
                    lease_id: LeaseId("l_2".into()),
                    actor: Some(LeaseActor::Human),
                },
                SessionAuditEventKind::LeaseTaken {
                    channel_id: ChannelId("ch_1".into()),
                    lease_id: LeaseId("l_3".into()),
                    taker_session_id: SessionId("s_2".into()),
                    previous_holder_session_id: SessionId("s_1".into()),
                    actor: Some(LeaseActor::Human),
                },
                SessionAuditEventKind::LeasePassed {
                    channel_id: ChannelId("ch_1".into()),
                    from_session_id: SessionId("s_2".into()),
                    to_session_id: SessionId("s_1".into()),
                    reason: LeasePassReason::Restored,
                },
                SessionAuditEventKind::LeaseEnded {
                    channel_id: ChannelId("ch_1".into()),
                    lease_id: LeaseId("l_3".into()),
                    end_reason: LeaseEndReason::Released,
                },
            ];
            for event in lease_events {
                let bytes =
                    rkyv::to_bytes::<Error>(&event).expect("serialize SessionAuditEventKind");
                let archived = rkyv::access::<ArchivedSessionAuditEventKind, Error>(&bytes)
                    .expect("access SessionAuditEventKind");
                let back: SessionAuditEventKind =
                    rkyv::deserialize::<SessionAuditEventKind, Error>(archived)
                        .expect("deserialize SessionAuditEventKind");
                assert_eq!(event, back);
            }

            let dest = EgressDestinationSummary {
                host: "api.github.com".into(),
                port: 443,
                allowed: 3,
                denied: 1,
                bytes_up: 1024,
                bytes_down: 8192,
            };
            let dest_bytes =
                rkyv::to_bytes::<Error>(&dest).expect("serialize EgressDestinationSummary");
            let dest_archived =
                rkyv::access::<ArchivedEgressDestinationSummary, Error>(&dest_bytes)
                    .expect("access EgressDestinationSummary");
            let dest_back: EgressDestinationSummary =
                rkyv::deserialize::<EgressDestinationSummary, Error>(dest_archived)
                    .expect("deserialize EgressDestinationSummary");
            assert_eq!(dest, dest_back);

            let egress_events = [
                SessionAuditEventKind::EgressDenied {
                    job_id: Some(JobId("j_1".into())),
                    channel_id: None,
                    host: "blocked.example.com".into(),
                    port: 8443,
                    reason: "not_granted".into(),
                },
                SessionAuditEventKind::EgressSummary {
                    job_id: None,
                    channel_id: Some(ChannelId("ch_1".into())),
                    destinations: vec![dest],
                    truncated: true,
                },
                SessionAuditEventKind::EgressAuditTruncated,
            ];
            for event in egress_events {
                let bytes =
                    rkyv::to_bytes::<Error>(&event).expect("serialize SessionAuditEventKind");
                let archived = rkyv::access::<ArchivedSessionAuditEventKind, Error>(&bytes)
                    .expect("access SessionAuditEventKind");
                let back: SessionAuditEventKind =
                    rkyv::deserialize::<SessionAuditEventKind, Error>(archived)
                        .expect("deserialize SessionAuditEventKind");
                assert_eq!(event, back);
            }

            let env_id = EnvironmentId("env_1".into());
            let env_id_bytes = rkyv::to_bytes::<Error>(&env_id).expect("serialize EnvironmentId");
            let env_id_archived = rkyv::access::<ArchivedEnvironmentId, Error>(&env_id_bytes)
                .expect("access EnvironmentId");
            let env_id_back: EnvironmentId =
                rkyv::deserialize::<EnvironmentId, Error>(env_id_archived)
                    .expect("deserialize EnvironmentId");
            assert_eq!(env_id, env_id_back);

            let env_state = EnvironmentState::Running;
            let env_state_bytes =
                rkyv::to_bytes::<Error>(&env_state).expect("serialize EnvironmentState");
            let env_state_archived =
                rkyv::access::<ArchivedEnvironmentState, Error>(&env_state_bytes)
                    .expect("access EnvironmentState");
            let env_state_back: EnvironmentState =
                rkyv::deserialize::<EnvironmentState, Error>(env_state_archived)
                    .expect("deserialize EnvironmentState");
            assert_eq!(env_state, env_state_back);

            let env_remove_reason = EnvironmentRemoveReason::OwnerEnded;
            let env_remove_reason_bytes = rkyv::to_bytes::<Error>(&env_remove_reason)
                .expect("serialize EnvironmentRemoveReason");
            let env_remove_reason_archived =
                rkyv::access::<ArchivedEnvironmentRemoveReason, Error>(&env_remove_reason_bytes)
                    .expect("access EnvironmentRemoveReason");
            let env_remove_reason_back: EnvironmentRemoveReason =
                rkyv::deserialize::<EnvironmentRemoveReason, Error>(env_remove_reason_archived)
                    .expect("deserialize EnvironmentRemoveReason");
            assert_eq!(env_remove_reason, env_remove_reason_back);

            let env_op = EnvironmentOperation::Bind;
            let env_op_bytes =
                rkyv::to_bytes::<Error>(&env_op).expect("serialize EnvironmentOperation");
            let env_op_archived =
                rkyv::access::<ArchivedEnvironmentOperation, Error>(&env_op_bytes)
                    .expect("access EnvironmentOperation");
            let env_op_back: EnvironmentOperation =
                rkyv::deserialize::<EnvironmentOperation, Error>(env_op_archived)
                    .expect("deserialize EnvironmentOperation");
            assert_eq!(env_op, env_op_back);

            let env_limits = EnvironmentLimits {
                cpus: 4,
                memory_bytes: 2_147_483_648,
                pids: 256,
                disk_bytes: None,
            };
            let env_limits_bytes =
                rkyv::to_bytes::<Error>(&env_limits).expect("serialize EnvironmentLimits");
            let env_limits_archived =
                rkyv::access::<ArchivedEnvironmentLimits, Error>(&env_limits_bytes)
                    .expect("access EnvironmentLimits");
            let env_limits_back: EnvironmentLimits =
                rkyv::deserialize::<EnvironmentLimits, Error>(env_limits_archived)
                    .expect("deserialize EnvironmentLimits");
            assert_eq!(env_limits, env_limits_back);

            let env_template = EnvironmentTemplateInfo {
                name: "rust-dev".into(),
                description: "Rust dev env".into(),
                tier: EnforcementTier::KernelLsm,
                guarantees: vec!["network_isolated".into()],
                max_capabilities: vec![Capability("fs.read(/proj)".into())],
                survives_restart: true,
                shares_supported: true,
            };
            let env_template_bytes =
                rkyv::to_bytes::<Error>(&env_template).expect("serialize EnvironmentTemplateInfo");
            let env_template_archived =
                rkyv::access::<ArchivedEnvironmentTemplateInfo, Error>(&env_template_bytes)
                    .expect("access EnvironmentTemplateInfo");
            let env_template_back: EnvironmentTemplateInfo =
                rkyv::deserialize::<EnvironmentTemplateInfo, Error>(env_template_archived)
                    .expect("deserialize EnvironmentTemplateInfo");
            assert_eq!(env_template, env_template_back);

            let env_report = EnvironmentReport {
                environment_id: env_id.clone(),
                generation: 1,
                template: "rust-dev".into(),
                state: env_state,
                owner_session_id: Some(SessionId("s_1".into())),
                host_managed: false,
                tier: EnforcementTier::KernelLsm,
                grants: vec![GrantReport {
                    grant: Capability("fs.read(/proj)".into()),
                    enforced_by: EnforcedBy::Provider,
                    guarantees: vec!["path_confined".into()],
                }],
                guarantees: vec!["network_isolated".into()],
                runs_inside: vec!["container".into()],
                limits: env_limits,
                created_at_millis: 1_700_000_000_000,
                error: None,
            };
            let env_report_bytes =
                rkyv::to_bytes::<Error>(&env_report).expect("serialize EnvironmentReport");
            let env_report_archived =
                rkyv::access::<ArchivedEnvironmentReport, Error>(&env_report_bytes)
                    .expect("access EnvironmentReport");
            let env_report_back: EnvironmentReport =
                rkyv::deserialize::<EnvironmentReport, Error>(env_report_archived)
                    .expect("deserialize EnvironmentReport");
            assert_eq!(env_report, env_report_back);

            let env_create_req = EnvironmentCreateRequest {
                session_id: SessionId("s_1".into()),
                cap_token: "tok".into(),
                template: "rust-dev".into(),
                capabilities: vec![Capability("fs.read(/proj)".into())],
                required_guarantees: Some(vec!["network_isolated".into()]),
                idempotency_key: Some("idem_1".into()),
            };
            let env_create_req_bytes = rkyv::to_bytes::<Error>(&env_create_req)
                .expect("serialize EnvironmentCreateRequest");
            let env_create_req_archived =
                rkyv::access::<ArchivedEnvironmentCreateRequest, Error>(&env_create_req_bytes)
                    .expect("access EnvironmentCreateRequest");
            let env_create_req_back: EnvironmentCreateRequest =
                rkyv::deserialize::<EnvironmentCreateRequest, Error>(env_create_req_archived)
                    .expect("deserialize EnvironmentCreateRequest");
            assert_eq!(env_create_req, env_create_req_back);

            let env_status_req = EnvironmentStatusRequest {
                session_id: SessionId("s_1".into()),
                cap_token: "tok".into(),
                environment_id: env_id.clone(),
                wait_ms: Some(500),
            };
            let env_status_req_bytes = rkyv::to_bytes::<Error>(&env_status_req)
                .expect("serialize EnvironmentStatusRequest");
            let env_status_req_archived =
                rkyv::access::<ArchivedEnvironmentStatusRequest, Error>(&env_status_req_bytes)
                    .expect("access EnvironmentStatusRequest");
            let env_status_req_back: EnvironmentStatusRequest =
                rkyv::deserialize::<EnvironmentStatusRequest, Error>(env_status_req_archived)
                    .expect("deserialize EnvironmentStatusRequest");
            assert_eq!(env_status_req, env_status_req_back);

            let env_list_req = EnvironmentListRequest {
                session_id: SessionId("s_1".into()),
                cap_token: "tok".into(),
            };
            let env_list_req_bytes =
                rkyv::to_bytes::<Error>(&env_list_req).expect("serialize EnvironmentListRequest");
            let env_list_req_archived =
                rkyv::access::<ArchivedEnvironmentListRequest, Error>(&env_list_req_bytes)
                    .expect("access EnvironmentListRequest");
            let env_list_req_back: EnvironmentListRequest =
                rkyv::deserialize::<EnvironmentListRequest, Error>(env_list_req_archived)
                    .expect("deserialize EnvironmentListRequest");
            assert_eq!(env_list_req, env_list_req_back);

            let env_remove_req = EnvironmentRemoveRequest {
                session_id: SessionId("s_1".into()),
                cap_token: "tok".into(),
                environment_id: env_id.clone(),
            };
            let env_remove_req_bytes = rkyv::to_bytes::<Error>(&env_remove_req)
                .expect("serialize EnvironmentRemoveRequest");
            let env_remove_req_archived =
                rkyv::access::<ArchivedEnvironmentRemoveRequest, Error>(&env_remove_req_bytes)
                    .expect("access EnvironmentRemoveRequest");
            let env_remove_req_back: EnvironmentRemoveRequest =
                rkyv::deserialize::<EnvironmentRemoveRequest, Error>(env_remove_req_archived)
                    .expect("deserialize EnvironmentRemoveRequest");
            assert_eq!(env_remove_req, env_remove_req_back);

            let env_list_resp = EnvironmentListResponse {
                environments: vec![env_report],
                templates: vec![env_template],
            };
            let env_list_resp_bytes =
                rkyv::to_bytes::<Error>(&env_list_resp).expect("serialize EnvironmentListResponse");
            let env_list_resp_archived =
                rkyv::access::<ArchivedEnvironmentListResponse, Error>(&env_list_resp_bytes)
                    .expect("access EnvironmentListResponse");
            let env_list_resp_back: EnvironmentListResponse =
                rkyv::deserialize::<EnvironmentListResponse, Error>(env_list_resp_archived)
                    .expect("deserialize EnvironmentListResponse");
            assert_eq!(env_list_resp, env_list_resp_back);

            let env_events = [
                SessionAuditEventKind::EnvironmentCreated {
                    environment_id: env_id.clone(),
                    generation: 1,
                    template: "rust-dev".into(),
                },
                SessionAuditEventKind::EnvironmentFailed {
                    environment_id: env_id.clone(),
                    generation: 1,
                    cause: "oom".into(),
                },
                SessionAuditEventKind::EnvironmentRemoved {
                    environment_id: env_id.clone(),
                    generation: 1,
                    reason: env_remove_reason,
                    by_session_id: Some(SessionId("s_1".into())),
                },
                SessionAuditEventKind::EnvironmentDenied {
                    operation: env_op,
                    template: Some("rust-dev".into()),
                    environment_id: Some(env_id),
                    reason: "not_granted".into(),
                },
            ];
            for event in env_events {
                let bytes =
                    rkyv::to_bytes::<Error>(&event).expect("serialize SessionAuditEventKind");
                let archived = rkyv::access::<ArchivedSessionAuditEventKind, Error>(&bytes)
                    .expect("access SessionAuditEventKind");
                let back: SessionAuditEventKind =
                    rkyv::deserialize::<SessionAuditEventKind, Error>(archived)
                        .expect("deserialize SessionAuditEventKind");
                assert_eq!(event, back);
            }
        }
    }
}
