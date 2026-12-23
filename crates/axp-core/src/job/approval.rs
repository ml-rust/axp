//! Pre-spawn approval gates and `job.respond` handling for [`JobEngine`].
//!
//! Jobs can pause in [`JobStatus::AwaitingApproval`] before spawning an OS
//! process or invoking a capability when either:
//! - the capability's [`axp_proto::CapabilityAnnotations::requires_approval`] is
//!   `true` (for subprocess and MCP capabilities), or
//! - the operator configured `--approve <CAP>` (`approve_capabilities`) covering
//!   the grant required by the payload (`proc.spawn` for command jobs,
//!   `tool:<name>` for capability jobs).

use std::sync::atomic::Ordering;
use std::time::Duration;

use axp_proto::{
    ApprovalDecision, ErrorDetail, ErrorKind, JobEventFrame, JobId, JobRespondRequest,
    JobRespondResponse,
};
use tokio::sync::oneshot;

use super::engine::{JobEngine, JobTask};
use super::status::JobStatus;
use crate::capability::RuntimeCapability;
use crate::provider::{
    ApprovalResponse, CancellationToken, ExecutionTrust, Provider, SharedApprovals,
};
use crate::session::AuditEventKind;
use crate::{Error, Result};

/// Default timeout for waiting on a human or host `job.respond` approval.
///
/// Approval wait time is bounded independently of the job's execution timeout
/// so a slow review does not eat into execution time, while abandoned prompts
/// still terminate cleanly instead of leaking forever.
pub const DEFAULT_APPROVAL_TIMEOUT: Duration = Duration::from_secs(600);

/// Metadata for a pre-spawn approval prompt.
#[derive(Debug, Clone)]
pub(super) struct ApprovalRequirement {
    pub(super) summary: String,
    pub(super) impact: String,
}

/// Drop guard that removes an unresolved `(job_id, approval_id)` entry from
/// [`SharedApprovals`] if the waiting task is cancelled or dropped.
struct PreSpawnApprovalGuard {
    approvals: SharedApprovals,
    key: (JobId, String),
}

impl Drop for PreSpawnApprovalGuard {
    fn drop(&mut self) {
        self.approvals
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .remove(&self.key);
    }
}

/// Armed pre-spawn approval waiting on a `job.respond` decision.
pub(super) struct PendingPreSpawnApproval {
    rx: oneshot::Receiver<ApprovalResponse>,
    _guard: PreSpawnApprovalGuard,
}

impl JobEngine {
    /// Returns the pre-spawn approval requirement for a `command` job, if the
    /// operator configured `--approve proc.spawn`.
    pub(super) fn approval_requirement_for_command(
        &self,
        command: &str,
    ) -> Option<ApprovalRequirement> {
        let caps = self
            .approve_capabilities
            .read()
            .unwrap_or_else(|p| p.into_inner());
        if !caps.permits(&RuntimeCapability::ProcSpawn) {
            return None;
        }
        let preview = truncate_summary(command, 120);
        Some(ApprovalRequirement {
            summary: format!("Run command: {preview}"),
            impact: "proc.spawn".to_owned(),
        })
    }

    /// Returns the pre-spawn approval requirement for a `capability` job, if
    /// either the operator configured `--approve tool:<name>` or (for
    /// non-in-process capabilities) the capability's descriptor advertises
    /// `annotations.requires_approval = true`.
    ///
    /// In-process providers own [`crate::provider::JobEmitter::request_approval`]
    /// and may prompt internally; they are only pre-gated when the operator
    /// explicitly requires approval via `--approve tool:<name>`.
    pub(super) fn approval_requirement_for_capability(
        &self,
        provider: &dyn Provider,
        local_name: &str,
        exposed_name: &str,
    ) -> Option<ApprovalRequirement> {
        let operator_gated = {
            let caps = self
                .approve_capabilities
                .read()
                .unwrap_or_else(|p| p.into_inner());
            caps.permits(&RuntimeCapability::Tool(exposed_name.to_owned()))
        };

        let detail = provider.describe(local_name).ok();
        let annotations = detail.as_ref().and_then(|d| d.annotations.as_ref());
        let annotation_gated = provider.trust() != ExecutionTrust::TrustedInProcess
            && annotations.is_some_and(|a| a.requires_approval);

        if !operator_gated && !annotation_gated {
            return None;
        }

        let impact = if annotations.is_some_and(|a| a.destructive) {
            "destructive".to_owned()
        } else if operator_gated {
            format!("tool:{exposed_name}")
        } else {
            "requires_approval".to_owned()
        };

        Some(ApprovalRequirement {
            summary: format!("Run capability `{exposed_name}`"),
            impact,
        })
    }

    /// Returns `true` when invoking `exposed_name` from a non-interactive
    /// WebAssembly `code` job must be refused because the capability requires
    /// interactive approval.
    #[cfg(feature = "codemode")]
    pub(super) fn code_capability_requires_approval(
        approve_capabilities: &std::sync::RwLock<crate::capability::CapabilitySet>,
        provider: &dyn Provider,
        local_name: &str,
        exposed_name: &str,
    ) -> bool {
        let operator_gated = approve_capabilities
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .permits(&RuntimeCapability::Tool(exposed_name.to_owned()));
        if operator_gated {
            return true;
        }
        provider
            .describe(local_name)
            .ok()
            .and_then(|d| d.annotations)
            .is_some_and(|a| a.requires_approval)
    }

    /// Prepare a pre-spawn approval directly on `job` before it is published in
    /// `self.jobs`, so concurrent readers never observe a transient `Running`
    /// status or a premature `JobStarted` audit event.
    pub(super) fn prepare_pre_spawn_approval(
        &self,
        job: &mut super::Job,
        requirement: &ApprovalRequirement,
    ) -> (String, PendingPreSpawnApproval) {
        let approval_num = self.next_approval_seq.fetch_add(1, Ordering::Relaxed) + 1;
        let approval_id = format!("apr_{approval_num}");
        let (tx, rx) = oneshot::channel();
        let key = (job.id.clone(), approval_id.clone());
        {
            let mut map = self.approvals.lock().unwrap_or_else(|p| p.into_inner());
            map.insert(key.clone(), tx);
        }
        job.status = JobStatus::AwaitingApproval {
            approval_id: approval_id.clone(),
            summary: requirement.summary.clone(),
        };
        job.started_at = None;
        let summary_for_frame = requirement.summary.clone();
        let approval_id_for_frame = approval_id.clone();
        let impact_for_frame = requirement.impact.clone();
        job.push_structured_event(|job_id, seq, ts_millis| JobEventFrame::AwaitingApproval {
            job_id: job_id.clone(),
            seq,
            ts_millis,
            approval_id: approval_id_for_frame,
            summary: summary_for_frame,
            impact: impact_for_frame,
            input_schema: None,
        });
        (
            approval_id,
            PendingPreSpawnApproval {
                rx,
                _guard: PreSpawnApprovalGuard {
                    approvals: std::sync::Arc::clone(&self.approvals),
                    key,
                },
            },
        )
    }

    /// Wait for a pre-spawn approval decision, handling cancellation, timeout,
    /// and rejection. Returns `true` when approved (transitioning the job to
    /// `Running` and auditing `JobStarted`); returns `false` after finalizing
    /// the job as `Killed` or `Failed`.
    pub(super) async fn wait_pre_spawn_approval(
        &self,
        task: &JobTask,
        cancel_token: &CancellationToken,
        pending: PendingPreSpawnApproval,
    ) -> bool {
        let PendingPreSpawnApproval { mut rx, _guard } = pending;
        let timeout = self.approval_timeout;
        let sleep_fut = async move {
            match timeout {
                Some(dur) => tokio::time::sleep(dur).await,
                None => std::future::pending::<()>().await,
            }
        };
        tokio::pin!(sleep_fut);

        let finish = |status: JobStatus| {
            self.finish_job(
                task.job_id.clone(),
                task.session_id.clone(),
                std::sync::Arc::clone(&task.handle),
                status,
            );
        };
        let handle_response =
            |res: std::result::Result<ApprovalResponse, oneshot::error::RecvError>| match res {
                Ok(resp) if resp.decision == ApprovalDecision::Approve => {
                    {
                        let mut job = task.handle.write().unwrap_or_else(|p| p.into_inner());
                        if job.status.is_terminal() {
                            return false;
                        }
                        job.status = JobStatus::Running;
                        if job.started_at.is_none() {
                            job.started_at = Some(std::time::SystemTime::now());
                        }
                    }
                    self.record_session_audit(
                        &task.session_id,
                        AuditEventKind::JobStarted {
                            job_id: task.job_id.clone(),
                        },
                    );
                    true
                }
                Ok(_) => {
                    finish(JobStatus::Failed {
                        reason: "approval rejected".to_owned(),
                        detail: Some(
                            ErrorDetail::new(ErrorKind::Forbidden)
                                .with_details(serde_json::json!({ "reason": "approval_rejected" })),
                        ),
                    });
                    false
                }
                Err(_) => {
                    finish(JobStatus::Killed);
                    false
                }
            };

        // Prefer a delivered approval response over a simultaneous timeout so a
        // caller that received `accepted: true` from `job.respond` never sees a
        // spurious `approval_timeout`.
        tokio::select! {
            biased;
            res = &mut rx => handle_response(res),
            () = cancel_token.cancelled() => {
                finish(JobStatus::Killed);
                false
            }
            () = &mut sleep_fut => {
                if let Ok(resp) = rx.try_recv() {
                    return handle_response(Ok(resp));
                }
                finish(JobStatus::Failed {
                    reason: "approval timed out".to_owned(),
                    detail: Some(
                        ErrorDetail::new(ErrorKind::Timeout)
                            .with_details(serde_json::json!({ "reason": "approval_timeout" })),
                    ),
                });
                false
            }
        }
    }

    /// Deliver an approval response (`job.respond`) to a job currently waiting
    /// in [`JobStatus::AwaitingApproval`].
    ///
    /// Returns [`Error::JobNotFound`] if the job does not exist or belongs to a
    /// different session, and [`Error::ApprovalNotFound`] if no pending approval
    /// matches `approval_id`.
    pub fn respond(&self, req: &JobRespondRequest) -> Result<JobRespondResponse> {
        if let Some(session) = self.sessions.get(&req.session_id) {
            let guard = session.read().unwrap_or_else(|p| p.into_inner());
            if guard.is_closing() || guard.is_expired() {
                return Err(Error::SessionNotFound(req.session_id.clone()));
            }
        }
        let handle = self.lookup_owned(&req.session_id, &req.job_id)?;
        let tx = {
            let job = handle.read().unwrap_or_else(|p| p.into_inner());
            if job.status.is_terminal() {
                return Err(Error::ApprovalNotFound {
                    job_id: req.job_id.clone(),
                    approval_id: req.approval_id.clone(),
                });
            }
            let tx = {
                let mut map = self.approvals.lock().unwrap_or_else(|p| p.into_inner());
                map.remove(&(req.job_id.clone(), req.approval_id.clone()))
            }
            .ok_or_else(|| Error::ApprovalNotFound {
                job_id: req.job_id.clone(),
                approval_id: req.approval_id.clone(),
            })?;
            if tx.is_closed() {
                return Err(Error::ApprovalNotFound {
                    job_id: req.job_id.clone(),
                    approval_id: req.approval_id.clone(),
                });
            }
            tx
        };

        let response = ApprovalResponse {
            decision: req.decision,
            input: req.input.clone(),
        };
        if tx.send(response).is_err() {
            return Err(Error::ApprovalNotFound {
                job_id: req.job_id.clone(),
                approval_id: req.approval_id.clone(),
            });
        }

        {
            let mut job = handle.write().unwrap_or_else(|p| p.into_inner());
            if matches!(
                job.status,
                JobStatus::AwaitingApproval { ref approval_id, .. } if approval_id == &req.approval_id
            ) {
                job.status = JobStatus::Running;
            }
        }

        // Only audit after delivery succeeded so a concurrent cancel/timeout
        // never leaves a false `ApprovalResponded` entry.
        self.record_session_audit(
            &req.session_id,
            AuditEventKind::ApprovalResponded {
                job_id: req.job_id.clone(),
                approval_id: req.approval_id.clone(),
                decision: req.decision,
            },
        );

        Ok(JobRespondResponse::new(true))
    }
}

fn truncate_summary(s: &str, max_chars: usize) -> String {
    let mut out = String::new();
    for (i, ch) in s.chars().enumerate() {
        if i >= max_chars {
            out.push('…');
            break;
        }
        out.push(ch);
    }
    out
}

#[cfg(all(test, unix))]
mod tests {
    use std::sync::{Arc, RwLock};
    use std::time::Duration;

    use axp_proto::{
        ApprovalDecision, CapabilityAnnotations, EnforcementTier, ErrorKind, JobPayload,
        JobRespondRequest, JobStartRequest, JobStatusProto, JobStatusRequest, SessionId,
    };

    use crate::{
        AuditEventKind, CapabilityArg, CapabilityDescriptor, CapabilitySet, ExecutionSpec,
        JobEngine, JobStore, NativeProvider, ProviderRegistry, RuntimeCapability, SessionStore,
        Workspace,
    };

    fn test_engine(
        registry: ProviderRegistry,
        caps: CapabilitySet,
    ) -> (
        tempfile::TempDir,
        SessionStore,
        JobEngine,
        SessionId,
        String,
    ) {
        let dir = tempfile::tempdir().expect("tempdir");
        let ws = Workspace::new(dir.path()).expect("workspace");
        let sessions = SessionStore::new();
        let sid = SessionId("s_apr".into());
        let raw_token = "ct_approval_test_token".to_owned();
        let token = crate::CapToken::from_raw(&raw_token).expect("token");
        sessions
            .open(sid.clone(), Some(ws), EnforcementTier::DevNone, caps, token)
            .expect("open session");
        let engine = JobEngine::new(
            sessions.clone(),
            JobStore::new(),
            Arc::new(RwLock::new(registry)),
        );
        (dir, sessions, engine, sid, raw_token)
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn subprocess_requires_approval_pauses_then_runs_on_approve_and_fails_on_reject() {
        let provider = NativeProvider::new(
            "ops",
            vec![CapabilityDescriptor {
                name: "touch_marker".into(),
                desc: "Touch a marker file".into(),
                signature: "touch_marker(): string".into(),
                schema: serde_json::json!({"type": "object"}),
                exec: ExecutionSpec {
                    program: "sh".into(),
                    args_template: vec![
                        CapabilityArg::Literal("-c".into()),
                        CapabilityArg::Literal("echo approved-ran".into()),
                    ],
                },
            }],
        )
        .expect("provider")
        .with_annotations(
            "touch_marker",
            CapabilityAnnotations::new()
                .with_requires_approval(true)
                .with_destructive(true),
        );
        let mut registry = ProviderRegistry::new();
        registry.register(Arc::new(provider)).expect("register");

        let caps = CapabilitySet::new(vec![RuntimeCapability::Tool("touch_marker".into())]);
        let (_dir, sessions, engine, sid, raw_token) = test_engine(registry, caps);

        // 1. Approve path: job pauses immediately in AwaitingApproval, then completes after approve.
        let req = JobStartRequest::new(
            sid.clone(),
            raw_token.clone(),
            JobPayload::Capability {
                name: "touch_marker".into(),
                params: serde_json::json!({}),
            },
        );
        let j1 = engine.start(&req).await.expect("start");
        let approval_id = match engine
            .status(&JobStatusRequest::new(
                sid.clone(),
                raw_token.clone(),
                j1.clone(),
            ))
            .expect("status")
            .status
        {
            JobStatusProto::AwaitingApproval { approval_id, .. } => approval_id,
            other => panic!("expected AwaitingApproval, got {other:?}"),
        };
        engine
            .respond(&JobRespondRequest::new(
                sid.clone(),
                raw_token.clone(),
                j1.clone(),
                approval_id,
                ApprovalDecision::Approve,
            ))
            .expect("respond approve");
        let final_resp = engine
            .wait_for_completion(&sid, &j1, 5_000)
            .await
            .expect("wait");
        assert_eq!(final_resp.status, Some(JobStatusProto::Exited { code: 0 }));

        // 2. Reject path: job fails with Forbidden + reason=approval_rejected.
        let j2 = engine.start(&req).await.expect("start reject");
        let approval_id_2 = match engine
            .status(&JobStatusRequest::new(
                sid.clone(),
                raw_token.clone(),
                j2.clone(),
            ))
            .expect("status")
            .status
        {
            JobStatusProto::AwaitingApproval { approval_id, .. } => approval_id,
            other => panic!("expected AwaitingApproval, got {other:?}"),
        };
        engine
            .respond(&JobRespondRequest::new(
                sid.clone(),
                raw_token.clone(),
                j2.clone(),
                approval_id_2,
                ApprovalDecision::Reject,
            ))
            .expect("respond reject");
        let rejected = engine
            .wait_for_completion(&sid, &j2, 5_000)
            .await
            .expect("wait reject");
        match rejected.status {
            Some(JobStatusProto::Failed {
                detail: Some(d), ..
            }) => {
                assert_eq!(d.kind, ErrorKind::Forbidden);
                assert_eq!(
                    d.details.as_ref().and_then(|v| v.get("reason")),
                    Some(&serde_json::json!("approval_rejected"))
                );
            }
            other => panic!("expected Failed(Forbidden/approval_rejected), got {other:?}"),
        }

        // Audit log recorded both ApprovalRequested and ApprovalResponded.
        let sess = sessions.get(&sid).expect("session");
        let events = sess.read().unwrap().audit_events().clone();
        assert!(
            events
                .iter()
                .any(|e| matches!(e.kind, AuditEventKind::ApprovalRequested { .. }))
        );
        assert!(events.iter().any(|e| matches!(
            e.kind,
            AuditEventKind::ApprovalResponded {
                decision: ApprovalDecision::Reject,
                ..
            }
        )));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn operator_approve_proc_spawn_gates_command_jobs_and_times_out_cleanly() {
        let caps = CapabilitySet::new(vec![RuntimeCapability::ProcSpawn]);
        let (_dir, _sessions, engine, sid, raw_token) = test_engine(ProviderRegistry::new(), caps);
        let engine = engine.with_approval_timeout(Some(Duration::from_millis(80)));
        engine.set_approve_capabilities(CapabilitySet::new(vec![RuntimeCapability::ProcSpawn]));

        // Dry run stays non-blocking and surfaces requires_approval=true.
        let dry_req = JobStartRequest::new(
            sid.clone(),
            raw_token.clone(),
            JobPayload::Command {
                command: "echo hi".into(),
            },
        )
        .with_dry_run(true);
        let dry_id = engine.start(&dry_req).await.expect("dry_run start");
        assert_eq!(
            engine
                .status(&JobStatusRequest::new(
                    sid.clone(),
                    raw_token.clone(),
                    dry_id.clone(),
                ))
                .expect("status")
                .status,
            JobStatusProto::Exited { code: 0 }
        );

        // Live command pauses and times out with Timeout + reason=approval_timeout.
        let req = JobStartRequest::new(
            sid.clone(),
            raw_token.clone(),
            JobPayload::Command {
                command: "echo hi".into(),
            },
        );
        let jid = engine.start(&req).await.expect("start command");
        assert!(matches!(
            engine
                .status(&JobStatusRequest::new(
                    sid.clone(),
                    raw_token.clone(),
                    jid.clone(),
                ))
                .expect("status")
                .status,
            JobStatusProto::AwaitingApproval { .. }
        ));
        tokio::time::sleep(Duration::from_millis(200)).await;
        let final_status = engine
            .status(&JobStatusRequest::new(
                sid.clone(),
                raw_token.clone(),
                jid.clone(),
            ))
            .expect("status after timeout")
            .status;
        match final_status {
            JobStatusProto::Failed {
                detail: Some(d), ..
            } => {
                assert_eq!(d.kind, ErrorKind::Timeout);
                assert_eq!(
                    d.details.as_ref().and_then(|v| v.get("reason")),
                    Some(&serde_json::json!("approval_timeout"))
                );
            }
            other => panic!("expected Failed(Timeout/approval_timeout), got {other:?}"),
        }
    }
}
