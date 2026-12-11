//! Runtime job status type and conversions to/from the wire representation.

use axp_proto::JobStatusProto;

/// Runtime job status (mirrors `axp_proto::JobStatusProto`).
///
/// This type lives in the core crate and is the authoritative in-process
/// representation of a job's lifecycle state.  It converts losslessly to and
/// from [`JobStatusProto`] for serialisation on the wire.
#[derive(Debug, Clone, PartialEq)]
pub enum JobStatus {
    /// Created, not yet started.
    Pending,
    /// Process is running.
    Running,
    /// Execution is paused waiting for an approval response via `job.respond`.
    AwaitingApproval {
        /// Identifier of the pending approval prompt.
        approval_id: String,
        /// Human-readable summary of the pending action.
        summary: String,
    },
    /// Process exited with this code.
    Exited { code: i32 },
    /// Process was killed (signal/cancel).
    Killed,
    /// Job failed before/around execution (capability denial, spawn error, buffer overflow, …).
    Failed {
        reason: String,
        detail: Option<axp_proto::ErrorDetail>,
    },
    /// Job was interrupted (e.g. host restart) with unknown outcome.
    Interrupted,
}

impl JobStatus {
    /// Returns `true` if the job has reached a terminal state (no further transitions).
    pub fn is_terminal(&self) -> bool {
        matches!(
            self,
            JobStatus::Exited { .. }
                | JobStatus::Killed
                | JobStatus::Failed { .. }
                | JobStatus::Interrupted
        )
    }
}

impl From<JobStatus> for JobStatusProto {
    fn from(s: JobStatus) -> Self {
        match s {
            JobStatus::Pending => JobStatusProto::Pending,
            JobStatus::Running => JobStatusProto::Running,
            JobStatus::AwaitingApproval {
                approval_id,
                summary,
            } => JobStatusProto::AwaitingApproval {
                approval_id,
                summary,
            },
            JobStatus::Exited { code } => JobStatusProto::Exited { code },
            JobStatus::Killed => JobStatusProto::Killed,
            JobStatus::Failed { reason, detail } => JobStatusProto::Failed { reason, detail },
            JobStatus::Interrupted => JobStatusProto::Interrupted,
        }
    }
}

impl From<JobStatusProto> for JobStatus {
    fn from(p: JobStatusProto) -> Self {
        match p {
            JobStatusProto::Pending => JobStatus::Pending,
            JobStatusProto::Running => JobStatus::Running,
            JobStatusProto::AwaitingApproval {
                approval_id,
                summary,
            } => JobStatus::AwaitingApproval {
                approval_id,
                summary,
            },
            JobStatusProto::Exited { code } => JobStatus::Exited { code },
            JobStatusProto::Killed => JobStatus::Killed,
            JobStatusProto::Failed { reason, detail } => JobStatus::Failed { reason, detail },
            JobStatusProto::Interrupted => JobStatus::Interrupted,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // ── is_terminal ───────────────────────────────────────────────────────────

    #[test]
    fn pending_is_not_terminal() {
        assert!(!JobStatus::Pending.is_terminal());
    }

    #[test]
    fn running_is_not_terminal() {
        assert!(!JobStatus::Running.is_terminal());
    }

    #[test]
    fn awaiting_approval_is_not_terminal() {
        assert!(
            !JobStatus::AwaitingApproval {
                approval_id: "apr_1".into(),
                summary: "Confirm action".into(),
            }
            .is_terminal()
        );
    }

    #[test]
    fn exited_is_terminal() {
        assert!(JobStatus::Exited { code: 0 }.is_terminal());
    }

    #[test]
    fn killed_is_terminal() {
        assert!(JobStatus::Killed.is_terminal());
    }

    #[test]
    fn failed_is_terminal() {
        assert!(
            JobStatus::Failed {
                reason: "oops".into(),
                detail: None,
            }
            .is_terminal()
        );
    }

    // ── round-trip JobStatus → proto → JobStatus ──────────────────────────────

    fn round_trip(s: JobStatus) -> JobStatus {
        let proto: JobStatusProto = s.into();
        proto.into()
    }

    #[test]
    fn pending_round_trips() {
        assert_eq!(round_trip(JobStatus::Pending), JobStatus::Pending);
    }

    #[test]
    fn running_round_trips() {
        assert_eq!(round_trip(JobStatus::Running), JobStatus::Running);
    }

    #[test]
    fn awaiting_approval_round_trips() {
        let orig = JobStatus::AwaitingApproval {
            approval_id: "apr_1".into(),
            summary: "Confirm action".into(),
        };
        assert_eq!(round_trip(orig.clone()), orig);
    }

    #[test]
    fn exited_round_trips() {
        let orig = JobStatus::Exited { code: 42 };
        assert_eq!(round_trip(orig.clone()), orig);
    }

    #[test]
    fn killed_round_trips() {
        assert_eq!(round_trip(JobStatus::Killed), JobStatus::Killed);
    }

    #[test]
    fn failed_round_trips() {
        let orig = JobStatus::Failed {
            reason: "bad".into(),
            detail: None,
        };
        assert_eq!(round_trip(orig.clone()), orig);
    }

    #[test]
    fn failed_with_detail_round_trips() {
        let orig = JobStatus::Failed {
            reason: "timed out".into(),
            detail: Some(axp_proto::ErrorDetail {
                kind: axp_proto::ErrorKind::Timeout,
                retryable: true,
                retry_after_ms: Some(500),
                field_path: None,
                details: Some(serde_json::json!({ "limit_ms": 1000 })),
            }),
        };
        assert_eq!(round_trip(orig.clone()), orig);
    }

    #[test]
    fn interrupted_is_terminal() {
        assert!(JobStatus::Interrupted.is_terminal());
    }

    #[test]
    fn interrupted_round_trips() {
        assert_eq!(round_trip(JobStatus::Interrupted), JobStatus::Interrupted);
    }
}
