//! `job.start` request and response types.
use serde::{Deserialize, Serialize};

use crate::{Capability, JobId, SessionId};
#[cfg(feature = "preview")]
use crate::{ChannelId, ChannelRole};

/// The work a job runs: a shell command, a code submission, or a named capability invocation.
/// Internally tagged on `kind` so the receiver knows the execution path.
///
/// `Eq` is intentionally absent: the `Capability` variant holds `serde_json::Value`, which
/// is `PartialEq` but not `Eq`. `assert_eq!` only requires `PartialEq`, so existing tests
/// are unaffected.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum JobPayload {
    /// A shell command string.
    Command {
        /// The shell command to execute.
        command: String,
    },
    /// A code submission executed inside the sandbox (code-mode). `lang` optionally selects
    /// the runtime; absent means the server's default runtime.
    #[cfg(feature = "preview")]
    Code {
        /// The source code to execute.
        code: String,
        /// The runtime language identifier (e.g. `"python"`, `"javascript"`); absent means the server default.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        lang: Option<String>,
    },
    /// Invoke a named capability from the registry with JSON params. Resolved by
    /// the engine into an argv command and run under the session's sandbox.
    Capability {
        /// The registry-exposed capability name (e.g. `"git_diff"`).
        name: String,
        /// JSON params object passed to the capability's resolver.
        params: serde_json::Value,
    },
}

fn is_false(value: &bool) -> bool {
    !*value
}

/// `job.start` request.
///
/// `Eq` is absent because the embedded [`JobPayload`] contains `serde_json::Value` via
/// the `Capability` variant, which is `PartialEq` but not `Eq`.
#[derive(Clone, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct JobStartRequest {
    /// The session this job runs within.
    pub session_id: SessionId,
    /// Opaque capability token proving authority over the session (from session.open).
    pub cap_token: String,
    /// The work to run; its `kind`/fields are flattened into this object on the wire.
    #[serde(flatten)]
    pub payload: JobPayload,
    /// Working directory within the workspace; defaults to the workspace root if absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cwd: Option<String>,
    /// Capability grants scoped to this job (a subset/attenuation of the session's grants).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub capabilities: Vec<Capability>,
    /// Optional client-supplied idempotency key scoped to `session_id`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub idempotency_key: Option<String>,
    /// When true, validate parameters and emit planned effects without executing work.
    #[serde(default, skip_serializing_if = "is_false")]
    pub dry_run: bool,
    /// Optional optimistic-concurrency revision expected on the session.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_revision: Option<String>,
    /// Optional bounded wait duration in milliseconds for synchronous completion.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wait_ms: Option<u64>,
}

impl JobStartRequest {
    #[must_use]
    pub fn new(session_id: SessionId, cap_token: impl Into<String>, payload: JobPayload) -> Self {
        Self {
            session_id,
            cap_token: cap_token.into(),
            payload,
            cwd: None,
            capabilities: Vec::new(),
            idempotency_key: None,
            dry_run: false,
            expected_revision: None,
            wait_ms: None,
        }
    }

    #[must_use]
    pub fn with_cwd(mut self, cwd: impl Into<String>) -> Self {
        self.cwd = Some(cwd.into());
        self
    }

    #[must_use]
    pub fn with_capabilities(mut self, capabilities: Vec<Capability>) -> Self {
        self.capabilities = capabilities;
        self
    }

    #[must_use]
    pub fn with_idempotency_key(mut self, idempotency_key: impl Into<String>) -> Self {
        self.idempotency_key = Some(idempotency_key.into());
        self
    }

    #[must_use]
    pub fn with_dry_run(mut self, dry_run: bool) -> Self {
        self.dry_run = dry_run;
        self
    }

    #[must_use]
    pub fn with_expected_revision(mut self, expected_revision: impl Into<String>) -> Self {
        self.expected_revision = Some(expected_revision.into());
        self
    }

    #[must_use]
    pub fn with_wait_ms(mut self, wait_ms: u64) -> Self {
        self.wait_ms = Some(wait_ms);
        self
    }
}

impl std::fmt::Debug for JobStartRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("JobStartRequest")
            .field("session_id", &self.session_id)
            .field("cap_token", &"[REDACTED]")
            .field("payload", &self.payload)
            .field("cwd", &self.cwd)
            .field("capabilities", &self.capabilities)
            .field("idempotency_key", &self.idempotency_key)
            .field("dry_run", &self.dry_run)
            .field("expected_revision", &self.expected_revision)
            .field("wait_ms", &self.wait_ms)
            .finish()
    }
}

/// Metadata describing a stored artifact without its payload bytes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "rkyv", allow(unsafe_code))]
#[cfg_attr(
    feature = "rkyv",
    derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)
)]
#[non_exhaustive]
pub struct ArtifactMeta {
    /// Content-addressed lowercase 64-character SHA-256 hex digest.
    pub id: String,
    /// Caller-supplied MIME / media type (e.g. `"application/octet-stream"`).
    pub media_type: String,
    /// Exact length of the artifact payload in bytes.
    pub byte_len: u64,
    /// Optional single-segment suggested filename (e.g. `"bracket.step"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub filename: Option<String>,
}

impl ArtifactMeta {
    #[must_use]
    pub fn new(id: impl Into<String>, media_type: impl Into<String>, byte_len: u64) -> Self {
        Self {
            id: id.into(),
            media_type: media_type.into(),
            byte_len,
            filename: None,
        }
    }

    #[must_use]
    pub fn with_filename(mut self, filename: impl Into<String>) -> Self {
        self.filename = Some(filename.into());
        self
    }
}

/// Compact reference to an artifact produced during job execution.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "rkyv", allow(unsafe_code))]
#[cfg_attr(
    feature = "rkyv",
    derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)
)]
#[non_exhaustive]
pub struct ArtifactRef {
    /// Content-addressed lowercase SHA-256 hex digest.
    pub artifact_id: String,
    /// Media / MIME type of the artifact bytes.
    pub media_type: String,
    /// Exact byte length of the artifact payload.
    pub byte_len: u64,
    /// Optional single-segment suggested filename (e.g. `"bracket.step"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub filename: Option<String>,
}

impl ArtifactRef {
    #[must_use]
    pub fn new(
        artifact_id: impl Into<String>,
        media_type: impl Into<String>,
        byte_len: u64,
    ) -> Self {
        Self {
            artifact_id: artifact_id.into(),
            media_type: media_type.into(),
            byte_len,
            filename: None,
        }
    }

    #[must_use]
    pub fn with_filename(mut self, filename: impl Into<String>) -> Self {
        self.filename = Some(filename.into());
        self
    }
}

/// `job.start` response. Streaming logs/exit follow out-of-band keyed by this id,
/// or inline fields are populated when `wait_ms` completes in time.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct JobStartResponse {
    /// The identifier assigned to the newly started job.
    pub job_id: JobId,
    /// Terminal status when `wait_ms` completed before the deadline.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<JobStatusProto>,
    /// Latest structured `Result` payload when completed within `wait_ms`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result: Option<serde_json::Value>,
    /// Post-mutation revision from the latest structured `Result`, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revision: Option<String>,
    /// Undo handle from the latest structured `Result`, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub undo_token: Option<String>,
    /// Artifacts emitted before synchronous completion.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub artifacts: Vec<ArtifactRef>,
}

impl JobStartResponse {
    #[must_use]
    pub fn new(job_id: JobId) -> Self {
        Self {
            job_id,
            status: None,
            result: None,
            revision: None,
            undo_token: None,
            artifacts: Vec::new(),
        }
    }

    #[must_use]
    pub fn with_status(mut self, status: JobStatusProto) -> Self {
        self.status = Some(status);
        self
    }

    #[must_use]
    pub fn with_result(mut self, result: serde_json::Value) -> Self {
        self.result = Some(result);
        self
    }

    #[must_use]
    pub fn with_revision(mut self, revision: impl Into<String>) -> Self {
        self.revision = Some(revision.into());
        self
    }

    #[must_use]
    pub fn with_undo_token(mut self, undo_token: impl Into<String>) -> Self {
        self.undo_token = Some(undo_token.into());
        self
    }

    #[must_use]
    pub fn with_artifacts(mut self, artifacts: Vec<ArtifactRef>) -> Self {
        self.artifacts = artifacts;
        self
    }
}

/// Wire-format job status. Internally tagged on `status`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "rkyv", allow(unsafe_code))]
#[cfg_attr(
    feature = "rkyv",
    derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)
)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum JobStatusProto {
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
        #[serde(default, skip_serializing_if = "Option::is_none")]
        detail: Option<ErrorDetail>,
    },
    /// Process was interrupted (e.g. host restart/shutdown before completion).
    Interrupted,
}

/// Which standard stream a log frame came from (wire form).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "rkyv", allow(unsafe_code))]
#[cfg_attr(
    feature = "rkyv",
    derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)
)]
#[serde(rename_all = "snake_case")]
pub enum LogStreamProto {
    /// Standard output.
    Stdout,
    /// Standard error.
    Stderr,
}

/// A single log frame streamed to an attached client.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "rkyv", allow(unsafe_code))]
#[cfg_attr(
    feature = "rkyv",
    derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)
)]
#[non_exhaustive]
pub struct LogEventFrame {
    /// The job this frame belongs to.
    pub job_id: JobId,
    /// Monotonic sequence number of this frame within the job's log stream.
    pub seq: u64,
    /// Which standard stream the bytes came from.
    pub stream: LogStreamProto,
    /// Raw log bytes for this chunk.
    pub data: Vec<u8>,
    /// Milliseconds since the Unix epoch when the chunk was captured.
    pub ts_millis: u64,
}

impl LogEventFrame {
    #[must_use]
    pub fn new(
        job_id: JobId,
        seq: u64,
        stream: LogStreamProto,
        data: Vec<u8>,
        ts_millis: u64,
    ) -> Self {
        Self {
            job_id,
            seq,
            stream,
            data,
            ts_millis,
        }
    }
}

/// `job.attach` request: reattach to a job's log stream from a given offset.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "rkyv", allow(unsafe_code))]
#[cfg_attr(
    feature = "rkyv",
    derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)
)]
#[non_exhaustive]
pub struct JobAttachRequest {
    /// The session the caller is operating within (must own the job).
    pub session_id: SessionId,
    /// Opaque capability token proving authority over the session (from session.open).
    pub cap_token: String,
    /// The job to attach to.
    pub job_id: JobId,
    /// Resume from this sequence number (0 = from the beginning). `Last-Event-ID` semantics.
    #[serde(default)]
    pub from_offset: u64,
}

impl JobAttachRequest {
    #[must_use]
    pub fn new(session_id: SessionId, cap_token: impl Into<String>, job_id: JobId) -> Self {
        Self {
            session_id,
            cap_token: cap_token.into(),
            job_id,
            from_offset: 0,
        }
    }

    #[must_use]
    pub fn with_from_offset(mut self, from_offset: u64) -> Self {
        self.from_offset = from_offset;
        self
    }
}

impl std::fmt::Debug for JobAttachRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("JobAttachRequest")
            .field("session_id", &self.session_id)
            .field("cap_token", &"[REDACTED]")
            .field("job_id", &self.job_id)
            .field("from_offset", &self.from_offset)
            .finish()
    }
}

/// Target stream for a single-use `job.attach_ticket`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "rkyv", allow(unsafe_code))]
#[cfg_attr(
    feature = "rkyv",
    derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)
)]
#[non_exhaustive]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum AttachTicketTarget {
    /// Attach to a job's SSE log/event stream (`GET /job/attach`).
    Job {
        /// The job to attach to.
        job_id: JobId,
    },
    /// Subscribe to session-scoped state mutations (`GET /state/subscribe`).
    StateSubscribe {
        /// Optional key prefix filter.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        prefix: Option<String>,
    },
    /// Attach to a channel's data plane (`GET /channel/attach`).
    #[cfg(feature = "preview")]
    Channel {
        /// The channel to attach to.
        channel_id: ChannelId,
        /// Attachment role (`observe` or `control`).
        role: ChannelRole,
    },
}

/// `job.attach_ticket` request: mint a short-lived, single-use SSE attach ticket.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "rkyv", allow(unsafe_code))]
#[cfg_attr(
    feature = "rkyv",
    derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)
)]
#[non_exhaustive]
pub struct JobAttachTicketRequest {
    /// The session the caller is operating within.
    pub session_id: SessionId,
    /// Opaque capability token proving authority over the session (from session.open).
    #[serde(default)]
    pub cap_token: String,
    /// Target stream (`job` or `state_subscribe`).
    #[serde(flatten)]
    pub target: AttachTicketTarget,
}

impl JobAttachTicketRequest {
    #[must_use]
    pub fn new(session_id: SessionId, target: AttachTicketTarget) -> Self {
        Self {
            session_id,
            cap_token: String::new(),
            target,
        }
    }

    #[must_use]
    pub fn with_cap_token(mut self, cap_token: impl Into<String>) -> Self {
        self.cap_token = cap_token.into();
        self
    }
}

impl std::fmt::Debug for JobAttachTicketRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("JobAttachTicketRequest")
            .field("session_id", &self.session_id)
            .field("cap_token", &"[REDACTED]")
            .field("target", &self.target)
            .finish()
    }
}

/// `job.attach_ticket` response: short-lived, single-use ticket for `GET` SSE endpoints.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "rkyv", allow(unsafe_code))]
#[cfg_attr(
    feature = "rkyv",
    derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)
)]
#[non_exhaustive]
pub struct JobAttachTicketResponse {
    /// Opaque single-use ticket to pass as `?ticket=...` on `GET /job/attach` or `GET /state/subscribe`.
    pub ticket: String,
    /// Unix epoch timestamp in milliseconds when the ticket expires.
    pub expires_at_millis: u64,
}

impl JobAttachTicketResponse {
    #[must_use]
    pub fn new(ticket: impl Into<String>, expires_at_millis: u64) -> Self {
        Self {
            ticket: ticket.into(),
            expires_at_millis,
        }
    }
}

impl std::fmt::Debug for JobAttachTicketResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("JobAttachTicketResponse")
            .field("ticket", &"[REDACTED]")
            .field("expires_at_millis", &self.expires_at_millis)
            .finish()
    }
}

/// `job.status` request.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "rkyv", allow(unsafe_code))]
#[cfg_attr(
    feature = "rkyv",
    derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)
)]
#[non_exhaustive]
pub struct JobStatusRequest {
    /// The session the caller is operating within (must own the job).
    pub session_id: SessionId,
    /// Opaque capability token proving authority over the session (from session.open).
    pub cap_token: String,
    /// The job to report on.
    pub job_id: JobId,
}

impl JobStatusRequest {
    #[must_use]
    pub fn new(session_id: SessionId, cap_token: impl Into<String>, job_id: JobId) -> Self {
        Self {
            session_id,
            cap_token: cap_token.into(),
            job_id,
        }
    }
}

impl std::fmt::Debug for JobStatusRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("JobStatusRequest")
            .field("session_id", &self.session_id)
            .field("cap_token", &"[REDACTED]")
            .field("job_id", &self.job_id)
            .finish()
    }
}

/// `job.status` response.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "rkyv", allow(unsafe_code))]
#[cfg_attr(
    feature = "rkyv",
    derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)
)]
#[non_exhaustive]
pub struct JobStatusResponse {
    /// The job this status describes.
    pub job_id: JobId,
    /// Current lifecycle status of the job.
    pub status: JobStatusProto,
    /// Current number of buffered log events (useful for offset negotiation).
    pub seq: u64,
    /// Whether a keeper process preserves this job across a host restart.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reattachable: Option<bool>,
}

impl JobStatusResponse {
    #[must_use]
    pub fn new(job_id: JobId, status: JobStatusProto, seq: u64) -> Self {
        Self {
            job_id,
            status,
            seq,
            reattachable: None,
        }
    }

    #[must_use]
    pub fn with_reattachable(mut self, reattachable: bool) -> Self {
        self.reattachable = Some(reattachable);
        self
    }
}

/// `job.cancel` request.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "rkyv", allow(unsafe_code))]
#[cfg_attr(
    feature = "rkyv",
    derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)
)]
#[non_exhaustive]
pub struct JobCancelRequest {
    /// The session the caller is operating within (must own the job).
    pub session_id: SessionId,
    /// Opaque capability token proving authority over the session (from session.open).
    pub cap_token: String,
    /// The job to cancel.
    pub job_id: JobId,
}

impl JobCancelRequest {
    #[must_use]
    pub fn new(session_id: SessionId, cap_token: impl Into<String>, job_id: JobId) -> Self {
        Self {
            session_id,
            cap_token: cap_token.into(),
            job_id,
        }
    }
}

impl std::fmt::Debug for JobCancelRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("JobCancelRequest")
            .field("session_id", &self.session_id)
            .field("cap_token", &"[REDACTED]")
            .field("job_id", &self.job_id)
            .finish()
    }
}

/// `job.cancel` response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "rkyv", allow(unsafe_code))]
#[cfg_attr(
    feature = "rkyv",
    derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)
)]
#[non_exhaustive]
pub struct JobCancelResponse {
    /// True if a running job was signalled; false if it was already finished.
    pub ok: bool,
}

impl JobCancelResponse {
    #[must_use]
    pub fn new(ok: bool) -> Self {
        Self { ok }
    }
}

/// Human or host decision for a pending approval prompt.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "rkyv", allow(unsafe_code))]
#[cfg_attr(
    feature = "rkyv",
    derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)
)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalDecision {
    /// Approve the pending action.
    Approve,
    /// Reject the pending action.
    Reject,
}

/// `job.respond` request: resolve a pending approval prompt for a paused job.
#[derive(Clone, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct JobRespondRequest {
    /// The session the caller is operating within (must own the job).
    pub session_id: SessionId,
    /// Opaque capability token proving authority over the session (from session.open).
    pub cap_token: String,
    /// The job awaiting approval.
    pub job_id: JobId,
    /// The approval prompt identifier to resolve.
    pub approval_id: String,
    /// Decision (`approve` or `reject`).
    pub decision: ApprovalDecision,
    /// Optional structured input matching the prompt's `input_schema`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub input: Option<serde_json::Value>,
}

impl JobRespondRequest {
    #[must_use]
    pub fn new(
        session_id: SessionId,
        cap_token: impl Into<String>,
        job_id: JobId,
        approval_id: impl Into<String>,
        decision: ApprovalDecision,
    ) -> Self {
        Self {
            session_id,
            cap_token: cap_token.into(),
            job_id,
            approval_id: approval_id.into(),
            decision,
            input: None,
        }
    }

    #[must_use]
    pub fn with_input(mut self, input: serde_json::Value) -> Self {
        self.input = Some(input);
        self
    }
}

impl std::fmt::Debug for JobRespondRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("JobRespondRequest")
            .field("session_id", &self.session_id)
            .field("cap_token", &"[REDACTED]")
            .field("job_id", &self.job_id)
            .field("approval_id", &self.approval_id)
            .field("decision", &self.decision)
            .field("input", &self.input)
            .finish()
    }
}

/// `job.respond` response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "rkyv", allow(unsafe_code))]
#[cfg_attr(
    feature = "rkyv",
    derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)
)]
#[non_exhaustive]
pub struct JobRespondResponse {
    /// True when the pending approval prompt was resolved.
    pub ok: bool,
}

impl JobRespondResponse {
    #[must_use]
    pub fn new(ok: bool) -> Self {
        Self { ok }
    }
}

/// High-level error classification carried by [`ErrorDetail`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "rkyv", allow(unsafe_code))]
#[cfg_attr(
    feature = "rkyv",
    derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)
)]
#[non_exhaustive]
#[serde(rename_all = "snake_case")]
pub enum ErrorKind {
    /// Request parameters failed validation.
    InvalidParams,
    /// Authentication credentials were missing or invalid.
    Unauthorized,
    /// Caller lacks required capability or policy permission.
    Forbidden,
    /// Optimistic-concurrency revision or resource state conflict.
    Conflict,
    /// Execution exceeded its configured deadline.
    Timeout,
    /// Caller exceeded rate or concurrency limits.
    RateLimited,
    /// Unexpected internal runtime error.
    Internal,
    /// Unrecognized error kind from a newer protocol version.
    #[serde(other)]
    Unknown,
}

#[cfg(feature = "rkyv")]
pub(crate) mod rkyv_json_opt {
    use rkyv::{
        Archive, Place,
        option::ArchivedOption,
        rancor::{Fallible, Source},
        ser::{Allocator, Writer},
        string::{ArchivedString, StringResolver},
        with::{ArchiveWith, DeserializeWith, SerializeWith},
    };

    pub struct JsonOpt;

    impl ArchiveWith<Option<serde_json::Value>> for JsonOpt {
        type Archived = ArchivedOption<ArchivedString>;
        type Resolver = Option<StringResolver>;

        fn resolve_with(
            field: &Option<serde_json::Value>,
            resolver: Self::Resolver,
            out: Place<Self::Archived>,
        ) {
            let as_str: Option<String> = field.as_ref().map(|v| v.to_string());
            as_str.resolve(resolver, out);
        }
    }

    impl<S> SerializeWith<Option<serde_json::Value>, S> for JsonOpt
    where
        S: Fallible + Allocator + Writer + ?Sized,
        S::Error: Source,
    {
        fn serialize_with(
            field: &Option<serde_json::Value>,
            serializer: &mut S,
        ) -> Result<Self::Resolver, S::Error> {
            let as_str: Option<String> = field
                .as_ref()
                .map(serde_json::to_string)
                .transpose()
                .map_err(S::Error::new)?;
            rkyv::Serialize::serialize(&as_str, serializer)
        }
    }

    impl<D> DeserializeWith<ArchivedOption<ArchivedString>, Option<serde_json::Value>, D> for JsonOpt
    where
        D: Fallible + ?Sized,
        D::Error: Source,
    {
        fn deserialize_with(
            field: &ArchivedOption<ArchivedString>,
            _deserializer: &mut D,
        ) -> Result<Option<serde_json::Value>, D::Error> {
            match field.as_ref() {
                None => Ok(None),
                Some(s) => serde_json::from_str(s.as_str())
                    .map(Some)
                    .map_err(D::Error::new),
            }
        }
    }
}

/// Typed structured error detail carried in JSON-RPC error `data` or job failures.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "rkyv", allow(unsafe_code))]
#[cfg_attr(
    feature = "rkyv",
    derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)
)]
#[non_exhaustive]
pub struct ErrorDetail {
    /// Machine-readable error classification.
    pub kind: ErrorKind,
    /// Whether retrying the request later can succeed.
    #[serde(default)]
    pub retryable: bool,
    /// Optional backoff hint in milliseconds before retrying.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retry_after_ms: Option<u64>,
    /// RFC 6901 JSON Pointer to the failing input field on schema errors.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub field_path: Option<String>,
    /// Optional additional structured error metadata.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "rkyv", rkyv(with = rkyv_json_opt::JsonOpt))]
    pub details: Option<serde_json::Value>,
}

impl ErrorDetail {
    #[must_use]
    pub fn new(kind: ErrorKind) -> Self {
        Self {
            kind,
            retryable: false,
            retry_after_ms: None,
            field_path: None,
            details: None,
        }
    }

    #[must_use]
    pub fn with_retryable(mut self, retryable: bool) -> Self {
        self.retryable = retryable;
        self
    }

    #[must_use]
    pub fn with_retry_after_ms(mut self, retry_after_ms: u64) -> Self {
        self.retry_after_ms = Some(retry_after_ms);
        self
    }

    #[must_use]
    pub fn with_field_path(mut self, field_path: impl Into<String>) -> Self {
        self.field_path = Some(field_path.into());
        self
    }

    #[must_use]
    pub fn with_details(mut self, details: serde_json::Value) -> Self {
        self.details = Some(details);
        self
    }
}

/// Structured union frame streamed over `GET /job/attach?format=structured`
/// and in-process event streams.
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub enum JobEventFrame {
    /// Standard output or error chunk with base64-encoded `data`.
    Log {
        /// The job this frame belongs to.
        job_id: JobId,
        /// Monotonic sequence number within the job's structured stream.
        seq: u64,
        /// Milliseconds since the Unix epoch when the event was recorded.
        ts_millis: u64,
        /// Which standard stream the bytes came from.
        stream: LogStreamProto,
        /// Base64-encoded payload bytes.
        data: String,
    },
    /// Bounded progress update (`0.0..=100.0`) with optional numeric telemetry.
    Progress {
        /// The job this frame belongs to.
        job_id: JobId,
        /// Monotonic sequence number within the job's structured stream.
        seq: u64,
        /// Milliseconds since the Unix epoch when the event was recorded.
        ts_millis: u64,
        /// Completion percentage in `0.0..=100.0`.
        percent: f32,
        /// Human-readable status message.
        message: String,
        /// Optional structured progress metrics.
        metrics: Option<serde_json::Value>,
    },
    /// Typed JSON result with optional post-mutation revision and undo handle.
    Result {
        /// The job this frame belongs to.
        job_id: JobId,
        /// Monotonic sequence number within the job's structured stream.
        seq: u64,
        /// Milliseconds since the Unix epoch when the event was recorded.
        ts_millis: u64,
        /// Structured capability result payload.
        value: serde_json::Value,
        /// Optional post-mutation revision string.
        revision: Option<String>,
        /// Optional undo handle for reversing mutations.
        undo_token: Option<String>,
    },
    /// Reference to a content-addressed SHA-256 binary artifact.
    Artifact {
        /// The job this frame belongs to.
        job_id: JobId,
        /// Monotonic sequence number within the job's structured stream.
        seq: u64,
        /// Milliseconds since the Unix epoch when the event was recorded.
        ts_millis: u64,
        /// Content-addressed lowercase SHA-256 hex digest.
        artifact_id: String,
        /// Media / MIME type of the artifact bytes.
        media_type: String,
        /// Exact byte length of the artifact payload.
        byte_len: u64,
        /// Optional base64-encoded inline payload for small artifacts.
        inline_base64: Option<String>,
    },
    /// Execution paused until `job.respond` resolves `approval_id`.
    AwaitingApproval {
        /// The job this frame belongs to.
        job_id: JobId,
        /// Monotonic sequence number within the job's structured stream.
        seq: u64,
        /// Milliseconds since the Unix epoch when the event was recorded.
        ts_millis: u64,
        /// Identifier of the pending approval prompt.
        approval_id: String,
        /// Short summary of the requested action.
        summary: String,
        /// Description of the impact of approving the action.
        impact: String,
        /// Optional JSON Schema for structured response input.
        input_schema: Option<serde_json::Value>,
    },
    /// Final frame emitted once when the job reaches a terminal status.
    Terminal {
        /// The job this frame belongs to.
        job_id: JobId,
        /// Monotonic sequence number within the job's structured stream.
        seq: u64,
        /// Milliseconds since the Unix epoch when the event was recorded.
        ts_millis: u64,
        /// Terminal lifecycle status reached by the job.
        status: JobStatusProto,
    },
    /// Forward-compatible catch-all for an unrecognized frame `kind`.
    Unknown {
        /// The job this frame belongs to.
        job_id: JobId,
        /// Monotonic sequence number within the job's structured stream.
        seq: u64,
        /// Milliseconds since the Unix epoch when the event was recorded.
        ts_millis: u64,
        /// The unrecognized `"kind"` tag value.
        kind: String,
        /// The full raw JSON object.
        raw: serde_json::Value,
    },
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
enum KnownJobEventFrame {
    Log {
        job_id: JobId,
        seq: u64,
        ts_millis: u64,
        stream: LogStreamProto,
        data: String,
    },
    Progress {
        job_id: JobId,
        seq: u64,
        ts_millis: u64,
        percent: f32,
        message: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        metrics: Option<serde_json::Value>,
    },
    Result {
        job_id: JobId,
        seq: u64,
        ts_millis: u64,
        value: serde_json::Value,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        revision: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        undo_token: Option<String>,
    },
    Artifact {
        job_id: JobId,
        seq: u64,
        ts_millis: u64,
        artifact_id: String,
        media_type: String,
        byte_len: u64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        inline_base64: Option<String>,
    },
    AwaitingApproval {
        job_id: JobId,
        seq: u64,
        ts_millis: u64,
        approval_id: String,
        summary: String,
        impact: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        input_schema: Option<serde_json::Value>,
    },
    Terminal {
        job_id: JobId,
        seq: u64,
        ts_millis: u64,
        status: JobStatusProto,
    },
}

impl KnownJobEventFrame {
    fn into_frame(self) -> JobEventFrame {
        match self {
            Self::Log {
                job_id,
                seq,
                ts_millis,
                stream,
                data,
            } => JobEventFrame::Log {
                job_id,
                seq,
                ts_millis,
                stream,
                data,
            },
            Self::Progress {
                job_id,
                seq,
                ts_millis,
                percent,
                message,
                metrics,
            } => JobEventFrame::Progress {
                job_id,
                seq,
                ts_millis,
                percent,
                message,
                metrics,
            },
            Self::Result {
                job_id,
                seq,
                ts_millis,
                value,
                revision,
                undo_token,
            } => JobEventFrame::Result {
                job_id,
                seq,
                ts_millis,
                value,
                revision,
                undo_token,
            },
            Self::Artifact {
                job_id,
                seq,
                ts_millis,
                artifact_id,
                media_type,
                byte_len,
                inline_base64,
            } => JobEventFrame::Artifact {
                job_id,
                seq,
                ts_millis,
                artifact_id,
                media_type,
                byte_len,
                inline_base64,
            },
            Self::AwaitingApproval {
                job_id,
                seq,
                ts_millis,
                approval_id,
                summary,
                impact,
                input_schema,
            } => JobEventFrame::AwaitingApproval {
                job_id,
                seq,
                ts_millis,
                approval_id,
                summary,
                impact,
                input_schema,
            },
            Self::Terminal {
                job_id,
                seq,
                ts_millis,
                status,
            } => JobEventFrame::Terminal {
                job_id,
                seq,
                ts_millis,
                status,
            },
        }
    }
}

#[derive(Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
enum KnownJobEventFrameRef<'a> {
    Log {
        job_id: &'a JobId,
        seq: u64,
        ts_millis: u64,
        stream: &'a LogStreamProto,
        data: &'a str,
    },
    Progress {
        job_id: &'a JobId,
        seq: u64,
        ts_millis: u64,
        percent: f32,
        message: &'a str,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        metrics: &'a Option<serde_json::Value>,
    },
    Result {
        job_id: &'a JobId,
        seq: u64,
        ts_millis: u64,
        value: &'a serde_json::Value,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        revision: &'a Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        undo_token: &'a Option<String>,
    },
    Artifact {
        job_id: &'a JobId,
        seq: u64,
        ts_millis: u64,
        artifact_id: &'a str,
        media_type: &'a str,
        byte_len: u64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        inline_base64: &'a Option<String>,
    },
    AwaitingApproval {
        job_id: &'a JobId,
        seq: u64,
        ts_millis: u64,
        approval_id: &'a str,
        summary: &'a str,
        impact: &'a str,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        input_schema: &'a Option<serde_json::Value>,
    },
    Terminal {
        job_id: &'a JobId,
        seq: u64,
        ts_millis: u64,
        status: &'a JobStatusProto,
    },
}

impl Serialize for JobEventFrame {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::Log {
                job_id,
                seq,
                ts_millis,
                stream,
                data,
            } => KnownJobEventFrameRef::Log {
                job_id,
                seq: *seq,
                ts_millis: *ts_millis,
                stream,
                data,
            }
            .serialize(serializer),
            Self::Progress {
                job_id,
                seq,
                ts_millis,
                percent,
                message,
                metrics,
            } => KnownJobEventFrameRef::Progress {
                job_id,
                seq: *seq,
                ts_millis: *ts_millis,
                percent: *percent,
                message,
                metrics,
            }
            .serialize(serializer),
            Self::Result {
                job_id,
                seq,
                ts_millis,
                value,
                revision,
                undo_token,
            } => KnownJobEventFrameRef::Result {
                job_id,
                seq: *seq,
                ts_millis: *ts_millis,
                value,
                revision,
                undo_token,
            }
            .serialize(serializer),
            Self::Artifact {
                job_id,
                seq,
                ts_millis,
                artifact_id,
                media_type,
                byte_len,
                inline_base64,
            } => KnownJobEventFrameRef::Artifact {
                job_id,
                seq: *seq,
                ts_millis: *ts_millis,
                artifact_id,
                media_type,
                byte_len: *byte_len,
                inline_base64,
            }
            .serialize(serializer),
            Self::AwaitingApproval {
                job_id,
                seq,
                ts_millis,
                approval_id,
                summary,
                impact,
                input_schema,
            } => KnownJobEventFrameRef::AwaitingApproval {
                job_id,
                seq: *seq,
                ts_millis: *ts_millis,
                approval_id,
                summary,
                impact,
                input_schema,
            }
            .serialize(serializer),
            Self::Terminal {
                job_id,
                seq,
                ts_millis,
                status,
            } => KnownJobEventFrameRef::Terminal {
                job_id,
                seq: *seq,
                ts_millis: *ts_millis,
                status,
            }
            .serialize(serializer),
            Self::Unknown { raw, .. } => raw.serialize(serializer),
        }
    }
}

impl<'de> Deserialize<'de> for JobEventFrame {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = serde_json::Value::deserialize(deserializer)?;
        if let Ok(known) = serde_json::from_value::<KnownJobEventFrame>(raw.clone()) {
            return Ok(known.into_frame());
        }
        let job_id = raw
            .get("job_id")
            .and_then(|v| v.as_str())
            .map(|s| JobId(s.to_owned()))
            .ok_or_else(|| serde::de::Error::missing_field("job_id"))?;
        let seq = raw
            .get("seq")
            .and_then(serde_json::Value::as_u64)
            .ok_or_else(|| serde::de::Error::missing_field("seq"))?;
        let ts_millis = raw
            .get("ts_millis")
            .and_then(serde_json::Value::as_u64)
            .ok_or_else(|| serde::de::Error::missing_field("ts_millis"))?;
        let kind = raw
            .get("kind")
            .and_then(|v| v.as_str())
            .map(str::to_owned)
            .ok_or_else(|| serde::de::Error::missing_field("kind"))?;
        Ok(Self::Unknown {
            job_id,
            seq,
            ts_millis,
            kind,
            raw,
        })
    }
}

impl JobEventFrame {
    /// Return the monotonic sequence number of this frame.
    pub fn seq(&self) -> u64 {
        match self {
            JobEventFrame::Log { seq, .. }
            | JobEventFrame::Progress { seq, .. }
            | JobEventFrame::Result { seq, .. }
            | JobEventFrame::Artifact { seq, .. }
            | JobEventFrame::AwaitingApproval { seq, .. }
            | JobEventFrame::Terminal { seq, .. }
            | JobEventFrame::Unknown { seq, .. } => *seq,
        }
    }

    /// Return the owning job identifier of this frame.
    pub fn job_id(&self) -> &JobId {
        match self {
            JobEventFrame::Log { job_id, .. }
            | JobEventFrame::Progress { job_id, .. }
            | JobEventFrame::Result { job_id, .. }
            | JobEventFrame::Artifact { job_id, .. }
            | JobEventFrame::AwaitingApproval { job_id, .. }
            | JobEventFrame::Terminal { job_id, .. }
            | JobEventFrame::Unknown { job_id, .. } => job_id,
        }
    }

    /// Return the Unix-epoch millisecond timestamp of this frame.
    pub fn ts_millis(&self) -> u64 {
        match self {
            JobEventFrame::Log { ts_millis, .. }
            | JobEventFrame::Progress { ts_millis, .. }
            | JobEventFrame::Result { ts_millis, .. }
            | JobEventFrame::Artifact { ts_millis, .. }
            | JobEventFrame::AwaitingApproval { ts_millis, .. }
            | JobEventFrame::Terminal { ts_millis, .. }
            | JobEventFrame::Unknown { ts_millis, .. } => *ts_millis,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn command_payload_flattens_into_request() {
        let req = JobStartRequest {
            session_id: SessionId("s_91".into()),
            cap_token: "ct_secret".into(),
            payload: JobPayload::Command {
                command: "git diff".into(),
            },
            cwd: None,
            capabilities: vec![],
            idempotency_key: None,
            dry_run: false,
            expected_revision: None,
            wait_ms: None,
        };
        let value = serde_json::to_value(&req).unwrap();
        assert_eq!(
            value,
            serde_json::json!({
                "session_id": "s_91",
                "cap_token": "ct_secret",
                "kind": "command",
                "command": "git diff"
            })
        );
    }

    #[test]
    fn command_payload_round_trips() {
        let req = JobStartRequest {
            session_id: SessionId("s_91".into()),
            cap_token: "ct_secret".into(),
            payload: JobPayload::Command {
                command: "git diff".into(),
            },
            cwd: None,
            capabilities: vec![],
            idempotency_key: None,
            dry_run: false,
            expected_revision: None,
            wait_ms: None,
        };
        let value = serde_json::to_value(&req).unwrap();
        let req2: JobStartRequest = serde_json::from_value(value).unwrap();
        assert_eq!(req, req2);
    }

    #[cfg(feature = "preview")]
    #[test]
    fn code_payload_with_lang_round_trips() {
        let req = JobStartRequest {
            session_id: SessionId("s_1".into()),
            cap_token: "ct_secret".into(),
            payload: JobPayload::Code {
                code: "print(1)".into(),
                lang: Some("python".into()),
            },
            cwd: Some("sub".into()),
            capabilities: vec![],
            idempotency_key: None,
            dry_run: false,
            expected_revision: None,
            wait_ms: None,
        };
        let value = serde_json::to_value(&req).unwrap();
        assert_eq!(value["kind"], "code");
        assert_eq!(value["lang"], "python");
        assert_eq!(value["cwd"], "sub");
        assert_eq!(value["cap_token"], "ct_secret");
        let req2: JobStartRequest = serde_json::from_value(value).unwrap();
        assert_eq!(req, req2);
    }

    #[cfg(feature = "preview")]
    #[test]
    fn code_payload_without_lang_omits_field() {
        let req = JobStartRequest {
            session_id: SessionId("s_1".into()),
            cap_token: "ct_secret".into(),
            payload: JobPayload::Code {
                code: "print(1)".into(),
                lang: None,
            },
            cwd: None,
            capabilities: vec![],
            idempotency_key: None,
            dry_run: false,
            expected_revision: None,
            wait_ms: None,
        };
        let value = serde_json::to_value(&req).unwrap();
        assert!(!value.as_object().unwrap().contains_key("lang"));
    }

    #[test]
    fn job_start_response_round_trips() {
        let resp = JobStartResponse {
            job_id: JobId("j_5".into()),
            status: None,
            result: None,
            revision: None,
            undo_token: None,
            artifacts: Vec::new(),
        };
        let json = serde_json::to_string(&resp).unwrap();
        assert_eq!(json, r#"{"job_id":"j_5"}"#);
        let resp2: JobStartResponse = serde_json::from_str(&json).unwrap();
        assert_eq!(resp, resp2);
    }

    #[test]
    fn job_status_proto_pending_serializes() {
        let val = serde_json::to_value(JobStatusProto::Pending).unwrap();
        assert_eq!(val, serde_json::json!({"status": "pending"}));
    }

    #[test]
    fn job_status_proto_exited_serializes() {
        let val = serde_json::to_value(JobStatusProto::Exited { code: 0 }).unwrap();
        assert_eq!(val, serde_json::json!({"status": "exited", "code": 0}));
    }

    #[test]
    fn job_status_proto_failed_serializes() {
        let val = serde_json::to_value(JobStatusProto::Failed {
            reason: "x".into(),
            detail: None,
        })
        .unwrap();
        assert_eq!(val, serde_json::json!({"status": "failed", "reason": "x"}));
    }

    #[test]
    fn job_status_proto_pending_round_trips() {
        let orig = JobStatusProto::Pending;
        let val = serde_json::to_value(&orig).unwrap();
        let back: JobStatusProto = serde_json::from_value(val).unwrap();
        assert_eq!(orig, back);
    }

    #[test]
    fn job_status_proto_exited_round_trips() {
        let orig = JobStatusProto::Exited { code: 0 };
        let val = serde_json::to_value(&orig).unwrap();
        let back: JobStatusProto = serde_json::from_value(val).unwrap();
        assert_eq!(orig, back);
    }

    #[test]
    fn job_status_proto_failed_round_trips() {
        let orig = JobStatusProto::Failed {
            reason: "x".into(),
            detail: None,
        };
        let val = serde_json::to_value(&orig).unwrap();
        let back: JobStatusProto = serde_json::from_value(val).unwrap();
        assert_eq!(orig, back);
    }

    #[test]
    fn job_status_proto_failed_with_detail_round_trips() {
        let orig = JobStatusProto::Failed {
            reason: "denied".into(),
            detail: Some(ErrorDetail {
                kind: ErrorKind::Forbidden,
                retryable: false,
                retry_after_ms: None,
                field_path: Some("/foo".into()),
                details: Some(serde_json::json!({"reason": "grant_unenforced"})),
            }),
        };
        let val = serde_json::to_value(&orig).unwrap();
        assert_eq!(val["status"], "failed");
        assert_eq!(val["reason"], "denied");
        assert_eq!(val["detail"]["kind"], "forbidden");
        let back: JobStatusProto = serde_json::from_value(val).unwrap();
        assert_eq!(orig, back);
    }

    #[test]
    fn job_status_proto_failed_legacy_json_defaults_detail_to_none() {
        let back: JobStatusProto =
            serde_json::from_value(serde_json::json!({"status": "failed", "reason": "x"})).unwrap();
        assert_eq!(
            back,
            JobStatusProto::Failed {
                reason: "x".into(),
                detail: None,
            }
        );
    }

    #[test]
    fn log_event_frame_round_trips_with_snake_case_stream() {
        let frame = LogEventFrame {
            job_id: JobId("j_7".into()),
            seq: 3,
            stream: LogStreamProto::Stdout,
            data: b"hello".to_vec(),
            ts_millis: 1_700_000_000_000,
        };
        let value = serde_json::to_value(&frame).unwrap();
        assert_eq!(value["stream"], "stdout");
        let frame2: LogEventFrame = serde_json::from_value(value).unwrap();
        assert_eq!(frame, frame2);
    }

    #[test]
    fn job_attach_request_from_offset_defaults_to_zero() {
        let json = serde_json::json!({
            "session_id": "s_1",
            "cap_token": "ct_secret",
            "job_id": "j_1"
        });
        let req: JobAttachRequest = serde_json::from_value(json).unwrap();
        assert_eq!(req.from_offset, 0);
        // And a full round trip preserves an explicit offset.
        let req2 = JobAttachRequest {
            session_id: SessionId("s_1".into()),
            cap_token: "ct_secret".into(),
            job_id: JobId("j_1".into()),
            from_offset: 42,
        };
        let back: JobAttachRequest =
            serde_json::from_value(serde_json::to_value(&req2).unwrap()).unwrap();
        assert_eq!(req2, back);
    }

    #[test]
    fn job_status_response_round_trips() {
        let resp = JobStatusResponse {
            job_id: JobId("j_9".into()),
            status: JobStatusProto::Exited { code: 0 },
            seq: 5,
            reattachable: None,
        };
        let json = serde_json::to_string(&resp).unwrap();
        assert!(
            !json.contains("reattachable"),
            "None must be omitted: {json}"
        );
        let resp2: JobStatusResponse = serde_json::from_str(&json).unwrap();
        assert_eq!(resp, resp2);

        let resp_reattach = JobStatusResponse {
            job_id: JobId("j_10".into()),
            status: JobStatusProto::Running,
            seq: 42,
            reattachable: Some(true),
        };
        let json_reattach = serde_json::to_string(&resp_reattach).unwrap();
        assert!(
            json_reattach.contains("\"reattachable\":true"),
            "Some(true) must serialize: {json_reattach}"
        );
        let resp_reattach2: JobStatusResponse = serde_json::from_str(&json_reattach).unwrap();
        assert_eq!(resp_reattach, resp_reattach2);
    }

    #[test]
    fn job_cancel_request_round_trips() {
        let req = JobCancelRequest {
            session_id: SessionId("s_1".into()),
            cap_token: "ct_secret".into(),
            job_id: JobId("j_1".into()),
        };
        let json = serde_json::to_string(&req).unwrap();
        let req2: JobCancelRequest = serde_json::from_str(&json).unwrap();
        assert_eq!(req, req2);
    }

    #[test]
    fn job_cancel_response_ok_true_round_trips() {
        let resp = JobCancelResponse { ok: true };
        let json = serde_json::to_string(&resp).unwrap();
        let resp2: JobCancelResponse = serde_json::from_str(&json).unwrap();
        assert_eq!(resp, resp2);
    }

    #[test]
    fn job_cancel_response_ok_false_round_trips() {
        let resp = JobCancelResponse { ok: false };
        let json = serde_json::to_string(&resp).unwrap();
        let resp2: JobCancelResponse = serde_json::from_str(&json).unwrap();
        assert_eq!(resp, resp2);
    }

    #[test]
    fn job_payload_capability_round_trips() {
        let req = JobStartRequest {
            session_id: SessionId("s_1".into()),
            cap_token: "ct_secret".into(),
            payload: JobPayload::Capability {
                name: "git_diff".into(),
                params: serde_json::json!({}),
            },
            cwd: None,
            capabilities: vec![],
            idempotency_key: None,
            dry_run: false,
            expected_revision: None,
            wait_ms: None,
        };
        let value = serde_json::to_value(&req).unwrap();
        assert_eq!(value["kind"], "capability");
        assert_eq!(value["name"], "git_diff");
        assert_eq!(value["params"], serde_json::json!({}));
        let req2: JobStartRequest = serde_json::from_value(value).unwrap();
        assert_eq!(req, req2);
    }

    #[test]
    fn job_start_cap_token_survives_flatten_for_each_variant() {
        // `cap_token` is declared after `session_id` and before the
        // `#[serde(flatten)] payload`, so it must serialize as a top-level
        // sibling of the flattened payload fields and round-trip cleanly for
        // every payload variant — proving the flatten does not swallow it.
        let variants = [
            JobPayload::Command {
                command: "git diff".into(),
            },
            #[cfg(feature = "preview")]
            JobPayload::Code {
                code: "print(1)".into(),
                lang: Some("python".into()),
            },
            JobPayload::Capability {
                name: "git_diff".into(),
                params: serde_json::json!({"flag": true}),
            },
        ];
        for payload in variants {
            let req = JobStartRequest {
                session_id: SessionId("s_1".into()),
                cap_token: "ct_authority".into(),
                payload,
                cwd: None,
                capabilities: vec![],
                idempotency_key: None,
                dry_run: false,
                expected_revision: None,
                wait_ms: None,
            };
            let value = serde_json::to_value(&req).unwrap();
            // `cap_token` is a top-level field next to `session_id` and `kind`.
            assert_eq!(
                value["cap_token"], "ct_authority",
                "cap_token must serialize at the top level: {value}"
            );
            assert!(
                value.get("kind").is_some(),
                "flattened kind missing: {value}"
            );
            let req2: JobStartRequest = serde_json::from_value(value).unwrap();
            assert_eq!(req, req2, "round-trip must preserve cap_token and payload");
            assert_eq!(req2.cap_token, "ct_authority");
        }
    }

    fn assert_debug_redacts_token<T: std::fmt::Debug>(val: &T, raw_token: &str) {
        let dbg = format!("{val:?}");
        assert!(dbg.contains("[REDACTED]"), "missing [REDACTED] in: {dbg}");
        assert!(!dbg.contains(raw_token), "raw token leaked in: {dbg}");
    }

    #[test]
    fn job_cap_tokens_are_redacted_in_debug() {
        let secret = "ct_secret_job_token";
        assert_debug_redacts_token(
            &JobStartRequest {
                session_id: SessionId("s_1".into()),
                cap_token: secret.into(),
                payload: JobPayload::Command {
                    command: "echo hi".into(),
                },
                cwd: None,
                capabilities: vec![],
                idempotency_key: None,
                dry_run: false,
                expected_revision: None,
                wait_ms: None,
            },
            secret,
        );
        assert_debug_redacts_token(
            &JobAttachRequest {
                session_id: SessionId("s_1".into()),
                cap_token: secret.into(),
                job_id: JobId("j_1".into()),
                from_offset: 0,
            },
            secret,
        );
        assert_debug_redacts_token(
            &JobStatusRequest {
                session_id: SessionId("s_1".into()),
                cap_token: secret.into(),
                job_id: JobId("j_1".into()),
            },
            secret,
        );
        assert_debug_redacts_token(
            &JobCancelRequest {
                session_id: SessionId("s_1".into()),
                cap_token: secret.into(),
                job_id: JobId("j_1".into()),
            },
            secret,
        );
        assert_debug_redacts_token(
            &JobRespondRequest {
                session_id: SessionId("s_1".into()),
                cap_token: secret.into(),
                job_id: JobId("j_1".into()),
                approval_id: "apr_1".into(),
                decision: ApprovalDecision::Approve,
                input: None,
            },
            secret,
        );
    }

    #[test]
    fn job_start_with_idempotency_dry_run_and_expected_revision_round_trips() {
        let req = JobStartRequest {
            session_id: SessionId("s_1".into()),
            cap_token: "ct_secret".into(),
            payload: JobPayload::Command {
                command: "echo hi".into(),
            },
            cwd: None,
            capabilities: vec![],
            idempotency_key: Some("k_1".into()),
            dry_run: true,
            expected_revision: Some("rev_42".into()),
            wait_ms: Some(1500),
        };
        let value = serde_json::to_value(&req).unwrap();
        assert_eq!(value["idempotency_key"], "k_1");
        assert_eq!(value["dry_run"], true);
        assert_eq!(value["expected_revision"], "rev_42");
        assert_eq!(value["wait_ms"], 1500);
        let dbg = format!("{req:?}");
        assert!(dbg.contains("k_1"));
        assert!(dbg.contains("rev_42"));
        assert!(dbg.contains("1500"));
        assert!(!dbg.contains("ct_secret"));
        let back: JobStartRequest = serde_json::from_value(value).unwrap();
        assert_eq!(req, back);
    }

    #[test]
    fn job_start_response_with_inline_completion_round_trips() {
        let resp = JobStartResponse {
            job_id: JobId("j_99".into()),
            status: Some(JobStatusProto::Exited { code: 0 }),
            result: Some(serde_json::json!({ "ok": true })),
            revision: Some("rev_3".into()),
            undo_token: Some("undo_3".into()),
            artifacts: vec![ArtifactRef {
                artifact_id: "deadbeef".into(),
                media_type: "text/csv".into(),
                byte_len: 12,
                filename: None,
            }],
        };
        let value = serde_json::to_value(&resp).unwrap();
        assert_eq!(value["job_id"], "j_99");
        assert_eq!(
            value["status"],
            serde_json::json!({"status": "exited", "code": 0})
        );
        assert_eq!(value["result"], serde_json::json!({"ok": true}));
        assert_eq!(value["revision"], "rev_3");
        assert_eq!(value["undo_token"], "undo_3");
        assert_eq!(value["artifacts"][0]["artifact_id"], "deadbeef");
        let back: JobStartResponse = serde_json::from_value(value).unwrap();
        assert_eq!(resp, back);
    }

    #[test]
    fn job_status_proto_awaiting_approval_round_trips() {
        let orig = JobStatusProto::AwaitingApproval {
            approval_id: "apr_1".into(),
            summary: "Overwrite file".into(),
        };
        let val = serde_json::to_value(&orig).unwrap();
        assert_eq!(
            val,
            serde_json::json!({
                "status": "awaiting_approval",
                "approval_id": "apr_1",
                "summary": "Overwrite file"
            })
        );
        let back: JobStatusProto = serde_json::from_value(val).unwrap();
        assert_eq!(orig, back);
    }

    #[test]
    fn job_respond_request_and_response_round_trip() {
        let req = JobRespondRequest {
            session_id: SessionId("s_1".into()),
            cap_token: "ct_secret".into(),
            job_id: JobId("j_2".into()),
            approval_id: "apr_1".into(),
            decision: ApprovalDecision::Reject,
            input: Some(serde_json::json!({ "reason": "unsafe" })),
        };
        let val = serde_json::to_value(&req).unwrap();
        assert_eq!(val["decision"], "reject");
        let back: JobRespondRequest = serde_json::from_value(val).unwrap();
        assert_eq!(req, back);

        let resp = JobRespondResponse { ok: true };
        let resp_back: JobRespondResponse =
            serde_json::from_value(serde_json::to_value(&resp).unwrap()).unwrap();
        assert_eq!(resp, resp_back);
    }

    #[test]
    fn error_detail_round_trips() {
        let detail = ErrorDetail {
            kind: ErrorKind::Conflict,
            retryable: true,
            retry_after_ms: Some(250),
            field_path: Some("/expected_revision".into()),
            details: Some(serde_json::json!({ "current": "rev_2" })),
        };
        let val = serde_json::to_value(&detail).unwrap();
        assert_eq!(val["kind"], "conflict");
        assert_eq!(val["retryable"], true);
        assert_eq!(val["retry_after_ms"], 250);
        assert_eq!(val["field_path"], "/expected_revision");
        let back: ErrorDetail = serde_json::from_value(val).unwrap();
        assert_eq!(detail, back);
    }

    #[test]
    fn job_event_frame_all_variants_round_trip_and_expose_accessors() {
        let jid = JobId("j_42".into());
        let frames = [
            JobEventFrame::Log {
                job_id: jid.clone(),
                seq: 1,
                ts_millis: 100,
                stream: LogStreamProto::Stdout,
                data: "aGVsbG8=".into(),
            },
            JobEventFrame::Progress {
                job_id: jid.clone(),
                seq: 2,
                ts_millis: 200,
                percent: 25.0,
                message: "assembling".into(),
                metrics: Some(serde_json::json!({ "dof": 120_000 })),
            },
            JobEventFrame::Artifact {
                job_id: jid.clone(),
                seq: 3,
                ts_millis: 300,
                artifact_id: "deadbeef".into(),
                media_type: "application/octet-stream".into(),
                byte_len: 16,
                inline_base64: Some("AQID".into()),
            },
            JobEventFrame::AwaitingApproval {
                job_id: jid.clone(),
                seq: 4,
                ts_millis: 400,
                approval_id: "apr_1".into(),
                summary: "Overwrite".into(),
                impact: "Modifies 3 files".into(),
                input_schema: Some(serde_json::json!({ "type": "object" })),
            },
            JobEventFrame::Result {
                job_id: jid.clone(),
                seq: 5,
                ts_millis: 500,
                value: serde_json::json!({ "ok": true }),
                revision: Some("rev_2".into()),
                undo_token: Some("undo_1".into()),
            },
            JobEventFrame::Terminal {
                job_id: jid.clone(),
                seq: 6,
                ts_millis: 600,
                status: JobStatusProto::Exited { code: 0 },
            },
        ];
        let expected_kinds = [
            "log",
            "progress",
            "artifact",
            "awaiting_approval",
            "result",
            "terminal",
        ];

        for (idx, (frame, expected_kind)) in frames.iter().zip(expected_kinds).enumerate() {
            assert_eq!(frame.seq(), (idx + 1) as u64);
            assert_eq!(frame.job_id(), &jid);
            assert_eq!(frame.ts_millis(), ((idx + 1) * 100) as u64);
            let value = serde_json::to_value(frame).unwrap();
            assert_eq!(value["kind"], expected_kind);
            let back: JobEventFrame = serde_json::from_value(value).unwrap();
            assert_eq!(frame, &back);
        }
    }

    #[test]
    fn artifact_meta_round_trips() {
        let meta = ArtifactMeta {
            id: "a".repeat(64),
            media_type: "application/octet-stream".into(),
            byte_len: 128,
            filename: Some("part.step".into()),
        };
        let value = serde_json::to_value(&meta).unwrap();
        assert_eq!(value["id"], "a".repeat(64));
        assert_eq!(value["media_type"], "application/octet-stream");
        assert_eq!(value["byte_len"], 128);
        assert_eq!(value["filename"], "part.step");
        let back: ArtifactMeta = serde_json::from_value(value).unwrap();
        assert_eq!(meta, back);
    }

    #[test]
    fn job_status_interrupted_round_trips() {
        let status = JobStatusProto::Interrupted;
        let value = serde_json::to_value(&status).unwrap();
        assert_eq!(value, serde_json::json!({"status": "interrupted"}));
        let back: JobStatusProto = serde_json::from_value(value).unwrap();
        assert_eq!(status, back);
    }

    #[test]
    fn unknown_error_kind_deserializes_to_unknown() {
        let kind: ErrorKind = serde_json::from_str(r#""quota_exceeded""#).unwrap();
        assert_eq!(kind, ErrorKind::Unknown);
    }

    #[test]
    fn unknown_job_event_frame_round_trips() {
        let raw = serde_json::json!({
            "kind": "future_frame",
            "job_id": "j_9",
            "seq": 42,
            "ts_millis": 1_700_000_000_123u64,
            "extra": {"nested": true}
        });
        let frame: JobEventFrame = serde_json::from_value(raw.clone()).unwrap();
        assert_eq!(frame.job_id(), &JobId("j_9".into()));
        assert_eq!(frame.seq(), 42);
        assert_eq!(frame.ts_millis(), 1_700_000_000_123);
        assert!(matches!(
            &frame,
            JobEventFrame::Unknown { kind, .. } if kind == "future_frame"
        ));
        let re_encoded = serde_json::to_value(&frame).unwrap();
        assert_eq!(re_encoded, raw);
    }
}
