//! Crate-wide error type and `Result` alias for `axp-core`.

/// The top-level error type for `axp-core`.
///
/// Marked `#[non_exhaustive]` so future variants can be added without a breaking
/// change to downstream `match` arms.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// A code path that has not yet been implemented.
    #[error("not yet implemented: {0}")]
    NotImplemented(&'static str),

    /// The given path could not be used as a workspace root.
    #[error("invalid workspace path `{path}`: {reason}")]
    InvalidWorkspace {
        /// The path that was rejected.
        path: std::path::PathBuf,
        /// Human-readable reason for the rejection.
        reason: String,
    },

    /// A capability string failed to parse.
    #[error("capability parse error `{raw}`: {reason}")]
    CapabilityParse {
        /// The raw string that was rejected.
        raw: String,
        /// Human-readable reason for the rejection.
        reason: String,
    },

    /// A session lookup failed because no session with that id exists.
    #[error("session not found: {0:?}")]
    SessionNotFound(axp_proto::SessionId),

    /// A session could not be opened because a session with that id already exists.
    #[error("duplicate session: {0:?}")]
    DuplicateSession(axp_proto::SessionId),

    /// A capability lookup failed because no capability with that name is registered.
    #[error("capability not found: `{name}`")]
    CapabilityNotFound {
        /// The capability name that was not found.
        name: String,
    },

    /// A code-mode payload was rejected before job creation.
    #[error("invalid code payload: {reason}")]
    InvalidCodePayload {
        /// Human-readable reason for the rejection.
        reason: String,
    },

    /// A provider registration was rejected because a provider with that id already exists.
    #[error("duplicate provider: `{id}`")]
    DuplicateProvider {
        /// The provider id that already exists.
        id: String,
    },

    /// A provider registration was rejected because two capabilities share the same local name.
    #[error("duplicate capability `{name}` within provider `{provider}`")]
    DuplicateCapability {
        /// The provider id that contains the duplicate.
        provider: String,
        /// The local capability name that appears more than once.
        name: String,
    },

    /// A capability description failed the quality gate during provider registration.
    #[error("description quality check failed for `{provider}:{capability}`: {reason}")]
    DescriptionQuality {
        /// The provider id whose capability failed the check.
        provider: String,
        /// The capability name whose description failed.
        capability: String,
        /// Human-readable reason for the failure.
        reason: String,
    },

    /// A job was denied because the required capability was not granted to the session.
    #[error("capability denied: requires `{required}`")]
    CapabilityDenied {
        /// The capability name that was required but not present.
        required: String,
    },

    /// A path used as a working directory falls outside the session workspace.
    #[error("workspace violation: path `{path}` is outside the session workspace")]
    WorkspaceViolation {
        /// The path that was rejected.
        path: std::path::PathBuf,
    },

    /// A job lookup failed because no job with that id exists.
    #[error("job not found: {0:?}")]
    JobNotFound(axp_proto::JobId),

    /// A job's child process could not be spawned.
    #[error("failed to spawn job process: {reason}")]
    JobSpawn {
        /// Human-readable reason for the spawn failure.
        reason: String,
    },

    /// A capability or job execution failed with an application or runtime error.
    #[error("{reason}")]
    ExecutionFailed {
        /// Human-readable reason for the execution failure.
        reason: String,
    },

    /// A log push was rejected because the buffer would exceed its byte cap.
    #[error("log buffer overflow: exceeded {cap} bytes")]
    LogBufferOverflow {
        /// The byte cap that was exceeded.
        cap: usize,
    },

    /// A replay log file operation failed.
    #[error("replay log I/O error at `{path}`: {source}")]
    ReplayLogIo {
        /// The replay log path.
        path: std::path::PathBuf,
        /// The underlying I/O error.
        #[source]
        source: std::io::Error,
    },

    /// A replay log file could not be decoded as a valid append-only log.
    #[error("corrupt replay log at `{path}` offset {offset}: {reason}")]
    ReplayLogCorrupt {
        /// The replay log path.
        path: std::path::PathBuf,
        /// Byte offset where corruption was detected.
        offset: u64,
        /// Human-readable reason for the failure.
        reason: String,
    },

    /// The requested sandbox enforcement tier cannot be honored on this host;
    /// the job is failed rather than run unconfined.
    #[error("sandbox unavailable: {source}")]
    SandboxUnavailable {
        #[source]
        source: axp_sandbox::SandboxError,
    },

    /// Applying the sandbox policy to the child process failed.
    #[error("sandbox apply failed: {source}")]
    SandboxApply {
        #[source]
        source: axp_sandbox::SandboxError,
    },

    /// The OS entropy source could not be read while minting a capability token.
    ///
    /// The underlying error is deliberately not captured: it carries no useful
    /// detail for the caller and the failure is reported generically to avoid
    /// leaking host state.
    #[error("failed to gather entropy for capability token")]
    Entropy,

    /// A capability token string was rejected because it is malformed.
    #[error("invalid capability token: {reason}")]
    InvalidToken {
        /// Human-readable reason for the rejection.
        reason: String,
    },

    /// Capability invocation parameters failed JSON Schema validation.
    #[error("schema validation failed at `{field_path}`: {message}")]
    SchemaValidation {
        /// RFC 6901 JSON Pointer to the failing parameter value (`""` for root).
        field_path: String,
        /// Human-readable reason for the validation failure.
        message: String,
    },

    /// A pending approval prompt was not found for the given job.
    #[error("approval `{approval_id}` not found for job {job_id:?}")]
    ApprovalNotFound {
        /// The job identifier.
        job_id: axp_proto::JobId,
        /// The approval prompt identifier that was not pending.
        approval_id: String,
    },

    /// A job start failed because the session's current revision did not match.
    #[error("revision conflict: expected `{expected}`, current {current:?}")]
    RevisionConflict {
        /// Revision expected by the caller.
        expected: String,
        /// Current revision recorded on the session, if any.
        current: Option<String>,
    },

    /// The job was cancelled while suspended inside the runtime.
    #[error("job cancelled")]
    JobCancelled,

    /// A read-only host state resource was not found for the given URI.
    #[error("state not found: `{uri}`")]
    StateNotFound {
        /// The state resource URI that was not found.
        uri: String,
    },

    /// A discovery pagination cursor or limit parameter was invalid.
    #[error("invalid pagination: {reason}")]
    InvalidPagination {
        /// Human-readable reason for the rejection.
        reason: String,
    },

    /// Method or runtime arguments failed validation.
    #[error("invalid params: {reason}")]
    InvalidParams {
        /// Human-readable reason for the rejection.
        reason: String,
    },
}

impl From<crate::SchemaValidationError> for Error {
    fn from(err: crate::SchemaValidationError) -> Self {
        Self::SchemaValidation {
            field_path: err.field_path,
            message: err.message,
        }
    }
}

/// A `Result` alias that defaults the error type to [`Error`].
pub type Result<T, E = Error> = std::result::Result<T, E>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn not_implemented_display() {
        let err = Error::NotImplemented("foo::bar");
        assert_eq!(err.to_string(), "not yet implemented: foo::bar");
    }
}
