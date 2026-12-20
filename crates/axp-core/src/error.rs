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

    /// The durable host state store failed (RFC 0002 §5).
    #[error("durable state error at `{path}`: {reason}")]
    DurableState {
        /// The state directory or file.
        path: std::path::PathBuf,
        /// What failed.
        reason: String,
    },

    /// The requested sandbox enforcement tier cannot be honored on this host;
    /// the job is failed rather than run unconfined.
    #[error("sandbox unavailable: {source}")]
    SandboxUnavailable {
        #[source]
        source: axp_sandbox::SandboxError,
    },

    /// A requested sandbox enforcement tier cannot be honored on this host.
    #[error("tier `{}` unavailable: {reason}", tier.as_str())]
    TierUnavailable {
        /// The requested enforcement tier.
        tier: axp_proto::EnforcementTier,
        /// Human-readable reason the tier is unavailable.
        reason: String,
    },

    /// A capability grant verb was not recognized.
    #[error("unknown capability grant: `{grant}`")]
    UnknownGrant {
        /// Wire representation of the unknown capability grant.
        grant: String,
        /// Optional RFC 6901 JSON Pointer to the failing grant.
        field_path: Option<String>,
    },

    /// A capability grant had a recognized verb but invalid arguments or syntax.
    #[error("invalid capability grant `{grant}`: {reason}")]
    InvalidGrant {
        /// Wire representation of the invalid capability grant.
        grant: String,
        /// Human-readable reason for the rejection.
        reason: String,
        /// Optional RFC 6901 JSON Pointer to the failing grant.
        field_path: Option<String>,
    },

    /// An integer exceeded the IEEE-754 safe integer bound (`2^53 - 1`).
    #[error("integer out of range at `{field_path}`: {value}")]
    IntegerOutOfRange {
        /// RFC 6901 JSON Pointer or field name.
        field_path: String,
        /// The out-of-range integer value.
        value: u64,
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

    /// A capability was registered with a parameter schema that AXP cannot enforce.
    #[error("capability `{provider}:{name}` has an invalid schema at `{schema_path}`: {message}")]
    InvalidCapabilitySchema {
        /// Provider that owns the capability.
        provider: String,
        /// Local name of the capability.
        name: String,
        /// RFC 6901 JSON Pointer into the schema.
        schema_path: String,
        /// Human-readable reason for the rejection.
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

    /// A `job.start` idempotency key was reused with a different request fingerprint.
    #[error("idempotency conflict: key already used with a different request")]
    IdempotencyConflict,

    /// A bound session resource is missing, inaccessible, or changed identity.
    #[error("resource unavailable: {reason}")]
    ResourceUnavailable {
        /// Human-readable reason the resource could not be verified or accessed.
        reason: String,
    },

    /// A requested resource kind is not supported by this host.
    #[error("unsupported resource kind: `{kind}`")]
    ResourceKindUnsupported {
        /// The unsupported resource kind identifier.
        kind: String,
    },

    /// A resource binding exceeded a host-enforced resource limit.
    #[error("resource limit exceeded: {reason}")]
    ResourceLimit {
        /// Machine-readable identifier of the limit that was exceeded.
        limit: String,
        /// Human-readable explanation of the limit that was exceeded.
        reason: String,
    },

    /// An operation or capability required a bound workspace, but the session has none.
    #[error("workspace required")]
    WorkspaceRequired,

    /// A `session.delegate` request attempted to widen parent resources or grants.
    #[error("delegation widens parent scope: {reason}")]
    DelegationWidens {
        /// Human-readable explanation of how delegation widened authority.
        reason: String,
        /// Uncovered grants, if known.
        uncovered: Option<Vec<String>>,
    },

    /// A requested capability grant cannot be enforced at the session's sandbox tier.
    #[error("grant cannot be enforced at requested tier: `{grant}`")]
    GrantUnenforced {
        /// Wire representation of the unenforced capability grant.
        grant: String,
        /// Optional machine-readable cause (e.g. `"egress_backend_unavailable"`).
        cause: Option<String>,
        /// Optional filesystem path associated with the unenforced grant.
        path: Option<String>,
        /// Optional human-readable diagnostic message.
        message: Option<String>,
    },

    /// A granted path overlaps a reserved directory (Windows system or AXP runtime).
    #[error("granted path overlaps a reserved directory: `{path}`")]
    PathReserved {
        /// The offending path.
        path: String,
    },

    /// A batch script program (`.bat`/`.cmd`) cannot be executed directly.
    #[error("batch program cannot be executed directly: `{program}`")]
    BatchProgram {
        /// The offending program name or path.
        program: String,
    },

    /// A command string contains multiple lines.
    #[error("command must be a single line")]
    CommandMultiline,

    /// A command string exceeds the maximum allowed length.
    #[error("command length {len} exceeds maximum {max}")]
    CommandTooLong {
        /// Actual command length in bytes/chars.
        len: usize,
        /// Maximum allowed length.
        max: usize,
    },

    /// The requested program could not be found.
    #[error("program not found: `{program}`")]
    ProgramNotFound {
        /// The requested program name or path.
        program: String,
    },

    /// A requested capability grant is not implemented on this runtime.
    #[error("grant is not implemented: `{grant}`")]
    GrantUnimplemented {
        /// Wire representation of the unimplemented capability grant.
        grant: String,
    },

    /// One or more client-required security guarantees cannot be provided.
    #[error("required security guarantees unavailable: {missing:?}")]
    GuaranteeUnavailable {
        /// Names of required guarantees that could not be satisfied.
        missing: Vec<String>,
    },

    /// A stream resume cursor falls outside the retained replay window.
    #[error(
        "replay gap: requested sequence outside retained window [{earliest_seq}, {latest_seq}]"
    )]
    ReplayGap {
        /// Earliest sequence number still retained in the replay buffer.
        earliest_seq: u64,
        /// Latest sequence number emitted by the stream source.
        latest_seq: u64,
    },

    /// The client requested an unsupported or disabled protocol version.
    #[error("unsupported protocol version: `{version}`")]
    UnsupportedProtocolVersion {
        /// The protocol version string supplied by the client.
        version: String,
    },

    /// Request fields from incompatible protocol versions were mixed.
    #[error("protocol version field mismatch: {reason}")]
    VersionFieldMismatch {
        /// Human-readable description of the mismatched fields.
        reason: String,
    },

    /// One or more client-required profiles are unavailable or have no overlapping version.
    #[error("required profiles unavailable: {missing:?}")]
    ProfileUnavailable {
        /// Names of required profiles that could not be negotiated.
        missing: Vec<String>,
    },

    /// The requested channel kind is not supported by this runtime.
    #[error("unsupported channel kind: `{kind}`")]
    ChannelKindUnsupported {
        /// The unsupported channel kind name.
        kind: String,
    },

    /// The requested channel binding is not supported by this runtime.
    #[error("unsupported channel binding: {reason}")]
    BindingUnsupported {
        /// Human-readable reason the binding is unsupported.
        reason: String,
    },

    /// Another controller is already attached to this channel.
    #[error(
        "channel `{channel_id}` already has an active controller (attached at {attached_at_millis}ms)"
    )]
    ChannelControllerBusy {
        /// The channel that already has an active controller.
        channel_id: axp_proto::ChannelId,
        /// Unix timestamp in milliseconds when the active controller attached.
        attached_at_millis: u64,
        /// Current lease state on the channel, if lease-managed.
        lease: Option<Box<axp_proto::LeaseStateView>>,
    },

    /// The channel has already closed and no longer accepts operations.
    #[error("channel `{channel_id}` is closed")]
    ChannelClosed {
        /// The closed channel id.
        channel_id: axp_proto::ChannelId,
    },

    /// The referenced channel does not exist in this session.
    #[error("channel `{channel_id}` not found")]
    ChannelNotFound {
        /// The unknown channel id.
        channel_id: axp_proto::ChannelId,
    },

    /// The keeper of a channel that survived a restart has not answered yet.
    /// The same request can succeed later.
    #[error("the keeper of channel `{channel_id}` has not answered yet; retry")]
    KeeperNotReady {
        /// The channel whose keeper is silent.
        channel_id: axp_proto::ChannelId,
    },

    /// The referenced lease is no longer held by the caller.
    #[error("lease `{lease_id}` is not held")]
    LeaseNotHeld {
        /// The lease id that is not held.
        lease_id: axp_proto::LeaseId,
    },

    /// The referenced channel is not lease-managed.
    #[error("channel `{channel_id}` is not lease-managed")]
    LeaseUnsupported {
        /// The channel id that does not support leases.
        channel_id: axp_proto::ChannelId,
    },

    /// The referenced lease does not exist.
    #[error("lease `{lease_id}` not found")]
    LeaseNotFound {
        /// The unknown lease id.
        lease_id: axp_proto::LeaseId,
    },

    /// The requested environment template is unknown.
    #[error("unknown environment template: `{template}`")]
    EnvironmentTemplateUnknown {
        /// The unknown template name.
        template: String,
    },

    /// A grant class is not permitted in an environment specification.
    #[error("environment grant class not permitted: `{grant}`")]
    EnvironmentGrantClass {
        /// The rejected grant.
        grant: String,
    },

    /// A requested environment path is reserved.
    #[error("reserved environment path: `{}`", path.display())]
    EnvironmentPathReserved {
        /// The reserved path.
        path: std::path::PathBuf,
    },

    /// A shared environment path is invalid.
    #[error("invalid environment share `{}`: {cause}", path.display())]
    EnvironmentShareInvalid {
        /// The invalid share path.
        path: std::path::PathBuf,
        /// Machine-readable cause.
        cause: String,
    },

    /// Write access was requested without corresponding read access.
    #[error("environment write without read: `{}`", path.display())]
    EnvironmentWriteWithoutRead {
        /// The path missing read access.
        path: std::path::PathBuf,
    },

    /// The requested environment working directory is invalid.
    #[error("invalid environment cwd: `{cwd}`")]
    EnvironmentCwdInvalid {
        /// The invalid working directory.
        cwd: String,
    },

    /// The requested enforcement tier does not match the bound environment.
    #[error("environment tier mismatch: requested {requested:?}, environment {environment:?}")]
    EnvironmentTierMismatch {
        /// The requested enforcement tier.
        requested: axp_proto::EnforcementTier,
        /// The environment's enforcement tier.
        environment: axp_proto::EnforcementTier,
    },

    /// An environment is required for this operation.
    #[error("environment required")]
    EnvironmentRequired,

    /// The job kind is not supported in this environment.
    #[error("environment job unsupported: `{kind}`")]
    EnvironmentJobUnsupported {
        /// The unsupported job kind.
        kind: String,
    },

    /// Session grants are not covered by the bound environment.
    #[error("environment grant mismatch")]
    EnvironmentGrantMismatch {
        /// Uncovered grants, if known.
        uncovered: Option<Vec<String>>,
    },

    /// The operation was denied by environment policy.
    #[error("environment policy denied: {reason}")]
    EnvironmentPolicyDenied {
        /// Human-readable denial reason.
        reason: String,
    },

    /// The environment is host-managed and cannot be modified or removed.
    #[error("environment `{environment_id}` is host-managed")]
    EnvironmentHostManaged {
        /// The host-managed environment id.
        environment_id: String,
    },

    /// The environment backend is unavailable.
    #[error("environment backend unavailable: {reason}")]
    EnvironmentBackendUnavailable {
        /// Human-readable unavailability reason.
        reason: String,
        /// Optional machine-readable cause (e.g. `"share_identity_unsupported"`).
        cause: Option<String>,
    },

    /// The environment is not ready.
    #[error("environment `{environment_id}` is not ready")]
    EnvironmentNotReady {
        /// The environment id.
        environment_id: String,
    },

    /// The referenced environment does not exist.
    #[error("environment `{environment_id}` not found")]
    EnvironmentNotFound {
        /// The unknown environment id.
        environment_id: String,
    },

    /// Environment validation failed.
    #[error("environment validation failed ({check}): {reason}")]
    EnvironmentValidationFailed {
        /// The failed validation check name.
        check: String,
        /// Human-readable failure reason.
        reason: String,
    },

    /// Environment agent protocol error.
    #[error("environment agent protocol error: {reason}")]
    EnvironmentAgentProtocol {
        /// Human-readable protocol error reason.
        reason: String,
    },
}

/// Machine-readable cause for an environment failure audit event.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EnvironmentFailureCause {
    /// Environment failed to start.
    StartFailed,
    /// Environment creation timed out.
    CreateTimeout,
    /// Environment validation failed.
    ValidationFailed,
    /// Environment agent protocol error.
    AgentProtocol,
    /// Environment was lost unexpectedly.
    Lost,
    /// Environment adoption failed.
    AdoptFailed,
}

impl EnvironmentFailureCause {
    /// Return the wire/audit string representation.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::StartFailed => "environment_start_failed",
            Self::CreateTimeout => "environment_create_timeout",
            Self::ValidationFailed => "environment_validation_failed",
            Self::AgentProtocol => "environment_agent_protocol",
            Self::Lost => "environment_lost",
            Self::AdoptFailed => "environment_adopt_failed",
        }
    }
}

impl std::fmt::Display for EnvironmentFailureCause {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

impl Error {
    /// Construct a [`Error::ResourceLimit`] with a machine-readable `limit` name
    /// and a human-readable `reason`.
    pub fn resource_limit(limit: impl Into<String>, reason: impl Into<String>) -> Self {
        Self::ResourceLimit {
            limit: limit.into(),
            reason: reason.into(),
        }
    }

    /// Construct a [`Error::GrantUnenforced`] without a machine-readable `cause`.
    pub fn grant_unenforced(grant: impl Into<String>) -> Self {
        Self::GrantUnenforced {
            grant: grant.into(),
            cause: None,
            path: None,
            message: None,
        }
    }

    /// Construct a [`Error::GrantUnenforced`] with a machine-readable `cause`.
    pub fn grant_unenforced_with_cause(grant: impl Into<String>, cause: impl Into<String>) -> Self {
        Self::GrantUnenforced {
            grant: grant.into(),
            cause: Some(cause.into()),
            path: None,
            message: None,
        }
    }

    /// Construct a [`Error::GrantUnenforced`] with a machine-readable `cause` and `path`.
    pub fn grant_unenforced_with_path(
        grant: impl Into<String>,
        cause: impl Into<String>,
        path: impl Into<String>,
    ) -> Self {
        Self::GrantUnenforced {
            grant: grant.into(),
            cause: Some(cause.into()),
            path: Some(path.into()),
            message: None,
        }
    }

    /// Construct a [`Error::GrantUnenforced`] with a machine-readable `cause` and `message`.
    pub fn grant_unenforced_with_message(
        grant: impl Into<String>,
        cause: impl Into<String>,
        message: impl Into<String>,
    ) -> Self {
        Self::GrantUnenforced {
            grant: grant.into(),
            cause: Some(cause.into()),
            path: None,
            message: Some(message.into()),
        }
    }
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
