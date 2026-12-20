//! Transport-layer error type and mapping to JSON-RPC error objects.

use crate::jsonrpc::{
    CONFLICT, DENIED, INTERNAL_ERROR, INVALID_PARAMS, JsonRpcError, NOT_FOUND, NOT_IMPLEMENTED,
    PARSE_ERROR, UNAUTHORIZED,
};

/// Where a client reads a `details.reason`.
#[cfg(test)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Origin {
    /// `error.data.details.reason` of a JSON-RPC or HTTP error. `to_error_detail` builds it.
    Error,
    /// `details.reason` of an `error` control frame on a channel WebSocket.
    ControlFrame,
    /// `detail.details.reason` of a failed job.
    JobDetail,
}

/// One `details.reason` that the server emits.
#[cfg(test)]
#[derive(Debug, Clone, Copy)]
pub(crate) struct ReasonSpec {
    pub reason: &'static str,
    /// `ErrorDetail.kind` that carries the reason.
    pub kind: axp_proto::ErrorKind,
    /// JSON-RPC `code`. `None` where the reason does not travel in a JSON-RPC error.
    pub code: Option<i64>,
    /// The reason belongs to a preview profile.
    pub preview: bool,
    pub origin: Origin,
    /// Source file, relative to `src/`, that holds the literal of a reason that
    /// `to_error_detail` does not build.
    pub literal_in: Option<&'static str>,
}

/// Declares the reason constants and the table that lists them, so that the two
/// cannot differ. The error mapping uses the constants and never a string literal.
macro_rules! reasons {
    ($( $name:ident, $wire:literal, $kind:ident, $code:expr, $preview:expr, $origin:expr, $literal_in:expr; )*) => {
        /// Wire names of every `details.reason`. Some are built outside this crate's error
        /// mapping, so not every constant has a user here.
        #[allow(dead_code)]
        pub(crate) mod reason {
            $( pub(crate) const $name: &str = $wire; )*
        }

        /// Every `details.reason` that the server emits. The tests compare it with the
        /// published catalog.
        #[cfg(test)]
        pub(crate) const REASONS: &[ReasonSpec] = &[
            $( ReasonSpec {
                reason: $wire,
                kind: axp_proto::ErrorKind::$kind,
                code: $code,
                preview: $preview,
                origin: $origin,
                literal_in: $literal_in,
            } ),*
        ];
    };
}

reasons! {
    // Strict `1.x` request checks.
    UNKNOWN_FIELD, "unknown_field", InvalidParams, Some(INVALID_PARAMS), false, Origin::Error, None;
    DUPLICATE_FIELD, "duplicate_field", InvalidParams, Some(INVALID_PARAMS), false, Origin::Error, None;
    UNKNOWN_VALUE, "unknown_value", InvalidParams, Some(INVALID_PARAMS), false, Origin::Error, None;
    INVALID_TYPE, "invalid_type", InvalidParams, Some(INVALID_PARAMS), false, Origin::Error, None;
    MISSING_FIELD, "missing_field", InvalidParams, Some(INVALID_PARAMS), false, Origin::Error, None;
    INTEGER_OUT_OF_RANGE, "integer_out_of_range", InvalidParams, Some(INVALID_PARAMS), false, Origin::Error, None;
    UNKNOWN_GRANT, "unknown_grant", InvalidParams, Some(INVALID_PARAMS), false, Origin::Error, None;
    INVALID_GRANT, "invalid_grant", InvalidParams, Some(INVALID_PARAMS), false, Origin::Error, None;
    VERSION_FIELD_MISMATCH, "version_field_mismatch", InvalidParams, Some(INVALID_PARAMS), false, Origin::Error, None;
    UNSUPPORTED_PROTOCOL_VERSION, "unsupported_protocol_version", InvalidParams, Some(INVALID_PARAMS), false, Origin::Error, None;
    // Session, grants and resources.
    PROFILE_UNAVAILABLE, "profile_unavailable", InvalidParams, Some(INVALID_PARAMS), false, Origin::Error, None;
    TIER_UNAVAILABLE, "tier_unavailable", Forbidden, Some(DENIED), false, Origin::Error, None;
    GRANT_UNIMPLEMENTED, "grant_unimplemented", Forbidden, Some(DENIED), false, Origin::Error, None;
    GRANT_UNENFORCED, "grant_unenforced", Forbidden, Some(DENIED), false, Origin::Error, None;
    GUARANTEE_UNAVAILABLE, "guarantee_unavailable", Forbidden, Some(DENIED), false, Origin::Error, None;
    RESOURCE_KIND_UNSUPPORTED, "resource_kind_unsupported", InvalidParams, Some(INVALID_PARAMS), false, Origin::Error, None;
    RESOURCE_LIMIT, "resource_limit", InvalidParams, Some(INVALID_PARAMS), false, Origin::Error, None;
    RESOURCE_UNAVAILABLE, "resource_unavailable", Conflict, Some(CONFLICT), false, Origin::Error, None;
    WORKSPACE_REQUIRED, "workspace_required", InvalidParams, Some(INVALID_PARAMS), false, Origin::Error, None;
    DELEGATION_WIDENS, "delegation_widens", Forbidden, Some(DENIED), false, Origin::Error, None;
    // Jobs, state and lookups.
    REVISION_CONFLICT, "revision_conflict", Conflict, Some(CONFLICT), false, Origin::Error, None;
    IDEMPOTENCY_CONFLICT, "idempotency_conflict", Conflict, Some(CONFLICT), false, Origin::Error, None;
    REPLAY_GAP, "replay_gap", Conflict, Some(CONFLICT), false, Origin::Error, None;
    NOT_FOUND, "not_found", InvalidParams, Some(NOT_FOUND), false, Origin::Error, None;
    NOT_IMPLEMENTED, "not_implemented", InvalidParams, Some(NOT_IMPLEMENTED), false, Origin::Error, None;
    // Windows command jobs.
    PATH_RESERVED, "path_reserved", InvalidParams, Some(INVALID_PARAMS), false, Origin::Error, None;
    BATCH_PROGRAM, "batch_program", InvalidParams, Some(INVALID_PARAMS), false, Origin::Error, None;
    COMMAND_MULTILINE, "command_multiline", InvalidParams, Some(INVALID_PARAMS), false, Origin::Error, None;
    COMMAND_TOO_LONG, "command_too_long", InvalidParams, Some(INVALID_PARAMS), false, Origin::Error, None;
    PROGRAM_NOT_FOUND, "program_not_found", InvalidParams, Some(INVALID_PARAMS), false, Origin::Error, None;
    CPU_TIME_LIMIT, "cpu_time_limit", Timeout, None, false, Origin::JobDetail, Some("../../axp-core/src/job/engine.rs");
    APPROVAL_REJECTED, "approval_rejected", Forbidden, None, false, Origin::JobDetail, Some("../../axp-core/src/job/approval.rs");
    APPROVAL_TIMEOUT, "approval_timeout", Timeout, None, false, Origin::JobDetail, Some("../../axp-core/src/job/approval.rs");
    // Channel and lease previews.
    CHANNEL_KIND_UNSUPPORTED, "channel_kind_unsupported", InvalidParams, Some(INVALID_PARAMS), true, Origin::Error, None;
    BINDING_UNSUPPORTED, "binding_unsupported", InvalidParams, Some(INVALID_PARAMS), true, Origin::Error, None;
    CHANNEL_CONTROLLER_BUSY, "channel_controller_busy", Conflict, Some(CONFLICT), true, Origin::Error, None;
    CHANNEL_CLOSED, "channel_closed", Conflict, Some(CONFLICT), true, Origin::Error, None;
    LEASE_NOT_HELD, "lease_not_held", Conflict, Some(CONFLICT), true, Origin::Error, None;
    LEASE_UNSUPPORTED, "lease_unsupported", InvalidParams, Some(INVALID_PARAMS), true, Origin::Error, None;
    RATE_LIMITED, "rate_limited", RateLimited, None, true, Origin::ControlFrame, Some("channel_attach.rs");
    UP_WINDOW_FULL, "up_window_full", Conflict, None, true, Origin::ControlFrame, Some("channel_attach.rs");
    SLOW_CONSUMER, "slow_consumer", Conflict, None, true, Origin::ControlFrame, Some("channel_attach.rs");
    CONTROL_TAKEN, "control_taken", Conflict, None, true, Origin::ControlFrame, Some("channel_attach.rs");
    // Environment preview.
    ENVIRONMENT_TEMPLATE_UNKNOWN, "environment_template_unknown", InvalidParams, Some(INVALID_PARAMS), true, Origin::Error, None;
    ENVIRONMENT_GRANT_CLASS, "environment_grant_class", InvalidParams, Some(INVALID_PARAMS), true, Origin::Error, None;
    ENVIRONMENT_PATH_RESERVED, "environment_path_reserved", InvalidParams, Some(INVALID_PARAMS), true, Origin::Error, None;
    ENVIRONMENT_SHARE_INVALID, "environment_share_invalid", InvalidParams, Some(INVALID_PARAMS), true, Origin::Error, None;
    ENVIRONMENT_WRITE_WITHOUT_READ, "environment_write_without_read", InvalidParams, Some(INVALID_PARAMS), true, Origin::Error, None;
    ENVIRONMENT_CWD_INVALID, "environment_cwd_invalid", InvalidParams, Some(INVALID_PARAMS), true, Origin::Error, None;
    ENVIRONMENT_TIER_MISMATCH, "environment_tier_mismatch", InvalidParams, Some(INVALID_PARAMS), true, Origin::Error, None;
    ENVIRONMENT_REQUIRED, "environment_required", InvalidParams, Some(INVALID_PARAMS), true, Origin::Error, None;
    ENVIRONMENT_JOB_UNSUPPORTED, "environment_job_unsupported", InvalidParams, Some(INVALID_PARAMS), true, Origin::Error, None;
    ENVIRONMENT_GRANT_MISMATCH, "environment_grant_mismatch", Forbidden, Some(DENIED), true, Origin::Error, None;
    ENVIRONMENT_POLICY_DENIED, "environment_policy_denied", Forbidden, Some(DENIED), true, Origin::Error, None;
    ENVIRONMENT_HOST_MANAGED, "environment_host_managed", Forbidden, Some(DENIED), true, Origin::Error, None;
    ENVIRONMENT_BACKEND_UNAVAILABLE, "environment_backend_unavailable", Forbidden, Some(DENIED), true, Origin::Error, None;
    ENVIRONMENT_NOT_READY, "environment_not_ready", Conflict, Some(CONFLICT), true, Origin::Error, None;
    ENVIRONMENT_VALIDATION_FAILED, "environment_validation_failed", Internal, Some(INTERNAL_ERROR), true, Origin::Error, None;
    ENVIRONMENT_AGENT_PROTOCOL, "environment_agent_protocol", Internal, Some(INTERNAL_ERROR), true, Origin::Error, None;
}

/// Failure modes for the transport layer.
///
/// Marked `#[non_exhaustive]` to allow future variants without a breaking
/// change to downstream `match` expressions.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum TransportError {
    /// A runtime error propagated from `axp-core`.
    #[error(transparent)]
    Runtime(#[from] axp_core::Error),

    /// The request body was not valid JSON or not a valid JSON-RPC object.
    #[error("parse error: {0}")]
    Parse(String),

    /// A method parameter could not be decoded or failed a structural check.
    #[error("invalid params: {0}")]
    InvalidParams(String),

    /// Authentication/authorization failed: the session is unknown or the
    /// presented capability token is invalid.
    ///
    /// The message is intentionally generic ("unauthorized") and identical for
    /// both cases so that an attacker cannot use the error to discover whether a
    /// given session id exists (no existence oracle).
    #[error("unauthorized")]
    Unauthorized,

    /// The request violates the server's runtime security policy.
    #[error("policy denied: {0}")]
    PolicyDenied(String),

    /// An unexpected internal error occurred in the transport layer.
    #[error("internal error: {0}")]
    Internal(String),

    /// Strict `1.x` wire-level parameter or query validation failed.
    #[error("{message}")]
    StrictValidation {
        field_path: String,
        reason: &'static str,
        message: String,
        supported_versions: Option<Vec<String>>,
    },
}

impl TransportError {
    /// Map this error to a structured [`axp_proto::ErrorDetail`].
    pub fn to_error_detail(&self) -> axp_proto::ErrorDetail {
        use axp_core::Error as CoreError;
        use axp_proto::{ErrorDetail, ErrorKind};

        match self {
            TransportError::Parse(_) | TransportError::InvalidParams(_) => {
                ErrorDetail::new(ErrorKind::InvalidParams)
            }
            TransportError::Unauthorized => ErrorDetail::new(ErrorKind::Unauthorized),
            TransportError::PolicyDenied(_) => ErrorDetail::new(ErrorKind::Forbidden),
            TransportError::Internal(_) => ErrorDetail::new(ErrorKind::Internal),
            TransportError::StrictValidation {
                field_path,
                reason,
                supported_versions,
                ..
            } => {
                let mut details = serde_json::Map::new();
                details.insert(
                    "reason".to_owned(),
                    serde_json::Value::String((*reason).to_owned()),
                );
                if let Some(versions) = supported_versions {
                    details.insert(
                        "supported_versions".to_owned(),
                        serde_json::Value::Array(
                            versions
                                .iter()
                                .map(|v| serde_json::Value::String(v.clone()))
                                .collect(),
                        ),
                    );
                }
                ErrorDetail::new(ErrorKind::InvalidParams)
                    .with_retryable(false)
                    .with_field_path(field_path.clone())
                    .with_details(serde_json::Value::Object(details))
            }
            TransportError::Runtime(core_err) => match core_err {
                CoreError::SessionNotFound(_)
                | CoreError::JobNotFound(_)
                | CoreError::CapabilityNotFound { .. }
                | CoreError::ApprovalNotFound { .. }
                | CoreError::StateNotFound { .. }
                | CoreError::ChannelNotFound { .. } => ErrorDetail::new(ErrorKind::InvalidParams)
                    .with_details(serde_json::json!({ "reason": reason::NOT_FOUND })),
                CoreError::RevisionConflict { expected, current } => {
                    ErrorDetail::new(ErrorKind::Conflict)
                        .with_retryable(true)
                        .with_details(serde_json::json!({
                            "reason": reason::REVISION_CONFLICT,
                            "expected": expected,
                            "current": current,
                        }))
                }
                CoreError::CapabilityDenied { required } => ErrorDetail::new(ErrorKind::Forbidden)
                    .with_details(serde_json::json!({ "required": required })),
                CoreError::NotImplemented(_) => ErrorDetail::new(ErrorKind::InvalidParams)
                    .with_details(serde_json::json!({ "reason": reason::NOT_IMPLEMENTED })),
                CoreError::SchemaValidation { field_path, .. } => {
                    ErrorDetail::new(ErrorKind::InvalidParams).with_field_path(field_path.clone())
                }
                CoreError::UnknownGrant { field_path, .. } => {
                    let mut detail = ErrorDetail::new(ErrorKind::InvalidParams)
                        .with_details(serde_json::json!({ "reason": reason::UNKNOWN_GRANT }));
                    if let Some(fp) = field_path {
                        detail = detail.with_field_path(fp.clone());
                    }
                    detail
                }
                CoreError::InvalidGrant { field_path, .. } => {
                    let mut detail = ErrorDetail::new(ErrorKind::InvalidParams)
                        .with_details(serde_json::json!({ "reason": reason::INVALID_GRANT }));
                    if let Some(fp) = field_path {
                        detail = detail.with_field_path(fp.clone());
                    }
                    detail
                }
                CoreError::TierUnavailable { tier, .. } => ErrorDetail::new(ErrorKind::Forbidden)
                    .with_details(serde_json::json!({
                        "reason": reason::TIER_UNAVAILABLE,
                        "tier": serde_json::to_value(tier)
                            .unwrap_or_else(|_| serde_json::Value::String("unknown".to_owned())),
                    })),
                CoreError::IntegerOutOfRange { field_path, .. } => {
                    ErrorDetail::new(ErrorKind::InvalidParams)
                        .with_field_path(field_path.clone())
                        .with_details(serde_json::json!({ "reason": reason::INTEGER_OUT_OF_RANGE }))
                }
                CoreError::UnsupportedProtocolVersion { .. } => {
                    ErrorDetail::new(ErrorKind::InvalidParams).with_details(
                        serde_json::json!({ "reason": reason::UNSUPPORTED_PROTOCOL_VERSION }),
                    )
                }
                CoreError::VersionFieldMismatch { .. } => ErrorDetail::new(
                    ErrorKind::InvalidParams,
                )
                .with_details(serde_json::json!({ "reason": reason::VERSION_FIELD_MISMATCH })),
                CoreError::ProfileUnavailable { missing } => {
                    ErrorDetail::new(ErrorKind::InvalidParams).with_details(serde_json::json!({
                        "reason": reason::PROFILE_UNAVAILABLE,
                        "missing": missing,
                    }))
                }
                CoreError::ResourceUnavailable { .. } => ErrorDetail::new(ErrorKind::Conflict)
                    .with_details(serde_json::json!({ "reason": reason::RESOURCE_UNAVAILABLE })),
                CoreError::KeeperNotReady { .. } => ErrorDetail::new(ErrorKind::Conflict)
                    .with_retryable(true)
                    .with_details(serde_json::json!({ "reason": reason::RESOURCE_UNAVAILABLE })),
                CoreError::ResourceKindUnsupported { .. } => ErrorDetail::new(
                    ErrorKind::InvalidParams,
                )
                .with_details(serde_json::json!({ "reason": reason::RESOURCE_KIND_UNSUPPORTED })),
                CoreError::ResourceLimit { limit, .. } => {
                    ErrorDetail::new(ErrorKind::InvalidParams).with_details(serde_json::json!({
                        "reason": reason::RESOURCE_LIMIT,
                        "limit": limit,
                    }))
                }
                CoreError::WorkspaceRequired => ErrorDetail::new(ErrorKind::InvalidParams)
                    .with_details(serde_json::json!({ "reason": reason::WORKSPACE_REQUIRED })),
                CoreError::DelegationWidens { uncovered, .. } => {
                    ErrorDetail::new(ErrorKind::Forbidden).with_details(match uncovered {
                        Some(uncovered) => serde_json::json!({
                            "reason": reason::DELEGATION_WIDENS,
                            "uncovered": uncovered,
                        }),
                        None => serde_json::json!({ "reason": reason::DELEGATION_WIDENS }),
                    })
                }
                CoreError::GrantUnenforced {
                    cause,
                    path,
                    message,
                    ..
                } => {
                    let mut map = serde_json::Map::new();
                    map.insert(
                        "reason".to_owned(),
                        serde_json::Value::String(reason::GRANT_UNENFORCED.to_owned()),
                    );
                    if let Some(c) = cause {
                        map.insert("cause".to_owned(), serde_json::Value::String(c.clone()));
                    }
                    if let Some(p) = path {
                        map.insert("path".to_owned(), serde_json::Value::String(p.clone()));
                    }
                    if let Some(m) = message {
                        map.insert("message".to_owned(), serde_json::Value::String(m.clone()));
                    }
                    ErrorDetail::new(ErrorKind::Forbidden)
                        .with_details(serde_json::Value::Object(map))
                }
                CoreError::PathReserved { .. } => ErrorDetail::new(ErrorKind::InvalidParams)
                    .with_details(serde_json::json!({ "reason": reason::PATH_RESERVED })),
                CoreError::BatchProgram { .. } => ErrorDetail::new(ErrorKind::InvalidParams)
                    .with_details(serde_json::json!({ "reason": reason::BATCH_PROGRAM })),
                CoreError::CommandMultiline => ErrorDetail::new(ErrorKind::InvalidParams)
                    .with_details(serde_json::json!({ "reason": reason::COMMAND_MULTILINE })),
                CoreError::CommandTooLong { .. } => ErrorDetail::new(ErrorKind::InvalidParams)
                    .with_details(serde_json::json!({ "reason": reason::COMMAND_TOO_LONG })),
                CoreError::ProgramNotFound { .. } => ErrorDetail::new(ErrorKind::InvalidParams)
                    .with_details(serde_json::json!({ "reason": reason::PROGRAM_NOT_FOUND })),
                CoreError::GrantUnimplemented { .. } => ErrorDetail::new(ErrorKind::Forbidden)
                    .with_details(serde_json::json!({ "reason": reason::GRANT_UNIMPLEMENTED })),
                CoreError::GuaranteeUnavailable { missing } => {
                    ErrorDetail::new(ErrorKind::Forbidden).with_details(serde_json::json!({
                        "reason": reason::GUARANTEE_UNAVAILABLE,
                        "missing": missing,
                    }))
                }
                CoreError::IdempotencyConflict => ErrorDetail::new(ErrorKind::Conflict)
                    .with_details(serde_json::json!({ "reason": reason::IDEMPOTENCY_CONFLICT })),
                CoreError::ReplayGap {
                    earliest_seq,
                    latest_seq,
                } => ErrorDetail::new(ErrorKind::Conflict).with_details(serde_json::json!({
                    "reason": reason::REPLAY_GAP,
                    "earliest_seq": earliest_seq,
                    "latest_seq": latest_seq,
                })),
                CoreError::ChannelKindUnsupported { kind } => {
                    ErrorDetail::new(ErrorKind::InvalidParams).with_details(serde_json::json!({
                        "reason": reason::CHANNEL_KIND_UNSUPPORTED,
                        "kind": kind,
                    }))
                }
                CoreError::BindingUnsupported { .. } => ErrorDetail::new(ErrorKind::InvalidParams)
                    .with_details(serde_json::json!({ "reason": reason::BINDING_UNSUPPORTED })),
                CoreError::ChannelControllerBusy {
                    attached_at_millis,
                    lease,
                    ..
                } => {
                    let mut details = serde_json::json!({
                        "reason": reason::CHANNEL_CONTROLLER_BUSY,
                        "attached_at_millis": attached_at_millis,
                    });
                    if let Some(lease) = lease
                        && let Some(obj) = details.as_object_mut()
                    {
                        obj.insert("lease".into(), serde_json::json!(lease));
                    }
                    ErrorDetail::new(ErrorKind::Conflict).with_details(details)
                }
                CoreError::LeaseNotHeld { .. } => ErrorDetail::new(ErrorKind::Conflict)
                    .with_details(serde_json::json!({ "reason": reason::LEASE_NOT_HELD })),
                CoreError::LeaseUnsupported { .. } => ErrorDetail::new(ErrorKind::InvalidParams)
                    .with_details(serde_json::json!({ "reason": reason::LEASE_UNSUPPORTED })),
                CoreError::LeaseNotFound { .. } => ErrorDetail::new(ErrorKind::InvalidParams)
                    .with_details(serde_json::json!({ "reason": reason::NOT_FOUND })),
                CoreError::ChannelClosed { .. } => ErrorDetail::new(ErrorKind::Conflict)
                    .with_details(serde_json::json!({ "reason": reason::CHANNEL_CLOSED })),
                CoreError::InvalidWorkspace { .. }
                | CoreError::CapabilityParse { .. }
                | CoreError::InvalidCodePayload { .. }
                | CoreError::WorkspaceViolation { .. }
                | CoreError::InvalidPagination { .. }
                | CoreError::InvalidParams { .. } => ErrorDetail::new(ErrorKind::InvalidParams),
                CoreError::EnvironmentTemplateUnknown { .. } => {
                    ErrorDetail::new(ErrorKind::InvalidParams).with_details(
                        serde_json::json!({ "reason": reason::ENVIRONMENT_TEMPLATE_UNKNOWN }),
                    )
                }
                CoreError::EnvironmentGrantClass { .. } => ErrorDetail::new(
                    ErrorKind::InvalidParams,
                )
                .with_details(serde_json::json!({ "reason": reason::ENVIRONMENT_GRANT_CLASS })),
                CoreError::EnvironmentPathReserved { .. } => ErrorDetail::new(
                    ErrorKind::InvalidParams,
                )
                .with_details(serde_json::json!({ "reason": reason::ENVIRONMENT_PATH_RESERVED })),
                CoreError::EnvironmentShareInvalid { cause, .. } => {
                    ErrorDetail::new(ErrorKind::InvalidParams).with_details(serde_json::json!({
                        "reason": reason::ENVIRONMENT_SHARE_INVALID,
                        "cause": cause,
                    }))
                }
                CoreError::EnvironmentWriteWithoutRead { .. } => {
                    ErrorDetail::new(ErrorKind::InvalidParams).with_details(
                        serde_json::json!({ "reason": reason::ENVIRONMENT_WRITE_WITHOUT_READ }),
                    )
                }
                CoreError::EnvironmentCwdInvalid { .. } => ErrorDetail::new(
                    ErrorKind::InvalidParams,
                )
                .with_details(serde_json::json!({ "reason": reason::ENVIRONMENT_CWD_INVALID })),
                CoreError::EnvironmentTierMismatch { .. } => ErrorDetail::new(
                    ErrorKind::InvalidParams,
                )
                .with_details(serde_json::json!({ "reason": reason::ENVIRONMENT_TIER_MISMATCH })),
                CoreError::EnvironmentRequired => ErrorDetail::new(ErrorKind::InvalidParams)
                    .with_details(serde_json::json!({ "reason": reason::ENVIRONMENT_REQUIRED })),
                CoreError::EnvironmentJobUnsupported { .. } => ErrorDetail::new(
                    ErrorKind::InvalidParams,
                )
                .with_details(serde_json::json!({ "reason": reason::ENVIRONMENT_JOB_UNSUPPORTED })),
                CoreError::EnvironmentGrantMismatch { uncovered } => {
                    ErrorDetail::new(ErrorKind::Forbidden).with_details(match uncovered {
                        Some(uncovered) => serde_json::json!({
                            "reason": reason::ENVIRONMENT_GRANT_MISMATCH,
                            "uncovered": uncovered,
                        }),
                        None => serde_json::json!({
                            "reason": reason::ENVIRONMENT_GRANT_MISMATCH,
                        }),
                    })
                }
                CoreError::EnvironmentPolicyDenied { .. } => ErrorDetail::new(ErrorKind::Forbidden)
                    .with_details(
                        serde_json::json!({ "reason": reason::ENVIRONMENT_POLICY_DENIED }),
                    ),
                CoreError::EnvironmentHostManaged { .. } => ErrorDetail::new(ErrorKind::Forbidden)
                    .with_details(
                        serde_json::json!({ "reason": reason::ENVIRONMENT_HOST_MANAGED }),
                    ),
                CoreError::EnvironmentBackendUnavailable { cause, .. } => {
                    let details = match cause {
                        Some(c) => serde_json::json!({
                            "reason": reason::ENVIRONMENT_BACKEND_UNAVAILABLE,
                            "cause": c,
                        }),
                        None => serde_json::json!({
                            "reason": reason::ENVIRONMENT_BACKEND_UNAVAILABLE,
                        }),
                    };
                    ErrorDetail::new(ErrorKind::Forbidden).with_details(details)
                }
                CoreError::EnvironmentNotReady { .. } => ErrorDetail::new(ErrorKind::Conflict)
                    .with_details(serde_json::json!({ "reason": reason::ENVIRONMENT_NOT_READY })),
                CoreError::EnvironmentNotFound { .. } => ErrorDetail::new(ErrorKind::InvalidParams)
                    .with_details(serde_json::json!({ "reason": reason::NOT_FOUND })),
                CoreError::EnvironmentValidationFailed { check, .. } => {
                    ErrorDetail::new(ErrorKind::Internal).with_details(serde_json::json!({
                        "reason": reason::ENVIRONMENT_VALIDATION_FAILED,
                        "check": check,
                    }))
                }
                CoreError::EnvironmentAgentProtocol { .. } => ErrorDetail::new(ErrorKind::Internal)
                    .with_details(
                        serde_json::json!({ "reason": reason::ENVIRONMENT_AGENT_PROTOCOL }),
                    ),
                _ => ErrorDetail::new(ErrorKind::Internal),
            },
        }
    }

    /// Map this error to the JSON-RPC error object that should be sent to the
    /// client.
    ///
    /// The `message` is the `Display` representation of `self`, and `data`
    /// carries the serialized [`axp_proto::ErrorDetail`].
    pub fn to_jsonrpc_error(&self) -> JsonRpcError {
        use axp_core::Error as CoreError;

        let code = match self {
            TransportError::Parse(_) => PARSE_ERROR,

            TransportError::InvalidParams(_) => INVALID_PARAMS,

            TransportError::Unauthorized => UNAUTHORIZED,

            TransportError::PolicyDenied(_) => DENIED,

            TransportError::Internal(_) => INTERNAL_ERROR,

            TransportError::StrictValidation { .. } => INVALID_PARAMS,

            TransportError::Runtime(core_err) => match core_err {
                CoreError::SessionNotFound(_)
                | CoreError::JobNotFound(_)
                | CoreError::CapabilityNotFound { .. }
                | CoreError::ApprovalNotFound { .. }
                | CoreError::StateNotFound { .. }
                | CoreError::ChannelNotFound { .. } => NOT_FOUND,

                CoreError::RevisionConflict { .. } => CONFLICT,

                CoreError::CapabilityDenied { .. } => DENIED,

                CoreError::NotImplemented(_) => NOT_IMPLEMENTED,

                CoreError::InvalidWorkspace { .. }
                | CoreError::CapabilityParse { .. }
                | CoreError::InvalidCodePayload { .. }
                | CoreError::WorkspaceViolation { .. }
                | CoreError::SchemaValidation { .. }
                | CoreError::InvalidPagination { .. }
                | CoreError::InvalidParams { .. }
                | CoreError::UnsupportedProtocolVersion { .. }
                | CoreError::VersionFieldMismatch { .. }
                | CoreError::ProfileUnavailable { .. }
                | CoreError::ResourceKindUnsupported { .. }
                | CoreError::ResourceLimit { .. }
                | CoreError::WorkspaceRequired
                | CoreError::ChannelKindUnsupported { .. }
                | CoreError::BindingUnsupported { .. }
                | CoreError::LeaseUnsupported { .. }
                | CoreError::EnvironmentTemplateUnknown { .. }
                | CoreError::EnvironmentGrantClass { .. }
                | CoreError::EnvironmentPathReserved { .. }
                | CoreError::EnvironmentShareInvalid { .. }
                | CoreError::EnvironmentWriteWithoutRead { .. }
                | CoreError::EnvironmentCwdInvalid { .. }
                | CoreError::EnvironmentTierMismatch { .. }
                | CoreError::EnvironmentRequired
                | CoreError::EnvironmentJobUnsupported { .. }
                | CoreError::PathReserved { .. }
                | CoreError::BatchProgram { .. }
                | CoreError::CommandMultiline
                | CoreError::CommandTooLong { .. }
                | CoreError::ProgramNotFound { .. } => INVALID_PARAMS,

                CoreError::LeaseNotFound { .. } | CoreError::EnvironmentNotFound { .. } => {
                    NOT_FOUND
                }

                CoreError::ResourceUnavailable { .. }
                | CoreError::KeeperNotReady { .. }
                | CoreError::IdempotencyConflict
                | CoreError::ReplayGap { .. }
                | CoreError::ChannelControllerBusy { .. }
                | CoreError::ChannelClosed { .. }
                | CoreError::LeaseNotHeld { .. }
                | CoreError::EnvironmentNotReady { .. } => CONFLICT,

                CoreError::UnknownGrant { .. }
                | CoreError::InvalidGrant { .. }
                | CoreError::IntegerOutOfRange { .. } => INVALID_PARAMS,

                CoreError::TierUnavailable { .. }
                | CoreError::DelegationWidens { .. }
                | CoreError::GrantUnenforced { .. }
                | CoreError::GrantUnimplemented { .. }
                | CoreError::GuaranteeUnavailable { .. }
                | CoreError::EnvironmentGrantMismatch { .. }
                | CoreError::EnvironmentPolicyDenied { .. }
                | CoreError::EnvironmentHostManaged { .. }
                | CoreError::EnvironmentBackendUnavailable { .. } => DENIED,

                CoreError::JobCancelled => INTERNAL_ERROR,

                // JobSpawn, ExecutionFailed, LogBufferOverflow, SandboxUnavailable,
                // SandboxApply, DuplicateProvider, DuplicateCapability, DescriptionQuality,
                // DuplicateSession, and any future variants added under #[non_exhaustive].
                _ => INTERNAL_ERROR,
            },
        };

        JsonRpcError {
            code,
            message: self.to_string(),
            data: serde_json::to_value(self.to_error_detail()).ok(),
        }
    }
}

// ── Tests ──────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use axp_proto::{JobId, SessionId};

    use super::*;
    use crate::jsonrpc::{
        CONFLICT, DENIED, INTERNAL_ERROR, INVALID_PARAMS, NOT_FOUND, NOT_IMPLEMENTED, PARSE_ERROR,
        UNAUTHORIZED,
    };

    #[test]
    fn session_not_found_maps_to_not_found() {
        let err = TransportError::Runtime(axp_core::Error::SessionNotFound(SessionId("x".into())));
        assert_eq!(err.to_jsonrpc_error().code, NOT_FOUND);
    }

    #[test]
    fn job_not_found_maps_to_not_found() {
        let err = TransportError::Runtime(axp_core::Error::JobNotFound(JobId("j_1".into())));
        assert_eq!(err.to_jsonrpc_error().code, NOT_FOUND);
    }

    #[test]
    fn capability_not_found_maps_to_not_found() {
        let err =
            TransportError::Runtime(axp_core::Error::CapabilityNotFound { name: "foo".into() });
        assert_eq!(err.to_jsonrpc_error().code, NOT_FOUND);
    }

    #[test]
    fn capability_denied_maps_to_denied() {
        let err = TransportError::Runtime(axp_core::Error::CapabilityDenied {
            required: "fs:read".into(),
        });
        assert_eq!(err.to_jsonrpc_error().code, DENIED);
    }

    #[test]
    fn not_implemented_maps_correctly() {
        let err = TransportError::Runtime(axp_core::Error::NotImplemented("foo::bar"));
        assert_eq!(err.to_jsonrpc_error().code, NOT_IMPLEMENTED);
    }

    #[test]
    fn log_buffer_overflow_maps_to_internal_error() {
        let err = TransportError::Runtime(axp_core::Error::LogBufferOverflow { cap: 1 });
        assert_eq!(err.to_jsonrpc_error().code, INTERNAL_ERROR);
    }

    #[test]
    fn job_spawn_maps_to_internal_error() {
        let err = TransportError::Runtime(axp_core::Error::JobSpawn {
            reason: "no such binary".into(),
        });
        assert_eq!(err.to_jsonrpc_error().code, INTERNAL_ERROR);
    }

    #[test]
    fn invalid_workspace_maps_to_invalid_params() {
        let err = TransportError::Runtime(axp_core::Error::InvalidWorkspace {
            path: "/bad".into(),
            reason: "not a dir".into(),
        });
        assert_eq!(err.to_jsonrpc_error().code, INVALID_PARAMS);
    }

    #[test]
    fn invalid_code_payload_maps_to_invalid_params() {
        let err = TransportError::Runtime(axp_core::Error::InvalidCodePayload {
            reason: "unsupported language".into(),
        });
        assert_eq!(err.to_jsonrpc_error().code, INVALID_PARAMS);
    }

    #[test]
    fn schema_validation_maps_to_invalid_params() {
        let err = TransportError::Runtime(axp_core::Error::SchemaValidation {
            field_path: "/mesh/elements/1".into(),
            message: "expected type `integer`".into(),
        });
        assert_eq!(err.to_jsonrpc_error().code, INVALID_PARAMS);
    }

    #[test]
    fn unauthorized_maps_to_unauthorized_code() {
        let err = TransportError::Unauthorized;
        assert_eq!(err.to_jsonrpc_error().code, UNAUTHORIZED);
    }

    #[test]
    fn unauthorized_message_is_generic() {
        // Must not reveal whether the session exists or the token was wrong.
        let err = TransportError::Unauthorized;
        assert_eq!(err.to_jsonrpc_error().message, "unauthorized");
    }

    #[test]
    fn policy_denied_maps_to_denied_code() {
        let err = TransportError::PolicyDenied("dev-none disabled".into());
        assert_eq!(err.to_jsonrpc_error().code, DENIED);
    }

    #[test]
    fn parse_error_carries_parse_error_code() {
        let err = TransportError::Parse("unexpected token".into());
        assert_eq!(err.to_jsonrpc_error().code, PARSE_ERROR);
    }

    #[test]
    fn message_comes_from_display() {
        let err =
            TransportError::Runtime(axp_core::Error::SessionNotFound(SessionId("abc".into())));
        let je = err.to_jsonrpc_error();
        assert!(
            je.message.contains("abc"),
            "expected id in message: {}",
            je.message
        );
    }

    #[test]
    fn data_contains_error_detail_for_variants() {
        use axp_proto::{ErrorDetail, ErrorKind};

        let unauthorized = TransportError::Unauthorized.to_jsonrpc_error();
        let detail: ErrorDetail =
            serde_json::from_value(unauthorized.data.expect("data")).expect("ErrorDetail");
        assert_eq!(detail.kind, ErrorKind::Unauthorized);
        assert!(!detail.retryable);
        assert!(detail.field_path.is_none());
        assert!(detail.details.is_none());

        let schema = TransportError::Runtime(axp_core::Error::SchemaValidation {
            field_path: "/mesh/elements/1".into(),
            message: "expected type `integer`".into(),
        })
        .to_jsonrpc_error();
        let detail: ErrorDetail =
            serde_json::from_value(schema.data.expect("data")).expect("ErrorDetail");
        assert_eq!(detail.kind, ErrorKind::InvalidParams);
        assert_eq!(detail.field_path.as_deref(), Some("/mesh/elements/1"));

        let conflict = TransportError::Runtime(axp_core::Error::RevisionConflict {
            expected: "rev_1".into(),
            current: Some("rev_2".into()),
        })
        .to_jsonrpc_error();
        let detail: ErrorDetail =
            serde_json::from_value(conflict.data.expect("data")).expect("ErrorDetail");
        assert_eq!(detail.kind, ErrorKind::Conflict);
        assert!(detail.retryable);
        assert_eq!(
            detail.details,
            Some(serde_json::json!({
                "reason": "revision_conflict",
                "expected": "rev_1",
                "current": "rev_2",
            }))
        );

        let denied = TransportError::Runtime(axp_core::Error::CapabilityDenied {
            required: "fs:read".into(),
        })
        .to_jsonrpc_error();
        let detail: ErrorDetail =
            serde_json::from_value(denied.data.expect("data")).expect("ErrorDetail");
        assert_eq!(detail.kind, ErrorKind::Forbidden);
        assert_eq!(
            detail.details,
            Some(serde_json::json!({ "required": "fs:read" }))
        );

        let not_impl =
            TransportError::Runtime(axp_core::Error::NotImplemented("foo::bar")).to_jsonrpc_error();
        let detail: ErrorDetail =
            serde_json::from_value(not_impl.data.expect("data")).expect("ErrorDetail");
        assert_eq!(detail.kind, ErrorKind::InvalidParams);
        assert_eq!(
            detail.details,
            Some(serde_json::json!({ "reason": "not_implemented" }))
        );
    }

    #[test]
    fn approval_not_found_revision_conflict_and_job_cancelled_map_correctly() {
        let approval = TransportError::Runtime(axp_core::Error::ApprovalNotFound {
            job_id: JobId("j_1".into()),
            approval_id: "apr_1".into(),
        });
        assert_eq!(approval.to_jsonrpc_error().code, NOT_FOUND);

        let conflict = TransportError::Runtime(axp_core::Error::RevisionConflict {
            expected: "rev_1".into(),
            current: Some("rev_2".into()),
        });
        assert_eq!(conflict.to_jsonrpc_error().code, CONFLICT);

        let cancelled = TransportError::Runtime(axp_core::Error::JobCancelled);
        assert_eq!(cancelled.to_jsonrpc_error().code, INTERNAL_ERROR);

        let state_missing = TransportError::Runtime(axp_core::Error::StateNotFound {
            uri: "state://missing".into(),
        });
        assert_eq!(state_missing.to_jsonrpc_error().code, NOT_FOUND);

        let bad_page = TransportError::Runtime(axp_core::Error::InvalidPagination {
            reason: "limit must be positive".into(),
        });
        assert_eq!(bad_page.to_jsonrpc_error().code, INVALID_PARAMS);

        let bad_params = TransportError::Runtime(axp_core::Error::InvalidParams {
            reason: "too many names".into(),
        });
        assert_eq!(bad_params.to_jsonrpc_error().code, INVALID_PARAMS);
    }

    #[test]
    fn rfc_0002_error_variants_map_codes_kinds_and_details() {
        use axp_proto::{ErrorDetail, ErrorKind};

        let cases = [
            (
                axp_core::Error::UnsupportedProtocolVersion {
                    version: "0.3.0".into(),
                },
                INVALID_PARAMS,
                ErrorKind::InvalidParams,
                serde_json::json!({ "reason": "unsupported_protocol_version" }),
            ),
            (
                axp_core::Error::VersionFieldMismatch {
                    reason: "features not allowed".into(),
                },
                INVALID_PARAMS,
                ErrorKind::InvalidParams,
                serde_json::json!({ "reason": "version_field_mismatch" }),
            ),
            (
                axp_core::Error::ProfileUnavailable {
                    missing: vec!["axp.state".into()],
                },
                INVALID_PARAMS,
                ErrorKind::InvalidParams,
                serde_json::json!({
                    "reason": "profile_unavailable",
                    "missing": ["axp.state"],
                }),
            ),
            (
                axp_core::Error::ResourceUnavailable {
                    reason: "host down".into(),
                },
                CONFLICT,
                ErrorKind::Conflict,
                serde_json::json!({ "reason": "resource_unavailable" }),
            ),
            (
                axp_core::Error::ResourceKindUnsupported {
                    kind: "display".into(),
                },
                INVALID_PARAMS,
                ErrorKind::InvalidParams,
                serde_json::json!({ "reason": "resource_kind_unsupported" }),
            ),
            (
                axp_core::Error::resource_limit("max_workspaces_per_session", "max 1 workspace"),
                INVALID_PARAMS,
                ErrorKind::InvalidParams,
                serde_json::json!({
                    "reason": "resource_limit",
                    "limit": "max_workspaces_per_session",
                }),
            ),
            (
                axp_core::Error::WorkspaceRequired,
                INVALID_PARAMS,
                ErrorKind::InvalidParams,
                serde_json::json!({ "reason": "workspace_required" }),
            ),
            (
                axp_core::Error::DelegationWidens {
                    reason: "extra resource".into(),
                    uncovered: None,
                },
                DENIED,
                ErrorKind::Forbidden,
                serde_json::json!({ "reason": "delegation_widens" }),
            ),
            (
                axp_core::Error::GrantUnenforced {
                    grant: "net.connect(example.com)".into(),
                    cause: None,
                    path: None,
                    message: None,
                },
                DENIED,
                ErrorKind::Forbidden,
                serde_json::json!({ "reason": "grant_unenforced" }),
            ),
            (
                axp_core::Error::GrantUnenforced {
                    grant: "net.connect(example.com)".into(),
                    cause: Some("egress_backend_unavailable".into()),
                    path: None,
                    message: None,
                },
                DENIED,
                ErrorKind::Forbidden,
                serde_json::json!({
                    "reason": "grant_unenforced",
                    "cause": "egress_backend_unavailable",
                }),
            ),
            (
                axp_core::Error::GrantUnimplemented {
                    grant: "pty.open".into(),
                },
                DENIED,
                ErrorKind::Forbidden,
                serde_json::json!({ "reason": "grant_unimplemented" }),
            ),
            (
                axp_core::Error::GuaranteeUnavailable {
                    missing: vec!["fs.write_scope".into()],
                },
                DENIED,
                ErrorKind::Forbidden,
                serde_json::json!({
                    "reason": "guarantee_unavailable",
                    "missing": ["fs.write_scope"],
                }),
            ),
            (
                axp_core::Error::IdempotencyConflict,
                CONFLICT,
                ErrorKind::Conflict,
                serde_json::json!({ "reason": "idempotency_conflict" }),
            ),
            (
                axp_core::Error::ReplayGap {
                    earliest_seq: 10,
                    latest_seq: 42,
                },
                CONFLICT,
                ErrorKind::Conflict,
                serde_json::json!({
                    "reason": "replay_gap",
                    "earliest_seq": 10,
                    "latest_seq": 42,
                }),
            ),
            (
                axp_core::Error::ChannelKindUnsupported {
                    kind: "serial".into(),
                },
                INVALID_PARAMS,
                ErrorKind::InvalidParams,
                serde_json::json!({
                    "reason": "channel_kind_unsupported",
                    "kind": "serial",
                }),
            ),
            (
                axp_core::Error::BindingUnsupported {
                    reason: "unsupported".into(),
                },
                INVALID_PARAMS,
                ErrorKind::InvalidParams,
                serde_json::json!({ "reason": "binding_unsupported" }),
            ),
            (
                axp_core::Error::ChannelControllerBusy {
                    channel_id: axp_proto::ChannelId("c_1".into()),
                    attached_at_millis: 1_700_000_000_000,
                    lease: None,
                },
                CONFLICT,
                ErrorKind::Conflict,
                serde_json::json!({
                    "reason": "channel_controller_busy",
                    "attached_at_millis": 1_700_000_000_000_u64,
                }),
            ),
            (
                axp_core::Error::ChannelControllerBusy {
                    channel_id: axp_proto::ChannelId("c_1".into()),
                    attached_at_millis: 1_700_000_000_000,
                    lease: Some(Box::new(axp_proto::LeaseStateView {
                        status: axp_proto::LeaseStatus::Held,
                        control_epoch: 1,
                        holder: Some(axp_proto::LeaseHolderRelation::Other),
                        actor: Some(axp_proto::LeaseActor::Agent),
                        note: None,
                        origin: Some(axp_proto::LeaseOrigin::Implicit),
                        acquired_at_millis: Some(1_700_000_000_000),
                        expires_at_millis: None,
                        depth: 1,
                        pending: vec![],
                    })),
                },
                CONFLICT,
                ErrorKind::Conflict,
                serde_json::json!({
                    "reason": "channel_controller_busy",
                    "attached_at_millis": 1_700_000_000_000_u64,
                    "lease": {
                        "status": "held",
                        "control_epoch": 1,
                        "holder": "other",
                        "actor": "agent",
                        "origin": "implicit",
                        "acquired_at_millis": 1_700_000_000_000_u64,
                        "depth": 1,
                        "pending": [],
                    },
                }),
            ),
            (
                axp_core::Error::LeaseNotHeld {
                    lease_id: axp_proto::LeaseId("lease_1".into()),
                },
                CONFLICT,
                ErrorKind::Conflict,
                serde_json::json!({ "reason": "lease_not_held" }),
            ),
            (
                axp_core::Error::LeaseUnsupported {
                    channel_id: axp_proto::ChannelId("c_1".into()),
                },
                INVALID_PARAMS,
                ErrorKind::InvalidParams,
                serde_json::json!({ "reason": "lease_unsupported" }),
            ),
            (
                axp_core::Error::LeaseNotFound {
                    lease_id: axp_proto::LeaseId("lease_1".into()),
                },
                NOT_FOUND,
                ErrorKind::InvalidParams,
                serde_json::json!({ "reason": "not_found" }),
            ),
            (
                axp_core::Error::ChannelClosed {
                    channel_id: axp_proto::ChannelId("c_1".into()),
                },
                CONFLICT,
                ErrorKind::Conflict,
                serde_json::json!({ "reason": "channel_closed" }),
            ),
            (
                axp_core::Error::ChannelNotFound {
                    channel_id: axp_proto::ChannelId("c_1".into()),
                },
                NOT_FOUND,
                ErrorKind::InvalidParams,
                serde_json::json!({ "reason": "not_found" }),
            ),
        ];

        for (core_err, expected_code, expected_kind, expected_details) in cases {
            let te = TransportError::Runtime(core_err);
            let rpc = te.to_jsonrpc_error();
            assert_eq!(rpc.code, expected_code, "message={}", rpc.message);
            let detail: ErrorDetail =
                serde_json::from_value(rpc.data.expect("ErrorDetail in data"))
                    .expect("valid ErrorDetail");
            assert_eq!(detail.kind, expected_kind);
            assert_eq!(detail.details, Some(expected_details));
            assert_eq!(te.to_error_detail(), detail);
        }
    }

    #[test]
    fn resource_limit_populates_details_limit_field() {
        let cases = [
            (
                "max_open_channels_per_session (16) exceeded",
                "max_open_channels_per_session",
            ),
            (
                "max_buffered_bytes_per_session (16777216) exceeded",
                "max_buffered_bytes_per_session",
            ),
            ("max_observers (16) reached", "max_observers"),
            (
                "global attach ticket limit (1024) exceeded",
                "max_attach_tickets",
            ),
            (
                "per-session attach ticket limit (64) exceeded",
                "max_attach_tickets_per_session",
            ),
            (
                "at most one workspace resource may be bound per session",
                "max_workspaces_per_session",
            ),
        ];

        for (reason, expected_limit) in cases {
            let te =
                TransportError::Runtime(axp_core::Error::resource_limit(expected_limit, reason));
            let detail = te.to_error_detail();
            assert_eq!(
                detail.details,
                Some(serde_json::json!({
                    "reason": "resource_limit",
                    "limit": expected_limit,
                })),
                "reason={reason}"
            );
        }
    }

    #[test]
    fn environment_error_wire_mappings() {
        use axp_core::Error as CoreError;
        use axp_proto::{EnforcementTier, ErrorKind};

        let cases: Vec<(CoreError, i64, ErrorKind, serde_json::Value)> = vec![
            (
                CoreError::EnvironmentTemplateUnknown {
                    template: "missing".into(),
                },
                INVALID_PARAMS,
                ErrorKind::InvalidParams,
                serde_json::json!({ "reason": "environment_template_unknown" }),
            ),
            (
                CoreError::EnvironmentGrantClass {
                    grant: "fs.read(*)".into(),
                },
                INVALID_PARAMS,
                ErrorKind::InvalidParams,
                serde_json::json!({ "reason": "environment_grant_class" }),
            ),
            (
                CoreError::EnvironmentPathReserved {
                    path: "/axp".into(),
                },
                INVALID_PARAMS,
                ErrorKind::InvalidParams,
                serde_json::json!({ "reason": "environment_path_reserved" }),
            ),
            (
                CoreError::EnvironmentShareInvalid {
                    path: "/tmp/x".into(),
                    cause: "symlink_escape".into(),
                },
                INVALID_PARAMS,
                ErrorKind::InvalidParams,
                serde_json::json!({
                    "reason": "environment_share_invalid",
                    "cause": "symlink_escape",
                }),
            ),
            (
                CoreError::EnvironmentWriteWithoutRead {
                    path: "/tmp/w".into(),
                },
                INVALID_PARAMS,
                ErrorKind::InvalidParams,
                serde_json::json!({ "reason": "environment_write_without_read" }),
            ),
            (
                CoreError::EnvironmentCwdInvalid {
                    cwd: "../bad".into(),
                },
                INVALID_PARAMS,
                ErrorKind::InvalidParams,
                serde_json::json!({ "reason": "environment_cwd_invalid" }),
            ),
            (
                CoreError::EnvironmentTierMismatch {
                    requested: EnforcementTier::KernelLsm,
                    environment: EnforcementTier::Container,
                },
                INVALID_PARAMS,
                ErrorKind::InvalidParams,
                serde_json::json!({ "reason": "environment_tier_mismatch" }),
            ),
            (
                CoreError::EnvironmentRequired,
                INVALID_PARAMS,
                ErrorKind::InvalidParams,
                serde_json::json!({ "reason": "environment_required" }),
            ),
            (
                CoreError::EnvironmentJobUnsupported {
                    kind: "code".into(),
                },
                INVALID_PARAMS,
                ErrorKind::InvalidParams,
                serde_json::json!({ "reason": "environment_job_unsupported" }),
            ),
            (
                CoreError::EnvironmentGrantMismatch { uncovered: None },
                DENIED,
                ErrorKind::Forbidden,
                serde_json::json!({ "reason": "environment_grant_mismatch" }),
            ),
            (
                CoreError::EnvironmentGrantMismatch {
                    uncovered: Some(vec!["net.connect(example.com)".into()]),
                },
                DENIED,
                ErrorKind::Forbidden,
                serde_json::json!({
                    "reason": "environment_grant_mismatch",
                    "uncovered": ["net.connect(example.com)"],
                }),
            ),
            (
                CoreError::EnvironmentPolicyDenied {
                    reason: "disallowed".into(),
                },
                DENIED,
                ErrorKind::Forbidden,
                serde_json::json!({ "reason": "environment_policy_denied" }),
            ),
            (
                CoreError::EnvironmentHostManaged {
                    environment_id: "env-1".into(),
                },
                DENIED,
                ErrorKind::Forbidden,
                serde_json::json!({ "reason": "environment_host_managed" }),
            ),
            (
                CoreError::EnvironmentBackendUnavailable {
                    reason: "docker down".into(),
                    cause: None,
                },
                DENIED,
                ErrorKind::Forbidden,
                serde_json::json!({ "reason": "environment_backend_unavailable" }),
            ),
            (
                CoreError::EnvironmentBackendUnavailable {
                    reason: "shares unsupported".into(),
                    cause: Some("share_identity_unsupported".into()),
                },
                DENIED,
                ErrorKind::Forbidden,
                serde_json::json!({
                    "reason": "environment_backend_unavailable",
                    "cause": "share_identity_unsupported",
                }),
            ),
            (
                CoreError::EnvironmentNotReady {
                    environment_id: "env-1".into(),
                },
                CONFLICT,
                ErrorKind::Conflict,
                serde_json::json!({ "reason": "environment_not_ready" }),
            ),
            (
                CoreError::EnvironmentNotFound {
                    environment_id: "env-404".into(),
                },
                NOT_FOUND,
                ErrorKind::InvalidParams,
                serde_json::json!({ "reason": "not_found" }),
            ),
            (
                CoreError::grant_unenforced_with_path("fs.read(/proj)", "acl_failed", "/proj"),
                DENIED,
                ErrorKind::Forbidden,
                serde_json::json!({
                    "reason": "grant_unenforced",
                    "cause": "acl_failed",
                    "path": "/proj"
                }),
            ),
            (
                CoreError::grant_unenforced_with_message(
                    "fs.read(/proj)",
                    "acl_failed",
                    "access denied",
                ),
                DENIED,
                ErrorKind::Forbidden,
                serde_json::json!({
                    "reason": "grant_unenforced",
                    "cause": "acl_failed",
                    "message": "access denied"
                }),
            ),
            (
                CoreError::PathReserved { path: "CON".into() },
                INVALID_PARAMS,
                ErrorKind::InvalidParams,
                serde_json::json!({ "reason": "path_reserved" }),
            ),
            (
                CoreError::BatchProgram {
                    program: "run.bat".into(),
                },
                INVALID_PARAMS,
                ErrorKind::InvalidParams,
                serde_json::json!({ "reason": "batch_program" }),
            ),
            (
                CoreError::CommandMultiline,
                INVALID_PARAMS,
                ErrorKind::InvalidParams,
                serde_json::json!({ "reason": "command_multiline" }),
            ),
            (
                CoreError::CommandTooLong {
                    len: 40_000,
                    max: 32_767,
                },
                INVALID_PARAMS,
                ErrorKind::InvalidParams,
                serde_json::json!({ "reason": "command_too_long" }),
            ),
            (
                CoreError::ProgramNotFound {
                    program: "missing.exe".into(),
                },
                INVALID_PARAMS,
                ErrorKind::InvalidParams,
                serde_json::json!({ "reason": "program_not_found" }),
            ),
        ];

        for (core_err, expected_code, expected_kind, expected_details) in cases {
            let err = TransportError::Runtime(core_err);
            let rpc = err.to_jsonrpc_error();
            assert_eq!(rpc.code, expected_code, "msg={}", rpc.message);
            let detail = err.to_error_detail();
            assert_eq!(detail.kind, expected_kind, "msg={}", rpc.message);
            assert_eq!(
                detail.details,
                Some(expected_details),
                "msg={}",
                rpc.message
            );
        }
    }

    #[test]
    fn v1_error_variants_map_code_kind_field_path_and_details() {
        use axp_core::Error as CoreError;
        use axp_proto::{EnforcementTier, ErrorKind};

        let tier_lsm = TransportError::Runtime(CoreError::TierUnavailable {
            tier: EnforcementTier::KernelLsm,
            reason: "no landlock".to_owned(),
        });
        assert_eq!(tier_lsm.to_jsonrpc_error().code, DENIED);
        let d_lsm = tier_lsm.to_error_detail();
        assert_eq!(d_lsm.kind, ErrorKind::Forbidden);
        assert_eq!(
            d_lsm.details,
            Some(serde_json::json!({ "reason": "tier_unavailable", "tier": "kernel-lsm" }))
        );

        let tier_pt = TransportError::Runtime(CoreError::TierUnavailable {
            tier: EnforcementTier::ProcessToken,
            reason: "no appcontainer".to_owned(),
        });
        assert_eq!(tier_pt.to_jsonrpc_error().code, DENIED);
        let d_pt = tier_pt.to_error_detail();
        assert_eq!(d_pt.kind, ErrorKind::Forbidden);
        assert_eq!(
            d_pt.details,
            Some(serde_json::json!({ "reason": "tier_unavailable", "tier": "process-token" }))
        );

        let unknown = TransportError::Runtime(CoreError::UnknownGrant {
            grant: "read_file".to_owned(),
            field_path: Some("/capabilities/1".to_owned()),
        });
        assert_eq!(unknown.to_jsonrpc_error().code, INVALID_PARAMS);
        let d_unknown = unknown.to_error_detail();
        assert_eq!(d_unknown.kind, ErrorKind::InvalidParams);
        assert_eq!(d_unknown.field_path.as_deref(), Some("/capabilities/1"));
        assert_eq!(
            d_unknown.details,
            Some(serde_json::json!({ "reason": "unknown_grant" }))
        );

        let invalid = TransportError::Runtime(CoreError::InvalidGrant {
            grant: "fs.read".to_owned(),
            reason: "missing arg".to_owned(),
            field_path: Some("/grants/0".to_owned()),
        });
        assert_eq!(invalid.to_jsonrpc_error().code, INVALID_PARAMS);
        let d_invalid = invalid.to_error_detail();
        assert_eq!(d_invalid.kind, ErrorKind::InvalidParams);
        assert_eq!(d_invalid.field_path.as_deref(), Some("/grants/0"));
        assert_eq!(
            d_invalid.details,
            Some(serde_json::json!({ "reason": "invalid_grant" }))
        );

        let oor = TransportError::Runtime(CoreError::IntegerOutOfRange {
            field_path: "revision".to_owned(),
            value: axp_proto::MAX_SAFE_INTEGER + 1,
        });
        assert_eq!(oor.to_jsonrpc_error().code, INVALID_PARAMS);
        let d_oor = oor.to_error_detail();
        assert_eq!(d_oor.kind, ErrorKind::InvalidParams);
        assert_eq!(d_oor.field_path.as_deref(), Some("revision"));
        assert_eq!(
            d_oor.details,
            Some(serde_json::json!({ "reason": "integer_out_of_range" }))
        );
    }
}

#[cfg(test)]
mod catalog_tests {
    use std::collections::BTreeSet;

    use axp_core::Error as CoreError;
    use serde_json::{Value, json};

    use super::*;

    fn source_before_tests(src: &str) -> &str {
        src.split("#[cfg(test)]").next().unwrap_or(src)
    }

    fn catalog() -> Value {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../schemas/v1.0/error-reasons.json");
        let raw = std::fs::read_to_string(&path).expect("read error-reasons.json");
        serde_json::from_str(&raw).expect("parse error-reasons.json")
    }

    fn spec_of(reason: &str) -> &'static ReasonSpec {
        REASONS
            .iter()
            .find(|spec| spec.reason == reason)
            .unwrap_or_else(|| panic!("reason `{reason}` is not in REASONS"))
    }

    /// One error per core variant that carries a `details.reason`.
    fn core_samples() -> Vec<CoreError> {
        let cid = || axp_proto::ChannelId("c_1".into());
        let lid = || axp_proto::LeaseId("l_1".into());
        vec![
            CoreError::SessionNotFound(axp_proto::SessionId("s_1".into())),
            CoreError::JobNotFound(axp_proto::JobId("j_1".into())),
            CoreError::CapabilityNotFound { name: "x".into() },
            CoreError::ApprovalNotFound {
                job_id: axp_proto::JobId("j_1".into()),
                approval_id: "a_1".into(),
            },
            CoreError::StateNotFound {
                uri: "state://x".into(),
            },
            CoreError::ChannelNotFound { channel_id: cid() },
            CoreError::LeaseNotFound { lease_id: lid() },
            CoreError::EnvironmentNotFound {
                environment_id: "e".into(),
            },
            CoreError::RevisionConflict {
                expected: "r1".into(),
                current: None,
            },
            CoreError::NotImplemented("x"),
            CoreError::UnknownGrant {
                grant: "x".into(),
                field_path: None,
            },
            CoreError::InvalidGrant {
                grant: "fs.read".into(),
                reason: "x".into(),
                field_path: None,
            },
            CoreError::TierUnavailable {
                tier: axp_proto::EnforcementTier::KernelLsm,
                reason: "x".into(),
            },
            CoreError::IntegerOutOfRange {
                field_path: "/x".into(),
                value: axp_proto::MAX_SAFE_INTEGER + 1,
            },
            CoreError::UnsupportedProtocolVersion {
                version: "2.0.0".into(),
            },
            CoreError::VersionFieldMismatch { reason: "x".into() },
            CoreError::ProfileUnavailable {
                missing: vec!["axp.state".into()],
            },
            CoreError::ResourceUnavailable { reason: "x".into() },
            CoreError::KeeperNotReady { channel_id: cid() },
            CoreError::ResourceKindUnsupported { kind: "x".into() },
            CoreError::resource_limit("max_workspaces_per_session", "x"),
            CoreError::WorkspaceRequired,
            CoreError::DelegationWidens {
                reason: "x".into(),
                uncovered: None,
            },
            CoreError::grant_unenforced("fs.read($workspace)"),
            CoreError::PathReserved { path: "CON".into() },
            CoreError::BatchProgram {
                program: "a.bat".into(),
            },
            CoreError::CommandMultiline,
            CoreError::CommandTooLong { len: 2, max: 1 },
            CoreError::ProgramNotFound {
                program: "x".into(),
            },
            CoreError::GrantUnimplemented { grant: "x".into() },
            CoreError::GuaranteeUnavailable {
                missing: vec!["fs.write_scope".into()],
            },
            CoreError::IdempotencyConflict,
            CoreError::ReplayGap {
                earliest_seq: 1,
                latest_seq: 2,
            },
            CoreError::ChannelKindUnsupported { kind: "x".into() },
            CoreError::BindingUnsupported { reason: "x".into() },
            CoreError::ChannelControllerBusy {
                channel_id: cid(),
                attached_at_millis: 1,
                lease: None,
            },
            CoreError::LeaseNotHeld { lease_id: lid() },
            CoreError::LeaseUnsupported { channel_id: cid() },
            CoreError::ChannelClosed { channel_id: cid() },
            CoreError::EnvironmentTemplateUnknown {
                template: "x".into(),
            },
            CoreError::EnvironmentGrantClass { grant: "x".into() },
            CoreError::EnvironmentPathReserved { path: "/x".into() },
            CoreError::EnvironmentShareInvalid {
                path: "/x".into(),
                cause: "x".into(),
            },
            CoreError::EnvironmentWriteWithoutRead { path: "/x".into() },
            CoreError::EnvironmentCwdInvalid { cwd: "..".into() },
            CoreError::EnvironmentTierMismatch {
                requested: axp_proto::EnforcementTier::KernelLsm,
                environment: axp_proto::EnforcementTier::Container,
            },
            CoreError::EnvironmentRequired,
            CoreError::EnvironmentJobUnsupported { kind: "x".into() },
            CoreError::EnvironmentGrantMismatch { uncovered: None },
            CoreError::EnvironmentPolicyDenied { reason: "x".into() },
            CoreError::EnvironmentHostManaged {
                environment_id: "e".into(),
            },
            CoreError::EnvironmentBackendUnavailable {
                reason: "x".into(),
                cause: None,
            },
            CoreError::EnvironmentNotReady {
                environment_id: "e".into(),
            },
            CoreError::EnvironmentValidationFailed {
                check: "c".into(),
                reason: "x".into(),
            },
            CoreError::EnvironmentAgentProtocol { reason: "x".into() },
        ]
    }

    /// Wrong `1.x` requests, one per reason that the strict checks emit.
    fn strict_probes() -> Vec<(&'static str, Value)> {
        vec![
            (
                "axp.index",
                json!({ "session_id": "s", "cap_token": "t", "bogus": 1 }),
            ),
            (
                "job.respond",
                json!({
                    "session_id": "s", "cap_token": "t", "job_id": "j",
                    "approval_id": "a", "decision": "maybe"
                }),
            ),
            (
                "axp.index",
                json!({ "session_id": "s", "cap_token": "t", "limit": "10" }),
            ),
            ("state.read", json!({ "session_id": "s", "cap_token": "t" })),
            (
                "axp.index",
                json!({ "session_id": "s", "cap_token": "t", "limit": 9_007_199_254_740_992_u64 }),
            ),
            (
                "session.open",
                json!({ "protocol_version": "1.0.0", "capabilities": ["read_file"] }),
            ),
            (
                "session.open",
                json!({
                    "protocol_version": "1.0.0",
                    "capabilities": ["net.connect(https://example.com)"]
                }),
            ),
            (
                "session.open",
                json!({ "protocol_version": "1.0.0", "workspace": "/x" }),
            ),
        ]
    }

    fn emitted_error_reasons() -> BTreeSet<&'static str> {
        let mut emitted = BTreeSet::new();
        for core in core_samples() {
            let err = TransportError::Runtime(core);
            let rpc = err.to_jsonrpc_error();
            let detail = err.to_error_detail();
            let wire = detail
                .details
                .as_ref()
                .and_then(|d| d.get("reason"))
                .and_then(Value::as_str)
                .unwrap_or_else(|| panic!("sample `{}` has no details.reason", rpc.message));
            let spec = spec_of(wire);
            assert_eq!(spec.origin, Origin::Error, "{wire}");
            assert_eq!(spec.kind, detail.kind, "kind of `{wire}`");
            assert_eq!(spec.code, Some(rpc.code), "code of `{wire}`");
            emitted.insert(spec.reason);
        }
        let mut note_strict = |strict: crate::strict_validate::StrictValidationError| {
            let err = TransportError::from(strict);
            let rpc = err.to_jsonrpc_error();
            let detail = err.to_error_detail();
            let spec = spec_of(match &err {
                TransportError::StrictValidation { reason, .. } => reason,
                other => panic!("unexpected {other:?}"),
            });
            assert_eq!(spec.origin, Origin::Error, "{}", spec.reason);
            assert_eq!(spec.kind, detail.kind, "kind of `{}`", spec.reason);
            assert_eq!(spec.code, Some(rpc.code), "code of `{}`", spec.reason);
            emitted.insert(spec.reason);
        };
        for (method, params) in strict_probes() {
            note_strict(
                crate::strict_validate::validate_rpc_params_v1(method, &params, None)
                    .expect_err("probe must fail"),
            );
        }
        let text = br#"{"session_id":"s","cap_token":"t","limit":1,"limit":2}"#;
        let parsed: Value = serde_json::from_slice(text).expect("probe text");
        note_strict(
            crate::strict_validate::validate_rpc_request_v1("axp.index", &parsed, Some(text), None)
                .expect_err("a repeated field must fail"),
        );
        emitted
    }

    #[test]
    fn production_code_never_writes_a_reason_literal() {
        let prod = source_before_tests(include_str!("error.rs"));
        assert!(
            !prod.contains("\"reason\": \""),
            "build every details.reason from a `reason::` constant"
        );
        let strict = source_before_tests(include_str!("strict_validate.rs"));
        for spec in REASONS {
            assert!(
                !strict.contains(&format!("\"{}\"", spec.reason)),
                "strict_validate.rs writes the literal `{}`; use `reason::`",
                spec.reason
            );
        }
    }

    #[test]
    fn reasons_are_unique() {
        let names: BTreeSet<&str> = REASONS.iter().map(|s| s.reason).collect();
        assert_eq!(names.len(), REASONS.len(), "duplicate reason in REASONS");
    }

    #[test]
    fn every_error_reason_is_emitted_and_every_emitted_reason_is_listed() {
        let emitted = emitted_error_reasons();
        for spec in REASONS.iter().filter(|s| s.origin == Origin::Error) {
            assert!(
                emitted.contains(spec.reason),
                "`{}` is listed but no sample emits it",
                spec.reason
            );
        }
    }

    #[test]
    fn reasons_built_outside_the_mapping_appear_in_their_source_file() {
        for spec in REASONS.iter().filter(|s| s.origin != Origin::Error) {
            let rel = spec
                .literal_in
                .unwrap_or_else(|| panic!("`{}` needs literal_in", spec.reason));
            let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("src")
                .join(rel);
            let text = std::fs::read_to_string(&path)
                .unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
            assert!(
                text.contains(&format!("\"reason\": \"{}\"", spec.reason)),
                "{} does not emit `{}`",
                rel,
                spec.reason
            );
            assert_eq!(spec.code, None, "`{}` has no JSON-RPC code", spec.reason);
        }
    }

    #[test]
    fn schema_catalog_equals_the_reason_table_in_both_directions() {
        let doc = catalog();
        let entries = doc["reasons"].as_array().expect("reasons array");
        let listed: BTreeSet<&str> = entries
            .iter()
            .map(|e| e["reason"].as_str().expect("reason string"))
            .collect();
        let coded: BTreeSet<&str> = REASONS.iter().map(|s| s.reason).collect();
        assert_eq!(
            listed.len(),
            entries.len(),
            "error-reasons.json repeats a reason"
        );
        assert_eq!(
            listed.difference(&coded).collect::<Vec<_>>(),
            Vec::<&&str>::new(),
            "listed in error-reasons.json, not emitted by the server"
        );
        assert_eq!(
            coded.difference(&listed).collect::<Vec<_>>(),
            Vec::<&&str>::new(),
            "emitted by the server, missing from error-reasons.json"
        );
        for entry in entries {
            let name = entry["reason"].as_str().expect("reason");
            let spec = spec_of(name);
            assert_eq!(
                entry["kind"],
                serde_json::to_value(spec.kind).expect("kind"),
                "kind of `{name}`"
            );
            assert_eq!(
                entry["jsonrpc_code"],
                json!(spec.code),
                "jsonrpc_code of `{name}`"
            );
            assert_eq!(
                entry["stability"],
                if spec.preview { "preview" } else { "stable" },
                "stability of `{name}`"
            );
            let origin = match spec.origin {
                Origin::Error => "error",
                Origin::ControlFrame => "control_frame",
                Origin::JobDetail => "job_detail",
            };
            assert_eq!(entry["origin"], origin, "origin of `{name}`");
            assert!(
                entry["methods"].as_array().is_some_and(|m| !m.is_empty()),
                "`{name}` lists no method"
            );
            assert!(
                entry["when"].as_str().is_some_and(|c| !c.is_empty()),
                "`{name}` has no `when`"
            );
        }
    }
}
