//! Transport-layer error type and mapping to JSON-RPC error objects.

use crate::jsonrpc::{
    CONFLICT, DENIED, INTERNAL_ERROR, INVALID_PARAMS, JsonRpcError, NOT_FOUND, NOT_IMPLEMENTED,
    PARSE_ERROR, UNAUTHORIZED,
};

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
}

impl TransportError {
    /// Map this error to a structured [`axp_proto::ErrorDetail`].
    pub fn to_error_detail(&self) -> axp_proto::ErrorDetail {
        use axp_core::Error as CoreError;
        use axp_proto::{ErrorDetail, ErrorKind};

        match self {
            TransportError::Parse(_) | TransportError::InvalidParams(_) => ErrorDetail {
                kind: ErrorKind::InvalidParams,
                retryable: false,
                retry_after_ms: None,
                field_path: None,
                details: None,
            },
            TransportError::Unauthorized => ErrorDetail {
                kind: ErrorKind::Unauthorized,
                retryable: false,
                retry_after_ms: None,
                field_path: None,
                details: None,
            },
            TransportError::PolicyDenied(_) => ErrorDetail {
                kind: ErrorKind::Forbidden,
                retryable: false,
                retry_after_ms: None,
                field_path: None,
                details: None,
            },
            TransportError::Internal(_) => ErrorDetail {
                kind: ErrorKind::Internal,
                retryable: false,
                retry_after_ms: None,
                field_path: None,
                details: None,
            },
            TransportError::Runtime(core_err) => match core_err {
                CoreError::SessionNotFound(_)
                | CoreError::JobNotFound(_)
                | CoreError::CapabilityNotFound { .. }
                | CoreError::ApprovalNotFound { .. }
                | CoreError::StateNotFound { .. }
                | CoreError::ChannelNotFound { .. } => ErrorDetail {
                    kind: ErrorKind::InvalidParams,
                    retryable: false,
                    retry_after_ms: None,
                    field_path: None,
                    details: Some(serde_json::json!({ "reason": "not_found" })),
                },
                CoreError::RevisionConflict { expected, current } => ErrorDetail {
                    kind: ErrorKind::Conflict,
                    retryable: true,
                    retry_after_ms: None,
                    field_path: None,
                    details: Some(serde_json::json!({
                        "reason": "revision_conflict",
                        "expected": expected,
                        "current": current,
                    })),
                },
                CoreError::CapabilityDenied { required } => ErrorDetail {
                    kind: ErrorKind::Forbidden,
                    retryable: false,
                    retry_after_ms: None,
                    field_path: None,
                    details: Some(serde_json::json!({ "required": required })),
                },
                CoreError::NotImplemented(_) => ErrorDetail {
                    kind: ErrorKind::InvalidParams,
                    retryable: false,
                    retry_after_ms: None,
                    field_path: None,
                    details: Some(serde_json::json!({ "reason": "not_implemented" })),
                },
                CoreError::SchemaValidation { field_path, .. } => ErrorDetail {
                    kind: ErrorKind::InvalidParams,
                    retryable: false,
                    retry_after_ms: None,
                    field_path: Some(field_path.clone()),
                    details: None,
                },
                CoreError::UnsupportedProtocolVersion { .. } => ErrorDetail {
                    kind: ErrorKind::InvalidParams,
                    retryable: false,
                    retry_after_ms: None,
                    field_path: None,
                    details: Some(serde_json::json!({ "reason": "unsupported_protocol_version" })),
                },
                CoreError::VersionFieldMismatch { .. } => ErrorDetail {
                    kind: ErrorKind::InvalidParams,
                    retryable: false,
                    retry_after_ms: None,
                    field_path: None,
                    details: Some(serde_json::json!({ "reason": "version_field_mismatch" })),
                },
                CoreError::ProfileUnavailable { missing } => ErrorDetail {
                    kind: ErrorKind::InvalidParams,
                    retryable: false,
                    retry_after_ms: None,
                    field_path: None,
                    details: Some(serde_json::json!({
                        "reason": "profile_unavailable",
                        "missing": missing,
                    })),
                },
                CoreError::ResourceUnavailable { .. } => ErrorDetail {
                    kind: ErrorKind::Conflict,
                    retryable: false,
                    retry_after_ms: None,
                    field_path: None,
                    details: Some(serde_json::json!({ "reason": "resource_unavailable" })),
                },
                CoreError::KeeperNotReady { .. } => ErrorDetail {
                    kind: ErrorKind::Conflict,
                    retryable: true,
                    retry_after_ms: None,
                    field_path: None,
                    details: Some(serde_json::json!({ "reason": "resource_unavailable" })),
                },
                CoreError::ResourceKindUnsupported { .. } => ErrorDetail {
                    kind: ErrorKind::InvalidParams,
                    retryable: false,
                    retry_after_ms: None,
                    field_path: None,
                    details: Some(serde_json::json!({ "reason": "resource_kind_unsupported" })),
                },
                CoreError::ResourceLimit { limit, .. } => ErrorDetail {
                    kind: ErrorKind::InvalidParams,
                    retryable: false,
                    retry_after_ms: None,
                    field_path: None,
                    details: Some(serde_json::json!({
                        "reason": "resource_limit",
                        "limit": limit,
                    })),
                },
                CoreError::WorkspaceRequired => ErrorDetail {
                    kind: ErrorKind::InvalidParams,
                    retryable: false,
                    retry_after_ms: None,
                    field_path: None,
                    details: Some(serde_json::json!({ "reason": "workspace_required" })),
                },
                CoreError::DelegationWidens { uncovered, .. } => ErrorDetail {
                    kind: ErrorKind::Forbidden,
                    retryable: false,
                    retry_after_ms: None,
                    field_path: None,
                    details: Some(match uncovered {
                        Some(uncovered) => serde_json::json!({
                            "reason": "delegation_widens",
                            "uncovered": uncovered,
                        }),
                        None => serde_json::json!({ "reason": "delegation_widens" }),
                    }),
                },
                CoreError::GrantUnenforced {
                    cause,
                    path,
                    message,
                    ..
                } => {
                    let mut map = serde_json::Map::new();
                    map.insert(
                        "reason".to_owned(),
                        serde_json::Value::String("grant_unenforced".to_owned()),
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
                    ErrorDetail {
                        kind: ErrorKind::Forbidden,
                        retryable: false,
                        retry_after_ms: None,
                        field_path: None,
                        details: Some(serde_json::Value::Object(map)),
                    }
                }
                CoreError::PathReserved { .. } => ErrorDetail {
                    kind: ErrorKind::InvalidParams,
                    retryable: false,
                    retry_after_ms: None,
                    field_path: None,
                    details: Some(serde_json::json!({ "reason": "path_reserved" })),
                },
                CoreError::BatchProgram { .. } => ErrorDetail {
                    kind: ErrorKind::InvalidParams,
                    retryable: false,
                    retry_after_ms: None,
                    field_path: None,
                    details: Some(serde_json::json!({ "reason": "batch_program" })),
                },
                CoreError::CommandMultiline => ErrorDetail {
                    kind: ErrorKind::InvalidParams,
                    retryable: false,
                    retry_after_ms: None,
                    field_path: None,
                    details: Some(serde_json::json!({ "reason": "command_multiline" })),
                },
                CoreError::CommandTooLong { .. } => ErrorDetail {
                    kind: ErrorKind::InvalidParams,
                    retryable: false,
                    retry_after_ms: None,
                    field_path: None,
                    details: Some(serde_json::json!({ "reason": "command_too_long" })),
                },
                CoreError::ProgramNotFound { .. } => ErrorDetail {
                    kind: ErrorKind::InvalidParams,
                    retryable: false,
                    retry_after_ms: None,
                    field_path: None,
                    details: Some(serde_json::json!({ "reason": "program_not_found" })),
                },
                CoreError::GrantUnimplemented { .. } => ErrorDetail {
                    kind: ErrorKind::Forbidden,
                    retryable: false,
                    retry_after_ms: None,
                    field_path: None,
                    details: Some(serde_json::json!({ "reason": "grant_unimplemented" })),
                },
                CoreError::GuaranteeUnavailable { missing } => ErrorDetail {
                    kind: ErrorKind::Forbidden,
                    retryable: false,
                    retry_after_ms: None,
                    field_path: None,
                    details: Some(serde_json::json!({
                        "reason": "guarantee_unavailable",
                        "missing": missing,
                    })),
                },
                CoreError::IdempotencyConflict => ErrorDetail {
                    kind: ErrorKind::Conflict,
                    retryable: false,
                    retry_after_ms: None,
                    field_path: None,
                    details: Some(serde_json::json!({ "reason": "idempotency_conflict" })),
                },
                CoreError::ReplayGap {
                    earliest_seq,
                    latest_seq,
                } => ErrorDetail {
                    kind: ErrorKind::Conflict,
                    retryable: false,
                    retry_after_ms: None,
                    field_path: None,
                    details: Some(serde_json::json!({
                        "reason": "replay_gap",
                        "earliest_seq": earliest_seq,
                        "latest_seq": latest_seq,
                    })),
                },
                CoreError::ChannelKindUnsupported { kind } => ErrorDetail {
                    kind: ErrorKind::InvalidParams,
                    retryable: false,
                    retry_after_ms: None,
                    field_path: None,
                    details: Some(serde_json::json!({
                        "reason": "channel_kind_unsupported",
                        "kind": kind,
                    })),
                },
                CoreError::BindingUnsupported { .. } => ErrorDetail {
                    kind: ErrorKind::InvalidParams,
                    retryable: false,
                    retry_after_ms: None,
                    field_path: None,
                    details: Some(serde_json::json!({ "reason": "binding_unsupported" })),
                },
                CoreError::ChannelControllerBusy {
                    attached_at_millis,
                    lease,
                    ..
                } => {
                    let mut details = serde_json::json!({
                        "reason": "channel_controller_busy",
                        "attached_at_millis": attached_at_millis,
                    });
                    if let Some(lease) = lease
                        && let Some(obj) = details.as_object_mut()
                    {
                        obj.insert("lease".into(), serde_json::json!(lease));
                    }
                    ErrorDetail {
                        kind: ErrorKind::Conflict,
                        retryable: false,
                        retry_after_ms: None,
                        field_path: None,
                        details: Some(details),
                    }
                }
                CoreError::LeaseNotHeld { .. } => ErrorDetail {
                    kind: ErrorKind::Conflict,
                    retryable: false,
                    retry_after_ms: None,
                    field_path: None,
                    details: Some(serde_json::json!({ "reason": "lease_not_held" })),
                },
                CoreError::LeaseUnsupported { .. } => ErrorDetail {
                    kind: ErrorKind::InvalidParams,
                    retryable: false,
                    retry_after_ms: None,
                    field_path: None,
                    details: Some(serde_json::json!({ "reason": "lease_unsupported" })),
                },
                CoreError::LeaseNotFound { .. } => ErrorDetail {
                    kind: ErrorKind::InvalidParams,
                    retryable: false,
                    retry_after_ms: None,
                    field_path: None,
                    details: Some(serde_json::json!({ "reason": "not_found" })),
                },
                CoreError::ChannelClosed { .. } => ErrorDetail {
                    kind: ErrorKind::Conflict,
                    retryable: false,
                    retry_after_ms: None,
                    field_path: None,
                    details: Some(serde_json::json!({ "reason": "channel_closed" })),
                },
                CoreError::InvalidWorkspace { .. }
                | CoreError::CapabilityParse { .. }
                | CoreError::InvalidCodePayload { .. }
                | CoreError::WorkspaceViolation { .. }
                | CoreError::InvalidPagination { .. }
                | CoreError::InvalidParams { .. } => ErrorDetail {
                    kind: ErrorKind::InvalidParams,
                    retryable: false,
                    retry_after_ms: None,
                    field_path: None,
                    details: None,
                },
                CoreError::EnvironmentTemplateUnknown { .. } => ErrorDetail {
                    kind: ErrorKind::InvalidParams,
                    retryable: false,
                    retry_after_ms: None,
                    field_path: None,
                    details: Some(serde_json::json!({ "reason": "environment_template_unknown" })),
                },
                CoreError::EnvironmentGrantClass { .. } => ErrorDetail {
                    kind: ErrorKind::InvalidParams,
                    retryable: false,
                    retry_after_ms: None,
                    field_path: None,
                    details: Some(serde_json::json!({ "reason": "environment_grant_class" })),
                },
                CoreError::EnvironmentPathReserved { .. } => ErrorDetail {
                    kind: ErrorKind::InvalidParams,
                    retryable: false,
                    retry_after_ms: None,
                    field_path: None,
                    details: Some(serde_json::json!({ "reason": "environment_path_reserved" })),
                },
                CoreError::EnvironmentShareInvalid { cause, .. } => ErrorDetail {
                    kind: ErrorKind::InvalidParams,
                    retryable: false,
                    retry_after_ms: None,
                    field_path: None,
                    details: Some(serde_json::json!({
                        "reason": "environment_share_invalid",
                        "cause": cause,
                    })),
                },
                CoreError::EnvironmentWriteWithoutRead { .. } => ErrorDetail {
                    kind: ErrorKind::InvalidParams,
                    retryable: false,
                    retry_after_ms: None,
                    field_path: None,
                    details: Some(
                        serde_json::json!({ "reason": "environment_write_without_read" }),
                    ),
                },
                CoreError::EnvironmentCwdInvalid { .. } => ErrorDetail {
                    kind: ErrorKind::InvalidParams,
                    retryable: false,
                    retry_after_ms: None,
                    field_path: None,
                    details: Some(serde_json::json!({ "reason": "environment_cwd_invalid" })),
                },
                CoreError::EnvironmentTierMismatch { .. } => ErrorDetail {
                    kind: ErrorKind::InvalidParams,
                    retryable: false,
                    retry_after_ms: None,
                    field_path: None,
                    details: Some(serde_json::json!({ "reason": "environment_tier_mismatch" })),
                },
                CoreError::EnvironmentRequired => ErrorDetail {
                    kind: ErrorKind::InvalidParams,
                    retryable: false,
                    retry_after_ms: None,
                    field_path: None,
                    details: Some(serde_json::json!({ "reason": "environment_required" })),
                },
                CoreError::EnvironmentJobUnsupported { .. } => ErrorDetail {
                    kind: ErrorKind::InvalidParams,
                    retryable: false,
                    retry_after_ms: None,
                    field_path: None,
                    details: Some(serde_json::json!({ "reason": "environment_job_unsupported" })),
                },
                CoreError::EnvironmentGrantMismatch { uncovered } => ErrorDetail {
                    kind: ErrorKind::Forbidden,
                    retryable: false,
                    retry_after_ms: None,
                    field_path: None,
                    details: Some(match uncovered {
                        Some(uncovered) => serde_json::json!({
                            "reason": "environment_grant_mismatch",
                            "uncovered": uncovered,
                        }),
                        None => serde_json::json!({
                            "reason": "environment_grant_mismatch",
                        }),
                    }),
                },
                CoreError::EnvironmentPolicyDenied { .. } => ErrorDetail {
                    kind: ErrorKind::Forbidden,
                    retryable: false,
                    retry_after_ms: None,
                    field_path: None,
                    details: Some(serde_json::json!({ "reason": "environment_policy_denied" })),
                },
                CoreError::EnvironmentHostManaged { .. } => ErrorDetail {
                    kind: ErrorKind::Forbidden,
                    retryable: false,
                    retry_after_ms: None,
                    field_path: None,
                    details: Some(serde_json::json!({ "reason": "environment_host_managed" })),
                },
                CoreError::EnvironmentBackendUnavailable { cause, .. } => {
                    let details = match cause {
                        Some(c) => serde_json::json!({
                            "reason": "environment_backend_unavailable",
                            "cause": c,
                        }),
                        None => serde_json::json!({
                            "reason": "environment_backend_unavailable",
                        }),
                    };
                    ErrorDetail {
                        kind: ErrorKind::Forbidden,
                        retryable: false,
                        retry_after_ms: None,
                        field_path: None,
                        details: Some(details),
                    }
                }
                CoreError::EnvironmentNotReady { .. } => ErrorDetail {
                    kind: ErrorKind::Conflict,
                    retryable: false,
                    retry_after_ms: None,
                    field_path: None,
                    details: Some(serde_json::json!({ "reason": "environment_not_ready" })),
                },
                CoreError::EnvironmentNotFound { .. } => ErrorDetail {
                    kind: ErrorKind::InvalidParams,
                    retryable: false,
                    retry_after_ms: None,
                    field_path: None,
                    details: Some(serde_json::json!({ "reason": "not_found" })),
                },
                CoreError::EnvironmentValidationFailed { check, .. } => ErrorDetail {
                    kind: ErrorKind::Internal,
                    retryable: false,
                    retry_after_ms: None,
                    field_path: None,
                    details: Some(serde_json::json!({
                        "reason": "environment_validation_failed",
                        "check": check,
                    })),
                },
                CoreError::EnvironmentAgentProtocol { .. } => ErrorDetail {
                    kind: ErrorKind::Internal,
                    retryable: false,
                    retry_after_ms: None,
                    field_path: None,
                    details: Some(serde_json::json!({ "reason": "environment_agent_protocol" })),
                },
                _ => ErrorDetail {
                    kind: ErrorKind::Internal,
                    retryable: false,
                    retry_after_ms: None,
                    field_path: None,
                    details: None,
                },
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

                CoreError::DelegationWidens { .. }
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
}
