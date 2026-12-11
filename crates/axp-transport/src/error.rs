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
                | CoreError::StateNotFound { .. } => ErrorDetail {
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
                | CoreError::StateNotFound { .. } => NOT_FOUND,

                CoreError::RevisionConflict { .. } => CONFLICT,

                CoreError::CapabilityDenied { .. } => DENIED,

                CoreError::NotImplemented(_) => NOT_IMPLEMENTED,

                CoreError::InvalidWorkspace { .. }
                | CoreError::CapabilityParse { .. }
                | CoreError::InvalidCodePayload { .. }
                | CoreError::WorkspaceViolation { .. }
                | CoreError::SchemaValidation { .. }
                | CoreError::InvalidPagination { .. }
                | CoreError::InvalidParams { .. } => INVALID_PARAMS,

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
        DENIED, INTERNAL_ERROR, INVALID_PARAMS, NOT_FOUND, NOT_IMPLEMENTED, PARSE_ERROR,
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
}
