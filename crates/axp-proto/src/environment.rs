//! Environment profile wire-protocol payload types (RFC 0006).
use serde::{Deserialize, Serialize};

use crate::{Capability, EnforcementTier, EnvironmentId, ErrorDetail, GrantReport, SessionId};

/// Environment guarantee: processes in the environment cannot see, signal, or
/// trace host processes or processes of other environments.
pub const GUARANTEE_ENV_PROCESS_ISOLATION: &str = "env.process_isolation";
/// Environment guarantee: filesystem access to the host is confined to the
/// granted shares.
pub const GUARANTEE_ENV_HOST_FS_SCOPE: &str = "env.host_fs_scope";
/// Environment guarantee: processes in the environment cannot reach host IPC
/// endpoints.
pub const GUARANTEE_ENV_HOST_IPC_NONE: &str = "env.host_ipc_none";
/// Environment guarantee: processes in the environment have no direct host
/// network access.
pub const GUARANTEE_ENV_NETWORK_NONE: &str = "env.network_none";
/// Environment guarantee: the environment runs on a kernel separate from the
/// host kernel.
pub const GUARANTEE_ENV_KERNEL_ISOLATION: &str = "env.kernel_isolation";

fn default_true() -> bool {
    true
}

/// Lifecycle state of an environment.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "rkyv", allow(unsafe_code))]
#[cfg_attr(
    feature = "rkyv",
    derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)
)]
#[serde(rename_all = "snake_case")]
pub enum EnvironmentState {
    /// Environment is being provisioned.
    Creating,
    /// Environment is running and ready.
    Running,
    /// Environment provisioning or execution failed.
    Failed,
    /// Environment is being torn down.
    Removing,
    /// Environment has been removed.
    Removed,
}

/// Reason an environment was removed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "rkyv", allow(unsafe_code))]
#[cfg_attr(
    feature = "rkyv",
    derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)
)]
#[serde(rename_all = "snake_case")]
pub enum EnvironmentRemoveReason {
    /// Removed explicitly by a client request.
    Client,
    /// Owning session ended.
    OwnerEnded,
    /// Removed by the host runtime.
    Host,
}

/// Environment operation audited on denial.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "rkyv", allow(unsafe_code))]
#[cfg_attr(
    feature = "rkyv",
    derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)
)]
#[serde(rename_all = "snake_case")]
pub enum EnvironmentOperation {
    /// Create an environment.
    Create,
    /// Bind a session or job to an environment.
    Bind,
    /// Observe environment status or list environments.
    Observe,
    /// Remove an environment.
    Remove,
}

/// Resource limits enforced on an environment.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "rkyv", allow(unsafe_code))]
#[cfg_attr(
    feature = "rkyv",
    derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)
)]
pub struct EnvironmentLimits {
    /// CPU count limit.
    pub cpus: u32,
    /// Memory limit in bytes.
    pub memory_bytes: u64,
    /// Process/PID limit.
    pub pids: u32,
    /// Disk limit in bytes, or `None` (`null` on wire) when unenforced.
    pub disk_bytes: Option<u64>,
}

/// Metadata describing an available environment template.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "rkyv", allow(unsafe_code))]
#[cfg_attr(
    feature = "rkyv",
    derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)
)]
pub struct EnvironmentTemplateInfo {
    /// Template name.
    pub name: String,
    /// Human-readable description of the template.
    #[serde(default)]
    pub description: String,
    /// Enforcement tier provided by this template.
    pub tier: EnforcementTier,
    /// Guarantees provided by this template.
    #[serde(default)]
    pub guarantees: Vec<String>,
    /// Maximum capabilities allowed for environments created from this template.
    #[serde(default)]
    pub max_capabilities: Vec<Capability>,
    /// Whether host-managed environments from this template survive runtime restart.
    #[serde(default = "default_true")]
    pub survives_restart: bool,
    /// Whether host directory shares are supported for this template.
    #[serde(default = "default_true")]
    pub shares_supported: bool,
}

/// Status report for an environment.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "rkyv", allow(unsafe_code))]
#[cfg_attr(
    feature = "rkyv",
    derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)
)]
pub struct EnvironmentReport {
    /// Opaque environment identifier.
    pub environment_id: EnvironmentId,
    /// Monotonic generation counter for this environment.
    pub generation: u64,
    /// Template name used to create this environment.
    pub template: String,
    /// Current lifecycle state.
    pub state: EnvironmentState,
    /// Owning session identifier, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_session_id: Option<SessionId>,
    /// Whether the host manages this environment's lifecycle.
    pub host_managed: bool,
    /// Enforcement tier of this environment.
    pub tier: EnforcementTier,
    /// Capability grants active in this environment.
    #[serde(default)]
    pub grants: Vec<GrantReport>,
    /// Guarantees provided by this environment.
    #[serde(default)]
    pub guarantees: Vec<String>,
    /// Execution targets or runtimes this environment runs inside.
    #[serde(default)]
    pub runs_inside: Vec<String>,
    /// Resource limits enforced on this environment.
    pub limits: EnvironmentLimits,
    /// Creation timestamp in milliseconds since Unix epoch.
    pub created_at_millis: u64,
    /// Terminal or provisioning error detail, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<ErrorDetail>,
}

/// `environment.create` request.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "rkyv", allow(unsafe_code))]
#[cfg_attr(
    feature = "rkyv",
    derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)
)]
pub struct EnvironmentCreateRequest {
    pub session_id: SessionId,
    #[serde(default)]
    pub cap_token: String,
    pub template: String,
    #[serde(default)]
    pub capabilities: Vec<Capability>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub required_guarantees: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub idempotency_key: Option<String>,
}

impl std::fmt::Debug for EnvironmentCreateRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EnvironmentCreateRequest")
            .field("session_id", &self.session_id)
            .field("cap_token", &"[REDACTED]")
            .field("template", &self.template)
            .field("capabilities", &self.capabilities)
            .field("required_guarantees", &self.required_guarantees)
            .field("idempotency_key", &self.idempotency_key)
            .finish()
    }
}

/// `environment.status` request.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "rkyv", allow(unsafe_code))]
#[cfg_attr(
    feature = "rkyv",
    derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)
)]
pub struct EnvironmentStatusRequest {
    pub session_id: SessionId,
    #[serde(default)]
    pub cap_token: String,
    pub environment_id: EnvironmentId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wait_ms: Option<u64>,
}

impl std::fmt::Debug for EnvironmentStatusRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EnvironmentStatusRequest")
            .field("session_id", &self.session_id)
            .field("cap_token", &"[REDACTED]")
            .field("environment_id", &self.environment_id)
            .field("wait_ms", &self.wait_ms)
            .finish()
    }
}

/// `environment.list` request.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "rkyv", allow(unsafe_code))]
#[cfg_attr(
    feature = "rkyv",
    derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)
)]
pub struct EnvironmentListRequest {
    pub session_id: SessionId,
    #[serde(default)]
    pub cap_token: String,
}

impl std::fmt::Debug for EnvironmentListRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EnvironmentListRequest")
            .field("session_id", &self.session_id)
            .field("cap_token", &"[REDACTED]")
            .finish()
    }
}

/// `environment.remove` request.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "rkyv", allow(unsafe_code))]
#[cfg_attr(
    feature = "rkyv",
    derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)
)]
pub struct EnvironmentRemoveRequest {
    pub session_id: SessionId,
    #[serde(default)]
    pub cap_token: String,
    pub environment_id: EnvironmentId,
}

impl std::fmt::Debug for EnvironmentRemoveRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EnvironmentRemoveRequest")
            .field("session_id", &self.session_id)
            .field("cap_token", &"[REDACTED]")
            .field("environment_id", &self.environment_id)
            .finish()
    }
}

/// `environment.create` response.
pub type EnvironmentCreateResponse = EnvironmentReport;

/// `environment.status` response.
pub type EnvironmentStatusResponse = EnvironmentReport;

/// `environment.remove` response.
pub type EnvironmentRemoveResponse = EnvironmentReport;

/// `environment.list` response.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "rkyv", allow(unsafe_code))]
#[cfg_attr(
    feature = "rkyv",
    derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)
)]
pub struct EnvironmentListResponse {
    #[serde(default)]
    pub environments: Vec<EnvironmentReport>,
    #[serde(default)]
    pub templates: Vec<EnvironmentTemplateInfo>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{EnforcedBy, ErrorKind};

    #[test]
    fn environment_enums_serialize_snake_case() {
        for (state, expected) in [
            (EnvironmentState::Creating, r#""creating""#),
            (EnvironmentState::Running, r#""running""#),
            (EnvironmentState::Failed, r#""failed""#),
            (EnvironmentState::Removing, r#""removing""#),
            (EnvironmentState::Removed, r#""removed""#),
        ] {
            let json = serde_json::to_string(&state).unwrap();
            assert_eq!(json, expected);
            let back: EnvironmentState = serde_json::from_str(&json).unwrap();
            assert_eq!(back, state);
        }

        for (reason, expected) in [
            (EnvironmentRemoveReason::Client, r#""client""#),
            (EnvironmentRemoveReason::OwnerEnded, r#""owner_ended""#),
            (EnvironmentRemoveReason::Host, r#""host""#),
        ] {
            let json = serde_json::to_string(&reason).unwrap();
            assert_eq!(json, expected);
            let back: EnvironmentRemoveReason = serde_json::from_str(&json).unwrap();
            assert_eq!(back, reason);
        }

        for (op, expected) in [
            (EnvironmentOperation::Create, r#""create""#),
            (EnvironmentOperation::Bind, r#""bind""#),
            (EnvironmentOperation::Observe, r#""observe""#),
            (EnvironmentOperation::Remove, r#""remove""#),
        ] {
            let json = serde_json::to_string(&op).unwrap();
            assert_eq!(json, expected);
            let back: EnvironmentOperation = serde_json::from_str(&json).unwrap();
            assert_eq!(back, op);
        }
    }

    #[test]
    fn environment_limits_serializes_none_disk_bytes_as_null() {
        let limits = EnvironmentLimits {
            cpus: 4,
            memory_bytes: 4_294_967_296,
            pids: 256,
            disk_bytes: None,
        };
        let val = serde_json::to_value(&limits).unwrap();
        assert!(val.get("disk_bytes").is_some());
        assert!(val["disk_bytes"].is_null());
        let back: EnvironmentLimits = serde_json::from_value(val).unwrap();
        assert_eq!(back, limits);
    }

    #[test]
    fn cap_token_is_redacted_in_debug() {
        let secret = "super-secret-token";

        let create_req = EnvironmentCreateRequest {
            session_id: SessionId("s_1".into()),
            cap_token: secret.into(),
            template: "rust-dev".into(),
            capabilities: vec![Capability("fs.read(/proj)".into())],
            required_guarantees: Some(vec!["network_isolated".into()]),
            idempotency_key: Some("idem_1".into()),
        };
        let s = format!("{create_req:?}");
        assert!(!s.contains(secret));
        assert!(s.contains("[REDACTED]"));

        let status_req = EnvironmentStatusRequest {
            session_id: SessionId("s_1".into()),
            cap_token: secret.into(),
            environment_id: EnvironmentId("env_1".into()),
            wait_ms: Some(1000),
        };
        let s = format!("{status_req:?}");
        assert!(!s.contains(secret));
        assert!(s.contains("[REDACTED]"));

        let list_req = EnvironmentListRequest {
            session_id: SessionId("s_1".into()),
            cap_token: secret.into(),
        };
        let s = format!("{list_req:?}");
        assert!(!s.contains(secret));
        assert!(s.contains("[REDACTED]"));

        let remove_req = EnvironmentRemoveRequest {
            session_id: SessionId("s_1".into()),
            cap_token: secret.into(),
            environment_id: EnvironmentId("env_1".into()),
        };
        let s = format!("{remove_req:?}");
        assert!(!s.contains(secret));
        assert!(s.contains("[REDACTED]"));
    }

    #[test]
    fn environment_report_round_trips_with_and_without_error() {
        let report = EnvironmentReport {
            environment_id: EnvironmentId("env_1".into()),
            generation: 1,
            template: "rust-dev".into(),
            state: EnvironmentState::Running,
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
            limits: EnvironmentLimits {
                cpus: 2,
                memory_bytes: 1_073_741_824,
                pids: 128,
                disk_bytes: Some(10_737_418_240),
            },
            created_at_millis: 1_700_000_000_000,
            error: None,
        };
        let val = serde_json::to_value(&report).unwrap();
        assert!(val.get("error").is_none());
        let back: EnvironmentReport = serde_json::from_value(val).unwrap();
        assert_eq!(back, report);

        let failed = EnvironmentReport {
            state: EnvironmentState::Failed,
            error: Some(ErrorDetail {
                kind: ErrorKind::Internal,
                retryable: false,
                retry_after_ms: None,
                field_path: None,
                details: None,
            }),
            ..report
        };
        let json = serde_json::to_string(&failed).unwrap();
        let failed_back: EnvironmentReport = serde_json::from_str(&json).unwrap();
        assert_eq!(failed_back, failed);
    }
}
