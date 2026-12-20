//! Session lifecycle request, response, and audit event types.
use serde::{Deserialize, Serialize};

use crate::{ApprovalDecision, Capability, EnforcementTier, JobId, JobStatusProto, SessionId};
#[cfg(feature = "preview")]
use crate::{
    ChannelCloseReason, ChannelId, ChannelRole, LeaseActor, LeaseEndReason, LeaseId, LeaseMode,
    LeaseOrigin, LeasePassReason,
};
use std::collections::BTreeMap;

/// Reference to a session-bound resource (v0.2+).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "rkyv", allow(unsafe_code))]
#[cfg_attr(
    feature = "rkyv",
    derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)
)]
#[non_exhaustive]
pub struct ResourceRef {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    pub kind: String,
    pub id: String,
}

impl ResourceRef {
    #[must_use]
    pub fn new(kind: impl Into<String>, id: impl Into<String>) -> Self {
        Self {
            host: None,
            kind: kind.into(),
            id: id.into(),
        }
    }

    #[must_use]
    pub fn with_host(mut self, host: impl Into<String>) -> Self {
        self.host = Some(host.into());
        self
    }

    /// Convenience constructor for a local workspace resource reference.
    #[must_use]
    pub fn workspace(id: impl Into<String>) -> Self {
        Self {
            host: None,
            kind: "workspace".to_owned(),
            id: id.into(),
        }
    }

    /// Convenience constructor for a local environment resource reference.
    #[must_use]
    pub fn environment(id: impl Into<String>) -> Self {
        Self {
            host: None,
            kind: "environment".to_owned(),
            id: id.into(),
        }
    }
}

/// Negotiated protocol profile version and optional capabilities (v0.2+).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "rkyv", allow(unsafe_code))]
#[cfg_attr(
    feature = "rkyv",
    derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)
)]
#[non_exhaustive]
pub struct NegotiatedProfile {
    pub version: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub optional: Vec<String>,
}

impl NegotiatedProfile {
    #[must_use]
    pub fn new(version: impl Into<String>) -> Self {
        Self {
            version: version.into(),
            optional: Vec::new(),
        }
    }

    #[must_use]
    pub fn with_optional(mut self, optional: Vec<String>) -> Self {
        self.optional = optional;
        self
    }
}

/// Enforcement mechanism backing a capability grant (v0.2+).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "rkyv", allow(unsafe_code))]
#[cfg_attr(
    feature = "rkyv",
    derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)
)]
#[non_exhaustive]
#[serde(rename_all = "snake_case")]
pub enum EnforcedBy {
    Runtime,
    Os,
    Provider,
    None,
    /// Unrecognized enforcement authority from a newer protocol version.
    #[serde(other)]
    Unknown,
}

/// Per-grant enforcement and guarantee report (v0.2+).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "rkyv", allow(unsafe_code))]
#[cfg_attr(
    feature = "rkyv",
    derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)
)]
#[non_exhaustive]
pub struct GrantReport {
    pub grant: Capability,
    pub enforced_by: EnforcedBy,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub guarantees: Vec<String>,
}

impl GrantReport {
    #[must_use]
    pub fn new(grant: Capability, enforced_by: EnforcedBy) -> Self {
        Self {
            grant,
            enforced_by,
            guarantees: Vec::new(),
        }
    }

    #[must_use]
    pub fn with_guarantees(mut self, guarantees: Vec<String>) -> Self {
        self.guarantees = guarantees;
        self
    }
}

/// Session lifecycle metadata reported on `session.open` (v0.2+).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "rkyv", allow(unsafe_code))]
#[cfg_attr(
    feature = "rkyv",
    derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)
)]
#[non_exhaustive]
pub struct SessionLifecycle {
    pub durable: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub idle_timeout_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reattach_running: Option<bool>,
}

impl SessionLifecycle {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    #[must_use]
    pub fn with_durable(mut self, durable: bool) -> Self {
        self.durable = durable;
        self
    }

    #[must_use]
    pub fn with_idle_timeout_ms(mut self, idle_timeout_ms: u64) -> Self {
        self.idle_timeout_ms = Some(idle_timeout_ms);
        self
    }

    #[must_use]
    pub fn with_reattach_running(mut self, reattach_running: bool) -> Self {
        self.reattach_running = Some(reattach_running);
        self
    }
}

/// `session.open` request: open an isolated session over a workspace at a declared tier.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "rkyv", allow(unsafe_code))]
#[cfg_attr(
    feature = "rkyv",
    derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)
)]
#[non_exhaustive]
pub struct SessionOpenRequest {
    /// Filesystem path to the isolated workspace root; when omitted, uses server default if configured.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workspace: Option<String>,
    /// Requested sandbox enforcement tier; when omitted, uses server default if configured.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::tier::deserialize_request_tier"
    )]
    pub sandbox_tier: Option<EnforcementTier>,
    /// Requested capability grants (least-privilege, attenuable).
    ///
    /// `None` (omitted on the wire) uses server-configured default capabilities when present,
    /// otherwise empty grants. `Some(vec![])` explicitly requests zero capabilities and NEVER
    /// substitutes server defaults.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub capabilities: Option<Vec<Capability>>,
    /// Optional AXP protocol version requested by the client.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protocol_version: Option<String>,
    /// Optional v0.1 feature identifiers requested by the client.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub features: Vec<String>,
    /// Optional v0.2 resource references requested by the client.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resources: Option<Vec<ResourceRef>>,
    /// Optional v0.2 profile map (`profile_name -> versions`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profiles: Option<BTreeMap<String, Vec<String>>>,
    /// Optional v0.2 required profile names.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub required_profiles: Option<Vec<String>>,
    /// Optional v0.2 required guarantee identifiers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub required_guarantees: Option<Vec<String>>,
}

impl SessionOpenRequest {
    /// Convenience constructor for explicit workspace, tier, and capability grants.
    #[must_use]
    pub fn new(
        workspace: impl Into<String>,
        sandbox_tier: EnforcementTier,
        capabilities: Vec<Capability>,
    ) -> Self {
        Self {
            workspace: Some(workspace.into()),
            sandbox_tier: Some(sandbox_tier),
            capabilities: Some(capabilities),
            protocol_version: None,
            features: Vec::new(),
            resources: None,
            profiles: None,
            required_profiles: None,
            required_guarantees: None,
        }
    }

    /// Convenience constructor for a v0.2.0 `session.open` request.
    #[must_use]
    pub fn v0_2() -> Self {
        Self {
            protocol_version: Some(crate::PROTOCOL_VERSION_0_2.to_owned()),
            ..Self::default()
        }
    }

    /// Convenience constructor for a v1.0.0 `session.open` request.
    #[must_use]
    pub fn v1_0() -> Self {
        Self {
            protocol_version: Some(crate::PROTOCOL_VERSION_1_0.to_owned()),
            ..Self::default()
        }
    }

    /// Sets `workspace`.
    #[must_use]
    pub fn with_workspace(mut self, workspace: impl Into<String>) -> Self {
        self.workspace = Some(workspace.into());
        self
    }

    /// Sets `protocol_version`.
    #[must_use]
    pub fn with_protocol_version(mut self, protocol_version: impl Into<String>) -> Self {
        self.protocol_version = Some(protocol_version.into());
        self
    }

    /// Sets `features`.
    #[must_use]
    pub fn with_features(mut self, features: Vec<String>) -> Self {
        self.features = features;
        self
    }

    /// Sets `sandbox_tier`.
    #[must_use]
    pub fn with_sandbox_tier(mut self, tier: EnforcementTier) -> Self {
        self.sandbox_tier = Some(tier);
        self
    }

    /// Sets `capabilities`.
    #[must_use]
    pub fn with_capabilities(mut self, capabilities: Vec<Capability>) -> Self {
        self.capabilities = Some(capabilities);
        self
    }

    /// Sets `resources`.
    #[must_use]
    pub fn with_resources(mut self, resources: Vec<ResourceRef>) -> Self {
        self.resources = Some(resources);
        self
    }

    /// Sets `resources` to a single workspace [`ResourceRef`].
    #[must_use]
    pub fn with_workspace_resource(mut self, workspace: impl Into<String>) -> Self {
        self.resources = Some(vec![ResourceRef::workspace(workspace)]);
        self
    }

    /// Sets `profiles`.
    #[must_use]
    pub fn with_profiles(mut self, profiles: BTreeMap<String, Vec<String>>) -> Self {
        self.profiles = Some(profiles);
        self
    }

    /// Sets `required_profiles`.
    #[must_use]
    pub fn with_required_profiles(mut self, profiles: Vec<String>) -> Self {
        self.required_profiles = Some(profiles);
        self
    }

    /// Sets `required_guarantees`.
    #[must_use]
    pub fn with_required_guarantees(mut self, guarantees: Vec<String>) -> Self {
        self.required_guarantees = Some(guarantees);
        self
    }
}

/// `session.open` response.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "rkyv", allow(unsafe_code))]
#[cfg_attr(
    feature = "rkyv",
    derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)
)]
#[non_exhaustive]
pub struct SessionOpenResponse {
    /// The assigned session identifier.
    pub session_id: SessionId,
    /// The enforcement tier actually granted (may be stronger-or-equal to requested; never silently weaker).
    pub granted_tier: EnforcementTier,
    /// Opaque object-capability token for subsequent calls.
    pub cap_token: String,
    /// Negotiated AXP protocol version reported by the server.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protocol_version: Option<String>,
    /// Negotiated v0.1 feature identifiers enabled for this session.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub features: Vec<String>,
    /// Optional v0.2 host identifier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_id: Option<String>,
    /// Optional v0.2 bound resource references.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resources: Option<Vec<ResourceRef>>,
    /// Optional v0.2 negotiated profiles.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profiles: Option<BTreeMap<String, NegotiatedProfile>>,
    /// Optional v0.2 grant enforcement reports.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grants: Option<Vec<GrantReport>>,
    /// Optional v0.2 session lifecycle metadata.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lifecycle: Option<SessionLifecycle>,
}

impl SessionOpenResponse {
    #[must_use]
    pub fn new(
        session_id: SessionId,
        granted_tier: EnforcementTier,
        cap_token: impl Into<String>,
    ) -> Self {
        Self {
            session_id,
            granted_tier,
            cap_token: cap_token.into(),
            protocol_version: None,
            features: Vec::new(),
            host_id: None,
            resources: None,
            profiles: None,
            grants: None,
            lifecycle: None,
        }
    }

    #[must_use]
    pub fn with_protocol_version(mut self, protocol_version: impl Into<String>) -> Self {
        self.protocol_version = Some(protocol_version.into());
        self
    }

    #[must_use]
    pub fn with_features(mut self, features: Vec<String>) -> Self {
        self.features = features;
        self
    }

    #[must_use]
    pub fn with_host_id(mut self, host_id: impl Into<String>) -> Self {
        self.host_id = Some(host_id.into());
        self
    }

    #[must_use]
    pub fn with_resources(mut self, resources: Vec<ResourceRef>) -> Self {
        self.resources = Some(resources);
        self
    }

    #[must_use]
    pub fn with_profiles(mut self, profiles: BTreeMap<String, NegotiatedProfile>) -> Self {
        self.profiles = Some(profiles);
        self
    }

    #[must_use]
    pub fn with_grants(mut self, grants: Vec<GrantReport>) -> Self {
        self.grants = Some(grants);
        self
    }

    #[must_use]
    pub fn with_lifecycle(mut self, lifecycle: SessionLifecycle) -> Self {
        self.lifecycle = Some(lifecycle);
        self
    }
}

impl std::fmt::Debug for SessionOpenResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SessionOpenResponse")
            .field("session_id", &self.session_id)
            .field("granted_tier", &self.granted_tier)
            .field("cap_token", &"[REDACTED]")
            .field("protocol_version", &self.protocol_version)
            .field("features", &self.features)
            .field("host_id", &self.host_id)
            .field("resources", &self.resources)
            .field("profiles", &self.profiles)
            .field("grants", &self.grants)
            .field("lifecycle", &self.lifecycle)
            .finish()
    }
}

/// `session.delegate` request: mint an attenuated child session linked to a parent session.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "rkyv", allow(unsafe_code))]
#[cfg_attr(
    feature = "rkyv",
    derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)
)]
#[non_exhaustive]
pub struct SessionDelegateRequest {
    /// Parent session identifier to delegate from.
    pub session_id: SessionId,
    /// Opaque capability token proving authority over the parent session.
    pub cap_token: String,
    /// Requested capability grants for the child session (empty grants zero capabilities).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub capabilities: Vec<Capability>,
    /// Optional lifetime in seconds from delegation time (capped by parent expiration).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ttl_secs: Option<u64>,
    /// Optional override for in-process provider execution (cannot widen parent `false` to `true`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allow_in_process_providers: Option<bool>,
    /// Optional v0.2 attenuated resource references for the child session.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resources: Option<Vec<ResourceRef>>,
}

impl SessionDelegateRequest {
    #[must_use]
    pub fn new(session_id: SessionId, cap_token: impl Into<String>) -> Self {
        Self {
            session_id,
            cap_token: cap_token.into(),
            capabilities: Vec::new(),
            ttl_secs: None,
            allow_in_process_providers: None,
            resources: None,
        }
    }

    #[must_use]
    pub fn with_capabilities(mut self, capabilities: Vec<Capability>) -> Self {
        self.capabilities = capabilities;
        self
    }

    #[must_use]
    pub fn with_ttl_secs(mut self, ttl_secs: u64) -> Self {
        self.ttl_secs = Some(ttl_secs);
        self
    }

    #[must_use]
    pub fn with_allow_in_process_providers(mut self, allow: bool) -> Self {
        self.allow_in_process_providers = Some(allow);
        self
    }

    /// Sets `resources` for attenuated child delegation.
    #[must_use]
    pub fn with_resources(mut self, resources: Vec<ResourceRef>) -> Self {
        self.resources = Some(resources);
        self
    }
}

impl std::fmt::Debug for SessionDelegateRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SessionDelegateRequest")
            .field("session_id", &self.session_id)
            .field("cap_token", &"[REDACTED]")
            .field("capabilities", &self.capabilities)
            .field("ttl_secs", &self.ttl_secs)
            .field(
                "allow_in_process_providers",
                &self.allow_in_process_providers,
            )
            .field("resources", &self.resources)
            .finish()
    }
}

/// `session.delegate` response.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "rkyv", allow(unsafe_code))]
#[cfg_attr(
    feature = "rkyv",
    derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)
)]
#[non_exhaustive]
pub struct SessionDelegateResponse {
    /// The assigned child session identifier.
    pub session_id: SessionId,
    /// The enforcement tier inherited from the parent session.
    pub granted_tier: EnforcementTier,
    /// Opaque object-capability token for the delegated child session.
    pub cap_token: String,
    /// Optional v0.2 bound resource references for the child session.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resources: Option<Vec<ResourceRef>>,
    /// Optional v0.2 grant enforcement reports for the child session.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grants: Option<Vec<GrantReport>>,
}

impl SessionDelegateResponse {
    #[must_use]
    pub fn new(
        session_id: SessionId,
        granted_tier: EnforcementTier,
        cap_token: impl Into<String>,
    ) -> Self {
        Self {
            session_id,
            granted_tier,
            cap_token: cap_token.into(),
            resources: None,
            grants: None,
        }
    }

    #[must_use]
    pub fn with_resources(mut self, resources: Vec<ResourceRef>) -> Self {
        self.resources = Some(resources);
        self
    }

    #[must_use]
    pub fn with_grants(mut self, grants: Vec<GrantReport>) -> Self {
        self.grants = Some(grants);
        self
    }
}

impl std::fmt::Debug for SessionDelegateResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SessionDelegateResponse")
            .field("session_id", &self.session_id)
            .field("granted_tier", &self.granted_tier)
            .field("cap_token", &"[REDACTED]")
            .field("resources", &self.resources)
            .field("grants", &self.grants)
            .finish()
    }
}

/// `session.close` request: close a live session and revoke its capability token.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "rkyv", allow(unsafe_code))]
#[cfg_attr(
    feature = "rkyv",
    derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)
)]
#[non_exhaustive]
pub struct SessionCloseRequest {
    /// The session to close.
    pub session_id: SessionId,
    /// Opaque capability token proving authority over the session.
    pub cap_token: String,
}

impl SessionCloseRequest {
    #[must_use]
    pub fn new(session_id: SessionId, cap_token: impl Into<String>) -> Self {
        Self {
            session_id,
            cap_token: cap_token.into(),
        }
    }
}

impl std::fmt::Debug for SessionCloseRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SessionCloseRequest")
            .field("session_id", &self.session_id)
            .field("cap_token", &"[REDACTED]")
            .finish()
    }
}

/// `session.close` response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "rkyv", allow(unsafe_code))]
#[cfg_attr(
    feature = "rkyv",
    derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)
)]
#[non_exhaustive]
pub struct SessionCloseResponse {
    /// True when the session was closed.
    pub ok: bool,
}

impl SessionCloseResponse {
    #[must_use]
    pub fn new(ok: bool) -> Self {
        Self { ok }
    }
}

/// `session.audit` request: read audit events for a live session.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "rkyv", allow(unsafe_code))]
#[cfg_attr(
    feature = "rkyv",
    derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)
)]
#[non_exhaustive]
pub struct SessionAuditRequest {
    /// The live session to read audit events from.
    pub session_id: SessionId,
    /// Opaque capability token proving authority over the session.
    pub cap_token: String,
    /// Return only events with `seq` strictly greater than `after_seq`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub after_seq: Option<u64>,
    /// Maximum number of events to return in this page.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<u64>,
}

impl SessionAuditRequest {
    #[must_use]
    pub fn new(session_id: SessionId, cap_token: impl Into<String>) -> Self {
        Self {
            session_id,
            cap_token: cap_token.into(),
            after_seq: None,
            limit: None,
        }
    }

    #[must_use]
    pub fn with_after_seq(mut self, after_seq: u64) -> Self {
        self.after_seq = Some(after_seq);
        self
    }

    #[must_use]
    pub fn with_limit(mut self, limit: u64) -> Self {
        self.limit = Some(limit);
        self
    }
}

impl std::fmt::Debug for SessionAuditRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SessionAuditRequest")
            .field("session_id", &self.session_id)
            .field("cap_token", &"[REDACTED]")
            .field("after_seq", &self.after_seq)
            .field("limit", &self.limit)
            .finish()
    }
}

/// `session.audit` response.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "rkyv", allow(unsafe_code))]
#[cfg_attr(
    feature = "rkyv",
    derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)
)]
#[non_exhaustive]
pub struct SessionAuditResponse {
    /// Ordered audit events recorded for the live session.
    pub events: Vec<SessionAuditEvent>,
    /// True when earlier audit entries were evicted at the session's retention cap.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub truncated: bool,
    /// True when more events follow this page (caller can pass the last event's `seq` as `after_seq`).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub has_more: bool,
}

impl SessionAuditResponse {
    #[must_use]
    pub fn new(events: Vec<SessionAuditEvent>) -> Self {
        Self {
            events,
            truncated: false,
            has_more: false,
        }
    }

    #[must_use]
    pub fn with_truncated(mut self, truncated: bool) -> Self {
        self.truncated = truncated;
        self
    }

    #[must_use]
    pub fn with_has_more(mut self, has_more: bool) -> Self {
        self.has_more = has_more;
        self
    }
}

/// A serializable audit event recorded for a session.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "rkyv", allow(unsafe_code))]
#[cfg_attr(
    feature = "rkyv",
    derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)
)]
#[non_exhaustive]
pub struct SessionAuditEvent {
    /// Per-session 1-based monotonic sequence number.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub seq: Option<u64>,
    /// Milliseconds since the Unix epoch when the event was recorded.
    pub ts_millis: u64,
    /// Event-specific payload.
    #[serde(flatten)]
    pub kind: SessionAuditEventKind,
}

impl SessionAuditEvent {
    #[must_use]
    pub fn new(ts_millis: u64, kind: SessionAuditEventKind) -> Self {
        Self {
            seq: None,
            ts_millis,
            kind,
        }
    }

    #[must_use]
    pub fn with_seq(mut self, seq: u64) -> Self {
        self.seq = Some(seq);
        self
    }
}

/// Per-destination egress traffic summary recorded in [`SessionAuditEventKind::EgressSummary`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "rkyv", allow(unsafe_code))]
#[cfg_attr(
    feature = "rkyv",
    derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)
)]
#[non_exhaustive]
pub struct EgressDestinationSummary {
    /// Destination hostname or IP literal.
    pub host: String,
    /// Destination TCP port.
    pub port: u16,
    /// Number of allowed connections to this destination.
    pub allowed: u64,
    /// Number of denied connection attempts to this destination.
    pub denied: u64,
    /// Total bytes sent upstream to this destination.
    pub bytes_up: u64,
    /// Total bytes received downstream from this destination.
    pub bytes_down: u64,
}

impl EgressDestinationSummary {
    #[must_use]
    pub fn new(
        host: impl Into<String>,
        port: u16,
        allowed: u64,
        denied: u64,
        bytes_up: u64,
        bytes_down: u64,
    ) -> Self {
        Self {
            host: host.into(),
            port,
            allowed,
            denied,
            bytes_up,
            bytes_down,
        }
    }
}

#[cfg(feature = "rkyv")]
mod rkyv_json {
    use rkyv::{
        Place,
        rancor::{Fallible, Source},
        string::{ArchivedString, StringResolver},
        with::{ArchiveWith, DeserializeWith, SerializeWith},
    };

    pub struct JsonVal;

    impl ArchiveWith<serde_json::Value> for JsonVal {
        type Archived = ArchivedString;
        type Resolver = StringResolver;

        fn resolve_with(
            field: &serde_json::Value,
            resolver: Self::Resolver,
            out: Place<Self::Archived>,
        ) {
            let s = serde_json::to_string(field).unwrap_or_else(|_| "null".to_owned());
            ArchivedString::resolve_from_str(&s, resolver, out);
        }
    }

    impl<S> SerializeWith<serde_json::Value, S> for JsonVal
    where
        S: Fallible + rkyv::ser::Writer + rkyv::ser::Allocator + ?Sized,
        S::Error: Source,
    {
        fn serialize_with(
            field: &serde_json::Value,
            serializer: &mut S,
        ) -> Result<Self::Resolver, S::Error> {
            let s = serde_json::to_string(field).unwrap_or_else(|_| "null".to_owned());
            ArchivedString::serialize_from_str(&s, serializer)
        }
    }

    impl<D> DeserializeWith<ArchivedString, serde_json::Value, D> for JsonVal
    where
        D: Fallible + ?Sized,
        D::Error: Source,
    {
        fn deserialize_with(
            field: &ArchivedString,
            _deserializer: &mut D,
        ) -> Result<serde_json::Value, D::Error> {
            serde_json::from_str(field.as_str()).map_err(Source::new)
        }
    }
}

/// Serializable audit event payloads.
#[derive(Debug, Clone, PartialEq)]
#[cfg_attr(feature = "rkyv", allow(unsafe_code))]
#[cfg_attr(
    feature = "rkyv",
    derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)
)]
#[non_exhaustive]
pub enum SessionAuditEventKind {
    /// The session was opened.
    SessionOpened,
    /// The session was closed.
    SessionClosed,
    /// A durable host restored the session after a restart.
    SessionRestored,
    /// Earlier audit entries were evicted because the per-session retention cap was reached.
    AuditTruncated,
    /// A Windows AppContainer ACL grant walk skipped some non-regular entries.
    GrantAclPartial {
        /// The grant string that was partially applied.
        grant: String,
        /// Number of hard-linked files skipped during the walk.
        skipped_hard_links: u64,
        /// Number of reparse points (symlinks/junctions) skipped during the walk.
        skipped_reparse_points: u64,
        /// Number of entries successfully labelled with the AppContainer ACL.
        labelled: u64,
    },
    /// A job was started in this session.
    JobStarted {
        /// The id of the job that started.
        job_id: JobId,
    },
    /// A `job.start` was refused because the session's grants do not cover it.
    ///
    /// No job exists, so the event has no `job_id`.
    JobDenied {
        /// The grant the job needed, as in the error's `required` detail.
        required: String,
    },
    /// A job reached a terminal status in this session.
    JobFinished {
        /// The id of the job that finished.
        job_id: JobId,
        /// The terminal status reached by the job.
        status: JobStatusProto,
    },
    /// A job paused and requested human or host approval.
    ApprovalRequested {
        /// The id of the job requesting approval.
        job_id: JobId,
        /// The approval prompt identifier.
        approval_id: String,
        /// Short summary of the pending action.
        summary: String,
    },
    /// An approval prompt was resolved via `job.respond`.
    ApprovalResponded {
        /// The id of the job that received the response.
        job_id: JobId,
        /// The resolved approval prompt identifier.
        approval_id: String,
        /// Decision recorded (`approve` or `reject`).
        decision: ApprovalDecision,
    },
    /// A channel was opened in this session.
    #[cfg(feature = "preview")]
    ChannelOpened {
        /// The id of the channel that opened.
        channel_id: ChannelId,
        /// The channel kind (e.g. `"terminal"`).
        kind: String,
    },
    /// A session attached to a channel.
    #[cfg(feature = "preview")]
    ChannelAttached {
        /// The id of the channel.
        channel_id: ChannelId,
        /// The attachment role (`observe` or `control`).
        role: ChannelRole,
        /// The session that attached to the channel.
        attaching_session_id: SessionId,
    },
    /// A session detached from a channel.
    #[cfg(feature = "preview")]
    ChannelDetached {
        /// The id of the channel.
        channel_id: ChannelId,
        /// The attachment role (`observe` or `control`).
        role: ChannelRole,
        /// The session that detached from the channel.
        attaching_session_id: SessionId,
    },
    /// A channel was closed.
    #[cfg(feature = "preview")]
    ChannelClosed {
        /// The id of the channel that closed.
        channel_id: ChannelId,
        /// The reason the channel closed.
        close_reason: ChannelCloseReason,
    },
    /// A control lease was acquired on a channel.
    #[cfg(feature = "preview")]
    LeaseAcquired {
        /// The id of the channel.
        channel_id: ChannelId,
        /// The id of the acquired lease.
        lease_id: LeaseId,
        /// Acquisition mode, if acquired explicitly.
        mode: Option<LeaseMode>,
        /// How the lease was established.
        origin: LeaseOrigin,
        /// Optional actor kind of the lease holder.
        actor: Option<LeaseActor>,
    },
    /// A control lease was requested on a channel.
    #[cfg(feature = "preview")]
    LeaseRequested {
        /// The id of the channel.
        channel_id: ChannelId,
        /// The id of the pending lease.
        lease_id: LeaseId,
        /// Optional actor kind of the requester.
        actor: Option<LeaseActor>,
    },
    /// A control lease was taken over by another session.
    #[cfg(feature = "preview")]
    LeaseTaken {
        /// The id of the channel.
        channel_id: ChannelId,
        /// The id of the new lease.
        lease_id: LeaseId,
        /// The session that took control.
        taker_session_id: SessionId,
        /// The session that previously held control.
        previous_holder_session_id: SessionId,
        /// Optional actor kind of the taker.
        actor: Option<LeaseActor>,
    },
    /// A control lease was passed between sessions.
    #[cfg(feature = "preview")]
    LeasePassed {
        /// The id of the channel.
        channel_id: ChannelId,
        /// The session passing control.
        from_session_id: SessionId,
        /// The session receiving control.
        to_session_id: SessionId,
        /// Why control was passed.
        reason: LeasePassReason,
    },
    /// A control lease ended.
    #[cfg(feature = "preview")]
    LeaseEnded {
        /// The id of the channel.
        channel_id: ChannelId,
        /// The id of the ended lease.
        lease_id: LeaseId,
        /// Why the lease ended.
        end_reason: LeaseEndReason,
    },
    /// An outbound network egress attempt was denied by policy.
    EgressDenied {
        /// The id of the job that attempted egress, if any.
        job_id: Option<JobId>,
        /// The id of the channel that attempted egress, if any.
        #[cfg(feature = "preview")]
        channel_id: Option<ChannelId>,
        /// Target hostname or IP literal.
        host: String,
        /// Target TCP port.
        port: u16,
        /// Machine-readable denial reason.
        reason: String,
    },
    /// Aggregated outbound network egress summary emitted on session close or flush.
    EgressSummary {
        /// The id of the job associated with this summary, if any.
        job_id: Option<JobId>,
        /// The id of the channel associated with this summary, if any.
        #[cfg(feature = "preview")]
        channel_id: Option<ChannelId>,
        /// Per-destination traffic and decision counters.
        destinations: Vec<EgressDestinationSummary>,
        /// Whether destination entries were truncated due to per-summary limits.
        truncated: bool,
    },
    /// Per-session egress audit cap was reached; subsequent egress audit events were dropped.
    EgressAuditTruncated,
    /// An environment was created.
    #[cfg(feature = "preview")]
    EnvironmentCreated {
        /// The id of the created environment.
        environment_id: crate::EnvironmentId,
        /// Monotonic generation counter of the environment.
        generation: u64,
        /// Template name used to create the environment.
        template: String,
    },
    /// An environment failed during provisioning or execution.
    #[cfg(feature = "preview")]
    EnvironmentFailed {
        /// The id of the failed environment.
        environment_id: crate::EnvironmentId,
        /// Monotonic generation counter of the environment.
        generation: u64,
        /// Human-readable cause of failure.
        cause: String,
    },
    /// An environment was removed.
    #[cfg(feature = "preview")]
    EnvironmentRemoved {
        /// The id of the removed environment.
        environment_id: crate::EnvironmentId,
        /// Monotonic generation counter of the environment.
        generation: u64,
        /// Reason the environment was removed.
        reason: crate::EnvironmentRemoveReason,
        /// Session that removed the environment, if applicable.
        by_session_id: Option<SessionId>,
    },
    /// An environment operation was denied.
    #[cfg(feature = "preview")]
    EnvironmentDenied {
        /// Operation that was denied.
        operation: crate::EnvironmentOperation,
        /// Template name, if applicable.
        template: Option<String>,
        /// Environment id, if applicable.
        environment_id: Option<crate::EnvironmentId>,
        /// Reason for denial.
        reason: String,
    },
    /// Forward-compatible catch-all for an event this version does not know.
    /// Preserves the `"event"` tag and remaining fields in `data`.
    Unknown {
        /// The unrecognized `"event"` tag value.
        event: String,
        /// Remaining fields of the event object (without `"event"`).
        #[cfg_attr(feature = "rkyv", rkyv(with = rkyv_json::JsonVal))]
        data: serde_json::Value,
    },
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case")]
enum KnownSessionAuditEventKind {
    SessionOpened,
    SessionClosed,
    SessionRestored,
    AuditTruncated,
    GrantAclPartial {
        grant: String,
        skipped_hard_links: u64,
        skipped_reparse_points: u64,
        labelled: u64,
    },
    JobStarted {
        job_id: JobId,
    },
    JobDenied {
        required: String,
    },
    JobFinished {
        job_id: JobId,
        status: JobStatusProto,
    },
    ApprovalRequested {
        job_id: JobId,
        approval_id: String,
        summary: String,
    },
    ApprovalResponded {
        job_id: JobId,
        approval_id: String,
        decision: ApprovalDecision,
    },
    #[cfg(feature = "preview")]
    ChannelOpened {
        channel_id: ChannelId,
        kind: String,
    },
    #[cfg(feature = "preview")]
    ChannelAttached {
        channel_id: ChannelId,
        role: ChannelRole,
        attaching_session_id: SessionId,
    },
    #[cfg(feature = "preview")]
    ChannelDetached {
        channel_id: ChannelId,
        role: ChannelRole,
        attaching_session_id: SessionId,
    },
    #[cfg(feature = "preview")]
    ChannelClosed {
        channel_id: ChannelId,
        close_reason: ChannelCloseReason,
    },
    #[cfg(feature = "preview")]
    LeaseAcquired {
        channel_id: ChannelId,
        lease_id: LeaseId,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        mode: Option<LeaseMode>,
        origin: LeaseOrigin,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        actor: Option<LeaseActor>,
    },
    #[cfg(feature = "preview")]
    LeaseRequested {
        channel_id: ChannelId,
        lease_id: LeaseId,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        actor: Option<LeaseActor>,
    },
    #[cfg(feature = "preview")]
    LeaseTaken {
        channel_id: ChannelId,
        lease_id: LeaseId,
        taker_session_id: SessionId,
        previous_holder_session_id: SessionId,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        actor: Option<LeaseActor>,
    },
    #[cfg(feature = "preview")]
    LeasePassed {
        channel_id: ChannelId,
        from_session_id: SessionId,
        to_session_id: SessionId,
        reason: LeasePassReason,
    },
    #[cfg(feature = "preview")]
    LeaseEnded {
        channel_id: ChannelId,
        lease_id: LeaseId,
        end_reason: LeaseEndReason,
    },
    EgressDenied {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        job_id: Option<JobId>,
        #[cfg(feature = "preview")]
        #[serde(default, skip_serializing_if = "Option::is_none")]
        channel_id: Option<ChannelId>,
        host: String,
        port: u16,
        reason: String,
    },
    EgressSummary {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        job_id: Option<JobId>,
        #[cfg(feature = "preview")]
        #[serde(default, skip_serializing_if = "Option::is_none")]
        channel_id: Option<ChannelId>,
        destinations: Vec<EgressDestinationSummary>,
        truncated: bool,
    },
    EgressAuditTruncated,
    #[cfg(feature = "preview")]
    EnvironmentCreated {
        environment_id: crate::EnvironmentId,
        generation: u64,
        template: String,
    },
    #[cfg(feature = "preview")]
    EnvironmentFailed {
        environment_id: crate::EnvironmentId,
        generation: u64,
        cause: String,
    },
    #[cfg(feature = "preview")]
    EnvironmentRemoved {
        environment_id: crate::EnvironmentId,
        generation: u64,
        reason: crate::EnvironmentRemoveReason,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        by_session_id: Option<SessionId>,
    },
    #[cfg(feature = "preview")]
    EnvironmentDenied {
        operation: crate::EnvironmentOperation,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        template: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        environment_id: Option<crate::EnvironmentId>,
        reason: String,
    },
}

impl KnownSessionAuditEventKind {
    fn into_kind(self) -> SessionAuditEventKind {
        match self {
            Self::SessionOpened => SessionAuditEventKind::SessionOpened,
            Self::SessionClosed => SessionAuditEventKind::SessionClosed,
            Self::SessionRestored => SessionAuditEventKind::SessionRestored,
            Self::AuditTruncated => SessionAuditEventKind::AuditTruncated,
            Self::GrantAclPartial {
                grant,
                skipped_hard_links,
                skipped_reparse_points,
                labelled,
            } => SessionAuditEventKind::GrantAclPartial {
                grant,
                skipped_hard_links,
                skipped_reparse_points,
                labelled,
            },
            Self::JobStarted { job_id } => SessionAuditEventKind::JobStarted { job_id },
            Self::JobDenied { required } => SessionAuditEventKind::JobDenied { required },
            Self::JobFinished { job_id, status } => {
                SessionAuditEventKind::JobFinished { job_id, status }
            }
            Self::ApprovalRequested {
                job_id,
                approval_id,
                summary,
            } => SessionAuditEventKind::ApprovalRequested {
                job_id,
                approval_id,
                summary,
            },
            Self::ApprovalResponded {
                job_id,
                approval_id,
                decision,
            } => SessionAuditEventKind::ApprovalResponded {
                job_id,
                approval_id,
                decision,
            },
            #[cfg(feature = "preview")]
            Self::ChannelOpened { channel_id, kind } => {
                SessionAuditEventKind::ChannelOpened { channel_id, kind }
            }
            #[cfg(feature = "preview")]
            Self::ChannelAttached {
                channel_id,
                role,
                attaching_session_id,
            } => SessionAuditEventKind::ChannelAttached {
                channel_id,
                role,
                attaching_session_id,
            },
            #[cfg(feature = "preview")]
            Self::ChannelDetached {
                channel_id,
                role,
                attaching_session_id,
            } => SessionAuditEventKind::ChannelDetached {
                channel_id,
                role,
                attaching_session_id,
            },
            #[cfg(feature = "preview")]
            Self::ChannelClosed {
                channel_id,
                close_reason,
            } => SessionAuditEventKind::ChannelClosed {
                channel_id,
                close_reason,
            },
            #[cfg(feature = "preview")]
            Self::LeaseAcquired {
                channel_id,
                lease_id,
                mode,
                origin,
                actor,
            } => SessionAuditEventKind::LeaseAcquired {
                channel_id,
                lease_id,
                mode,
                origin,
                actor,
            },
            #[cfg(feature = "preview")]
            Self::LeaseRequested {
                channel_id,
                lease_id,
                actor,
            } => SessionAuditEventKind::LeaseRequested {
                channel_id,
                lease_id,
                actor,
            },
            #[cfg(feature = "preview")]
            Self::LeaseTaken {
                channel_id,
                lease_id,
                taker_session_id,
                previous_holder_session_id,
                actor,
            } => SessionAuditEventKind::LeaseTaken {
                channel_id,
                lease_id,
                taker_session_id,
                previous_holder_session_id,
                actor,
            },
            #[cfg(feature = "preview")]
            Self::LeasePassed {
                channel_id,
                from_session_id,
                to_session_id,
                reason,
            } => SessionAuditEventKind::LeasePassed {
                channel_id,
                from_session_id,
                to_session_id,
                reason,
            },
            #[cfg(feature = "preview")]
            Self::LeaseEnded {
                channel_id,
                lease_id,
                end_reason,
            } => SessionAuditEventKind::LeaseEnded {
                channel_id,
                lease_id,
                end_reason,
            },
            Self::EgressDenied {
                job_id,
                #[cfg(feature = "preview")]
                channel_id,
                host,
                port,
                reason,
            } => SessionAuditEventKind::EgressDenied {
                job_id,
                #[cfg(feature = "preview")]
                channel_id,
                host,
                port,
                reason,
            },
            Self::EgressSummary {
                job_id,
                #[cfg(feature = "preview")]
                channel_id,
                destinations,
                truncated,
            } => SessionAuditEventKind::EgressSummary {
                job_id,
                #[cfg(feature = "preview")]
                channel_id,
                destinations,
                truncated,
            },
            Self::EgressAuditTruncated => SessionAuditEventKind::EgressAuditTruncated,
            #[cfg(feature = "preview")]
            Self::EnvironmentCreated {
                environment_id,
                generation,
                template,
            } => SessionAuditEventKind::EnvironmentCreated {
                environment_id,
                generation,
                template,
            },
            #[cfg(feature = "preview")]
            Self::EnvironmentFailed {
                environment_id,
                generation,
                cause,
            } => SessionAuditEventKind::EnvironmentFailed {
                environment_id,
                generation,
                cause,
            },
            #[cfg(feature = "preview")]
            Self::EnvironmentRemoved {
                environment_id,
                generation,
                reason,
                by_session_id,
            } => SessionAuditEventKind::EnvironmentRemoved {
                environment_id,
                generation,
                reason,
                by_session_id,
            },
            #[cfg(feature = "preview")]
            Self::EnvironmentDenied {
                operation,
                template,
                environment_id,
                reason,
            } => SessionAuditEventKind::EnvironmentDenied {
                operation,
                template,
                environment_id,
                reason,
            },
        }
    }
}

#[derive(Serialize)]
#[serde(tag = "event", rename_all = "snake_case")]
enum KnownSessionAuditEventKindRef<'a> {
    SessionOpened,
    SessionClosed,
    SessionRestored,
    AuditTruncated,
    GrantAclPartial {
        grant: &'a str,
        skipped_hard_links: u64,
        skipped_reparse_points: u64,
        labelled: u64,
    },
    JobStarted {
        job_id: &'a JobId,
    },
    JobDenied {
        required: &'a str,
    },
    JobFinished {
        job_id: &'a JobId,
        status: &'a JobStatusProto,
    },
    ApprovalRequested {
        job_id: &'a JobId,
        approval_id: &'a str,
        summary: &'a str,
    },
    ApprovalResponded {
        job_id: &'a JobId,
        approval_id: &'a str,
        decision: &'a ApprovalDecision,
    },
    #[cfg(feature = "preview")]
    ChannelOpened {
        channel_id: &'a ChannelId,
        kind: &'a str,
    },
    #[cfg(feature = "preview")]
    ChannelAttached {
        channel_id: &'a ChannelId,
        role: &'a ChannelRole,
        attaching_session_id: &'a SessionId,
    },
    #[cfg(feature = "preview")]
    ChannelDetached {
        channel_id: &'a ChannelId,
        role: &'a ChannelRole,
        attaching_session_id: &'a SessionId,
    },
    #[cfg(feature = "preview")]
    ChannelClosed {
        channel_id: &'a ChannelId,
        close_reason: &'a ChannelCloseReason,
    },
    #[cfg(feature = "preview")]
    LeaseAcquired {
        channel_id: &'a ChannelId,
        lease_id: &'a LeaseId,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        mode: &'a Option<LeaseMode>,
        origin: &'a LeaseOrigin,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        actor: &'a Option<LeaseActor>,
    },
    #[cfg(feature = "preview")]
    LeaseRequested {
        channel_id: &'a ChannelId,
        lease_id: &'a LeaseId,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        actor: &'a Option<LeaseActor>,
    },
    #[cfg(feature = "preview")]
    LeaseTaken {
        channel_id: &'a ChannelId,
        lease_id: &'a LeaseId,
        taker_session_id: &'a SessionId,
        previous_holder_session_id: &'a SessionId,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        actor: &'a Option<LeaseActor>,
    },
    #[cfg(feature = "preview")]
    LeasePassed {
        channel_id: &'a ChannelId,
        from_session_id: &'a SessionId,
        to_session_id: &'a SessionId,
        reason: &'a LeasePassReason,
    },
    #[cfg(feature = "preview")]
    LeaseEnded {
        channel_id: &'a ChannelId,
        lease_id: &'a LeaseId,
        end_reason: &'a LeaseEndReason,
    },
    EgressDenied {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        job_id: &'a Option<JobId>,
        #[cfg(feature = "preview")]
        #[serde(default, skip_serializing_if = "Option::is_none")]
        channel_id: &'a Option<ChannelId>,
        host: &'a str,
        port: u16,
        reason: &'a str,
    },
    EgressSummary {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        job_id: &'a Option<JobId>,
        #[cfg(feature = "preview")]
        #[serde(default, skip_serializing_if = "Option::is_none")]
        channel_id: &'a Option<ChannelId>,
        destinations: &'a [EgressDestinationSummary],
        truncated: bool,
    },
    EgressAuditTruncated,
    #[cfg(feature = "preview")]
    EnvironmentCreated {
        environment_id: &'a crate::EnvironmentId,
        generation: u64,
        template: &'a str,
    },
    #[cfg(feature = "preview")]
    EnvironmentFailed {
        environment_id: &'a crate::EnvironmentId,
        generation: u64,
        cause: &'a str,
    },
    #[cfg(feature = "preview")]
    EnvironmentRemoved {
        environment_id: &'a crate::EnvironmentId,
        generation: u64,
        reason: &'a crate::EnvironmentRemoveReason,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        by_session_id: &'a Option<SessionId>,
    },
    #[cfg(feature = "preview")]
    EnvironmentDenied {
        operation: &'a crate::EnvironmentOperation,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        template: &'a Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        environment_id: &'a Option<crate::EnvironmentId>,
        reason: &'a str,
    },
}

impl Serialize for SessionAuditEventKind {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::SessionOpened => {
                KnownSessionAuditEventKindRef::SessionOpened.serialize(serializer)
            }
            Self::SessionClosed => {
                KnownSessionAuditEventKindRef::SessionClosed.serialize(serializer)
            }
            Self::SessionRestored => {
                KnownSessionAuditEventKindRef::SessionRestored.serialize(serializer)
            }
            Self::AuditTruncated => {
                KnownSessionAuditEventKindRef::AuditTruncated.serialize(serializer)
            }
            Self::GrantAclPartial {
                grant,
                skipped_hard_links,
                skipped_reparse_points,
                labelled,
            } => KnownSessionAuditEventKindRef::GrantAclPartial {
                grant,
                skipped_hard_links: *skipped_hard_links,
                skipped_reparse_points: *skipped_reparse_points,
                labelled: *labelled,
            }
            .serialize(serializer),
            Self::JobStarted { job_id } => {
                KnownSessionAuditEventKindRef::JobStarted { job_id }.serialize(serializer)
            }
            Self::JobDenied { required } => {
                KnownSessionAuditEventKindRef::JobDenied { required }.serialize(serializer)
            }
            Self::JobFinished { job_id, status } => {
                KnownSessionAuditEventKindRef::JobFinished { job_id, status }.serialize(serializer)
            }
            Self::ApprovalRequested {
                job_id,
                approval_id,
                summary,
            } => KnownSessionAuditEventKindRef::ApprovalRequested {
                job_id,
                approval_id,
                summary,
            }
            .serialize(serializer),
            Self::ApprovalResponded {
                job_id,
                approval_id,
                decision,
            } => KnownSessionAuditEventKindRef::ApprovalResponded {
                job_id,
                approval_id,
                decision,
            }
            .serialize(serializer),
            #[cfg(feature = "preview")]
            Self::ChannelOpened { channel_id, kind } => {
                KnownSessionAuditEventKindRef::ChannelOpened { channel_id, kind }
                    .serialize(serializer)
            }
            #[cfg(feature = "preview")]
            Self::ChannelAttached {
                channel_id,
                role,
                attaching_session_id,
            } => KnownSessionAuditEventKindRef::ChannelAttached {
                channel_id,
                role,
                attaching_session_id,
            }
            .serialize(serializer),
            #[cfg(feature = "preview")]
            Self::ChannelDetached {
                channel_id,
                role,
                attaching_session_id,
            } => KnownSessionAuditEventKindRef::ChannelDetached {
                channel_id,
                role,
                attaching_session_id,
            }
            .serialize(serializer),
            #[cfg(feature = "preview")]
            Self::ChannelClosed {
                channel_id,
                close_reason,
            } => KnownSessionAuditEventKindRef::ChannelClosed {
                channel_id,
                close_reason,
            }
            .serialize(serializer),
            #[cfg(feature = "preview")]
            Self::LeaseAcquired {
                channel_id,
                lease_id,
                mode,
                origin,
                actor,
            } => KnownSessionAuditEventKindRef::LeaseAcquired {
                channel_id,
                lease_id,
                mode,
                origin,
                actor,
            }
            .serialize(serializer),
            #[cfg(feature = "preview")]
            Self::LeaseRequested {
                channel_id,
                lease_id,
                actor,
            } => KnownSessionAuditEventKindRef::LeaseRequested {
                channel_id,
                lease_id,
                actor,
            }
            .serialize(serializer),
            #[cfg(feature = "preview")]
            Self::LeaseTaken {
                channel_id,
                lease_id,
                taker_session_id,
                previous_holder_session_id,
                actor,
            } => KnownSessionAuditEventKindRef::LeaseTaken {
                channel_id,
                lease_id,
                taker_session_id,
                previous_holder_session_id,
                actor,
            }
            .serialize(serializer),
            #[cfg(feature = "preview")]
            Self::LeasePassed {
                channel_id,
                from_session_id,
                to_session_id,
                reason,
            } => KnownSessionAuditEventKindRef::LeasePassed {
                channel_id,
                from_session_id,
                to_session_id,
                reason,
            }
            .serialize(serializer),
            #[cfg(feature = "preview")]
            Self::LeaseEnded {
                channel_id,
                lease_id,
                end_reason,
            } => KnownSessionAuditEventKindRef::LeaseEnded {
                channel_id,
                lease_id,
                end_reason,
            }
            .serialize(serializer),
            Self::EgressDenied {
                job_id,
                #[cfg(feature = "preview")]
                channel_id,
                host,
                port,
                reason,
            } => KnownSessionAuditEventKindRef::EgressDenied {
                job_id,
                #[cfg(feature = "preview")]
                channel_id,
                host,
                port: *port,
                reason,
            }
            .serialize(serializer),
            Self::EgressSummary {
                job_id,
                #[cfg(feature = "preview")]
                channel_id,
                destinations,
                truncated,
            } => KnownSessionAuditEventKindRef::EgressSummary {
                job_id,
                #[cfg(feature = "preview")]
                channel_id,
                destinations,
                truncated: *truncated,
            }
            .serialize(serializer),
            Self::EgressAuditTruncated => {
                KnownSessionAuditEventKindRef::EgressAuditTruncated.serialize(serializer)
            }
            #[cfg(feature = "preview")]
            Self::EnvironmentCreated {
                environment_id,
                generation,
                template,
            } => KnownSessionAuditEventKindRef::EnvironmentCreated {
                environment_id,
                generation: *generation,
                template,
            }
            .serialize(serializer),
            #[cfg(feature = "preview")]
            Self::EnvironmentFailed {
                environment_id,
                generation,
                cause,
            } => KnownSessionAuditEventKindRef::EnvironmentFailed {
                environment_id,
                generation: *generation,
                cause,
            }
            .serialize(serializer),
            #[cfg(feature = "preview")]
            Self::EnvironmentRemoved {
                environment_id,
                generation,
                reason,
                by_session_id,
            } => KnownSessionAuditEventKindRef::EnvironmentRemoved {
                environment_id,
                generation: *generation,
                reason,
                by_session_id,
            }
            .serialize(serializer),
            #[cfg(feature = "preview")]
            Self::EnvironmentDenied {
                operation,
                template,
                environment_id,
                reason,
            } => KnownSessionAuditEventKindRef::EnvironmentDenied {
                operation,
                template,
                environment_id,
                reason,
            }
            .serialize(serializer),
            Self::Unknown { event, data } => {
                use serde::ser::SerializeMap;
                let extra_len = data
                    .as_object()
                    .map_or(0, |m| m.keys().filter(|k| k.as_str() != "event").count());
                let mut map = serializer.serialize_map(Some(1 + extra_len))?;
                map.serialize_entry("event", event)?;
                if let Some(obj) = data.as_object() {
                    for (k, v) in obj {
                        if k != "event" {
                            map.serialize_entry(k, v)?;
                        }
                    }
                }
                map.end()
            }
        }
    }
}

impl<'de> Deserialize<'de> for SessionAuditEventKind {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let mut val = serde_json::Value::deserialize(deserializer)?;
        if let Ok(known) = serde_json::from_value::<KnownSessionAuditEventKind>(val.clone()) {
            return Ok(known.into_kind());
        }
        let obj = val.as_object_mut().ok_or_else(|| {
            serde::de::Error::custom("expected JSON object for SessionAuditEventKind")
        })?;
        let event = obj
            .remove("event")
            .and_then(|v| v.as_str().map(str::to_owned))
            .ok_or_else(|| serde::de::Error::missing_field("event"))?;
        Ok(Self::Unknown { event, data: val })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn session_open_request_round_trips() {
        let req = SessionOpenRequest {
            workspace: Some("/proj".into()),
            sandbox_tier: Some(EnforcementTier::KernelLsm),
            capabilities: Some(vec![
                Capability("fs.read(/proj)".into()),
                Capability("proc.spawn".into()),
            ]),
            protocol_version: Some("0.1.0".into()),
            features: vec!["delegation".into(), "state".into()],
            resources: None,
            profiles: None,
            required_profiles: None,
            required_guarantees: None,
        };
        let json = serde_json::to_string(&req).unwrap();
        let req2: SessionOpenRequest = serde_json::from_str(&json).unwrap();
        assert_eq!(req, req2);
    }

    #[test]
    fn session_open_request_json_shape() {
        let req = SessionOpenRequest {
            workspace: Some("/proj".into()),
            sandbox_tier: Some(EnforcementTier::KernelLsm),
            capabilities: Some(vec![
                Capability("fs.read(/proj)".into()),
                Capability("proc.spawn".into()),
            ]),
            protocol_version: None,
            features: vec![],
            resources: None,
            profiles: None,
            required_profiles: None,
            required_guarantees: None,
        };
        let value = serde_json::to_value(&req).unwrap();
        assert_eq!(
            value,
            serde_json::json!({
                "workspace": "/proj",
                "sandbox_tier": "kernel-lsm",
                "capabilities": ["fs.read(/proj)", "proc.spawn"]
            })
        );
    }

    #[test]
    fn omitted_vs_explicit_empty_capabilities_are_distinguishable_on_wire() {
        let omitted = SessionOpenRequest::default();
        let omitted_val = serde_json::to_value(&omitted).unwrap();
        let omitted_obj = omitted_val.as_object().unwrap();
        assert!(omitted_obj.is_empty());
        assert_eq!(
            serde_json::from_value::<SessionOpenRequest>(omitted_val).unwrap(),
            omitted
        );

        let explicit_empty = SessionOpenRequest::new("/proj", EnforcementTier::KernelLsm, vec![]);
        let explicit_val = serde_json::to_value(&explicit_empty).unwrap();
        assert_eq!(explicit_val["capabilities"], serde_json::json!([]));
        assert_eq!(
            serde_json::from_value::<SessionOpenRequest>(explicit_val)
                .unwrap()
                .capabilities,
            Some(vec![])
        );
    }

    #[test]
    fn session_open_response_round_trips() {
        let resp = SessionOpenResponse {
            session_id: SessionId("s_91".into()),
            granted_tier: EnforcementTier::KernelLsm,
            cap_token: "tok_abc".into(),
            protocol_version: Some("0.1.0".into()),
            features: vec!["structured-frames".into(), "state".into()],
            host_id: None,
            resources: None,
            profiles: None,
            grants: None,
            lifecycle: None,
        };
        let json = serde_json::to_string(&resp).unwrap();
        let resp2: SessionOpenResponse = serde_json::from_str(&json).unwrap();
        assert_eq!(resp, resp2);
    }

    #[test]
    fn request_refuses_an_unknown_tier_and_response_tolerates_one() {
        let err = serde_json::from_str::<SessionOpenRequest>(r#"{"sandbox_tier":"kernel-lms"}"#)
            .expect_err("unknown tier in a request must fail")
            .to_string();
        assert!(
            err.contains(
                "unknown variant `kernel-lms`, expected one of `kernel-lsm`, `container`, `process-token`, `dev-none`"
            ),
            "{err}"
        );
        let ok: SessionOpenRequest =
            serde_json::from_str(r#"{"sandbox_tier":"dev-none"}"#).unwrap();
        assert_eq!(ok.sandbox_tier, Some(EnforcementTier::DevNone));
        let omitted: SessionOpenRequest = serde_json::from_str("{}").unwrap();
        assert_eq!(omitted.sandbox_tier, None);

        let resp: SessionOpenResponse = serde_json::from_str(
            r#"{"session_id":"s_1","granted_tier":"hypervisor-v2","cap_token":"t"}"#,
        )
        .unwrap();
        assert_eq!(resp.granted_tier, EnforcementTier::Unknown);
    }

    #[test]
    fn session_delegate_request_and_response_round_trip() {
        let req = SessionDelegateRequest {
            session_id: SessionId("s_91".into()),
            cap_token: "ct_parent".into(),
            capabilities: vec![Capability("tool:git_diff".into())],
            ttl_secs: Some(300),
            allow_in_process_providers: Some(false),
            resources: None,
        };
        let val = serde_json::to_value(&req).unwrap();
        assert_eq!(val["ttl_secs"], 300);
        assert_eq!(val["allow_in_process_providers"], false);
        let req2: SessionDelegateRequest = serde_json::from_value(val).unwrap();
        assert_eq!(req, req2);

        let minimal: SessionDelegateRequest = serde_json::from_value(serde_json::json!({
            "session_id": "s_91",
            "cap_token": "ct_parent"
        }))
        .unwrap();
        assert!(minimal.capabilities.is_empty());
        assert_eq!(minimal.ttl_secs, None);
        assert_eq!(minimal.allow_in_process_providers, None);

        let resp = SessionDelegateResponse {
            session_id: SessionId("s_92".into()),
            granted_tier: EnforcementTier::KernelLsm,
            cap_token: "ct_child".into(),
            resources: None,
            grants: None,
        };
        let json = serde_json::to_string(&resp).unwrap();
        let resp2: SessionDelegateResponse = serde_json::from_str(&json).unwrap();
        assert_eq!(resp, resp2);
    }

    #[test]
    fn session_open_v0_1_omits_v0_2_fields_on_wire() {
        let req = SessionOpenRequest::new("/proj", EnforcementTier::KernelLsm, vec![]);
        let req_val = serde_json::to_value(&req).unwrap();
        let req_obj = req_val.as_object().unwrap();
        assert!(!req_obj.contains_key("resources"));
        assert!(!req_obj.contains_key("profiles"));
        assert!(!req_obj.contains_key("required_profiles"));
        assert!(!req_obj.contains_key("required_guarantees"));

        let resp = SessionOpenResponse {
            session_id: SessionId("s_91".into()),
            granted_tier: EnforcementTier::KernelLsm,
            cap_token: "tok_abc".into(),
            protocol_version: Some("0.1.0".into()),
            features: vec!["state".into()],
            host_id: None,
            resources: None,
            profiles: None,
            grants: None,
            lifecycle: None,
        };
        let resp_val = serde_json::to_value(&resp).unwrap();
        let resp_obj = resp_val.as_object().unwrap();
        assert!(!resp_obj.contains_key("host_id"));
        assert!(!resp_obj.contains_key("resources"));
        assert!(!resp_obj.contains_key("profiles"));
        assert!(!resp_obj.contains_key("grants"));
        assert!(!resp_obj.contains_key("lifecycle"));
    }

    #[test]
    fn session_open_and_delegate_v0_2_round_trip() {
        let mut req_profiles = BTreeMap::new();
        req_profiles.insert("axp.core".into(), vec!["0.2.0".into()]);
        let req = SessionOpenRequest {
            workspace: Some("/proj".into()),
            sandbox_tier: Some(EnforcementTier::KernelLsm),
            capabilities: Some(vec![Capability("fs.read($workspace)".into())]),
            protocol_version: Some("0.2.0".into()),
            features: vec![],
            resources: Some(vec![]),
            profiles: Some(req_profiles),
            required_profiles: Some(vec!["axp.core".into()]),
            required_guarantees: Some(vec!["fs.confined".into()]),
        };
        let req_val = serde_json::to_value(&req).unwrap();
        assert_eq!(req_val["resources"], serde_json::json!([]));
        let req_back: SessionOpenRequest = serde_json::from_value(req_val).unwrap();
        assert_eq!(req, req_back);

        let mut resp_profiles = BTreeMap::new();
        resp_profiles.insert(
            "axp.core".into(),
            NegotiatedProfile {
                version: "0.2.0".into(),
                optional: vec!["state-subscribe".into()],
            },
        );
        let resp = SessionOpenResponse {
            session_id: SessionId("s_92".into()),
            granted_tier: EnforcementTier::KernelLsm,
            cap_token: "tok_xyz".into(),
            protocol_version: Some("0.2.0".into()),
            features: vec![],
            host_id: Some("host_1".into()),
            resources: Some(vec![ResourceRef {
                host: Some("host_1".into()),
                kind: "workspace".into(),
                id: "ws_1".into(),
            }]),
            profiles: Some(resp_profiles),
            grants: Some(vec![GrantReport {
                grant: Capability("fs.read($workspace)".into()),
                enforced_by: EnforcedBy::Os,
                guarantees: vec!["fs.confined".into()],
            }]),
            lifecycle: Some(SessionLifecycle {
                durable: true,
                idle_timeout_ms: Some(60_000),
                reattach_running: Some(true),
            }),
        };
        let resp_val = serde_json::to_value(&resp).unwrap();
        let resp_back: SessionOpenResponse = serde_json::from_value(resp_val).unwrap();
        assert_eq!(resp, resp_back);

        let del_req = SessionDelegateRequest {
            session_id: SessionId("s_92".into()),
            cap_token: "tok_xyz".into(),
            capabilities: vec![],
            ttl_secs: None,
            allow_in_process_providers: None,
            resources: Some(vec![]),
        };
        let del_req_val = serde_json::to_value(&del_req).unwrap();
        assert_eq!(del_req_val["resources"], serde_json::json!([]));
        let del_req_back: SessionDelegateRequest = serde_json::from_value(del_req_val).unwrap();
        assert_eq!(del_req, del_req_back);

        let del_resp = SessionDelegateResponse {
            session_id: SessionId("s_93".into()),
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
        let del_resp_val = serde_json::to_value(&del_resp).unwrap();
        let del_resp_back: SessionDelegateResponse = serde_json::from_value(del_resp_val).unwrap();
        assert_eq!(del_resp, del_resp_back);
    }

    #[test]
    fn session_close_request_round_trips() {
        let req = SessionCloseRequest {
            session_id: SessionId("s_91".into()),
            cap_token: "tok_abc".into(),
        };
        let json = serde_json::to_string(&req).unwrap();
        let req2: SessionCloseRequest = serde_json::from_str(&json).unwrap();
        assert_eq!(req, req2);
    }

    #[test]
    fn session_close_response_json_shape() {
        let resp = SessionCloseResponse { ok: true };
        let value = serde_json::to_value(&resp).unwrap();
        assert_eq!(value, serde_json::json!({ "ok": true }));
    }

    #[test]
    fn session_audit_request_round_trips() {
        let req = SessionAuditRequest::new(SessionId("s_91".into()), "tok_abc")
            .with_after_seq(42)
            .with_limit(50);
        let json = serde_json::to_string(&req).unwrap();
        let req2: SessionAuditRequest = serde_json::from_str(&json).unwrap();
        assert_eq!(req, req2);
    }

    #[test]
    fn session_audit_event_json_shape() {
        let event = SessionAuditEvent::new(
            1_700_000_000_000,
            SessionAuditEventKind::JobFinished {
                job_id: JobId("j_1".into()),
                status: JobStatusProto::Exited { code: 0 },
            },
        );
        let value = serde_json::to_value(&event).unwrap();
        assert_eq!(
            value,
            serde_json::json!({
                "ts_millis": 1_700_000_000_000u64,
                "event": "job_finished",
                "job_id": "j_1",
                "status": {
                    "status": "exited",
                    "code": 0
                }
            })
        );
        let event2: SessionAuditEvent = serde_json::from_value(value).unwrap();
        assert_eq!(event, event2);
    }

    #[test]
    fn session_audit_unknown_event_deserializes_as_unknown() {
        let value = serde_json::json!({
            "ts_millis": 42u64,
            "event": "future_unrecognized_event",
            "job_id": "j_9",
            "destinations": [{ "host": "crates.io", "port": 443 }],
            "truncated": false
        });
        let event: SessionAuditEvent = serde_json::from_value(value).unwrap();
        assert_eq!(event.ts_millis, 42);
        assert!(matches!(
            &event.kind,
            SessionAuditEventKind::Unknown { event: ev, data }
            if ev == "future_unrecognized_event" && data["job_id"] == "j_9"
        ));

        let response: SessionAuditResponse = serde_json::from_value(serde_json::json!({
            "events": [
                { "ts_millis": 1u64, "event": "session_opened" },
                { "ts_millis": 2u64, "event": "some_future_event", "detail": { "n": 1 } }
            ]
        }))
        .unwrap();
        assert_eq!(response.events.len(), 2);
        assert_eq!(
            response.events[0].kind,
            SessionAuditEventKind::SessionOpened
        );
        assert!(matches!(
            &response.events[1].kind,
            SessionAuditEventKind::Unknown { event: ev, data }
            if ev == "some_future_event" && data["detail"]["n"] == 1
        ));
    }

    #[test]
    fn session_audit_grant_acl_partial_round_trips() {
        let ev = SessionAuditEvent::new(
            42,
            SessionAuditEventKind::GrantAclPartial {
                grant: "fs.read(/proj)".into(),
                skipped_hard_links: 2,
                skipped_reparse_points: 1,
                labelled: 10,
            },
        );
        let val = serde_json::to_value(&ev).unwrap();
        assert_eq!(val["event"], "grant_acl_partial");
        assert_eq!(val["grant"], "fs.read(/proj)");
        assert_eq!(val["skipped_hard_links"], 2);
        assert_eq!(val["skipped_reparse_points"], 1);
        assert_eq!(val["labelled"], 10);
        let back: SessionAuditEvent = serde_json::from_value(val).unwrap();
        assert_eq!(ev, back);
    }

    #[test]
    fn session_audit_approval_events_round_trip() {
        let requested = SessionAuditEvent::new(
            10,
            SessionAuditEventKind::ApprovalRequested {
                job_id: JobId("j_1".into()),
                approval_id: "apr_1".into(),
                summary: "Write mesh".into(),
            },
        );
        let req_val = serde_json::to_value(&requested).unwrap();
        assert_eq!(req_val["event"], "approval_requested");
        let req_back: SessionAuditEvent = serde_json::from_value(req_val).unwrap();
        assert_eq!(requested, req_back);

        let responded = SessionAuditEvent::new(
            20,
            SessionAuditEventKind::ApprovalResponded {
                job_id: JobId("j_1".into()),
                approval_id: "apr_1".into(),
                decision: ApprovalDecision::Approve,
            },
        );
        let resp_val = serde_json::to_value(&responded).unwrap();
        assert_eq!(resp_val["event"], "approval_responded");
        assert_eq!(resp_val["decision"], "approve");
        let resp_back: SessionAuditEvent = serde_json::from_value(resp_val).unwrap();
        assert_eq!(responded, resp_back);
    }

    #[test]
    fn session_audit_response_round_trips() {
        let resp = SessionAuditResponse::new(vec![
            SessionAuditEvent::new(1, SessionAuditEventKind::SessionOpened).with_seq(1),
            SessionAuditEvent::new(2, SessionAuditEventKind::AuditTruncated).with_seq(2),
        ])
        .with_truncated(true)
        .with_has_more(true);
        let json = serde_json::to_string(&resp).unwrap();
        let resp2: SessionAuditResponse = serde_json::from_str(&json).unwrap();
        assert_eq!(resp, resp2);
    }

    fn assert_debug_redacts_token<T: std::fmt::Debug>(val: &T, raw_token: &str) {
        let dbg = format!("{val:?}");
        assert!(dbg.contains("[REDACTED]"), "missing [REDACTED] in: {dbg}");
        assert!(!dbg.contains(raw_token), "raw token leaked in: {dbg}");
    }

    #[test]
    fn session_cap_tokens_are_redacted_in_debug() {
        let secret = "ct_secret_session_token";
        assert_debug_redacts_token(
            &SessionOpenResponse {
                session_id: SessionId("s_1".into()),
                granted_tier: EnforcementTier::DevNone,
                cap_token: secret.into(),
                protocol_version: Some("0.1.0".into()),
                features: vec!["state".into()],
                host_id: None,
                resources: None,
                profiles: None,
                grants: None,
                lifecycle: None,
            },
            secret,
        );
        assert_debug_redacts_token(
            &SessionDelegateRequest {
                session_id: SessionId("s_1".into()),
                cap_token: secret.into(),
                capabilities: vec![],
                ttl_secs: Some(60),
                allow_in_process_providers: None,
                resources: None,
            },
            secret,
        );
        assert_debug_redacts_token(
            &SessionDelegateResponse {
                session_id: SessionId("s_2".into()),
                granted_tier: EnforcementTier::DevNone,
                cap_token: secret.into(),
                resources: None,
                grants: None,
            },
            secret,
        );
        assert_debug_redacts_token(
            &SessionCloseRequest {
                session_id: SessionId("s_1".into()),
                cap_token: secret.into(),
            },
            secret,
        );
        assert_debug_redacts_token(
            &SessionAuditRequest::new(SessionId("s_1".into()), secret),
            secret,
        );
    }

    #[test]
    fn v0_2_builders_and_resource_ref_workspace() {
        let mut profiles = BTreeMap::new();
        profiles.insert("axp.core".to_owned(), vec!["0.2".to_owned()]);
        let req = SessionOpenRequest::v0_2()
            .with_sandbox_tier(EnforcementTier::DevNone)
            .with_capabilities(vec![Capability("proc.spawn".to_owned())])
            .with_workspace_resource("/tmp/ws")
            .with_profiles(profiles.clone())
            .with_required_profiles(vec!["axp.core".to_owned()])
            .with_required_guarantees(vec!["fs.confined".to_owned()]);

        assert_eq!(
            req.protocol_version.as_deref(),
            Some(crate::PROTOCOL_VERSION_0_2)
        );
        assert_eq!(req.sandbox_tier, Some(EnforcementTier::DevNone));
        assert_eq!(
            req.capabilities,
            Some(vec![Capability("proc.spawn".to_owned())])
        );
        assert_eq!(req.resources, Some(vec![ResourceRef::workspace("/tmp/ws")]));
        assert_eq!(req.profiles, Some(profiles));
        assert_eq!(req.required_profiles, Some(vec!["axp.core".to_owned()]));
        assert_eq!(
            req.required_guarantees,
            Some(vec!["fs.confined".to_owned()])
        );
        assert_eq!(
            ResourceRef::workspace("/tmp/ws"),
            ResourceRef {
                host: None,
                kind: "workspace".to_owned(),
                id: "/tmp/ws".to_owned(),
            }
        );
    }

    #[test]
    fn job_denied_audit_event_round_trips_serde() {
        let denied = SessionAuditEvent::new(
            1_700_000_000_000,
            SessionAuditEventKind::JobDenied {
                required: "proc.spawn".into(),
            },
        );
        let value = serde_json::to_value(&denied).unwrap();
        assert_eq!(
            value,
            serde_json::json!({
                "ts_millis": 1_700_000_000_000_u64,
                "event": "job_denied",
                "required": "proc.spawn",
            })
        );
        let back: SessionAuditEvent = serde_json::from_value(value).unwrap();
        assert_eq!(back, denied);
    }

    #[cfg(feature = "preview")]
    #[test]
    fn egress_audit_events_round_trip_serde() {
        let denied = SessionAuditEvent::new(
            1_700_000_000_000,
            SessionAuditEventKind::EgressDenied {
                job_id: Some(JobId("j_1".into())),
                channel_id: None,
                host: "example.com".into(),
                port: 443,
                reason: "not_granted".into(),
            },
        );
        let denied_val = serde_json::to_value(&denied).unwrap();
        assert_eq!(denied_val["event"], "egress_denied");
        assert!(denied_val.get("channel_id").is_none());
        let denied_back: SessionAuditEvent = serde_json::from_value(denied_val).unwrap();
        assert_eq!(denied, denied_back);

        let summary = SessionAuditEvent::new(
            1_700_000_000_100,
            SessionAuditEventKind::EgressSummary {
                job_id: None,
                channel_id: Some(ChannelId("ch_1".into())),
                destinations: vec![EgressDestinationSummary {
                    host: "api.github.com".into(),
                    port: 443,
                    allowed: 2,
                    denied: 1,
                    bytes_up: 512,
                    bytes_down: 4096,
                }],
                truncated: false,
            },
        );
        let summary_val = serde_json::to_value(&summary).unwrap();
        assert_eq!(summary_val["event"], "egress_summary");
        assert!(summary_val.get("job_id").is_none());
        let summary_back: SessionAuditEvent = serde_json::from_value(summary_val).unwrap();
        assert_eq!(summary, summary_back);

        let trunc = SessionAuditEvent::new(
            1_700_000_000_200,
            SessionAuditEventKind::EgressAuditTruncated,
        );
        let trunc_val = serde_json::to_value(&trunc).unwrap();
        assert_eq!(trunc_val["event"], "egress_audit_truncated");
        let trunc_back: SessionAuditEvent = serde_json::from_value(trunc_val).unwrap();
        assert_eq!(trunc, trunc_back);
    }

    #[cfg(feature = "preview")]
    #[test]
    fn environment_audit_events_round_trip() {
        let events = [
            (
                SessionAuditEvent::new(
                    1_700_000_000_000,
                    SessionAuditEventKind::EnvironmentCreated {
                        environment_id: crate::EnvironmentId("env_1".into()),
                        generation: 1,
                        template: "rust-dev".into(),
                    },
                ),
                "environment_created",
            ),
            (
                SessionAuditEvent::new(
                    1_700_000_000_100,
                    SessionAuditEventKind::EnvironmentFailed {
                        environment_id: crate::EnvironmentId("env_1".into()),
                        generation: 1,
                        cause: "oom".into(),
                    },
                ),
                "environment_failed",
            ),
            (
                SessionAuditEvent::new(
                    1_700_000_000_200,
                    SessionAuditEventKind::EnvironmentRemoved {
                        environment_id: crate::EnvironmentId("env_1".into()),
                        generation: 1,
                        reason: crate::EnvironmentRemoveReason::Client,
                        by_session_id: Some(SessionId("s_1".into())),
                    },
                ),
                "environment_removed",
            ),
            (
                SessionAuditEvent::new(
                    1_700_000_000_300,
                    SessionAuditEventKind::EnvironmentDenied {
                        operation: crate::EnvironmentOperation::Create,
                        template: Some("rust-dev".into()),
                        environment_id: None,
                        reason: "not_granted".into(),
                    },
                ),
                "environment_denied",
            ),
        ];

        for (event, tag) in events {
            let val = serde_json::to_value(&event).unwrap();
            assert_eq!(val["event"], tag);
            let back: SessionAuditEvent = serde_json::from_value(val).unwrap();
            assert_eq!(back, event);
        }
    }

    #[test]
    fn unknown_session_audit_event_round_trips_serde() {
        let raw = serde_json::json!({
            "ts_millis": 1_700_000_000_999u64,
            "event": "future_audit_event",
            "foo": "bar",
            "count": 42
        });
        let decoded: SessionAuditEvent = serde_json::from_value(raw.clone()).unwrap();
        assert_eq!(decoded.ts_millis, 1_700_000_000_999);
        assert!(matches!(
            &decoded.kind,
            SessionAuditEventKind::Unknown { event, data }
            if event == "future_audit_event" && data["foo"] == "bar" && data["count"] == 42
        ));
        let re_encoded = serde_json::to_value(&decoded).unwrap();
        assert_eq!(re_encoded, raw);
    }

    #[cfg(feature = "rkyv")]
    #[test]
    fn unknown_session_audit_event_round_trips_rkyv() {
        let event = SessionAuditEvent::new(
            1_700_000_000_999,
            SessionAuditEventKind::Unknown {
                event: "future_audit_event".into(),
                data: serde_json::json!({"foo": "bar", "count": 42}),
            },
        );
        let bytes = rkyv::to_bytes::<rkyv::rancor::Error>(&event).unwrap();
        let archived =
            rkyv::access::<ArchivedSessionAuditEvent, rkyv::rancor::Error>(&bytes).unwrap();
        let back: SessionAuditEvent =
            rkyv::deserialize::<SessionAuditEvent, rkyv::rancor::Error>(archived).unwrap();
        assert_eq!(event, back);
    }
}
