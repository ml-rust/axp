//! Shared application state threaded through axum handlers.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, RwLock, atomic::AtomicU64};
use std::time::{Duration, Instant};

use crate::TransportError;
use crate::discovery::{
    BasePath, DEFAULT_DISCOVERY_SUMMARY, DEFAULT_DISCOVERY_TITLE, MAX_DISCOVERY_SUMMARY_BYTES,
    MAX_DISCOVERY_TITLE_BYTES, validate_discovery_text,
};
use axp_core::{
    AxpRuntime, CapToken, CapabilitySet, EgressPolicy, JobEngine, McpBridgeCommand,
    McpToolDescriptor, McpToolProvider, NetConnectTarget, ProviderRegistry, RuntimeCapability,
    SessionStore, Workspace, builtin_registry,
};
use axp_proto::{AttachTicketTarget, EnforcementTier, JobAttachTicketResponse, SessionId};
fn static_mcp_schema() -> serde_json::Value {
    serde_json::json!({
        "type": "object",
        "additionalProperties": true
    })
}

fn static_mcp_bridge_args() -> Vec<String> {
    vec!["call".to_owned()]
}

/// Default maximum HTTP request body size accepted by the router (8 MiB).
pub const DEFAULT_MAX_REQUEST_BODY_BYTES: usize = 8 * 1024 * 1024;

/// Version that a vendor profile has on a `0.2.0` session when the operator registered no
/// version list for it, as in release 0.10.2. A `1.x` session never gets it.
pub const VENDOR_PROFILE_VERSION_ON_0_2_0: &str = "0.2";

/// Default workspace mode used when `session.open` (or MCP auto-session) omits `workspace` / `resources`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DefaultWorkspace {
    /// Create an isolated `0700` CSPRNG subdirectory under this root per session,
    /// removed automatically when the session closes. Recommended for multi-client / remote hosts.
    PerSessionSubdir(PathBuf),
    /// Share one pre-existing workspace directory across sessions.
    /// Intended only for single-user local studio hosts.
    Shared(PathBuf),
    /// Explicit empty default (`resources: []`) for workspace-less hosts.
    Empty,
}
/// Server-level security policy enforced by the transport layer.
#[derive(Debug, Clone)]
pub struct ServerPolicy {
    /// Whether `session.open` allows the unsandboxed `dev-none` tier (defaults to `false`; fail closed).
    pub allow_dev_none: bool,

    /// Whether `job.start` with `kind: "code"` is enabled on `1.x` sessions (defaults to `false`; fail closed).
    pub allow_code_jobs: bool,
    /// Whether the server supports `command` jobs in `axp.execution.optional`.
    /// Default: `true`. Set to `false` for capability-only servers.
    pub allow_command_jobs: bool,

    /// Maximum number of filesystem objects walked when applying Windows AppContainer ACLs.
    pub max_grant_walk_objects: usize,

    /// Windows AppContainer confinement mode.
    pub windows_appcontainer_mode: axp_core::WindowsAppContainerMode,

    /// Canonical directory roots permitted for session workspaces.
    ///
    /// Empty means unrestricted.
    pub allowed_workspace_roots: Vec<PathBuf>,

    /// Optional bearer token required on `session.open`.
    pub bootstrap_token: Option<CapToken>,

    /// Additional normalized HTTP `Host` values allowed beyond loopback
    /// (`localhost`, `127.0.0.1`, `[::1]`).
    pub allowed_hosts: Vec<String>,

    /// Allowed HTTP `Origin` header values for WebSocket connections to
    /// `GET <base>/channel/attach` (case-insensitive ASCII match).
    ///
    /// Empty by default (fail closed: reject all `Origin` headers).
    pub channel_allowed_origins: Vec<String>,

    /// Validated HTTP mount prefix (defaults to `"/"`).
    pub base_path: BasePath,

    /// Public display title emitted by L0 discovery (defaults to `"AXP Runtime"`).
    pub title: String,

    /// Public single-line summary emitted by L0 discovery.
    pub summary: String,

    /// Whether the inbound MCP Streamable HTTP edge (`<base>/mcp`) is mounted
    /// and advertised in L0 discovery (defaults to `true`).
    pub mcp_enabled: bool,

    /// Optional default workspace used when `session.open` omits `workspace`.
    pub default_workspace: Option<DefaultWorkspace>,

    /// Optional default capabilities granted when `session.open` omits `capabilities` (`None`).
    ///
    /// Never applied when the caller explicitly passes `"capabilities": []` (`Some(vec![])`).
    /// Set only through [`ServerPolicy::with_default_capabilities_wire`], which parses strictly.
    pub(crate) default_capabilities: Option<CapabilitySet>,

    /// Optional capability ceiling enforced on `session.open`: every requested or default
    /// capability must be permitted by this set.
    /// Set only through [`ServerPolicy::with_max_capabilities_wire`], which parses strictly.
    pub(crate) max_capabilities: Option<CapabilitySet>,
    /// Capabilities whose matching jobs pause for approval before starting
    /// (`axp serve --approve <CAP>`).
    pub(crate) approve_capabilities: Option<CapabilitySet>,
    /// Resource limits for every sandboxed job and terminal (`axp serve --job-limit`).
    /// `None` keeps the runtime's defaults.
    /// Set only through [`ServerPolicy::with_job_limits_wire`], which parses strictly.
    pub(crate) job_limits: Option<axp_core::ResourceLimits>,

    /// Optional default sandbox tier used when `session.open` omits `sandbox_tier`.
    ///
    /// Defaults to `None` (fail closed); never bypasses `allow_dev_none`.
    pub default_sandbox_tier: Option<EnforcementTier>,

    /// Whether HTTP/MCP sessions may invoke `TrustedInProcess` providers (defaults to `false`).
    pub allow_in_process_providers: bool,

    /// Whether `GET <base>/artifacts/{id}` and MCP `artifact://` reads require
    /// `artifact.read(<id>)` or `artifact.read(*)` (defaults to `true`; fail closed).
    pub enforce_artifact_read_grant: bool,

    /// Whether the MCP edge exposes `resources/list` and `resources/read` (defaults to `true`).
    pub mcp_expose_resources: bool,

    /// Maximum number of concurrent MCP auto-opened sessions (default `64`).
    pub max_mcp_sessions: usize,

    /// Idle TTL for MCP auto-opened sessions (default 30 minutes).
    pub mcp_session_idle_ttl: Duration,

    /// Absolute maximum TTL for MCP auto-opened sessions (default 24 hours).
    pub mcp_session_max_ttl: Duration,

    /// Explicit loopback-only opt-in allowing unauthenticated MCP auto-sessions when
    /// `bootstrap_token` is `None` (default `false`; fail closed).
    ///
    /// Requires a known local peer (loopback TCP, including IPv4-mapped loopback, or a Unix domain
    /// socket) and a loopback `Host` header. A reverse proxy on the same machine makes every caller
    /// look local; do not enable this behind a local reverse proxy.
    pub allow_unauthenticated_mcp_auto_session: bool,

    /// Maximum HTTP request body size in bytes accepted by the router
    /// (defaults to [`DEFAULT_MAX_REQUEST_BODY_BYTES`], 8 MiB).
    pub max_request_body_bytes: usize,

    /// Host identifier reported by `session.open` and resolved onto omitted `ResourceRef.host`
    /// values (defaults to `"local"`).
    pub host_id: String,

    /// Minimum accepted AXP protocol version (defaults to `"0.2.0"`).
    /// Valid values are `"0.2.0"` or `"1.<m>.0"`; start-up validation refuses any other value.
    pub min_protocol_version: String,

    /// Policy-enabled v0.2 protocol profile identifiers (defaults to all profiles in
    /// [`axp_proto::SUPPORTED_PROFILES`]).
    pub enabled_profiles: Vec<String>,

    /// Versions that each enabled vendor profile (`x-<vendor>.<name>`) offers, as
    /// canonical `<major>.<minor>` strings. A vendor profile with no entry offers
    /// [`VENDOR_PROFILE_VERSION_ON_0_2_0`] on a `0.2.0` session and nothing on a `1.x` session.
    /// [`ServerPolicy::validate_startup`] refuses a bad name, an empty or malformed list, and a
    /// profile that is not in `enabled_profiles`.
    pub vendor_profile_versions: std::collections::BTreeMap<String, Vec<String>>,

    /// Optional sliding inactivity timeout applied to opened AXP sessions.
    pub session_idle_timeout: Option<Duration>,

    /// Channel kinds governed by control leases even when the opening session
    /// did not negotiate `axp.lease` (defaults to `["terminal"]`).
    pub lease_managed_kinds: Vec<String>,

    /// Private/internal destinations explicitly exempted from the egress private-IP blocklist.
    pub egress_private_hosts: Vec<NetConnectTarget>,
    /// Maximum concurrent outbound egress connections per job/channel.
    pub max_egress_connections: usize,
    /// Maximum concurrent outbound egress connections per session.
    pub max_egress_connections_per_session: usize,
    /// Maximum concurrent outbound egress connections across the runtime.
    pub max_egress_connections_total: usize,
    /// Maximum concurrent in-flight handshakes.
    pub max_egress_handshakes: usize,
    /// Sustained outbound connection rate limit per session (connections/sec).
    pub egress_connect_rate_per_second: u32,
    /// Maximum concurrent DNS lookups per session.
    pub max_egress_lookups: usize,
    /// Maximum concurrent DNS lookups across the runtime.
    pub max_egress_lookups_total: usize,
    /// Request header timeout in milliseconds.
    pub egress_request_timeout_ms: u64,
    /// DNS resolution timeout in milliseconds.
    pub egress_resolve_timeout_ms: u64,
    /// Upstream TCP connect timeout in milliseconds.
    pub egress_connect_timeout_ms: u64,
    /// Idle connection timeout in milliseconds.
    pub egress_idle_timeout_ms: u64,
    /// Per-session cap on egress audit events.
    pub max_egress_audit_events: usize,
    /// Configured environment templates for `environment.create`.
    pub environment_templates: Vec<axp_core::environment::EnvironmentTemplateConfig>,
    /// Configured host-managed static environments.
    pub host_environments: Vec<axp_core::environment::HostEnvironmentConfig>,
    /// Maximum total concurrent environments across the runtime.
    pub max_environments: usize,
    /// Maximum concurrent environments per root session.
    pub max_environments_per_root_session: usize,
    /// Maximum environments in `creating` concurrently across the host.
    pub max_environments_creating: usize,
    /// Maximum aggregate CPU quota across all active environments.
    pub max_environment_cpus_total: u64,
    /// Maximum aggregate memory quota in bytes across all active environments.
    pub max_environment_memory_bytes_total: u64,
    /// Optional maximum aggregate disk quota in bytes across all active environments.
    pub max_environment_disk_bytes_total: Option<u64>,
    /// Sustained `environment.create` rate limit per minute.
    pub environment_create_rate_per_minute: u32,
    /// Whether `environment.create` (and `environment.remove`) are enabled on this host.
    pub environment_allow_create: bool,
    /// Runtime state root reserved against all environment shares.
    pub reserved_state_root: Option<std::path::PathBuf>,
    /// Config/token directories reserved against all environment shares.
    pub reserved_config_dirs: Vec<std::path::PathBuf>,
    /// Directory of the durable host state (RFC 0002 §5). When set, sessions,
    /// jobs, job logs and idempotency entries survive a restart, and
    /// `session.open` reports `lifecycle.durable: true`. `None` keeps all
    /// state in memory.
    pub state_dir: Option<PathBuf>,
    /// Maximum time a keeper keeps its process tree alive with no server
    /// (`Duration::ZERO` disables reattach-running; max `86400` seconds).
    pub reattach_window: Duration,
    /// Maximum number of concurrent keeper processes (default `256`).
    pub max_keepers: usize,

    /// Optional override for the maximum number of open sessions in the runtime.
    ///
    /// When `None`, the runtime's configured cap (default [`axp_core::DEFAULT_MAX_SESSIONS`])
    /// is left untouched.
    pub max_sessions: Option<usize>,

    /// Whether `session.open` allows workspace resources (defaults to `true`).
    ///
    /// Tool-only servers that set this to `false` should pair it with
    /// [`DefaultWorkspace::Empty`] if MCP auto-sessions are enabled.
    pub allow_workspace_resources: bool,

    /// Optional operator-supplied quickstart steps emitted by L0 discovery.
    ///
    /// When `None`, discovery generates policy-adaptive default steps.
    pub quickstart: Option<Vec<String>>,

    /// Optional `serverInfo.name` reported by the MCP `initialize` handler.
    pub mcp_server_name: Option<String>,
}

impl Default for ServerPolicy {
    fn default() -> Self {
        Self {
            allow_dev_none: false,
            allow_code_jobs: false,
            allow_command_jobs: true,
            max_grant_walk_objects: 1_000_000,
            windows_appcontainer_mode: axp_core::WindowsAppContainerMode::Auto,
            allowed_workspace_roots: Vec::new(),
            bootstrap_token: None,
            allowed_hosts: Vec::new(),
            channel_allowed_origins: Vec::new(),
            base_path: BasePath::root(),
            title: DEFAULT_DISCOVERY_TITLE.to_owned(),
            summary: DEFAULT_DISCOVERY_SUMMARY.to_owned(),
            mcp_enabled: true,
            default_workspace: None,
            default_capabilities: None,
            max_capabilities: None,
            approve_capabilities: None,
            job_limits: None,
            default_sandbox_tier: None,
            allow_in_process_providers: false,
            enforce_artifact_read_grant: true,
            mcp_expose_resources: true,
            max_mcp_sessions: 64,
            mcp_session_idle_ttl: Duration::from_secs(30 * 60),
            mcp_session_max_ttl: Duration::from_secs(24 * 60 * 60),
            allow_unauthenticated_mcp_auto_session: false,
            max_request_body_bytes: DEFAULT_MAX_REQUEST_BODY_BYTES,
            host_id: "local".to_owned(),
            min_protocol_version: axp_proto::PROTOCOL_VERSION_0_2.to_owned(),
            enabled_profiles: axp_proto::SUPPORTED_PROFILES
                .iter()
                .filter(|profile| **profile != axp_proto::PROFILE_ENVIRONMENT)
                .map(|profile| (*profile).to_owned())
                .collect(),
            vendor_profile_versions: std::collections::BTreeMap::new(),
            session_idle_timeout: None,
            lease_managed_kinds: vec!["terminal".to_owned()],
            egress_private_hosts: Vec::new(),
            max_egress_connections: axp_core::DEFAULT_MAX_EGRESS_CONNECTIONS,
            max_egress_connections_per_session:
                axp_core::DEFAULT_MAX_EGRESS_CONNECTIONS_PER_SESSION,
            max_egress_connections_total: axp_core::DEFAULT_MAX_EGRESS_CONNECTIONS_TOTAL,
            max_egress_handshakes: axp_core::DEFAULT_MAX_EGRESS_HANDSHAKES,
            egress_connect_rate_per_second: axp_core::DEFAULT_EGRESS_CONNECT_RATE_PER_SECOND,
            max_egress_lookups: axp_core::DEFAULT_MAX_EGRESS_LOOKUPS,
            max_egress_lookups_total: axp_core::DEFAULT_MAX_EGRESS_LOOKUPS_TOTAL,
            egress_request_timeout_ms: axp_core::DEFAULT_EGRESS_REQUEST_TIMEOUT_MS,
            egress_resolve_timeout_ms: axp_core::DEFAULT_EGRESS_RESOLVE_TIMEOUT_MS,
            egress_connect_timeout_ms: axp_core::DEFAULT_EGRESS_CONNECT_TIMEOUT_MS,
            egress_idle_timeout_ms: axp_core::DEFAULT_EGRESS_IDLE_TIMEOUT_MS,
            max_egress_audit_events: axp_core::EGRESS_DEFAULT_MAX_AUDIT_EVENTS,
            environment_templates: Vec::new(),
            host_environments: Vec::new(),
            max_environments: axp_core::environment::DEFAULT_MAX_ENVIRONMENTS,
            max_environments_per_root_session:
                axp_core::environment::DEFAULT_MAX_ENVIRONMENTS_PER_ROOT_SESSION,
            max_environments_creating: axp_core::environment::DEFAULT_MAX_ENVIRONMENTS_CREATING,
            max_environment_cpus_total: axp_core::environment::DEFAULT_MAX_ENVIRONMENT_CPUS_TOTAL,
            max_environment_memory_bytes_total:
                axp_core::environment::DEFAULT_MAX_ENVIRONMENT_MEMORY_BYTES_TOTAL,
            max_environment_disk_bytes_total: None,
            environment_create_rate_per_minute:
                axp_core::environment::DEFAULT_ENVIRONMENT_CREATE_RATE_PER_MINUTE,
            environment_allow_create: true,
            reserved_state_root: None,
            reserved_config_dirs: Vec::new(),
            state_dir: None,
            reattach_window: Duration::ZERO,
            max_keepers: axp_core::keeper::DEFAULT_MAX_KEEPERS,
            max_sessions: None,
            allow_workspace_resources: true,
            quickstart: None,
            mcp_server_name: None,
        }
    }
}

impl ServerPolicy {
    /// Set whether `dev-none` sessions are allowed.
    pub fn with_allow_dev_none(mut self, allow: bool) -> Self {
        self.allow_dev_none = allow;
        self
    }

    /// Set whether `kind: "code"` jobs are enabled on `1.x` sessions.
    pub fn with_allow_code_jobs(mut self, allow: bool) -> Self {
        self.allow_code_jobs = allow;
        self
    }

    /// Enable or disable `command` job support in `axp.execution.optional`.
    ///
    /// Set to `false` for capability-only servers that do not implement shell
    /// command execution; sessions then omit `"command"` from
    /// `axp.execution.optional` and reject `kind: "command"` with `-32003`
    /// (`not_implemented`).
    #[must_use]
    pub fn with_allow_command_jobs(mut self, allow: bool) -> Self {
        self.allow_command_jobs = allow;
        self
    }

    /// Set the maximum number of filesystem objects walked for Windows AppContainer ACLs.
    pub fn with_max_grant_walk_objects(mut self, max: usize) -> Self {
        self.max_grant_walk_objects = max;
        self
    }

    /// Set the Windows AppContainer confinement mode.
    pub fn with_windows_appcontainer_mode(
        mut self,
        mode: axp_core::WindowsAppContainerMode,
    ) -> Self {
        self.windows_appcontainer_mode = mode;
        self
    }

    /// Set the sliding inactivity timeout applied to opened AXP sessions.
    pub fn with_session_idle_timeout(mut self, timeout: Option<Duration>) -> Self {
        self.session_idle_timeout = timeout;
        self
    }

    /// Set the reattach window for keeping process trees alive across restarts.
    pub fn with_reattach_window(mut self, window: Duration) -> Self {
        self.reattach_window = window;
        self
    }

    /// Set the maximum number of concurrent keeper processes.
    pub fn with_max_keepers(mut self, max: usize) -> Self {
        self.max_keepers = max;
        self
    }

    /// Override the maximum number of open sessions enforced by the runtime.
    pub fn with_max_sessions(mut self, max: usize) -> Self {
        self.max_sessions = Some(max);
        self
    }

    /// Set whether `session.open` accepts workspace resources.
    pub fn with_allow_workspace_resources(mut self, allow: bool) -> Self {
        self.allow_workspace_resources = allow;
        self
    }

    /// Validate and configure custom quickstart steps emitted by L0 discovery.
    ///
    /// # Errors
    ///
    /// Returns [`TransportError::InvalidParams`] if `steps` is empty, contains
    /// more than 16 entries, or any entry is empty, exceeds 512 bytes, or
    /// contains ASCII control characters.
    pub fn with_quickstart<I, S>(mut self, steps: I) -> Result<Self, TransportError>
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        const MAX_QUICKSTART_STEPS: usize = 16;
        const MAX_QUICKSTART_STEP_BYTES: usize = 512;

        let mut validated = Vec::new();
        for step in steps {
            if validated.len() >= MAX_QUICKSTART_STEPS {
                return Err(TransportError::InvalidParams(format!(
                    "quickstart must contain at most {MAX_QUICKSTART_STEPS} steps"
                )));
            }
            let raw = step.into();
            validated.push(validate_discovery_text(
                "quickstart step",
                &raw,
                MAX_QUICKSTART_STEP_BYTES,
            )?);
        }
        if validated.is_empty() {
            return Err(TransportError::InvalidParams(
                "quickstart must contain at least one step".to_owned(),
            ));
        }
        self.quickstart = Some(validated);
        Ok(self)
    }

    /// Validate and configure `serverInfo.name` reported by MCP `initialize`.
    ///
    /// # Errors
    ///
    /// Returns [`TransportError::InvalidParams`] if `name` is empty, exceeds
    /// [`MAX_DISCOVERY_TITLE_BYTES`], or contains ASCII control characters.
    pub fn with_mcp_server_name(mut self, name: impl Into<String>) -> Result<Self, TransportError> {
        let raw = name.into();
        self.mcp_server_name = Some(validate_discovery_text(
            "mcp_server_name",
            &raw,
            MAX_DISCOVERY_TITLE_BYTES,
        )?);
        Ok(self)
    }

    /// Canonicalize and restrict session workspaces to `roots`.
    ///
    /// # Errors
    ///
    /// Returns [`axp_core::Error::InvalidWorkspace`] if any root does not exist
    /// or is not a directory.
    pub fn with_workspace_roots<I, P>(mut self, roots: I) -> axp_core::Result<Self>
    where
        I: IntoIterator<Item = P>,
        P: AsRef<Path>,
    {
        let mut canonical = Vec::new();
        for root in roots {
            let ws = Workspace::new(root)?;
            canonical.push(ws.root().to_path_buf());
        }
        self.allowed_workspace_roots = canonical;
        Ok(self)
    }

    /// Require `Authorization: Bearer <token>` matching `raw` on `session.open`.
    ///
    /// # Errors
    ///
    /// Returns [`axp_core::Error::InvalidToken`] if `raw` is empty or contains
    /// whitespace.
    pub fn with_bootstrap_token(mut self, raw: &str) -> axp_core::Result<Self> {
        self.bootstrap_token = Some(CapToken::from_raw(raw)?);
        Ok(self)
    }

    /// Validate that this policy satisfies the fail-closed requirements for a TCP listener.
    ///
    /// TCP listeners must configure both a bootstrap token (`--bootstrap-token-file` or
    /// `AXP_BOOTSTRAP_TOKEN`) and at least one allowed workspace root (`--workspace-root`).
    ///
    /// # Errors
    ///
    /// Returns [`TransportError::InvalidParams`] if either requirement is missing.
    pub fn validate_tcp_listener(&self) -> Result<(), TransportError> {
        if self.bootstrap_token.is_none() {
            return Err(TransportError::InvalidParams(
                "TCP listener requires a bootstrap token (--bootstrap-token-file or AXP_BOOTSTRAP_TOKEN)"
                    .to_owned(),
            ));
        }
        if self.allow_workspace_resources && self.allowed_workspace_roots.is_empty() {
            return Err(TransportError::InvalidParams(
                "TCP listener requires at least one allowed workspace root (--workspace-root)"
                    .to_owned(),
            ));
        }
        Ok(())
    }

    /// Validate, normalize, and configure additional allowed HTTP `Host` values.
    ///
    /// # Errors
    ///
    /// Returns [`TransportError::InvalidParams`] if any entry is empty, contains
    /// whitespace, specifies a port, or is otherwise malformed.
    pub fn try_with_allowed_hosts<I, S>(mut self, hosts: I) -> Result<Self, TransportError>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let mut normalized = Vec::new();
        for host in hosts {
            normalized.push(validate_and_normalize_allowed_host(host.as_ref())?);
        }
        self.allowed_hosts = normalized;
        Ok(self)
    }

    /// Normalize and configure additional allowed HTTP `Host` values.
    ///
    /// Valid entries are normalized; invalid entries are preserved verbatim so
    /// [`ServerPolicy::validate_startup`] catches and rejects them.
    pub fn with_allowed_hosts<I, S>(mut self, hosts: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        self.allowed_hosts = hosts
            .into_iter()
            .map(|host| {
                let raw = host.as_ref();
                validate_and_normalize_allowed_host(raw).unwrap_or_else(|_| raw.to_owned())
            })
            .collect();
        self
    }

    /// Configure allowed HTTP `Origin` values for WebSocket connections to
    /// `GET <base>/channel/attach`.
    pub fn with_channel_allowed_origins<I, S>(mut self, origins: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        self.channel_allowed_origins = origins
            .into_iter()
            .map(|origin| origin.as_ref().trim().to_owned())
            .filter(|origin| !origin.is_empty())
            .collect();
        self
    }

    /// Validate and configure the HTTP mount prefix (e.g. `"/axp"`).
    ///
    /// # Errors
    ///
    /// Returns [`TransportError::InvalidParams`] if `raw` is not a valid mount path.
    pub fn with_base_path(mut self, raw: &str) -> Result<Self, TransportError> {
        self.base_path = BasePath::parse(raw)?;
        Ok(self)
    }

    /// Configure the public display title emitted by L0 discovery.
    ///
    /// # Errors
    ///
    /// Returns [`TransportError::InvalidParams`] if `title` is empty, exceeds
    /// [`MAX_DISCOVERY_TITLE_BYTES`], or contains control characters.
    pub fn with_title(mut self, title: impl AsRef<str>) -> Result<Self, TransportError> {
        self.title = validate_discovery_text("title", title.as_ref(), MAX_DISCOVERY_TITLE_BYTES)?;
        Ok(self)
    }

    /// Configure the public summary emitted by L0 discovery.
    ///
    /// # Errors
    ///
    /// Returns [`TransportError::InvalidParams`] if `summary` is empty, exceeds
    /// [`MAX_DISCOVERY_SUMMARY_BYTES`], or contains control characters.
    pub fn with_summary(mut self, summary: impl AsRef<str>) -> Result<Self, TransportError> {
        self.summary =
            validate_discovery_text("summary", summary.as_ref(), MAX_DISCOVERY_SUMMARY_BYTES)?;
        Ok(self)
    }

    /// Enable or disable mounting the inbound MCP edge (`<base>/mcp`).
    pub fn with_mcp_edge(mut self, enabled: bool) -> Self {
        self.mcp_enabled = enabled;
        self
    }

    /// Configure an isolated per-session subdirectory root for sessions omitting `workspace`.
    pub fn with_default_workspace_per_session(
        mut self,
        root: impl AsRef<Path>,
    ) -> axp_core::Result<Self> {
        let ws = Workspace::new(root)?;
        self.default_workspace = Some(DefaultWorkspace::PerSessionSubdir(ws.root().to_path_buf()));
        Ok(self)
    }

    /// Configure a shared default workspace directory for sessions omitting `workspace`.
    pub fn with_default_workspace_shared(
        mut self,
        root: impl AsRef<Path>,
    ) -> axp_core::Result<Self> {
        let ws = Workspace::new(root)?;
        self.default_workspace = Some(DefaultWorkspace::Shared(ws.root().to_path_buf()));
        Ok(self)
    }

    /// Configure an explicit empty default (`resources: []`) for workspace-less v0.2 hosts.
    pub fn with_default_workspace_empty(mut self) -> Self {
        self.default_workspace = Some(DefaultWorkspace::Empty);
        self
    }

    /// Configure the host identifier reported on `session.open` and resolved onto resources.
    pub fn with_host_id(mut self, host_id: impl Into<String>) -> Self {
        self.host_id = host_id.into();
        self
    }

    /// Keep durable host state in `dir` (RFC 0002 §5), or keep all state in
    /// memory with `None`.
    #[must_use]
    pub fn with_state_dir(mut self, dir: Option<PathBuf>) -> Self {
        self.state_dir = dir;
        self
    }

    /// Configure the minimum accepted AXP protocol version (`"0.2.0"` or `"1.<m>.0"`; start-up
    /// validation refuses any other value).
    pub fn with_min_protocol_version(mut self, version: impl Into<String>) -> Self {
        self.min_protocol_version = version.into();
        self
    }

    /// Configure the policy-enabled v0.2 profile identifiers.
    pub fn with_enabled_profiles<I, S>(mut self, profiles: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        self.enabled_profiles = profiles
            .into_iter()
            .map(|p| p.as_ref().to_owned())
            .collect();
        self
    }

    /// Register the versions that the vendor profile `name` offers.
    ///
    /// Negotiation picks the highest version that the client also lists.
    /// [`ServerPolicy::validate_startup`] checks the name and the versions.
    pub fn with_vendor_profile_versions<I, S>(
        mut self,
        name: impl Into<String>,
        versions: I,
    ) -> Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        self.vendor_profile_versions.insert(
            name.into(),
            versions
                .into_iter()
                .map(|v| v.as_ref().to_owned())
                .collect(),
        );
        self
    }

    /// Configure channel kinds governed by control leases even without `axp.lease`.
    pub fn with_lease_managed_kinds(mut self, kinds: Vec<String>) -> Self {
        self.lease_managed_kinds = kinds;
        self
    }

    /// Configure the default sandbox tier used when `session.open` omits `sandbox_tier`.
    pub fn with_default_sandbox_tier(mut self, tier: EnforcementTier) -> Self {
        self.default_sandbox_tier = Some(tier);
        self
    }

    /// Explicitly opt in to `TrustedInProcess` providers on HTTP/MCP sessions.
    pub fn with_allow_in_process_providers(mut self, allow: bool) -> Self {
        self.allow_in_process_providers = allow;
        self
    }

    /// Set whether `GET <base>/artifacts/{id}` and MCP `artifact://` reads require
    /// `artifact.read(<id>)` or `artifact.read(*)`.
    pub fn with_enforce_artifact_read_grant(mut self, enforce: bool) -> Self {
        self.enforce_artifact_read_grant = enforce;
        self
    }

    /// Enable or disable MCP `resources/list` and `resources/read` exposure.
    pub fn with_mcp_expose_resources(mut self, expose: bool) -> Self {
        self.mcp_expose_resources = expose;
        self
    }

    /// Configure the maximum number of concurrent MCP auto-opened sessions.
    pub fn with_max_mcp_sessions(mut self, max: usize) -> Self {
        self.max_mcp_sessions = max;
        self
    }

    /// Configure the idle TTL for MCP auto-opened sessions.
    pub fn with_mcp_session_idle_ttl(mut self, ttl: Duration) -> Self {
        self.mcp_session_idle_ttl = ttl;
        self
    }

    /// Configure the absolute maximum TTL for MCP auto-opened sessions.
    pub fn with_mcp_session_max_ttl(mut self, ttl: Duration) -> Self {
        self.mcp_session_max_ttl = ttl;
        self
    }

    /// Explicitly allow unauthenticated MCP auto-sessions when `bootstrap_token` is `None`.
    ///
    /// Requires a known local peer (loopback TCP, including IPv4-mapped loopback, or a Unix domain
    /// socket) and a loopback `Host` header. A reverse proxy on the same machine makes every caller
    /// look local; never enable on non-loopback bindings or behind a local reverse proxy.
    pub fn with_allow_unauthenticated_mcp_auto_session(mut self, allow: bool) -> Self {
        self.allow_unauthenticated_mcp_auto_session = allow;
        self
    }

    /// Configure the maximum HTTP request body size in bytes accepted by the router.
    pub fn with_max_request_body_bytes(mut self, bytes: usize) -> Self {
        self.max_request_body_bytes = bytes;
        self
    }
    /// Configure the capabilities granted when `session.open` omits `capabilities` (`None`).
    ///
    /// Operator grants follow the strict `1.x` grammar on every protocol version. A bad grant
    /// returns an error that names the setting, the value and the `tool:<name>` form, so the
    /// server never starts with it. This is the only way to set the default grants.
    pub fn with_default_capabilities_wire(
        mut self,
        caps: &[axp_proto::Capability],
    ) -> Result<Self, TransportError> {
        self.default_capabilities = Some(parse_operator_grants("default_capabilities", caps)?);
        Ok(self)
    }

    /// Configure the capability ceiling enforced on `session.open`.
    ///
    /// Strict like [`ServerPolicy::with_default_capabilities_wire`]. This is the only way to set
    /// the ceiling.
    pub fn with_max_capabilities_wire(
        mut self,
        capabilities: impl IntoIterator<Item = axp_proto::Capability>,
    ) -> Result<Self, TransportError> {
        let wire: Vec<axp_proto::Capability> = capabilities.into_iter().collect();
        self.max_capabilities = Some(parse_operator_grants("max_capabilities", &wire)?);
        Ok(self)
    }

    /// Configure capabilities whose matching jobs require pre-spawn approval
    /// (`axp serve --approve <CAP>`).
    ///
    /// Strict like [`ServerPolicy::with_default_capabilities_wire`].
    pub fn with_approve_capabilities_wire(
        mut self,
        capabilities: impl IntoIterator<Item = axp_proto::Capability>,
    ) -> Result<Self, TransportError> {
        let wire: Vec<axp_proto::Capability> = capabilities.into_iter().collect();
        let parsed = parse_operator_grants("approve_capabilities", &wire)?;
        for raw in &wire {
            let cap = RuntimeCapability::parse_str_strict(&raw.0).map_err(|e| {
                TransportError::InvalidParams(format!(
                    "approve_capabilities contains invalid capability `{}`: {e}",
                    raw.0
                ))
            })?;
            if !matches!(
                cap,
                RuntimeCapability::ProcSpawn | RuntimeCapability::Tool(_)
            ) {
                return Err(TransportError::InvalidParams(format!(
                    "approve_capabilities (--approve) only supports `proc.spawn` and `tool:<name>`, got `{}`",
                    raw.0
                )));
            }
        }
        self.approve_capabilities = Some(parsed);
        Ok(self)
    }

    /// Override resource limits for every sandboxed job and terminal
    /// (`axp serve --job-limit KEY=VALUE`).
    ///
    /// Each entry is `KEY=VALUE`. Keys: `cpu` (seconds), `nofile` (count), `fsize`, `core`
    /// and `data` (bytes; a `K`, `M`, `G` or `T` suffix multiplies by 1024 per step). The
    /// value `none` sets no limit, so the child inherits the server's own. Keys not listed
    /// keep their defaults. At spawn each limit is still clamped to the server's hard
    /// limit, so this can never give a job more than the server itself has.
    pub fn with_job_limits_wire<S: AsRef<str>>(
        mut self,
        entries: impl IntoIterator<Item = S>,
    ) -> Result<Self, TransportError> {
        let mut limits = self.job_limits.unwrap_or_default();
        let mut seen: Vec<String> = Vec::new();
        for entry in entries {
            let entry = entry.as_ref();
            let bad = |why: &str| {
                TransportError::InvalidParams(format!("invalid job limit `{entry}`: {why}"))
            };
            let (key, value) = entry
                .split_once('=')
                .ok_or_else(|| bad("expected KEY=VALUE"))?;
            let (key, value) = (key.trim(), value.trim());
            if seen.iter().any(|k| k == key) {
                return Err(bad("this key is given twice"));
            }
            let bytes = matches!(key, "fsize" | "core" | "data");
            let parsed = if value.eq_ignore_ascii_case("none") {
                None
            } else {
                Some(parse_limit_value(value, bytes).map_err(|why| bad(&why))?)
            };
            if parsed == Some(0) && matches!(key, "cpu" | "nofile" | "data") {
                return Err(bad("0 would stop every job; use `none` for no limit"));
            }
            match key {
                "cpu" => limits.cpu_secs = parsed,
                "nofile" => limits.nofile = parsed,
                "fsize" => limits.fsize_bytes = parsed,
                "core" => limits.core_bytes = parsed,
                "data" => limits.data_bytes = parsed,
                _ => {
                    return Err(bad(
                        "unknown key; expected cpu, nofile, fsize, core or data",
                    ));
                }
            }
            seen.push(key.to_owned());
        }
        self.job_limits = Some(limits);
        Ok(self)
    }

    /// Configure explicitly permitted private egress destinations.
    pub fn with_egress_private_hosts(mut self, hosts: Vec<NetConnectTarget>) -> Self {
        self.egress_private_hosts = hosts;
        self
    }

    /// Parse and configure explicitly permitted private egress destinations.
    pub fn with_egress_private_hosts_strs<I, S>(mut self, hosts: I) -> Result<Self, TransportError>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let mut parsed = Vec::new();
        for h in hosts {
            let target = NetConnectTarget::parse(h.as_ref())?;
            parsed.push(target);
        }
        self.egress_private_hosts = parsed;
        Ok(self)
    }

    /// Configure maximum concurrent outbound egress connections per job/channel.
    pub fn with_max_egress_connections(mut self, max: usize) -> Self {
        self.max_egress_connections = max;
        self
    }

    /// Configure maximum concurrent outbound egress connections per session.
    pub fn with_max_egress_connections_per_session(mut self, max: usize) -> Self {
        self.max_egress_connections_per_session = max;
        self
    }

    /// Configure maximum concurrent outbound egress connections across the runtime.
    pub fn with_max_egress_connections_total(mut self, max: usize) -> Self {
        self.max_egress_connections_total = max;
        self
    }

    /// Configure maximum concurrent in-flight egress handshakes.
    pub fn with_max_egress_handshakes(mut self, max: usize) -> Self {
        self.max_egress_handshakes = max;
        self
    }

    /// Configure sustained outbound egress connection rate limit per session (connections/sec).
    pub fn with_egress_connect_rate_per_second(mut self, rate: u32) -> Self {
        self.egress_connect_rate_per_second = rate;
        self
    }

    /// Configure maximum concurrent DNS lookups per session.
    pub fn with_max_egress_lookups(mut self, max: usize) -> Self {
        self.max_egress_lookups = max;
        self
    }

    /// Configure maximum concurrent DNS lookups across the runtime.
    pub fn with_max_egress_lookups_total(mut self, max: usize) -> Self {
        self.max_egress_lookups_total = max;
        self
    }

    /// Configure egress request header timeout in milliseconds.
    pub fn with_egress_request_timeout_ms(mut self, ms: u64) -> Self {
        self.egress_request_timeout_ms = ms;
        self
    }

    /// Configure egress DNS resolution timeout in milliseconds.
    pub fn with_egress_resolve_timeout_ms(mut self, ms: u64) -> Self {
        self.egress_resolve_timeout_ms = ms;
        self
    }

    /// Configure egress upstream TCP connect timeout in milliseconds.
    pub fn with_egress_connect_timeout_ms(mut self, ms: u64) -> Self {
        self.egress_connect_timeout_ms = ms;
        self
    }

    /// Configure egress idle connection timeout in milliseconds.
    pub fn with_egress_idle_timeout_ms(mut self, ms: u64) -> Self {
        self.egress_idle_timeout_ms = ms;
        self
    }

    /// Configure per-session cap on egress audit events.
    pub fn with_max_egress_audit_events(mut self, max: usize) -> Self {
        self.max_egress_audit_events = max;
        self
    }

    /// Configure environment templates for `environment.create`.
    pub fn with_environment_templates(
        mut self,
        templates: Vec<axp_core::environment::EnvironmentTemplateConfig>,
    ) -> Self {
        self.environment_templates = templates;
        self
    }

    /// Configure host-managed static environments.
    pub fn with_host_environments(
        mut self,
        envs: Vec<axp_core::environment::HostEnvironmentConfig>,
    ) -> Self {
        self.host_environments = envs;
        self
    }

    /// Configure maximum total concurrent environments across the runtime.
    pub fn with_max_environments(mut self, max: usize) -> Self {
        self.max_environments = max;
        self
    }

    /// Configure maximum concurrent environments per root session.
    pub fn with_max_environments_per_root_session(mut self, max: usize) -> Self {
        self.max_environments_per_root_session = max;
        self
    }

    /// Configure maximum environments in `creating` concurrently across the host.
    pub fn with_max_environments_creating(mut self, max: usize) -> Self {
        self.max_environments_creating = max;
        self
    }

    /// Configure the runtime state root reserved against all environment shares.
    pub fn with_reserved_state_root(mut self, path: Option<std::path::PathBuf>) -> Self {
        self.reserved_state_root = path;
        self
    }

    /// Configure config/token directories reserved against all environment shares.
    pub fn with_reserved_config_dirs(mut self, dirs: Vec<std::path::PathBuf>) -> Self {
        self.reserved_config_dirs = dirs;
        self
    }

    /// Configure maximum aggregate CPU quota across all active environments.
    pub fn with_max_environment_cpus_total(mut self, max: u64) -> Self {
        self.max_environment_cpus_total = max;
        self
    }

    /// Configure maximum aggregate memory quota in bytes across all active environments.
    pub fn with_max_environment_memory_bytes_total(mut self, max: u64) -> Self {
        self.max_environment_memory_bytes_total = max;
        self
    }

    /// Configure optional maximum aggregate disk quota in bytes across all active environments.
    pub fn with_max_environment_disk_bytes_total(mut self, max: Option<u64>) -> Self {
        self.max_environment_disk_bytes_total = max;
        self
    }

    /// Configure sustained `environment.create` rate limit per minute.
    pub fn with_environment_create_rate_per_minute(mut self, rate: u32) -> Self {
        self.environment_create_rate_per_minute = rate;
        self
    }

    /// Configure whether `environment.create` and `environment.remove` are enabled.
    pub fn with_environment_allow_create(mut self, allow: bool) -> Self {
        self.environment_allow_create = allow;
        self
    }

    /// Build an [`axp_core::environment::EnvironmentPolicy`] snapshot from this server policy.
    pub fn environment_policy(&self) -> axp_core::environment::EnvironmentPolicy {
        let reserved_executable_dir = std::env::current_exe()
            .ok()
            .and_then(|p| p.parent().map(std::path::Path::to_path_buf));
        axp_core::environment::EnvironmentPolicy {
            environment_templates: self.environment_templates.clone(),
            host_environments: self.host_environments.clone(),
            max_environments: self.max_environments,
            max_environments_per_root_session: self.max_environments_per_root_session,
            max_environments_creating: self.max_environments_creating,
            max_environment_cpus_total: self.max_environment_cpus_total,
            max_environment_memory_bytes_total: self.max_environment_memory_bytes_total,
            max_environment_disk_bytes_total: self.max_environment_disk_bytes_total,
            environment_create_rate_per_minute: self.environment_create_rate_per_minute,
            reserved_state_root: self.reserved_state_root.clone(),
            reserved_config_dirs: self.reserved_config_dirs.clone(),
            reserved_executable_dir,
        }
    }

    /// Return the effective list of enabled profiles, automatically including
    /// [`axp_proto::PROFILE_ENVIRONMENT`] when templates or host environments are configured.
    pub fn effective_enabled_profiles(&self) -> Vec<String> {
        let mut profiles = self.enabled_profiles.clone();
        let has_env = !self.environment_templates.is_empty() || !self.host_environments.is_empty();
        if has_env && !profiles.iter().any(|p| p == axp_proto::PROFILE_ENVIRONMENT) {
            profiles.push(axp_proto::PROFILE_ENVIRONMENT.to_owned());
        } else if !has_env {
            profiles.retain(|p| p != axp_proto::PROFILE_ENVIRONMENT);
        }
        profiles
    }

    /// Build an [`EgressPolicy`] snapshot from this server policy's egress fields.
    pub fn egress_policy(&self) -> EgressPolicy {
        EgressPolicy {
            egress_private_hosts: self.egress_private_hosts.clone(),
            max_egress_connections: self.max_egress_connections,
            max_egress_connections_per_session: self.max_egress_connections_per_session,
            max_egress_connections_total: self.max_egress_connections_total,
            max_egress_handshakes: self.max_egress_handshakes,
            egress_connect_rate_per_second: self.egress_connect_rate_per_second,
            max_egress_lookups: self.max_egress_lookups,
            max_egress_lookups_total: self.max_egress_lookups_total,
            egress_request_timeout_ms: self.egress_request_timeout_ms,
            egress_resolve_timeout_ms: self.egress_resolve_timeout_ms,
            egress_connect_timeout_ms: self.egress_connect_timeout_ms,
            egress_idle_timeout_ms: self.egress_idle_timeout_ms,
            max_egress_audit_events: self.max_egress_audit_events,
        }
    }

    /// Refuse a durable state directory that is relative or lies inside a
    /// workspace root: a job there could read every session's logs.
    fn validate_state_dir(&self) -> Result<(), String> {
        let Some(dir) = &self.state_dir else {
            return Ok(());
        };
        if !dir.is_absolute() {
            return Err(format!(
                "state_dir `{}` must be an absolute path",
                dir.display()
            ));
        }
        if dir
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
        {
            return Err(format!(
                "state_dir `{}` must not contain `..`; name the directory directly",
                dir.display()
            ));
        }
        let state_norm = normalize_path_for_containment(dir);
        let mut roots: Vec<&PathBuf> = self.allowed_workspace_roots.iter().collect();
        match &self.default_workspace {
            Some(DefaultWorkspace::PerSessionSubdir(root) | DefaultWorkspace::Shared(root)) => {
                roots.push(root);
            }
            Some(DefaultWorkspace::Empty) | None => {}
        }
        for root in roots {
            let root_norm = normalize_path_for_containment(root);
            if state_norm.starts_with(&root_norm) {
                return Err(format!(
                    "state_dir `{}` lies inside workspace root `{}`; choose a directory outside every workspace root",
                    dir.display(),
                    root.display()
                ));
            }
            if root_norm.starts_with(&state_norm) {
                return Err(format!(
                    "state_dir `{}` is an ancestor of workspace root `{}`; choose a directory outside every workspace root",
                    dir.display(),
                    root.display()
                ));
            }
        }
        Ok(())
    }

    fn validate_vendor_profiles(&self) -> Result<(), String> {
        for (name, versions) in &self.vendor_profile_versions {
            let valid_name = is_vendor_profile_name(name);
            if !valid_name {
                return Err(format!(
                    "vendor_profile_versions contains invalid profile name `{name}`: expected `x-<vendor>.<name>`"
                ));
            }
            if versions.is_empty() {
                return Err(format!(
                    "vendor_profile_versions for `{name}` is empty: list at least one `<major>.<minor>` version"
                ));
            }
            for version in versions {
                if !is_canonical_profile_version(version) {
                    return Err(format!(
                        "vendor_profile_versions for `{name}` contains invalid version `{version}`: expected `<major>.<minor>` with no leading zeros"
                    ));
                }
            }
            if !self.enabled_profiles.iter().any(|p| p == name) {
                return Err(format!(
                    "vendor_profile_versions names `{name}`, which is not in enabled_profiles and is never offered"
                ));
            }
        }
        Ok(())
    }

    /// Validate startup invariants before serving requests.
    ///
    /// When the server allows sandboxed tiers, rejects any `Legacy` `net.connect`
    /// grant in `default_capabilities` or `max_capabilities`, and verifies that
    /// `egress_private_hosts` entries are valid strict DNS names or IP literals.
    pub fn validate_startup(&self) -> Result<(), String> {
        if !axp_proto::validate_min_protocol_version(
            &self.min_protocol_version,
            axp_proto::MAX_V1_MINOR,
        ) {
            return Err(format!(
                "invalid min_protocol_version '{}': expected \"0.2.0\" or \"1.<m>.0\" with m <= {}",
                self.min_protocol_version,
                axp_proto::MAX_V1_MINOR,
            ));
        }
        self.validate_state_dir()?;
        self.validate_vendor_profiles()?;
        // Sandboxed tiers are always permitted by ServerPolicy (dev-none is opt-in).
        for (field_name, cap_set) in [
            ("default_capabilities", self.default_capabilities.as_ref()),
            ("max_capabilities", self.max_capabilities.as_ref()),
        ] {
            if let Some(caps) = cap_set {
                for grant in caps.grants() {
                    if let RuntimeCapability::NetConnect(target) = grant
                        && let Some(reason) = target.strict_net_connect_error()
                    {
                        return Err(format!(
                            "{field_name} contains legacy grant `{grant}`: {reason}"
                        ));
                    }
                }
            }
        }
        for target in &self.egress_private_hosts {
            if let Some(reason) = target.strict_net_connect_error() {
                return Err(format!(
                    "egress_private_hosts contains invalid target `{target}`: {reason}"
                ));
            }
        }
        if self.max_grant_walk_objects == 0 {
            return Err("max_grant_walk_objects must be greater than 0".to_owned());
        }
        if self.max_environments_creating == 0 {
            return Err("max_environments_creating must be greater than 0".to_owned());
        }
        if self.max_sessions == Some(0) {
            return Err("max_sessions must be greater than 0".to_owned());
        }
        if !self.allow_workspace_resources
            && matches!(
                self.default_workspace,
                Some(DefaultWorkspace::Shared(_) | DefaultWorkspace::PerSessionSubdir(_))
            )
        {
            return Err(
                "allow_workspace_resources cannot be false when default_workspace is Shared or PerSessionSubdir"
                    .to_owned(),
            );
        }
        for host in &self.allowed_hosts {
            validate_and_normalize_allowed_host(host).map_err(|e| e.to_string())?;
        }
        if !self.reattach_window.is_zero() {
            if self.state_dir.is_none() {
                return Err(
                    "reattach-running requires a state directory: `--reattach-window-secs` > 0 requires `--state-dir`"
                        .to_owned(),
                );
            }
            if self.reattach_window
                > Duration::from_secs(axp_core::keeper::MAX_REATTACH_WINDOW_SECS)
            {
                return Err(format!(
                    "--reattach-window-secs must not exceed {} seconds",
                    axp_core::keeper::MAX_REATTACH_WINDOW_SECS
                ));
            }
        }
        self.environment_policy()
            .validate()
            .map_err(|e| e.to_string())?;
        Ok(())
    }
}

/// `x-<vendor>.<name>` with ASCII letters, digits, `-`, `_` and `.` only.
pub(crate) fn is_vendor_profile_name(name: &str) -> bool {
    name.strip_prefix("x-").is_some_and(|rest| {
        rest.split_once('.').is_some_and(|(vendor, local)| {
            !vendor.is_empty()
                && !local.is_empty()
                && rest
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        })
    })
}

/// `<major>.<minor>` in ASCII digits, with no leading zeros, so `1.01` and `1.1` cannot both exist.
pub(crate) fn is_canonical_profile_version(version: &str) -> bool {
    let canonical = |part: &str| {
        !part.is_empty()
            && part.bytes().all(|b| b.is_ascii_digit())
            && (part == "0" || !part.starts_with('0'))
            && part.parse::<u64>().is_ok()
    };
    version
        .split_once('.')
        .is_some_and(|(major, minor)| canonical(major) && canonical(minor))
}

/// Parse operator grants under the strict rules. The error names the setting and the value.
fn parse_operator_grants(
    setting: &str,
    wire: &[axp_proto::Capability],
) -> Result<CapabilitySet, TransportError> {
    let grants = wire
        .iter()
        .map(|cap| {
            RuntimeCapability::parse_str_strict(&cap.0).map_err(|e| {
                TransportError::InvalidParams(format!(
                    "{setting} contains invalid capability `{}`: {e}; use `tool:<name>` for tool grants",
                    cap.0
                ))
            })
        })
        .collect::<Result<Vec<_>, _>>()?;
    Ok(CapabilitySet::new(grants))
}

/// Resolve `path` through its deepest existing ancestor, so a symlink in
/// that ancestor resolves even when the rest does not exist yet. The rest
/// is appended as written.
fn resolve_existing_prefix(path: &std::path::Path) -> PathBuf {
    let mut existing = path;
    let mut rest = Vec::new();
    loop {
        if let Ok(resolved) = std::fs::canonicalize(existing) {
            let mut out = resolved;
            for part in rest.iter().rev() {
                out.push(part);
            }
            return out;
        }
        match (existing.parent(), existing.file_name()) {
            (Some(parent), Some(name)) => {
                rest.push(name.to_owned());
                existing = parent;
            }
            _ => return path.to_path_buf(),
        }
    }
}

/// Normalize a path for containment/overlap comparison.
///
/// Resolves symlinks through the deepest existing ancestor via
/// [`resolve_existing_prefix`]. On Windows, strips any `\\?\` verbatim
/// prefix (turning `\\?\UNC\` into `\\`) and folds case so canonicalized and
/// fallback paths compare consistently.
pub(crate) fn normalize_path_for_containment(path: &std::path::Path) -> PathBuf {
    let resolved = resolve_existing_prefix(path);
    #[cfg(windows)]
    {
        let s = resolved.to_string_lossy();
        let stripped = if let Some(rest) = s.strip_prefix(r"\\?\UNC\") {
            format!(r"\\{rest}")
        } else if let Some(rest) = s.strip_prefix(r"\\?\") {
            rest.to_owned()
        } else {
            s.into_owned()
        };
        PathBuf::from(stripped.to_lowercase())
    }
    #[cfg(not(windows))]
    {
        resolved
    }
}

/// Validate and canonically normalize an allowed HTTP `Host` entry (without port).
///
/// # Errors
///
/// Returns [`TransportError::InvalidParams`] if `raw` is empty, contains
/// whitespace, specifies a port, includes forbidden URI/header characters, or
/// is not a valid hostname, IPv4 literal, or IPv6 literal.
pub fn validate_and_normalize_allowed_host(raw: &str) -> Result<String, TransportError> {
    if raw.is_empty() || raw.chars().any(char::is_whitespace) {
        return Err(TransportError::InvalidParams(
            "allowed host must be non-empty without whitespace".to_owned(),
        ));
    }

    if let Ok(addr) = raw.parse::<std::net::Ipv6Addr>() {
        return Ok(format!("[{addr}]"));
    }

    if let Some(rest) = raw.strip_prefix('[') {
        let Some((inner, after)) = rest.split_once(']') else {
            return Err(TransportError::InvalidParams(format!(
                "allowed host `{raw}` is missing closing `]` for IPv6 literal"
            )));
        };
        if !after.is_empty() {
            if after.starts_with(':') {
                return Err(TransportError::InvalidParams(format!(
                    "allowed host `{raw}` must not include a port; Host matching ignores ports"
                )));
            }
            return Err(TransportError::InvalidParams(format!(
                "allowed host `{raw}` has unexpected trailing characters after `]`"
            )));
        }
        let addr = inner.parse::<std::net::Ipv6Addr>().map_err(|_| {
            TransportError::InvalidParams(format!(
                "allowed host `{raw}` is not a valid IPv6 literal"
            ))
        })?;
        return Ok(format!("[{addr}]"));
    }

    if raw.contains(':') {
        return Err(TransportError::InvalidParams(format!(
            "allowed host `{raw}` must not include a port; Host matching ignores ports"
        )));
    }
    if !raw.is_ascii()
        || raw.bytes().any(|b| {
            b.is_ascii_control() || matches!(b, b'/' | b'\\' | b'@' | b'?' | b'#' | b'[' | b']')
        })
    {
        return Err(TransportError::InvalidParams(format!(
            "allowed host `{raw}` contains invalid characters"
        )));
    }
    let host = match raw.strip_suffix('.') {
        Some(stripped) => {
            if stripped.parse::<std::net::Ipv4Addr>().is_ok() {
                return Err(TransportError::InvalidParams(format!(
                    "allowed host `{raw}` must not have a trailing dot on an IPv4 literal"
                )));
            }
            stripped
        }
        None => raw,
    };
    if host.is_empty() || host.ends_with('.') {
        return Err(TransportError::InvalidParams(format!(
            "allowed host `{raw}` must not be empty or end with multiple dots"
        )));
    }
    Ok(host.to_ascii_lowercase())
}

/// Binding between a 256-bit CSPRNG `Mcp-Session-Id` and its scoped AXP session.
#[derive(Debug, Clone)]
pub(crate) struct McpSessionBinding {
    pub(crate) axp_session_id: SessionId,
    pub(crate) last_active: Instant,
    pub(crate) expires_at: Instant,
}

/// Shared state for all axum request handlers.
///
/// All fields are cheap to clone: `AxpRuntime`, `SessionStore`, and `JobEngine`
/// are `Arc`-backed; `registry` is wrapped in an `Arc<RwLock<_>>` here because
/// `ProviderRegistry` is not `Clone`.
///
/// # Important invariant
///
/// `sessions`, `engine`, `registry`, and `session_counter` are cloned from
/// `runtime` so transport handlers and embedded runtime callers observe the
/// exact same stores.
#[derive(Clone)]
pub struct AppState {
    /// Embedded AXP runtime backing session, job, registry, and artifact state.
    pub runtime: AxpRuntime,

    /// Live session store, shared with the job engine.
    pub sessions: SessionStore,

    /// Async job execution engine. Holds a reference to the same session store.
    pub engine: JobEngine,

    /// Capability provider registry, guarded by an `RwLock` because
    /// [`ProviderRegistry`] is not `Clone`.
    pub registry: Arc<RwLock<ProviderRegistry>>,

    /// Monotonically-increasing counter used to mint unique session ids.
    pub session_counter: Arc<AtomicU64>,

    /// Server security policy enforced by middleware and `session.open`.
    pub policy: ServerPolicy,

    /// Ephemeral per-session workspace directories created under `DefaultWorkspace::PerSessionSubdir`,
    /// removed when the owning session closes.
    pub(crate) ephemeral_workspaces: Arc<Mutex<HashMap<SessionId, PathBuf>>>,
    /// Runs the Windows startup probe and sweep once for this state.
    windows_sandbox_init: Arc<tokio::sync::OnceCell<()>>,

    /// Active MCP auto-opened session bindings keyed by CSPRNG `mcp_<64 hex>` IDs.
    pub(crate) mcp_sessions: Arc<RwLock<HashMap<String, McpSessionBinding>>>,

    /// Single-use, short-lived SSE attach tickets keyed by SHA-256 hex digest.
    pub(crate) attach_tickets: Arc<Mutex<HashMap<String, AttachTicketEntry>>>,

    /// What a durable host restored at startup (RFC 0002 §5).
    restored: Arc<std::sync::OnceLock<axp_core::RestoredState>>,
}

/// Entry stored for a single-use `job.attach_ticket`.
#[derive(Debug, Clone)]
pub(crate) struct AttachTicketEntry {
    pub(crate) session_id: SessionId,
    pub(crate) target: AttachTicketTarget,
    pub(crate) expires_at: Instant,
}

impl AppState {
    /// Build a fresh runtime state: a new [`AxpRuntime`] pre-populated with the
    /// built-in capabilities, and default [`ServerPolicy`].
    ///
    /// This is the standard wiring used by the server and the tests.
    pub fn new() -> Self {
        Self::with_runtime(AxpRuntime::new())
    }

    /// Build runtime state with a caller-supplied capability provider registry.
    ///
    /// The same registry instance is shared by the embedded runtime, the job
    /// engine, and the public discovery field.
    pub fn with_registry(registry: ProviderRegistry) -> Self {
        Self::with_runtime(AxpRuntime::with_registry(registry))
    }

    /// Build transport state backed by an existing [`AxpRuntime`].
    ///
    /// Clones the shared handles from `runtime` into the corresponding public
    /// fields so direct runtime callers and HTTP handlers share state.
    pub fn with_runtime(runtime: AxpRuntime) -> Self {
        let sessions = runtime.sessions().clone();
        let engine = runtime.engine().clone();
        let registry = Arc::clone(runtime.registry());
        let session_counter = Arc::clone(runtime.session_counter());
        Self {
            runtime,
            sessions,
            engine,
            registry,
            session_counter,
            policy: ServerPolicy::default(),
            ephemeral_workspaces: Arc::new(Mutex::new(HashMap::new())),
            windows_sandbox_init: Arc::new(tokio::sync::OnceCell::new()),
            mcp_sessions: Arc::new(RwLock::new(HashMap::new())),
            attach_tickets: Arc::new(Mutex::new(HashMap::new())),
            restored: Arc::new(std::sync::OnceLock::new()),
        }
    }

    fn apply_policy_unchecked(mut self, policy: ServerPolicy) -> Self {
        let mut channel_policy = self.runtime.channels().policy();
        channel_policy.lease_managed_kinds = policy.lease_managed_kinds.clone();
        self.runtime.set_channel_policy(channel_policy);
        self.runtime.set_egress_policy(policy.egress_policy());
        self.runtime
            .environments()
            .set_policy(policy.environment_policy());
        self.runtime
            .set_max_grant_walk_objects(policy.max_grant_walk_objects);
        if let Some(max_sessions) = policy.max_sessions {
            self.runtime.sessions().set_max_sessions(max_sessions);
        }
        if let Some(caps) = &policy.approve_capabilities {
            self.runtime.set_approve_capabilities(caps.clone());
        }
        if let Some(limits) = policy.job_limits {
            self.runtime.set_job_limits(limits);
        }
        axp_core::configure_windows_host(&policy.host_id, false);
        self.policy = policy;
        self
    }

    /// Initialize the Windows sandbox startup probe and orphan sweep if needed.
    ///
    /// The probe runs once per state, so every serve entry point can call this
    /// function. `serve`, `serve_with_shutdown` and `serve_unix` call it. An
    /// embedder that mounts `build_router` on its own server must call it
    /// before the first request. The result is logged.
    ///
    /// No-op on non-Windows hosts.
    pub async fn init_windows_sandbox_if_needed(&self) {
        self.windows_sandbox_init
            .get_or_init(|| async {
                let restored: std::collections::BTreeSet<String> = self
                    .restored_state()
                    .map(|r| {
                        r.session_ids
                            .iter()
                            .map(|s| s.as_str().to_owned())
                            .collect()
                    })
                    .unwrap_or_default();
                self.runtime
                    .init_windows_sandbox(
                        self.policy.windows_appcontainer_mode,
                        self.runtime.is_durable(),
                        &restored,
                    )
                    .await;
            })
            .await;
    }

    /// Attach a [`ServerPolicy`] to this application state without startup validation.
    #[deprecated(
        since = "0.6.0",
        note = "use `try_with_policy` so invalid startup policies are rejected with an error"
    )]
    pub fn with_policy(self, policy: ServerPolicy) -> Self {
        self.apply_policy_unchecked(policy)
    }

    /// Validate `policy` via [`ServerPolicy::validate_startup`] and attach it to this state.
    pub fn try_with_policy(self, policy: ServerPolicy) -> Result<Self, String> {
        policy.validate_startup()?;
        let state = self.apply_policy_unchecked(policy);
        match state.policy.state_dir.clone() {
            Some(dir) => state.enable_durable(&dir),
            None => Ok(state),
        }
    }

    /// Turn on durable host state in `dir` and restore what it holds
    /// (RFC 0002 §5). An in-memory artifact store is replaced by one under
    /// `<dir>/artifacts`, because artifacts must survive a restart too.
    fn enable_durable(mut self, dir: &std::path::Path) -> Result<Self, String> {
        let store = axp_core::durable::DurableStore::open(dir, &self.policy.host_id)
            .map_err(|e| e.to_string())?;
        if !self.runtime.artifacts().is_persistent() {
            let artifacts = axp_core::ArtifactStore::on_disk(
                dir.join("artifacts"),
                axp_core::DEFAULT_ARTIFACT_MAX_BYTES,
            )
            .map_err(|e| e.to_string())?;
            self.runtime = self.runtime.with_artifacts(artifacts);
            self.engine = self.runtime.engine().clone();
        }
        let restore_policy = axp_core::RestorePolicy {
            min_protocol_version: self.policy.min_protocol_version.clone(),
            max_v1_minor: axp_proto::MAX_V1_MINOR,
            allow_code_jobs: self.policy.allow_code_jobs,
            allow_command_jobs: self.policy.allow_command_jobs,
        };
        let (reattach_window, max_keepers, keeper_exe) = if !self.policy.reattach_window.is_zero() {
            let exe = axp_core::keeper::validate_reattach_startup(dir)?;
            (
                self.policy.reattach_window,
                self.policy.max_keepers,
                Some(exe),
            )
        } else {
            (Duration::ZERO, 0, None)
        };
        let restored = self
            .runtime
            .enable_durable_with_reattach_and_policy(
                store,
                reattach_window,
                max_keepers,
                keeper_exe,
                restore_policy,
            )
            .map_err(|e| e.to_string())?;
        for (sid, ephemeral) in &restored.ephemeral_workspaces {
            self.register_ephemeral_workspace(sid.clone(), ephemeral.clone());
        }
        for dir in &restored.ended_ephemeral_workspaces {
            match std::fs::remove_dir_all(dir) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => eprintln!(
                    "[axp-durable] cannot remove the directory `{}` of a session that ended at restart: {e}",
                    dir.display()
                ),
            }
        }
        axp_core::configure_windows_host(&self.policy.host_id, true);
        // The state directory holds token digests and every session's job
        // logs: no environment share and no Windows grant may cover it.
        let state_dir = dir.to_path_buf();
        if !self.policy.reserved_config_dirs.contains(&state_dir) {
            self.policy.reserved_config_dirs.push(state_dir.clone());
            self.runtime
                .environments()
                .set_policy(self.policy.environment_policy());
        }
        axp_core::update_windows_host_config(|cfg| {
            if !cfg.reserved_extra_dirs.contains(&state_dir) {
                cfg.reserved_extra_dirs.push(state_dir);
            }
        });
        let _ = self.restored.set(restored);
        Ok(self)
    }

    /// Hand over what `AxpRuntime::enable_durable` or
    /// `AxpRuntime::enable_durable_with_reattach` returned. An embedder that
    /// calls one of them itself must do this before it serves: the startup
    /// sweep removes everything it does not find here. `--state-dir` does it
    /// on its own.
    #[must_use]
    pub fn with_restored_state(self, restored: axp_core::RestoredState) -> Self {
        let _ = self.restored.set(restored);
        self
    }

    /// What this durable host restored at startup, or `None` when the host
    /// keeps its state in memory.
    pub fn restored_state(&self) -> Option<&axp_core::RestoredState> {
        self.restored.get()
    }

    pub(crate) fn register_ephemeral_workspace(&self, sid: SessionId, path: PathBuf) {
        let mut map = self
            .ephemeral_workspaces
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        map.insert(sid, path);
    }

    pub(crate) fn cleanup_ephemeral_workspace(&self, sid: &SessionId) {
        let path = {
            let mut map = self
                .ephemeral_workspaces
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            map.remove(sid)
        };
        if let Some(dir) = path {
            #[cfg(target_os = "windows")]
            {
                let _ = axp_core::delete_tree_safe(&dir);
            }
            #[cfg(not(target_os = "windows"))]
            {
                let _ = std::fs::remove_dir_all(dir);
            }
        }
    }

    pub(crate) fn cleanup_all_ephemeral_workspaces(&self) {
        // A durable session keeps its directory across the restart. The
        // server removes it when the session ends.
        let keeps = |sid: &SessionId| {
            self.sessions
                .get(sid)
                .is_some_and(|s| s.read().unwrap_or_else(|p| p.into_inner()).durable)
                && self.runtime.is_durable()
        };
        let dirs: Vec<PathBuf> = {
            let mut map = self
                .ephemeral_workspaces
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            let mut removed = Vec::new();
            map.retain(|sid, dir| {
                if keeps(sid) {
                    true
                } else {
                    removed.push(dir.clone());
                    false
                }
            });
            removed
        };
        for dir in dirs {
            #[cfg(target_os = "windows")]
            {
                let _ = axp_core::delete_tree_safe(&dir);
            }
            #[cfg(not(target_os = "windows"))]
            {
                let _ = std::fs::remove_dir_all(dir);
            }
        }
    }

    /// Remove expired MCP auto-sessions, closing their AXP sessions and cleaning ephemeral dirs.
    pub(crate) async fn sweep_expired_mcp_sessions(&self) {
        let now = Instant::now();
        let idle_ttl = self.policy.mcp_session_idle_ttl;
        let expired: Vec<SessionId> = {
            let mut map = self.mcp_sessions.write().unwrap_or_else(|p| p.into_inner());
            let mut expired = Vec::new();
            map.retain(|_, binding| {
                let alive = now < binding.expires_at
                    && now.saturating_duration_since(binding.last_active) < idle_ttl
                    && self.sessions.get(&binding.axp_session_id).is_some();
                if !alive {
                    expired.push(binding.axp_session_id.clone());
                }
                alive
            });
            expired
        };
        let had_expired = !expired.is_empty();
        for sid in expired {
            let _ = self.runtime.close_session_async(&sid).await;
            self.cleanup_ephemeral_workspace(&sid);
        }
        if had_expired {
            self.purge_inactive_attach_tickets();
        }
    }

    /// Reap expired AXP sessions (TTL or idle timeout) and clean up any ephemeral
    /// workspaces and attach tickets associated with them (including cascaded children).
    pub fn reap_expired_sessions(&self) -> usize {
        let reaped = self.runtime.reap_expired_session_ids();
        let count = reaped.len();
        for sid in reaped {
            self.cleanup_ephemeral_workspace(&sid);
        }
        if count > 0 {
            self.purge_inactive_attach_tickets();
        }
        count
    }

    /// Async version of [`Self::reap_expired_sessions`] that awaits async
    /// session teardown before cleaning up ephemeral workspaces and attach tickets.
    pub async fn reap_expired_sessions_async(&self) -> usize {
        let reaped = self.runtime.reap_expired_session_ids_async().await;
        let count = reaped.len();
        for sid in reaped {
            self.cleanup_ephemeral_workspace(&sid);
        }
        if count > 0 {
            self.purge_inactive_attach_tickets();
        }
        count
    }

    /// Mint a short-lived (30s), single-use SSE attach ticket for `session_id` and `target`.
    pub fn mint_attach_ticket(
        &self,
        session_id: SessionId,
        target: AttachTicketTarget,
    ) -> axp_core::Result<JobAttachTicketResponse> {
        const TICKET_TTL: Duration = Duration::from_secs(30);
        const MAX_ATTACH_TICKETS_PER_SESSION: usize = 64;
        const MAX_ATTACH_TICKETS_GLOBAL: usize = 4096;

        let token = CapToken::generate()?;
        let raw_ticket = token.expose().to_owned();
        let digest = axp_core::sha256_hex(raw_ticket.as_bytes());
        let now = Instant::now();
        let expires_at = now + TICKET_TTL;
        let expires_at_millis = std::time::SystemTime::now()
            .checked_add(TICKET_TTL)
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
            .unwrap_or(u64::MAX);

        let mut map = self
            .attach_tickets
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        map.retain(|_, entry| entry.expires_at > now);
        if map.len() >= MAX_ATTACH_TICKETS_GLOBAL {
            return Err(axp_core::Error::resource_limit(
                "max_attach_tickets",
                format!("global attach ticket limit ({MAX_ATTACH_TICKETS_GLOBAL}) exceeded"),
            ));
        }
        let session_count = map
            .values()
            .filter(|entry| entry.session_id == session_id)
            .count();
        if session_count >= MAX_ATTACH_TICKETS_PER_SESSION {
            return Err(axp_core::Error::resource_limit(
                "max_attach_tickets_per_session",
                format!(
                    "per-session attach ticket limit ({MAX_ATTACH_TICKETS_PER_SESSION}) exceeded"
                ),
            ));
        }
        map.insert(
            digest,
            AttachTicketEntry {
                session_id,
                target,
                expires_at,
            },
        );

        Ok(JobAttachTicketResponse::new(raw_ticket, expires_at_millis))
    }

    /// Check a single-use SSE attach ticket, consuming it only when it does not match.
    ///
    /// A ticket with the wrong session or target is removed under the same lock that finds the
    /// mismatch, and the call returns `None`. A matching ticket stays pending, so a caller runs
    /// its other checks and then calls [`Self::redeem_attach_ticket`]. A ticket whose session is
    /// no longer live is also removed.
    pub fn check_attach_ticket_consuming_mismatch(
        &self,
        raw_ticket: &str,
        expected_session: Option<&SessionId>,
        expected_target: &AttachTicketTarget,
    ) -> Option<SessionId> {
        let now = Instant::now();
        let digest = axp_core::sha256_hex(raw_ticket.as_bytes());
        let entry = {
            let mut map = self
                .attach_tickets
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            map.retain(|_, e| e.expires_at > now);
            let entry = map.get(&digest)?;
            if !Self::attach_ticket_binding_matches(entry, now, expected_session, expected_target) {
                map.remove(&digest);
                return None;
            }
            entry.clone()
        };
        let sid = self.check_attach_ticket(&entry, now, expected_session, expected_target, false);
        if sid.is_none() {
            self.attach_tickets
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .remove(&digest);
        }
        sid
    }

    /// Atomically redeem a single-use SSE attach ticket.
    ///
    /// Returns `Some(session_id)` only if the ticket exists, has not expired,
    /// matches `expected_session` (when `Some`) and `expected_target`, and the
    /// owning session is still live (`!closing && !is_expired()`). Of parallel
    /// calls with one ticket, exactly one returns `Some`.
    pub fn redeem_attach_ticket(
        &self,
        raw_ticket: &str,
        expected_session: Option<&SessionId>,
        expected_target: &AttachTicketTarget,
    ) -> Option<SessionId> {
        let now = Instant::now();
        let digest = axp_core::sha256_hex(raw_ticket.as_bytes());
        let entry = {
            let mut map = self
                .attach_tickets
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            map.retain(|_, e| e.expires_at > now);
            map.remove(&digest)?
        };
        self.check_attach_ticket(&entry, now, expected_session, expected_target, true)
    }

    /// Whether `entry` is unexpired and bound to `expected_session` (when `Some`) and the target.
    fn attach_ticket_binding_matches(
        entry: &AttachTicketEntry,
        now: Instant,
        expected_session: Option<&SessionId>,
        expected_target: &AttachTicketTarget,
    ) -> bool {
        entry.expires_at > now
            && expected_session.is_none_or(|expected| &entry.session_id == expected)
            && &entry.target == expected_target
    }

    /// Apply the ticket rules to `entry`. `touch` refreshes the session's idle timer.
    fn check_attach_ticket(
        &self,
        entry: &AttachTicketEntry,
        now: Instant,
        expected_session: Option<&SessionId>,
        expected_target: &AttachTicketTarget,
        touch: bool,
    ) -> Option<SessionId> {
        if !Self::attach_ticket_binding_matches(entry, now, expected_session, expected_target) {
            return None;
        }
        let handle = self.sessions.get(&entry.session_id)?;
        let guard = handle.read().unwrap_or_else(|p| p.into_inner());
        if guard.is_closing() || guard.is_expired() {
            return None;
        }
        if touch {
            guard.touch();
        }
        Some(entry.session_id.clone())
    }

    /// Remove all pending attach tickets belonging to `session_id`.
    pub fn purge_attach_tickets(&self, session_id: &SessionId) {
        let mut map = self
            .attach_tickets
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        map.retain(|_, entry| &entry.session_id != session_id);
    }

    /// Remove all pending attach tickets whose owning session is no longer live
    /// (e.g. closed directly, cascaded from a parent close, or reaped).
    pub fn purge_inactive_attach_tickets(&self) {
        let ticket_sessions: Vec<SessionId> = {
            let map = self
                .attach_tickets
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            if map.is_empty() {
                return;
            }
            map.values().map(|entry| entry.session_id.clone()).collect()
        };

        let inactive: std::collections::HashSet<SessionId> = ticket_sessions
            .into_iter()
            .filter(|sid| self.sessions.get(sid).is_none())
            .collect();

        if inactive.is_empty() {
            return;
        }

        let mut map = self
            .attach_tickets
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        map.retain(|_, entry| !inactive.contains(&entry.session_id));
    }

    /// Close all active MCP auto-sessions (called on server shutdown).
    pub(crate) async fn close_all_mcp_sessions(&self) {
        let sessions: Vec<SessionId> = {
            let mut map = self.mcp_sessions.write().unwrap_or_else(|p| p.into_inner());
            map.drain().map(|(_, b)| b.axp_session_id).collect()
        };
        for sid in sessions {
            let _ = self.runtime.close_session_async(&sid).await;
            self.cleanup_ephemeral_workspace(&sid);
        }
    }

    /// Build runtime state with the built-in providers plus one static MCP tool
    /// provider exposed through the existing provider registry.
    pub fn with_mcp_tool(
        provider_id: String,
        tool_name: String,
        desc: String,
        bridge_program: String,
    ) -> axp_core::Result<Self> {
        Self::with_mcp_tools(
            provider_id,
            bridge_program,
            static_mcp_bridge_args(),
            vec![(tool_name, desc, static_mcp_schema())],
        )
    }

    /// Build runtime state with the built-in providers plus one static MCP tool
    /// provider containing the supplied tools.
    pub fn with_mcp_tools(
        provider_id: String,
        bridge_program: String,
        bridge_args: Vec<String>,
        tools: Vec<(String, String, serde_json::Value)>,
    ) -> axp_core::Result<Self> {
        let mut registry = builtin_registry();
        let bridge = McpBridgeCommand {
            program: bridge_program,
            args: bridge_args,
        };
        let descriptors = tools
            .into_iter()
            .map(|(name, desc, schema)| McpToolDescriptor {
                provider_id: provider_id.clone(),
                name,
                desc,
                schema,
                bridge: bridge.clone(),
            })
            .collect();
        let provider = McpToolProvider::new(provider_id, descriptors)?;
        registry.register(Arc::new(provider))?;
        Ok(Self::with_registry(registry))
    }

    /// Atomically allocate the next session id and return it formatted as
    /// `s_<n>`.
    ///
    /// Uses `Relaxed` ordering — the returned id is unique within this process
    /// but no cross-thread synchronization of other state is implied.
    ///
    /// # Errors
    ///
    /// On a durable host, returns [`axp_core::Error::DurableState`] when the
    /// id cannot be reserved in the store.
    pub fn next_session_id(&self) -> axp_core::Result<SessionId> {
        self.runtime.next_session_id()
    }
}

impl Default for AppState {
    /// Delegates to [`AppState::new`].
    fn default() -> Self {
        Self::new()
    }
}

// ── Tests ──────────────────────────────────────────────────────────────────────

/// Parse one `--job-limit` value: a decimal count, or for byte limits an optional
/// binary suffix (`K`, `M`, `G`, `T`).
fn parse_limit_value(value: &str, bytes: bool) -> Result<u64, String> {
    let (digits, shift) = match value.as_bytes().last().map(u8::to_ascii_uppercase) {
        Some(b'K') if bytes => (&value[..value.len() - 1], 10),
        Some(b'M') if bytes => (&value[..value.len() - 1], 20),
        Some(b'G') if bytes => (&value[..value.len() - 1], 30),
        Some(b'T') if bytes => (&value[..value.len() - 1], 40),
        _ => (value, 0),
    };
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return Err(if bytes {
            "expected a number, optionally with K, M, G or T, or `none`".to_owned()
        } else {
            "expected a whole number or `none`".to_owned()
        });
    }
    let n: u64 = digits.parse().map_err(|_| "number too large".to_owned())?;
    n.checked_mul(1u64 << shift)
        .ok_or_else(|| "number too large".to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn job_limits_wire_parses_suffixes_none_and_keeps_other_defaults() {
        let policy = ServerPolicy::default()
            .with_job_limits_wire(["fsize=2G", "data=none", "cpu=600", "core=0"])
            .expect("valid limits");
        let limits = policy.job_limits.expect("set");
        let defaults = axp_core::ResourceLimits::default();
        assert_eq!(limits.fsize_bytes, Some(2 << 30));
        assert_eq!(limits.data_bytes, None);
        assert_eq!(limits.cpu_secs, Some(600));
        assert_eq!(limits.core_bytes, Some(0));
        assert_eq!(limits.nofile, defaults.nofile);
        let k = ServerPolicy::default()
            .with_job_limits_wire(["fsize=512k"])
            .expect("lower-case suffix")
            .job_limits
            .expect("set");
        assert_eq!(k.fsize_bytes, Some(512 * 1024));
    }

    #[test]
    fn job_limits_wire_rejects_bad_entries() {
        for bad in [
            "fsize",
            "fsize=",
            "fsize=2X",
            "fsize=-1",
            "cpu=10M",
            "nofile=0",
            "data=0",
            "memory=1G",
            "fsize=99999999999T",
        ] {
            let err = ServerPolicy::default()
                .with_job_limits_wire([bad])
                .expect_err(bad);
            assert!(err.to_string().contains(bad), "{bad}: {err}");
        }
        let err = ServerPolicy::default()
            .with_job_limits_wire(["fsize=1G", "fsize=2G"])
            .expect_err("duplicate key");
        assert!(err.to_string().contains("twice"), "{err}");
    }

    #[test]
    fn next_session_id_is_unique_and_prefixed() {
        let state = AppState::new();
        let id1 = state.next_session_id().expect("session id");
        let id2 = state.next_session_id().expect("session id");
        assert!(
            id1.as_str().starts_with("s_"),
            "expected s_ prefix: {}",
            id1.as_str()
        );
        assert_ne!(id1, id2, "consecutive ids must differ");
    }

    #[test]
    fn next_session_id_starts_at_one() {
        let state = AppState::new();
        let id = state.next_session_id().expect("session id");
        assert_eq!(id.as_str(), "s_1");
    }

    #[test]
    fn clone_shares_counter() {
        let state = AppState::new();
        let clone = state.clone();
        let _id1 = state.next_session_id().expect("session id"); // consumes 1
        let id2 = clone.next_session_id().expect("session id"); // should consume 2
        assert_eq!(id2.as_str(), "s_2");
    }

    #[test]
    fn with_registry_exposes_supplied_registry_and_starts_counter_at_one() {
        let mut registry = ProviderRegistry::new();
        let provider = McpToolProvider::new(
            "docs",
            vec![McpToolDescriptor {
                provider_id: "docs".to_owned(),
                name: "search".to_owned(),
                desc: "Search documentation with an external MCP bridge".to_owned(),
                schema: static_mcp_schema(),
                bridge: McpBridgeCommand {
                    program: "axp-mcp-bridge".to_owned(),
                    args: static_mcp_bridge_args(),
                },
            }],
        )
        .expect("valid MCP provider");
        registry
            .register(Arc::new(provider))
            .expect("valid registry provider");

        let state = AppState::with_registry(registry);

        let index = state
            .registry
            .read()
            .expect("registry lock")
            .index()
            .expect("registry index");
        assert!(index.entries.iter().any(|entry| entry.name == "search"));
        assert_eq!(state.next_session_id().expect("session id").as_str(), "s_1");
    }

    #[test]
    fn with_mcp_tool_registers_static_mount() {
        let state = AppState::with_mcp_tool(
            "docs".to_owned(),
            "search".to_owned(),
            "Search documentation with an external MCP bridge".to_owned(),
            "axp-mcp-bridge".to_owned(),
        )
        .expect("valid MCP mount");

        let detail = state
            .registry
            .read()
            .expect("registry lock")
            .describe("search")
            .expect("registered MCP tool");
        assert_eq!(detail.schema, static_mcp_schema());
    }

    #[test]
    fn with_mcp_tools_registers_multiple_static_tools() {
        let state = AppState::with_mcp_tools(
            "docs".to_owned(),
            "axp-mcp-bridge".to_owned(),
            vec!["call".to_owned(), "--json".to_owned()],
            vec![
                (
                    "search".to_owned(),
                    "Search documentation with an external MCP bridge".to_owned(),
                    static_mcp_schema(),
                ),
                (
                    "lookup".to_owned(),
                    "Lookup documentation pages with an external MCP bridge".to_owned(),
                    serde_json::json!({
                        "type": "object",
                        "properties": {
                            "id": { "type": "string" }
                        },
                        "required": ["id"]
                    }),
                ),
            ],
        )
        .expect("valid MCP mount");

        let registry = state.registry.read().expect("registry lock");
        assert!(registry.describe("search").is_ok());
        let detail = registry.describe("lookup").expect("registered MCP tool");
        assert_eq!(
            detail.schema,
            serde_json::json!({
                "type": "object",
                "properties": {
                    "id": { "type": "string" }
                },
                "required": ["id"]
            })
        );
    }

    #[test]
    fn with_mcp_tools_resolves_bridge_invocation() {
        let payload = serde_json::json!({"query": "rust"});
        let state = AppState::with_mcp_tools(
            "docs".to_owned(),
            "axp-mcp-bridge".to_owned(),
            vec!["call".to_owned(), "--json".to_owned()],
            vec![(
                "search".to_owned(),
                "Search documentation with an external MCP bridge".to_owned(),
                static_mcp_schema(),
            )],
        )
        .expect("valid MCP mount");

        let resolved = state
            .registry
            .read()
            .expect("registry lock")
            .resolve("search", &payload)
            .expect("registered MCP tool");

        assert_eq!(resolved.program, "axp-mcp-bridge");
        assert_eq!(
            resolved.args,
            vec![
                "call".to_owned(),
                "--json".to_owned(),
                "--provider".to_owned(),
                "docs".to_owned(),
                "--tool".to_owned(),
                "search".to_owned(),
                "--params".to_owned(),
                payload.to_string(),
            ]
        );
    }

    #[test]
    fn server_policy_default_fails_closed_on_dev_none_and_artifact_reads() {
        let policy = ServerPolicy::default();
        assert!(!policy.allow_dev_none);
        assert!(policy.enforce_artifact_read_grant);
        assert!(policy.allowed_workspace_roots.is_empty());
        assert!(policy.bootstrap_token.is_none());
        assert!(policy.allowed_hosts.is_empty());
    }

    #[test]
    fn server_policy_builders_normalize_and_validate() {
        let dir = tempfile::tempdir().expect("tempdir");
        let expected_root = std::fs::canonicalize(dir.path()).expect("canonical root");
        let policy = ServerPolicy::default()
            .with_allow_dev_none(false)
            .with_workspace_roots([dir.path()])
            .expect("valid workspace root")
            .with_bootstrap_token("boot-secret")
            .expect("valid bootstrap token")
            .try_with_allowed_hosts(["Example.COM", "2001:0DB8::1", "[::1]", "api.example.com."])
            .expect("valid allowed hosts");

        assert!(!policy.allow_dev_none);
        assert_eq!(policy.allowed_workspace_roots, vec![expected_root]);
        assert!(
            policy
                .bootstrap_token
                .as_ref()
                .is_some_and(|token| token.verify("boot-secret"))
        );
        assert_eq!(
            policy.allowed_hosts,
            vec!["example.com", "[2001:db8::1]", "[::1]", "api.example.com"]
        );

        let err = ServerPolicy::default()
            .try_with_allowed_hosts([""])
            .expect_err("empty host must fail");
        assert!(err.to_string().contains("non-empty"), "{err}");

        let err = ServerPolicy::default()
            .try_with_allowed_hosts(["example.com:8080"])
            .expect_err("port-qualified host must fail");
        assert!(err.to_string().contains("port"), "{err}");

        // Infallible builder preserves invalid entries for validate_startup().
        let invalid = ServerPolicy::default().with_allowed_hosts(["Example.COM", "bad:8080"]);
        assert_eq!(invalid.allowed_hosts, vec!["example.com", "bad:8080"]);
        assert!(invalid.validate_startup().is_err());
    }

    #[test]
    fn validate_and_normalize_allowed_host_cases() {
        assert_eq!(
            validate_and_normalize_allowed_host("Example.COM").unwrap(),
            "example.com"
        );
        assert_eq!(
            validate_and_normalize_allowed_host("Example.COM.").unwrap(),
            "example.com"
        );
        assert_eq!(
            validate_and_normalize_allowed_host("localhost.").unwrap(),
            "localhost"
        );
        assert_eq!(
            validate_and_normalize_allowed_host("192.0.2.1").unwrap(),
            "192.0.2.1"
        );
        assert_eq!(
            validate_and_normalize_allowed_host("2001:0DB8::0001").unwrap(),
            "[2001:db8::1]"
        );
        assert_eq!(
            validate_and_normalize_allowed_host("[2001:0DB8::0001]").unwrap(),
            "[2001:db8::1]"
        );

        for port_bad in ["example.com:8080", "127.0.0.1:443", "[::1]:8080"] {
            let err = validate_and_normalize_allowed_host(port_bad)
                .expect_err("port-qualified host must fail");
            assert!(err.to_string().contains("port"), "{port_bad}: {err}");
        }
        for bad in [
            "",
            " ",
            "example.com ",
            " example.com",
            "ex ample.com",
            ".",
            "example.com..",
            "127.0.0.1.",
            "10.0.0.1.",
            "[::1",
            "[not-ipv6]",
            "[::1]extra",
            "example.com/path",
            "example.com\\path",
            "user@example.com",
            "example.com?q=1",
            "example.com#frag",
            "example.com\n",
            "exämple.com",
        ] {
            assert!(
                validate_and_normalize_allowed_host(bad).is_err(),
                "expected error for {bad:?}"
            );
        }
    }

    #[test]
    fn max_sessions_policy_validation_and_non_clobber() {
        assert_eq!(ServerPolicy::default().max_sessions, None);

        let zero_err = ServerPolicy::default()
            .with_max_sessions(0)
            .validate_startup()
            .expect_err("max_sessions = 0 must fail");
        assert!(zero_err.contains("max_sessions"), "{zero_err}");

        // None policy must NOT clobber embedder's AxpRuntime::with_max_sessions.
        let runtime = AxpRuntime::new().with_max_sessions(7);
        let state = AppState::with_runtime(runtime).apply_policy_unchecked(ServerPolicy::default());
        assert_eq!(state.runtime.sessions().max_sessions(), 7);

        // Some(n) policy overrides the runtime cap.
        let state = AppState::with_runtime(AxpRuntime::new().with_max_sessions(7))
            .apply_policy_unchecked(ServerPolicy::default().with_max_sessions(12));
        assert_eq!(state.runtime.sessions().max_sessions(), 12);
    }

    #[test]
    fn allow_workspace_resources_policy_validation() {
        let dir = tempfile::tempdir().expect("tempdir");
        assert!(ServerPolicy::default().allow_workspace_resources);

        // TCP listener requires workspace roots when allow_workspace_resources is true.
        let tcp_err = ServerPolicy::default()
            .with_bootstrap_token("secret")
            .unwrap()
            .validate_tcp_listener()
            .expect_err("missing workspace root must fail when workspace resources allowed");
        assert!(tcp_err.to_string().contains("workspace root"), "{tcp_err}");

        // Tool-only TCP listener without workspace roots succeeds when false.
        ServerPolicy::default()
            .with_bootstrap_token("secret")
            .unwrap()
            .with_allow_workspace_resources(false)
            .validate_tcp_listener()
            .expect("tool-only TCP listener should not require workspace root");

        // validate_startup rejects false combined with Shared or PerSessionSubdir.
        assert!(
            ServerPolicy::default()
                .with_allow_workspace_resources(false)
                .with_default_workspace_shared(dir.path())
                .unwrap()
                .validate_startup()
                .is_err()
        );
        assert!(
            ServerPolicy::default()
                .with_allow_workspace_resources(false)
                .with_default_workspace_per_session(dir.path())
                .unwrap()
                .validate_startup()
                .is_err()
        );
        // None and Empty are valid.
        ServerPolicy::default()
            .with_allow_workspace_resources(false)
            .validate_startup()
            .expect("None default_workspace should be valid");
        ServerPolicy::default()
            .with_allow_workspace_resources(false)
            .with_default_workspace_empty()
            .validate_startup()
            .expect("Empty default_workspace should be valid");
    }

    #[test]
    fn quickstart_and_mcp_server_name_builders_validate() {
        let policy = ServerPolicy::default()
            .with_quickstart(["  step 1  ", "step 2"])
            .expect("valid quickstart")
            .with_mcp_server_name("  My Tool Host  ")
            .expect("valid mcp_server_name");
        assert_eq!(
            policy.quickstart,
            Some(vec!["step 1".to_owned(), "step 2".to_owned()])
        );
        assert_eq!(policy.mcp_server_name.as_deref(), Some("My Tool Host"));

        assert!(
            ServerPolicy::default()
                .with_quickstart(Vec::<String>::new())
                .is_err()
        );
        assert!(ServerPolicy::default().with_quickstart(["   "]).is_err());
        assert!(
            ServerPolicy::default()
                .with_quickstart(["line1\nline2"])
                .is_err()
        );
        assert!(
            ServerPolicy::default()
                .with_quickstart([vec!['a'; 513].into_iter().collect::<String>()])
                .is_err()
        );
        assert!(
            ServerPolicy::default()
                .with_quickstart((0..17).map(|i| format!("step {i}")))
                .is_err()
        );

        assert!(ServerPolicy::default().with_mcp_server_name("").is_err());
        assert!(ServerPolicy::default().with_mcp_server_name("   ").is_err());
        assert!(
            ServerPolicy::default()
                .with_mcp_server_name("bad\nname")
                .is_err()
        );
        assert!(
            ServerPolicy::default()
                .with_mcp_server_name("x".repeat(MAX_DISCOVERY_TITLE_BYTES + 1))
                .is_err()
        );
    }

    #[test]
    fn with_runtime_shares_runtime_handles() {
        let runtime = AxpRuntime::new();
        let dir = tempfile::tempdir().expect("tempdir");
        let ws = Workspace::new(dir.path()).expect("workspace");
        let (sid, _token) = runtime
            .open_session(
                Some(ws),
                axp_proto::EnforcementTier::DevNone,
                axp_core::CapabilitySet::default(),
                axp_core::SessionOptions::default(),
            )
            .expect("open session");

        let state = AppState::with_runtime(runtime);
        assert!(state.sessions.get(&sid).is_some());
        assert_eq!(state.next_session_id().expect("session id").as_str(), "s_2");
        assert_eq!(
            state
                .runtime
                .next_session_id()
                .expect("session id")
                .as_str(),
            "s_3"
        );
    }

    #[test]
    fn server_policy_v0_2_defaults_and_builders() {
        let default_policy = ServerPolicy::default();
        assert_eq!(default_policy.host_id, "local");
        assert_eq!(default_policy.min_protocol_version, "0.2.0");
        assert_eq!(
            default_policy.enabled_profiles,
            vec![
                "axp.core",
                "axp.execution",
                "axp.state",
                "axp.artifact",
                "axp.channel",
                "axp.terminal",
                "axp.lease",
            ]
        );
        assert_eq!(default_policy.lease_managed_kinds, vec!["terminal"]);
        assert!(default_policy.channel_allowed_origins.is_empty());

        let custom = ServerPolicy::default()
            .with_host_id("cad-workstation-01")
            .with_min_protocol_version("0.2.0")
            .with_enabled_profiles(["axp.core", "axp.execution"])
            .with_channel_allowed_origins(["https://studio.example.com", "  "])
            .with_default_workspace_empty();
        assert_eq!(custom.host_id, "cad-workstation-01");
        assert_eq!(custom.min_protocol_version, "0.2.0");
        assert_eq!(custom.enabled_profiles, vec!["axp.core", "axp.execution"]);
        assert_eq!(
            custom.channel_allowed_origins,
            vec!["https://studio.example.com"]
        );
        assert_eq!(custom.default_workspace, Some(DefaultWorkspace::Empty));
    }

    #[test]
    fn mint_attach_ticket_enforces_per_session_cap() {
        let state = AppState::new();
        let (sid, _token) = state
            .runtime
            .open_session(
                None,
                axp_proto::EnforcementTier::DevNone,
                axp_core::CapabilitySet::default(),
                axp_core::SessionOptions::default(),
            )
            .expect("open session");

        let mut first_ticket = None;
        for i in 0..64 {
            let resp = state
                .mint_attach_ticket(
                    sid.clone(),
                    AttachTicketTarget::StateSubscribe { prefix: None },
                )
                .unwrap_or_else(|e| panic!("ticket {i} should succeed: {e}"));
            if i == 0 {
                first_ticket = Some(resp.ticket);
            }
        }

        let err = state
            .mint_attach_ticket(
                sid.clone(),
                AttachTicketTarget::StateSubscribe { prefix: None },
            )
            .expect_err("65th unredeemed ticket must be rejected");
        assert!(
            matches!(err, axp_core::Error::ResourceLimit { .. }),
            "expected ResourceLimit, got {err:?}"
        );

        let redeemed = state.redeem_attach_ticket(
            first_ticket.as_deref().unwrap(),
            Some(&sid),
            &AttachTicketTarget::StateSubscribe { prefix: None },
        );
        assert_eq!(redeemed.as_ref(), Some(&sid));

        state
            .mint_attach_ticket(
                sid.clone(),
                AttachTicketTarget::StateSubscribe { prefix: None },
            )
            .expect("minting should succeed after redeeming one ticket");

        state.purge_attach_tickets(&sid);
        state
            .mint_attach_ticket(sid, AttachTicketTarget::StateSubscribe { prefix: None })
            .expect("minting should succeed after purging session tickets");
    }

    #[test]
    fn closing_parent_session_purges_cascaded_child_attach_tickets() {
        let state = AppState::new();
        let (parent_id, _parent_token) = state
            .runtime
            .open_session(
                None,
                axp_proto::EnforcementTier::DevNone,
                axp_core::CapabilitySet::default(),
                axp_core::SessionOptions::default(),
            )
            .expect("open parent session");

        let child_id = state.next_session_id().expect("session id");
        let child_token = CapToken::generate().expect("child token");
        state
            .sessions
            .open_delegated(
                child_id.clone(),
                parent_id.clone(),
                None,
                axp_proto::EnforcementTier::DevNone,
                axp_core::CapabilitySet::default(),
                child_token,
                axp_core::SessionOptions::default(),
                None,
            )
            .expect("open delegated child session");

        state
            .mint_attach_ticket(
                child_id.clone(),
                AttachTicketTarget::StateSubscribe { prefix: None },
            )
            .expect("mint child attach ticket");
        assert_eq!(
            state
                .attach_tickets
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .len(),
            1
        );

        state
            .runtime
            .close_session(&parent_id)
            .expect("close parent session");
        state.purge_inactive_attach_tickets();

        assert!(
            state
                .attach_tickets
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .is_empty(),
            "closing parent session must immediately purge cascaded child attach tickets"
        );
    }

    #[test]
    fn validate_startup_refuses_a_relative_or_workspace_state_dir() {
        let relative = ServerPolicy::default()
            .with_state_dir(Some(PathBuf::from("state")))
            .validate_startup()
            .expect_err("a relative state_dir is refused");
        assert!(relative.contains("absolute"), "err={relative}");

        let root = tempfile::tempdir().expect("root");
        let inside = ServerPolicy::default()
            .with_workspace_roots(&[root.path().to_path_buf()])
            .expect("roots")
            .with_state_dir(Some(root.path().join("axp-state")))
            .validate_startup()
            .expect_err("a state_dir inside a workspace root is refused");
        assert!(inside.contains("inside workspace root"), "err={inside}");

        let outside = tempfile::tempdir().expect("outside");
        ServerPolicy::default()
            .with_workspace_roots(&[root.path().to_path_buf()])
            .expect("roots")
            .with_state_dir(Some(outside.path().to_path_buf()))
            .validate_startup()
            .expect("a state_dir outside every root is accepted");

        let dotdot = ServerPolicy::default()
            .with_workspace_roots(&[root.path().to_path_buf()])
            .expect("roots")
            .with_state_dir(Some(outside.path().join("..").join("state")))
            .validate_startup()
            .expect_err("a state_dir with `..` is refused");
        assert!(dotdot.contains(".."), "err={dotdot}");

        // A symlink to the workspace root, with a state_dir below it that does
        // not exist yet, resolves through the link.
        #[cfg(unix)]
        {
            let link = outside.path().join("link");
            std::os::unix::fs::symlink(root.path(), &link).expect("symlink");
            let linked = ServerPolicy::default()
                .with_workspace_roots(&[root.path().to_path_buf()])
                .expect("roots")
                .with_state_dir(Some(link.join("new").join("state")))
                .validate_startup()
                .expect_err("a state_dir behind a link into a root is refused");
            assert!(linked.contains("inside workspace root"), "err={linked}");
        }
    }

    #[test]
    fn validate_startup_checks_vendor_profile_versions() {
        let base = || ServerPolicy::default().with_enabled_profiles(["axp.core", "x-acme.cad"]);
        base()
            .with_vendor_profile_versions("x-acme.cad", ["0.1", "1.10", "0.0"])
            .validate_startup()
            .expect("canonical versions must pass");

        let cases: Vec<(ServerPolicy, Vec<&str>)> = vec![
            (
                base().with_vendor_profile_versions("acme.cad", ["0.1"]),
                vec!["acme.cad", "x-<vendor>.<name>"],
            ),
            (
                ServerPolicy::default()
                    .with_enabled_profiles(["axp.core", "x-acme"])
                    .with_vendor_profile_versions("x-acme", ["0.1"]),
                vec!["x-acme", "x-<vendor>.<name>"],
            ),
            (
                base().with_vendor_profile_versions("x-acme.cad", Vec::<String>::new()),
                vec!["x-acme.cad", "empty"],
            ),
            (
                base().with_vendor_profile_versions("x-acme.cad", ["1"]),
                vec!["x-acme.cad", "`1`", "<major>.<minor>"],
            ),
            (
                base().with_vendor_profile_versions("x-acme.cad", ["1.01"]),
                vec!["x-acme.cad", "`1.01`", "<major>.<minor>"],
            ),
            (
                base().with_vendor_profile_versions("x-acme.cad", ["1.0", "v1.2"]),
                vec!["x-acme.cad", "`v1.2`", "<major>.<minor>"],
            ),
            (
                ServerPolicy::default()
                    .with_enabled_profiles(["axp.core"])
                    .with_vendor_profile_versions("x-acme.cad", ["0.1"]),
                vec!["x-acme.cad", "enabled_profiles"],
            ),
        ];
        for (policy, needles) in cases {
            let err = policy.validate_startup().expect_err("must refuse");
            assert!(err.contains("vendor_profile_versions"), "{err}");
            for needle in needles {
                assert!(err.contains(needle), "{needle} missing in {err}");
            }
        }
    }

    #[test]
    fn validate_startup_rejects_zero_max_grant_walk_objects() {
        let err = ServerPolicy::default()
            .with_max_grant_walk_objects(0)
            .validate_startup()
            .expect_err("zero max_grant_walk_objects must be rejected");
        assert!(err.contains("max_grant_walk_objects"), "err={err}");
    }

    #[test]
    fn validate_startup_rejects_zero_max_environments_creating() {
        let err = ServerPolicy::default()
            .with_max_environments_creating(0)
            .validate_startup()
            .expect_err("zero max_environments_creating must be rejected");
        assert!(err.contains("max_environments_creating"), "err={err}");
    }

    #[test]
    fn validate_startup_checks_reattach_window_and_state_dir() {
        ServerPolicy::default()
            .with_reattach_window(Duration::ZERO)
            .validate_startup()
            .expect("reattach_window == 0 without state_dir must succeed");

        let missing_dir = ServerPolicy::default()
            .with_reattach_window(Duration::from_secs(60))
            .validate_startup()
            .expect_err("reattach_window > 0 without state_dir must fail");
        assert!(
            missing_dir.contains("--reattach-window-secs"),
            "err={missing_dir}"
        );
        assert!(missing_dir.contains("--state-dir"), "err={missing_dir}");

        let state_dir = tempfile::tempdir().expect("tempdir");
        let over_max = ServerPolicy::default()
            .with_state_dir(Some(state_dir.path().to_path_buf()))
            .with_reattach_window(Duration::from_secs(
                axp_core::keeper::MAX_REATTACH_WINDOW_SECS + 1,
            ))
            .validate_startup()
            .expect_err("reattach_window > 86400s must fail");
        assert!(over_max.contains("86400"), "err={over_max}");

        ServerPolicy::default()
            .with_state_dir(Some(state_dir.path().to_path_buf()))
            .with_reattach_window(Duration::from_secs(
                axp_core::keeper::MAX_REATTACH_WINDOW_SECS,
            ))
            .with_max_keepers(0)
            .validate_startup()
            .expect("reattach_window == 86400s and max_keepers == 0 must succeed");
    }

    #[test]
    fn environment_policy_populates_creating_cap_and_reserved_paths() {
        let policy = ServerPolicy::default()
            .with_max_environments_creating(6)
            .with_reserved_state_root(Some(std::path::PathBuf::from("/var/lib/axp")))
            .with_reserved_config_dirs(vec![std::path::PathBuf::from("/etc/axp")])
            .environment_policy();
        assert_eq!(policy.max_environments_creating, 6);
        assert_eq!(
            policy.reserved_state_root,
            Some(std::path::PathBuf::from("/var/lib/axp"))
        );
        assert_eq!(
            policy.reserved_config_dirs,
            vec![std::path::PathBuf::from("/etc/axp")]
        );
        assert!(policy.reserved_executable_dir.is_some());
    }

    #[test]
    fn server_policy_allow_code_jobs_and_strict_wire_capabilities() {
        let default_policy = ServerPolicy::default();
        assert!(!default_policy.allow_code_jobs);
        assert!(default_policy.with_allow_code_jobs(true).allow_code_jobs);

        let err = ServerPolicy::default()
            .with_default_capabilities_wire(&[axp_proto::Capability("read_file".to_owned())])
            .expect_err("bare tool word must fail strict default_capabilities_wire");
        let msg = err.to_string();
        assert!(msg.contains("default_capabilities"));
        assert!(msg.contains("read_file"));
        assert!(msg.contains("tool:<name>"));

        let max_err = ServerPolicy::default()
            .with_max_capabilities_wire([axp_proto::Capability("read_file".to_owned())])
            .expect_err("bare tool word must fail strict max_capabilities_wire");
        let max_err = max_err.to_string();
        assert!(max_err.contains("max_capabilities"));
        assert!(max_err.contains("read_file"));
        assert!(max_err.contains("tool:<name>"));

        ServerPolicy::default()
            .with_default_capabilities_wire(&[axp_proto::Capability("tool:read_file".to_owned())])
            .expect("strict tool:<name> default capability must succeed")
            .with_max_capabilities_wire([axp_proto::Capability("tool:read_file".to_owned())])
            .expect("strict tool:<name> max capability must succeed")
            .validate_startup()
            .expect("strict wire capabilities must pass startup validation");
    }

    #[test]
    fn validate_startup_rejects_legacy_net_connect_in_defaults_and_ceiling() {
        let legacy_caps = [axp_proto::Capability("net.connect(localhost)".to_owned())];

        let default_err = ServerPolicy::default()
            .with_default_capabilities_wire(&legacy_caps)
            .expect("legacy net.connect parses")
            .validate_startup()
            .expect_err("legacy grant in default_capabilities must fail startup");
        assert!(default_err.contains("net.connect(localhost)"));
        assert!(default_err.contains("default_capabilities"));

        let max_err = ServerPolicy::default()
            .with_max_capabilities_wire(legacy_caps)
            .expect("legacy net.connect parses")
            .validate_startup()
            .expect_err("legacy grant in max_capabilities must fail startup");
        assert!(max_err.contains("net.connect(localhost)"));
        assert!(max_err.contains("max_capabilities"));

        let strict_caps = [axp_proto::Capability(
            "net.connect(github.com:443)".to_owned(),
        )];
        ServerPolicy::default()
            .with_default_capabilities_wire(&strict_caps)
            .expect("strict grant")
            .with_max_capabilities_wire(strict_caps)
            .expect("strict grant")
            .with_egress_private_hosts_strs(["10.0.4.20", "internal.corp:8443"])
            .expect("valid private hosts")
            .validate_startup()
            .expect("strict net.connect and valid private hosts should pass");
    }

    #[test]
    fn validate_state_dir_rejects_overlap_in_both_directions() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let parent = tmp.path().join("parent");
        let child = parent.join("child");
        std::fs::create_dir_all(&child).expect("create_dir_all");

        // state_dir inside workspace root
        let err_inside = ServerPolicy::default()
            .with_workspace_roots(vec![parent.clone()])
            .expect("workspace root")
            .with_state_dir(Some(child.clone()))
            .validate_startup()
            .expect_err("state_dir inside workspace root must fail");
        assert!(err_inside.contains("lies inside workspace root"));

        // state_dir as ancestor of workspace root
        let err_ancestor = ServerPolicy::default()
            .with_workspace_roots(vec![child.clone()])
            .expect("workspace root")
            .with_state_dir(Some(parent.clone()))
            .validate_startup()
            .expect_err("state_dir as ancestor of workspace root must fail");
        assert!(err_ancestor.contains("is an ancestor of workspace root"));

        // state_dir as ancestor of default_workspace
        let mut policy_default_ws = ServerPolicy::default().with_state_dir(Some(parent.clone()));
        policy_default_ws.default_workspace =
            Some(DefaultWorkspace::PerSessionSubdir(child.clone()));
        let err_default_ws = policy_default_ws
            .validate_startup()
            .expect_err("state_dir as ancestor of default_workspace must fail");
        assert!(err_default_ws.contains("is an ancestor of workspace root"));

        // Sibling state_dir is allowed
        let sibling = tmp.path().join("state");
        ServerPolicy::default()
            .with_workspace_roots(vec![parent])
            .expect("workspace root")
            .with_state_dir(Some(sibling))
            .validate_startup()
            .expect("sibling state_dir must be allowed");
    }
}
