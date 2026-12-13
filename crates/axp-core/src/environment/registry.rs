//! Environment registry, lifecycle state machine, quotas, rate limits,
//! binding-invariant enforcement, and restart reconciliation (RFC 0006 §§2–10).
//!
//! # Locking discipline
//!
//! No `std::sync` lock guard is ever held across `.await`, external hooks,
//! `HostStateStore` notifications, or `SessionStore` audit recording.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axp_proto::{
    Capability, ChannelCloseReason, EnforcedBy, EnforcementTier, EnvironmentId, EnvironmentLimits,
    EnvironmentListResponse, EnvironmentOperation, EnvironmentRemoveReason, EnvironmentReport,
    EnvironmentState, EnvironmentTemplateInfo, ErrorDetail, ErrorKind, GrantReport, SessionId,
    StateEntry, StateSummary,
};
use tokio::sync::Notify;
use tokio::time::Instant;

#[cfg(unix)]
use crate::NetConnectTarget;
use crate::artifact::sha256_hex;
use crate::egress::{
    DnsResolver, EgressOwner, EgressPolicy, EgressProxyHandle, EgressRuntimeState,
    EnvironmentTreeGuard, SystemDnsResolver,
};
use crate::state_store::WeakHostStateStore;
use crate::{
    AuditEventKind, CapabilitySet, EnvironmentFailureCause, Error, HostStateStore, Result,
    RuntimeCapability, SessionStore, Workspace, is_valid_environment_token,
};

use super::config::{
    EnvironmentPolicy, EnvironmentTemplateConfig, HostEnvironmentConfig, validate_create_grants,
};
use super::provider::{
    BoxFuture, EnvironmentExec, EnvironmentHandle, EnvironmentLoss, EnvironmentProvider,
    EnvironmentRecord, EnvironmentSpec, EnvironmentTemplate, ProbeReport, ShareSpec,
};
use super::shares::{ResolvedEnvGrant, check_grants_cover_environment, resolve_and_pin_shares};
use super::state::{
    ENVIRONMENT_STATE_CONTENT_TYPE, EnvironmentStateProvider, EnvironmentStateSource,
    environment_uri,
};

const DEFAULT_ENDED_RETENTION_SECS: u64 = 600;
const DEFAULT_RETRY_INTERVAL_SECS: u64 = 30;
const DEFAULT_MAX_BACKOFF_SECS: u64 = 600;
const MAX_STATUS_WAIT_MS: u64 = 60_000;
const NANOTOKENS_PER_TOKEN: u128 = 1_000_000_000;

/// Outcome applied to running jobs when an environment stops.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EnvironmentJobStopMode {
    /// Environment is being removed (`killed`).
    Killed,
    /// Environment failed unexpectedly (`interrupted`).
    Interrupted,
}

/// Hook invoked when an environment transitions to `Removing` or `Failed` so
/// running jobs bound to `(environment_id, generation)` can be terminated.
pub type EnvironmentJobsHook = Arc<dyn Fn(&str, u64, EnvironmentJobStopMode) + Send + Sync>;

/// Hook invoked when an environment transitions to `Removing` or `Failed` so
/// terminal channels bound to `(environment_id, generation)` can be closed.
pub type EnvironmentChannelsHook = Arc<dyn Fn(&str, u64, ChannelCloseReason) + Send + Sync>;

/// Hook invoked for host-managed environment lifecycle log messages.
pub type EnvironmentHostLogHook = Arc<dyn Fn(&str) + Send + Sync>;

/// Lightweight metadata snapshot of a retained environment for session open/delegate checks.
#[derive(Debug, Clone)]
pub struct EnvironmentBindingSnapshot {
    /// Environment identifier.
    pub environment_id: String,
    /// Environment generation.
    pub generation: u64,
    /// Whether this environment is host-managed.
    pub host_managed: bool,
    /// Current lifecycle state.
    pub state: EnvironmentState,
    /// Enforcement tier (`Container`).
    pub tier: EnforcementTier,
    /// Validated `env.*` guarantees.
    pub guarantees: Vec<String>,
    /// Whether session grants are effectively enforced by the environment.
    pub grants_enforced: bool,
}

/// Snapshot of a `Running` environment bound to a session for executing commands or terminals.
#[derive(Clone)]
pub struct BoundEnvironmentInfo {
    /// Environment identifier.
    pub environment_id: String,
    /// Environment generation.
    pub generation: u64,
    /// Enforcement tier (`Container`).
    pub tier: EnforcementTier,
    /// Validated `env.*` guarantees.
    pub guarantees: Vec<String>,
    /// Whether session grants are effectively enforced by the environment.
    pub grants_enforced: bool,
    /// Execution targets (`"command"`, `"terminal"`).
    pub runs_inside: Vec<String>,
    /// Default working directory inside the container.
    pub default_cwd: PathBuf,
    /// Resolved host grants fixed at creation.
    pub resolved_grants: Vec<ResolvedEnvGrant>,
    /// Deduplicated directory mounts.
    pub shares: Vec<ShareSpec>,
    /// Whether the environment has outbound `net.connect` grants.
    pub has_network: bool,
    /// Live handle to the provider instance.
    pub handle: Arc<dyn EnvironmentHandle>,
    /// Shared Unix egress proxy handle when `has_network == true`.
    pub proxy: Option<Arc<EgressProxyHandle>>,
}

impl BoundEnvironmentInfo {
    /// Spawn a process tree inside the environment via the provider handle.
    pub async fn spawn(
        &self,
        spec: EnvironmentExec,
    ) -> Result<Box<dyn super::provider::EnvironmentProcess>> {
        self.handle.spawn(spec).await
    }
}

/// Resolve `cwd` for a command job or terminal channel inside a bound environment (RFC 0006 §5).
pub fn resolve_environment_cwd(
    cwd: Option<&str>,
    session_workspace: Option<&Workspace>,
    bound: &BoundEnvironmentInfo,
) -> Result<PathBuf> {
    let Some(raw) = cwd else {
        return Ok(bound.default_cwd.clone());
    };
    if raw.is_empty() || raw.contains('\0') {
        return Err(Error::EnvironmentCwdInvalid {
            cwd: raw.to_owned(),
        });
    }
    if raw == "$workspace" || raw.starts_with("$workspace/") {
        let ws = session_workspace.ok_or_else(|| Error::EnvironmentCwdInvalid {
            cwd: raw.to_owned(),
        })?;
        let container_ws = container_path_for_host(ws.root(), &bound.shares).ok_or_else(|| {
            Error::EnvironmentCwdInvalid {
                cwd: raw.to_owned(),
            }
        })?;
        let rel = raw.strip_prefix("$workspace").unwrap_or("");
        let rel = rel.strip_prefix('/').unwrap_or(rel);
        if rel.is_empty() {
            return Ok(container_ws);
        }
        return Ok(container_ws.join(rel));
    }
    let p = Path::new(raw);
    if p.is_absolute() {
        Ok(p.to_path_buf())
    } else {
        Ok(bound.default_cwd.join(p))
    }
}

fn container_path_for_host(host: &Path, shares: &[ShareSpec]) -> Option<PathBuf> {
    let mut best: Option<&ShareSpec> = None;
    for s in shares {
        if host.starts_with(&s.host_path)
            && best
                .is_none_or(|b| s.host_path.components().count() > b.host_path.components().count())
        {
            best = Some(s);
        }
    }
    let share = best?;
    let rel = host.strip_prefix(&share.host_path).ok()?;
    if rel.as_os_str().is_empty() {
        Some(share.container_path.clone())
    } else {
        Some(share.container_path.join(rel))
    }
}

#[derive(Clone)]
struct CachedProbe {
    template_hash: String,
    report: ProbeReport,
}

enum EnvIdempotencyEntry {
    Pending(Arc<Notify>, String),
    Ready(String, String),
}

struct EnvPendingGuard<'a> {
    idempotency: &'a Mutex<HashMap<(SessionId, String), EnvIdempotencyEntry>>,
    key: (SessionId, String),
    notify: Arc<Notify>,
    armed: bool,
}

impl Drop for EnvPendingGuard<'_> {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        let should_notify = {
            let mut map = self.idempotency.lock().unwrap_or_else(|p| p.into_inner());
            let matches = matches!(
                map.get(&self.key),
                Some(EnvIdempotencyEntry::Pending(cur, _)) if Arc::ptr_eq(cur, &self.notify)
            );
            if matches {
                map.remove(&self.key);
            }
            matches
        };
        if should_notify {
            self.notify.notify_waiters();
        }
    }
}

struct RateTokenBucket {
    rate_per_minute: u32,
    capacity_nano: u128,
    tokens_nano: u128,
    last_refill: Instant,
}

impl RateTokenBucket {
    fn new(rate_per_minute: u32, now: Instant) -> Self {
        let capacity_nano = u128::from(rate_per_minute).saturating_mul(NANOTOKENS_PER_TOKEN);
        Self {
            rate_per_minute,
            capacity_nano,
            tokens_nano: capacity_nano,
            last_refill: now,
        }
    }

    fn try_take(&mut self, rate_per_minute: u32, now: Instant) -> bool {
        if rate_per_minute != self.rate_per_minute {
            *self = Self::new(rate_per_minute, now);
        }
        if self.rate_per_minute == 0 {
            return false;
        }
        let elapsed_ns = now.saturating_duration_since(self.last_refill).as_nanos();
        let added_nano = elapsed_ns.saturating_mul(u128::from(self.rate_per_minute)) / 60;
        if added_nano > 0 {
            self.tokens_nano = self
                .tokens_nano
                .saturating_add(added_nano)
                .min(self.capacity_nano);
            let consumed_ns = (added_nano.saturating_mul(60)) / u128::from(self.rate_per_minute);
            let consumed_u64 = u64::try_from(consumed_ns).unwrap_or(u64::MAX);
            self.last_refill += Duration::from_nanos(consumed_u64);
        }
        if self.tokens_nano >= NANOTOKENS_PER_TOKEN {
            self.tokens_nano -= NANOTOKENS_PER_TOKEN;
            true
        } else {
            false
        }
    }
}

struct EnvironmentEntry {
    environment_id: String,
    generation: u64,
    template: EnvironmentTemplate,
    host_managed: bool,
    owner_session_id: Option<SessionId>,
    root_session_id: Option<SessionId>,
    state: EnvironmentState,
    tier: EnforcementTier,
    resolved_grants: Vec<ResolvedEnvGrant>,
    shares: Vec<ShareSpec>,
    has_network: bool,
    grants_reports: Vec<GrantReport>,
    guarantees: Vec<String>,
    expected_guarantees: Vec<String>,
    required_guarantees: Vec<String>,
    runs_inside: Vec<String>,
    limits: EnvironmentLimits,
    created_at_millis: u64,
    error: Option<ErrorDetail>,
    provider_released: bool,
    ended_at: Option<Instant>,
    state_revision: u64,
    notify: Arc<Notify>,
    cancel_create: Arc<Notify>,
    handle: Option<Arc<dyn EnvironmentHandle>>,
    proxy: Option<Arc<EgressProxyHandle>>,
    backoff_secs: u64,
}

impl EnvironmentEntry {
    fn is_retained(&self, now: Instant, retention: Duration) -> bool {
        if self.host_managed {
            return true;
        }
        match self.ended_at {
            Some(ended)
                if matches!(
                    self.state,
                    EnvironmentState::Removed | EnvironmentState::Failed
                ) =>
            {
                now.saturating_duration_since(ended) < retention
            }
            _ => true,
        }
    }

    fn to_report(&self) -> EnvironmentReport {
        EnvironmentReport {
            environment_id: EnvironmentId(self.environment_id.clone()),
            generation: self.generation,
            template: self.template.name.clone(),
            state: self.state,
            owner_session_id: self.owner_session_id.clone(),
            host_managed: self.host_managed,
            tier: self.tier,
            grants: self.grants_reports.clone(),
            guarantees: self.guarantees.clone(),
            runs_inside: self.runs_inside.clone(),
            limits: self.limits.clone(),
            created_at_millis: self.created_at_millis,
            error: self.error.clone(),
        }
    }
}

struct OwnedTempDir(PathBuf);

impl OwnedTempDir {
    fn create() -> Option<Self> {
        let mut bytes = [0u8; 8];
        getrandom::getrandom(&mut bytes).ok()?;
        let mut hex = String::with_capacity(16);
        for b in bytes {
            use std::fmt::Write as _;
            let _ = write!(hex, "{b:02x}");
        }
        let dir = std::env::temp_dir().join(format!("axp-env-{hex}"));
        std::fs::create_dir_all(&dir).ok()?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700));
        }
        Some(Self(dir))
    }
}

impl Drop for OwnedTempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

struct EnvironmentRegistryInner {
    sessions: SessionStore,
    policy: RwLock<EnvironmentPolicy>,
    providers: RwLock<HashMap<String, Arc<dyn EnvironmentProvider>>>,
    probe_cache: RwLock<HashMap<String, CachedProbe>>,
    environments: RwLock<HashMap<String, EnvironmentEntry>>,
    last_host_generations: Mutex<HashMap<String, u64>>,
    idempotency: Mutex<HashMap<(SessionId, String), EnvIdempotencyEntry>>,
    rate_limiters: Mutex<HashMap<SessionId, RateTokenBucket>>,
    next_env_id: AtomicU64,
    state_store: RwLock<Option<WeakHostStateStore>>,
    jobs_hook: RwLock<Option<EnvironmentJobsHook>>,
    channels_hook: RwLock<Option<EnvironmentChannelsHook>>,
    host_log_hook: RwLock<Option<EnvironmentHostLogHook>>,
    egress_policy: RwLock<EgressPolicy>,
    egress_state: RwLock<Arc<EgressRuntimeState>>,
    dns_resolver: RwLock<Arc<dyn DnsResolver>>,
    socket_dir: RwLock<PathBuf>,
    _temp_socket_dir: Mutex<Option<OwnedTempDir>>,
    ended_retention: RwLock<Duration>,
    retry_interval: RwLock<Duration>,
    max_backoff: RwLock<Duration>,
    host_id: RwLock<String>,
}

impl EnvironmentStateSource for EnvironmentRegistryInner {
    fn list_state_summaries(&self, prefix: Option<&str>) -> Vec<StateSummary> {
        let now = Instant::now();
        let retention = *self
            .ended_retention
            .read()
            .unwrap_or_else(|p| p.into_inner());
        let envs = self.environments.read().unwrap_or_else(|p| p.into_inner());
        let mut out = Vec::new();
        for entry in envs.values() {
            if !entry.is_retained(now, retention) {
                continue;
            }
            let uri = environment_uri(&entry.environment_id);
            if prefix.is_some_and(|p| !uri.starts_with(p)) {
                continue;
            }
            out.push(StateSummary {
                uri,
                content_type: ENVIRONMENT_STATE_CONTENT_TYPE.to_owned(),
                revision: entry.state_revision,
            });
        }
        out
    }

    fn read_state_entry(&self, environment_id: &str) -> Option<StateEntry> {
        let now = Instant::now();
        let retention = *self
            .ended_retention
            .read()
            .unwrap_or_else(|p| p.into_inner());
        let envs = self.environments.read().unwrap_or_else(|p| p.into_inner());
        let entry = envs.get(environment_id)?;
        if !entry.is_retained(now, retention) {
            return None;
        }
        let report = entry.to_report();
        let revision = entry.state_revision;
        drop(envs);
        let value = serde_json::to_value(report).ok()?;
        Some(StateEntry {
            uri: environment_uri(environment_id),
            content_type: ENVIRONMENT_STATE_CONTENT_TYPE.to_owned(),
            revision,
            value,
        })
    }

    fn can_observe_env(&self, session_id: &SessionId, environment_id: &str) -> bool {
        can_observe_inner(self, session_id, environment_id)
    }
}

/// Thread-safe registry managing execution environment templates, lifecycle,
/// authority, quotas, and restart recovery (RFC 0006).
#[derive(Clone)]
pub struct EnvironmentRegistry {
    inner: Arc<EnvironmentRegistryInner>,
}

impl std::fmt::Debug for EnvironmentRegistry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let count = self
            .inner
            .environments
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .len();
        f.debug_struct("EnvironmentRegistry")
            .field("environment_count", &count)
            .finish()
    }
}

impl EnvironmentRegistry {
    /// Create a new [`EnvironmentRegistry`] backed by `sessions` and `policy`.
    #[must_use]
    pub fn new(sessions: SessionStore, policy: EnvironmentPolicy) -> Self {
        let egress_policy = EgressPolicy::default();
        let egress_state = Arc::new(EgressRuntimeState::new(&egress_policy));
        let temp_dir = OwnedTempDir::create();
        let socket_dir = temp_dir
            .as_ref()
            .map_or_else(std::env::temp_dir, |d| d.0.clone());

        Self {
            inner: Arc::new(EnvironmentRegistryInner {
                sessions,
                policy: RwLock::new(policy),
                providers: RwLock::new(HashMap::new()),
                probe_cache: RwLock::new(HashMap::new()),
                environments: RwLock::new(HashMap::new()),
                last_host_generations: Mutex::new(HashMap::new()),
                idempotency: Mutex::new(HashMap::new()),
                rate_limiters: Mutex::new(HashMap::new()),
                next_env_id: AtomicU64::new(1),
                state_store: RwLock::new(None),
                jobs_hook: RwLock::new(None),
                channels_hook: RwLock::new(None),
                host_log_hook: RwLock::new(None),
                egress_policy: RwLock::new(egress_policy),
                egress_state: RwLock::new(egress_state),
                dns_resolver: RwLock::new(Arc::new(SystemDnsResolver)),
                socket_dir: RwLock::new(socket_dir),
                _temp_socket_dir: Mutex::new(temp_dir),
                ended_retention: RwLock::new(Duration::from_secs(DEFAULT_ENDED_RETENTION_SECS)),
                retry_interval: RwLock::new(Duration::from_secs(DEFAULT_RETRY_INTERVAL_SECS)),
                max_backoff: RwLock::new(Duration::from_secs(DEFAULT_MAX_BACKOFF_SECS)),
                host_id: RwLock::new("local".to_owned()),
            }),
        }
    }

    /// Construct a lazy [`EnvironmentStateProvider`] backed by this registry.
    #[must_use]
    pub fn state_provider(&self) -> Arc<EnvironmentStateProvider> {
        let source: Arc<dyn EnvironmentStateSource> =
            Arc::clone(&self.inner) as Arc<dyn EnvironmentStateSource>;
        Arc::new(EnvironmentStateProvider::new(Arc::downgrade(&source)))
    }

    /// Connect this registry to a [`HostStateStore`] for publishing
    /// `state://environment/<id>` revisions and registering its lazy state provider.
    pub fn set_state_store(&self, store: &HostStateStore) {
        {
            let mut guard = self
                .inner
                .state_store
                .write()
                .unwrap_or_else(|p| p.into_inner());
            *guard = Some(store.downgrade());
        }
        store.register_provider("environment", self.state_provider());
    }

    /// Register the callback used to stop running jobs on `Removing`/`Failed`.
    pub fn set_jobs_hook(&self, hook: EnvironmentJobsHook) {
        let mut guard = self
            .inner
            .jobs_hook
            .write()
            .unwrap_or_else(|p| p.into_inner());
        *guard = Some(hook);
    }

    /// Register the callback used to close terminal channels on `Removing`/`Failed`.
    pub fn set_channels_hook(&self, hook: EnvironmentChannelsHook) {
        let mut guard = self
            .inner
            .channels_hook
            .write()
            .unwrap_or_else(|p| p.into_inner());
        *guard = Some(hook);
    }

    /// Register a callback for host-managed lifecycle log messages.
    pub fn set_host_log_hook(&self, hook: EnvironmentHostLogHook) {
        let mut guard = self
            .inner
            .host_log_hook
            .write()
            .unwrap_or_else(|p| p.into_inner());
        *guard = Some(hook);
    }

    /// Update egress proxy configuration and shared runtime state.
    pub fn set_egress_config(
        &self,
        policy: EgressPolicy,
        state: Arc<EgressRuntimeState>,
        resolver: Arc<dyn DnsResolver>,
    ) {
        *self
            .inner
            .egress_policy
            .write()
            .unwrap_or_else(|p| p.into_inner()) = policy;
        *self
            .inner
            .egress_state
            .write()
            .unwrap_or_else(|p| p.into_inner()) = state;
        *self
            .inner
            .dns_resolver
            .write()
            .unwrap_or_else(|p| p.into_inner()) = resolver;
    }

    /// Override the directory where per-environment Unix egress sockets are created.
    pub fn set_socket_dir(&self, dir: PathBuf) {
        *self
            .inner
            .socket_dir
            .write()
            .unwrap_or_else(|p| p.into_inner()) = dir;
    }

    /// Override retry/backoff timings (intended for fast unit tests).
    pub fn set_timings_for_test(
        &self,
        ended_retention: Duration,
        retry_interval: Duration,
        max_backoff: Duration,
    ) {
        *self
            .inner
            .ended_retention
            .write()
            .unwrap_or_else(|p| p.into_inner()) = ended_retention;
        *self
            .inner
            .retry_interval
            .write()
            .unwrap_or_else(|p| p.into_inner()) = retry_interval;
        *self
            .inner
            .max_backoff
            .write()
            .unwrap_or_else(|p| p.into_inner()) = max_backoff;
    }

    /// Register an [`EnvironmentProvider`] keyed by `provider.id()`.
    pub fn register_provider(&self, provider: Arc<dyn EnvironmentProvider>) -> Result<()> {
        let id = provider.id().to_owned();
        let mut guard = self
            .inner
            .providers
            .write()
            .unwrap_or_else(|p| p.into_inner());
        if guard.contains_key(&id) {
            return Err(Error::DuplicateProvider { id });
        }
        guard.insert(id, provider);
        Ok(())
    }

    /// Look up a registered provider by id.
    pub fn get_provider(&self, id: &str) -> Option<Arc<dyn EnvironmentProvider>> {
        self.inner
            .providers
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .get(id)
            .cloned()
    }

    /// Return `true` when at least one template or host-managed environment is configured
    /// (controls conditional `axp.environment` profile advertisement).
    pub fn has_environments_or_templates(&self) -> bool {
        let policy = self.inner.policy.read().unwrap_or_else(|p| p.into_inner());
        !policy.environment_templates.is_empty() || !policy.host_environments.is_empty()
    }

    /// Return `true` when at least one template is configured (`create` optional member).
    pub fn has_create_support(&self) -> bool {
        let policy = self.inner.policy.read().unwrap_or_else(|p| p.into_inner());
        !policy.environment_templates.is_empty()
    }

    /// Replace the active [`EnvironmentPolicy`], invalidating any stale probe cache entries.
    pub fn set_policy(&self, policy: EnvironmentPolicy) {
        *self.inner.policy.write().unwrap_or_else(|p| p.into_inner()) = policy;
        self.inner
            .probe_cache
            .write()
            .unwrap_or_else(|p| p.into_inner())
            .clear();
    }

    /// Probe a template by name and cache the result.
    pub async fn probe_template(&self, template_name: &str) -> Result<ProbeReport> {
        let tpl_cfg = {
            let policy = self.inner.policy.read().unwrap_or_else(|p| p.into_inner());
            policy
                .environment_templates
                .iter()
                .find(|t| t.name == template_name)
                .cloned()
        }
        .ok_or_else(|| Error::EnvironmentTemplateUnknown {
            template: template_name.to_owned(),
        })?;

        let tpl_hash = template_config_hash(&tpl_cfg);
        {
            let cache = self
                .inner
                .probe_cache
                .read()
                .unwrap_or_else(|p| p.into_inner());
            if let Some(cached) = cache.get(template_name)
                && cached.template_hash == tpl_hash
            {
                return Ok(cached.report.clone());
            }
        }

        let Some(provider) = self.get_provider(&tpl_cfg.provider) else {
            return Ok(ProbeReport::unavailable(format!(
                "environment provider `{}` is not registered",
                tpl_cfg.provider
            )));
        };

        if let Err(err) = tpl_cfg.validate() {
            let report = ProbeReport::unavailable(err.to_string());
            let mut cache = self
                .inner
                .probe_cache
                .write()
                .unwrap_or_else(|p| p.into_inner());
            cache.insert(
                template_name.to_owned(),
                CachedProbe {
                    template_hash: tpl_hash,
                    report: report.clone(),
                },
            );
            return Ok(report);
        }

        let template = tpl_cfg.to_template();
        let report = provider.probe(&template).await;
        {
            let mut cache = self
                .inner
                .probe_cache
                .write()
                .unwrap_or_else(|p| p.into_inner());
            cache.insert(
                template_name.to_owned(),
                CachedProbe {
                    template_hash: tpl_hash,
                    report: report.clone(),
                },
            );
        }
        Ok(report)
    }

    /// Create a new session-owned environment following RFC 0006 §9 rules 1–7.
    pub async fn create_environment(
        &self,
        session_id: &SessionId,
        template_name: &str,
        capabilities: &[Capability],
        required_guarantees: Option<&[String]>,
        idempotency_key: Option<&str>,
    ) -> Result<EnvironmentReport> {
        if !self.has_create_support() {
            return Err(Error::NotImplemented("environment.create"));
        }

        // Verify session exists and read its metadata.
        let (session_caps, session_ws, session_opaque_ws) = {
            let handle = self
                .inner
                .sessions
                .get(session_id)
                .ok_or_else(|| Error::SessionNotFound(session_id.clone()))?;
            let guard = handle.read().unwrap_or_else(|p| p.into_inner());
            if guard.is_closing() || guard.is_expired() {
                return Err(Error::SessionNotFound(session_id.clone()));
            }
            (
                guard.capabilities.clone(),
                guard.workspace.clone(),
                guard.opaque_workspace,
            )
        };

        // Idempotency handling (scoped to session_id).
        let mut pending_guard: Option<EnvPendingGuard<'_>> = None;
        let fingerprint = create_fingerprint(template_name, capabilities, required_guarantees);

        if let Some(key) = idempotency_key {
            loop {
                enum Action {
                    Wait(Arc<Notify>),
                    ReturnExisting(String),
                    Proceed(Arc<Notify>),
                }

                let action = {
                    let mut map = self
                        .inner
                        .idempotency
                        .lock()
                        .unwrap_or_else(|p| p.into_inner());
                    let map_key = (session_id.clone(), key.to_owned());
                    match map.get(&map_key) {
                        Some(EnvIdempotencyEntry::Ready(env_id, fp)) => {
                            if fp != &fingerprint {
                                return Err(Error::IdempotencyConflict);
                            }
                            Action::ReturnExisting(env_id.clone())
                        }
                        Some(EnvIdempotencyEntry::Pending(notify, fp)) => {
                            if fp != &fingerprint {
                                return Err(Error::IdempotencyConflict);
                            }
                            Action::Wait(Arc::clone(notify))
                        }
                        None => {
                            let notify = Arc::new(Notify::new());
                            map.insert(
                                map_key,
                                EnvIdempotencyEntry::Pending(
                                    Arc::clone(&notify),
                                    fingerprint.clone(),
                                ),
                            );
                            Action::Proceed(notify)
                        }
                    }
                };

                match action {
                    Action::Wait(notify) => {
                        let mut notified = std::pin::pin!(notify.notified());
                        notified.as_mut().enable();
                        let still_pending = self
                            .inner
                            .idempotency
                            .lock()
                            .unwrap_or_else(|p| p.into_inner())
                            .get(&(session_id.clone(), key.to_owned()))
                            .is_some_and(|e| matches!(e, EnvIdempotencyEntry::Pending(_, _)));
                        if still_pending {
                            notified.await;
                        }
                    }
                    Action::ReturnExisting(env_id) => {
                        return self.status(session_id, &env_id, None).await;
                    }
                    Action::Proceed(notify) => {
                        pending_guard = Some(EnvPendingGuard {
                            idempotency: &self.inner.idempotency,
                            key: (session_id.clone(), key.to_owned()),
                            notify,
                            armed: true,
                        });
                        break;
                    }
                }
            }
        }

        // Validate template token format.
        if !is_valid_environment_token(template_name) {
            record_denied_audit(
                &self.inner.sessions,
                session_id,
                EnvironmentOperation::Create,
                Some(template_name.to_owned()),
                None,
                "invalid_params",
            );
            return Err(Error::InvalidParams {
                reason: format!("invalid environment template token `{template_name}`"),
            });
        }

        // Rule 1: session holds environment.create(<template>).
        if !session_caps.permits(&RuntimeCapability::EnvironmentCreate(
            template_name.to_owned(),
        )) {
            record_denied_audit(
                &self.inner.sessions,
                session_id,
                EnvironmentOperation::Create,
                Some(template_name.to_owned()),
                None,
                "capability_denied",
            );
            return Err(Error::CapabilityDenied {
                required: format!("environment.create({template_name})"),
            });
        }

        // Rule 2: template exists and its probe passed.
        let tpl_cfg = {
            let policy = self.inner.policy.read().unwrap_or_else(|p| p.into_inner());
            policy
                .environment_templates
                .iter()
                .find(|t| t.name == template_name)
                .cloned()
        };
        let Some(tpl_cfg) = tpl_cfg else {
            record_denied_audit(
                &self.inner.sessions,
                session_id,
                EnvironmentOperation::Create,
                Some(template_name.to_owned()),
                None,
                "environment_template_unknown",
            );
            return Err(Error::EnvironmentTemplateUnknown {
                template: template_name.to_owned(),
            });
        };

        let probe = self.probe_template(template_name).await?;
        if !probe.available {
            let reason = probe
                .reason
                .unwrap_or_else(|| "environment backend unavailable".to_owned());
            record_denied_audit(
                &self.inner.sessions,
                session_id,
                EnvironmentOperation::Create,
                Some(template_name.to_owned()),
                None,
                "environment_backend_unavailable",
            );
            return Err(Error::EnvironmentBackendUnavailable { reason });
        }

        let Some(provider) = self.get_provider(&tpl_cfg.provider) else {
            record_denied_audit(
                &self.inner.sessions,
                session_id,
                EnvironmentOperation::Create,
                Some(template_name.to_owned()),
                None,
                "environment_backend_unavailable",
            );
            return Err(Error::EnvironmentBackendUnavailable {
                reason: format!("provider `{}` unavailable", tpl_cfg.provider),
            });
        };

        // Rule 3: allowed grant classes, reserved paths, write-without-read, share pinning.
        let parsed_caps = match validate_create_grants(capabilities) {
            Ok(c) => c,
            Err(err) => {
                record_denied_audit(
                    &self.inner.sessions,
                    session_id,
                    EnvironmentOperation::Create,
                    Some(template_name.to_owned()),
                    None,
                    error_audit_reason(&err),
                );
                return Err(err);
            }
        };

        let pinned =
            match resolve_and_pin_shares(&parsed_caps, session_ws.as_ref(), session_opaque_ws) {
                Ok(p) => p,
                Err(err) => {
                    record_denied_audit(
                        &self.inner.sessions,
                        session_id,
                        EnvironmentOperation::Create,
                        Some(template_name.to_owned()),
                        None,
                        error_audit_reason(&err),
                    );
                    return Err(err);
                }
            };

        // Rule 4: session's own grants cover each requested grant (permits).
        let uncovered_session = check_grants_cover_environment(
            &session_caps,
            session_ws.as_ref(),
            &pinned.resolved_grants,
        );
        if !uncovered_session.is_empty() {
            record_denied_audit(
                &self.inner.sessions,
                session_id,
                EnvironmentOperation::Create,
                Some(template_name.to_owned()),
                None,
                "delegation_widens",
            );
            return Err(Error::DelegationWidens {
                reason: format!(
                    "session lacks grants required by environment: {}",
                    uncovered_session.join(", ")
                ),
                uncovered: Some(uncovered_session),
            });
        }

        // Rule 5: template max_capabilities covers each requested grant.
        let max_caps = CapabilitySet::from_wire(&tpl_cfg.max_capabilities)?;
        let uncovered_policy =
            check_grants_cover_environment(&max_caps, None, &pinned.resolved_grants);
        if !uncovered_policy.is_empty() {
            record_denied_audit(
                &self.inner.sessions,
                session_id,
                EnvironmentOperation::Create,
                Some(template_name.to_owned()),
                None,
                "environment_policy_denied",
            );
            return Err(Error::EnvironmentPolicyDenied {
                reason: format!(
                    "grants exceed template max_capabilities: {}",
                    uncovered_policy.join(", ")
                ),
            });
        }

        // Rule 6: required_guarantees hold for the template and request.
        let has_network = pinned
            .resolved_grants
            .iter()
            .any(|g| matches!(g, ResolvedEnvGrant::NetConnect { .. }));
        let has_shares = !pinned.shares.is_empty();
        let expected_guarantees: Vec<String> = probe
            .guarantees
            .iter()
            .filter(|g| !(has_network && g.as_str() == "env.network_none"))
            .cloned()
            .collect();

        let req_guarantees = required_guarantees.unwrap_or(&[]);
        if !req_guarantees.is_empty() {
            let missing = check_required_guarantees(
                req_guarantees,
                &expected_guarantees,
                &pinned.resolved_grants,
                has_shares,
            );
            if !missing.is_empty() {
                record_denied_audit(
                    &self.inner.sessions,
                    session_id,
                    EnvironmentOperation::Create,
                    Some(template_name.to_owned()),
                    None,
                    "guarantee_unavailable",
                );
                return Err(Error::GuaranteeUnavailable { missing });
            }
        }

        // Rule 7: quotas + per-root-session token bucket rate limiter + atomic Creating insert.
        let root_sid = root_session_id(&self.inner.sessions, session_id);
        let template = tpl_cfg.to_template();
        let config_hash = compute_config_hash(&template, &pinned.resolved_grants);
        let env_id = format!(
            "env_{}",
            self.inner.next_env_id.fetch_add(1, Ordering::Relaxed)
        );
        let initial_grants: Vec<GrantReport> = pinned
            .resolved_grants
            .iter()
            .map(|g| GrantReport {
                grant: g.wire_grant().clone(),
                enforced_by: grant_enforced_by(g),
                guarantees: Vec::new(),
            })
            .collect();
        let limits = EnvironmentLimits {
            cpus: template.cpus,
            memory_bytes: template.memory_bytes,
            pids: template.pids,
            disk_bytes: template.disk_bytes,
        };
        let created_at_millis = now_millis();

        let (state_uri, cancel_create, report) = {
            let policy = self.inner.policy.read().unwrap_or_else(|p| p.into_inner());
            let mut envs = self
                .inner
                .environments
                .write()
                .unwrap_or_else(|p| p.into_inner());

            if let Err(err) = check_quotas(&envs, &policy, &template, Some(&root_sid), false, None)
            {
                drop(envs);
                let limit_name = match &err {
                    Error::ResourceLimit { limit, .. } => limit.as_str(),
                    _ => "resource_limit",
                };
                record_denied_audit(
                    &self.inner.sessions,
                    session_id,
                    EnvironmentOperation::Create,
                    Some(template_name.to_owned()),
                    None,
                    limit_name,
                );
                return Err(err);
            }

            // Rate limiter check (only charged when quotas also have room).
            {
                let mut limiters = self
                    .inner
                    .rate_limiters
                    .lock()
                    .unwrap_or_else(|p| p.into_inner());
                let now = Instant::now();
                let bucket = limiters.entry(root_sid.clone()).or_insert_with(|| {
                    RateTokenBucket::new(policy.environment_create_rate_per_minute, now)
                });
                if !bucket.try_take(policy.environment_create_rate_per_minute, now) {
                    drop(limiters);
                    drop(envs);
                    record_denied_audit(
                        &self.inner.sessions,
                        session_id,
                        EnvironmentOperation::Create,
                        Some(template_name.to_owned()),
                        None,
                        "environment_create_rate_per_minute",
                    );
                    return Err(Error::resource_limit(
                        "environment_create_rate_per_minute",
                        "environment create rate limit exceeded for root session tree",
                    ));
                }
            }

            let notify = Arc::new(Notify::new());
            let cancel_create = Arc::new(Notify::new());
            let entry = EnvironmentEntry {
                environment_id: env_id.clone(),
                generation: 1,
                template: template.clone(),
                host_managed: false,
                owner_session_id: Some(session_id.clone()),
                root_session_id: Some(root_sid),
                state: EnvironmentState::Creating,
                tier: probe.tier,
                resolved_grants: pinned.resolved_grants.clone(),
                shares: pinned.shares.clone(),
                has_network,
                grants_reports: initial_grants,
                guarantees: Vec::new(),
                expected_guarantees: expected_guarantees.clone(),
                required_guarantees: req_guarantees.to_vec(),
                runs_inside: probe.runs_inside.clone(),
                limits,
                created_at_millis,
                error: None,
                provider_released: false,
                ended_at: None,
                state_revision: 1,
                notify,
                cancel_create: Arc::clone(&cancel_create),
                handle: None,
                proxy: None,
                backoff_secs: self
                    .inner
                    .retry_interval
                    .read()
                    .unwrap_or_else(|p| p.into_inner())
                    .as_secs()
                    .max(1),
            };
            let report = entry.to_report();
            envs.insert(env_id.clone(), entry);
            (environment_uri(&env_id), cancel_create, report)
        };

        // Mark idempotency entry Ready before spawning async creation.
        if let Some(mut guard) = pending_guard.take() {
            guard.armed = false;
            let notify_idem = Arc::clone(&guard.notify);
            let mut map = self
                .inner
                .idempotency
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            map.insert(
                guard.key.clone(),
                EnvIdempotencyEntry::Ready(env_id.clone(), fingerprint),
            );
            drop(map);
            notify_idem.notify_waiters();
        }

        notify_state_changed(&self.inner, state_uri, 1);

        let host_id = self
            .inner
            .host_id
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .clone();
        let spec = EnvironmentSpec {
            host_id,
            environment_id: env_id.clone(),
            generation: 1,
            template,
            config_hash,
            host_managed: false,
            owner_session_id: Some(session_id.clone()),
            shares: pinned.shares,
            has_network,
            egress_socket_path: None,
        };

        let registry = self.clone();
        tokio::spawn(async move {
            registry
                .run_creation_task(provider, spec, 1, cancel_create)
                .await;
        });

        Ok(report)
    }

    /// Query the status of `environment_id`, optionally waiting up to `wait_ms` (clamped to 60s)
    /// for the environment to leave `Creating` or `Removing`.
    pub async fn status(
        &self,
        session_id: &SessionId,
        environment_id: &str,
        wait_ms: Option<u64>,
    ) -> Result<EnvironmentReport> {
        if !can_observe_inner(&self.inner, session_id, environment_id) {
            record_denied_audit(
                &self.inner.sessions,
                session_id,
                EnvironmentOperation::Observe,
                None,
                Some(environment_id.to_owned()),
                "not_found",
            );
            return Err(Error::EnvironmentNotFound {
                environment_id: environment_id.to_owned(),
            });
        }

        let wait_dur = wait_ms.map(|ms| Duration::from_millis(ms.min(MAX_STATUS_WAIT_MS)));
        let deadline = wait_dur.map(|d| Instant::now() + d);

        loop {
            let (report, state, notify) = {
                let now = Instant::now();
                let retention = *self
                    .inner
                    .ended_retention
                    .read()
                    .unwrap_or_else(|p| p.into_inner());
                let envs = self
                    .inner
                    .environments
                    .read()
                    .unwrap_or_else(|p| p.into_inner());
                let Some(entry) = envs.get(environment_id) else {
                    return Err(Error::EnvironmentNotFound {
                        environment_id: environment_id.to_owned(),
                    });
                };
                if !entry.is_retained(now, retention) {
                    return Err(Error::EnvironmentNotFound {
                        environment_id: environment_id.to_owned(),
                    });
                }
                (entry.to_report(), entry.state, Arc::clone(&entry.notify))
            };

            let transitional = matches!(
                state,
                EnvironmentState::Creating | EnvironmentState::Removing
            );
            let Some(dl) = deadline else {
                return Ok(report);
            };
            if !transitional || Instant::now() >= dl {
                return Ok(report);
            }
            let mut notified = std::pin::pin!(notify.notified());
            notified.as_mut().enable();
            let still_transitional = {
                let envs = self
                    .inner
                    .environments
                    .read()
                    .unwrap_or_else(|p| p.into_inner());
                envs.get(environment_id).is_some_and(|e| {
                    matches!(
                        e.state,
                        EnvironmentState::Creating | EnvironmentState::Removing
                    )
                })
            };
            if still_transitional && tokio::time::timeout_at(dl, notified).await.is_err() {
                // Re-read latest snapshot on timeout.
                let now = Instant::now();
                let retention = *self
                    .inner
                    .ended_retention
                    .read()
                    .unwrap_or_else(|p| p.into_inner());
                let envs = self
                    .inner
                    .environments
                    .read()
                    .unwrap_or_else(|p| p.into_inner());
                return match envs.get(environment_id) {
                    Some(e) if e.is_retained(now, retention) => Ok(e.to_report()),
                    _ => Err(Error::EnvironmentNotFound {
                        environment_id: environment_id.to_owned(),
                    }),
                };
            }
        }
    }

    /// List observable environments and creatable templates for `session_id`.
    pub async fn list(&self, session_id: &SessionId) -> Result<EnvironmentListResponse> {
        let session_caps = {
            let handle = self
                .inner
                .sessions
                .get(session_id)
                .ok_or_else(|| Error::SessionNotFound(session_id.clone()))?;
            let guard = handle.read().unwrap_or_else(|p| p.into_inner());
            if guard.is_closing() || guard.is_expired() {
                return Err(Error::SessionNotFound(session_id.clone()));
            }
            guard.capabilities.clone()
        };

        let mut templates = Vec::new();
        if self.has_create_support() {
            let tpl_cfgs: Vec<EnvironmentTemplateConfig> = {
                let policy = self.inner.policy.read().unwrap_or_else(|p| p.into_inner());
                policy.environment_templates.clone()
            };
            for tpl_cfg in tpl_cfgs {
                if !session_caps
                    .permits(&RuntimeCapability::EnvironmentCreate(tpl_cfg.name.clone()))
                {
                    continue;
                }
                if let Ok(probe) = self.probe_template(&tpl_cfg.name).await
                    && probe.available
                {
                    templates.push(EnvironmentTemplateInfo {
                        name: tpl_cfg.name,
                        description: tpl_cfg.description,
                        tier: probe.tier,
                        guarantees: probe.guarantees,
                        max_capabilities: tpl_cfg.max_capabilities,
                    });
                }
            }
        }

        let candidate_ids: Vec<String> = {
            let now = Instant::now();
            let retention = *self
                .inner
                .ended_retention
                .read()
                .unwrap_or_else(|p| p.into_inner());
            let envs = self
                .inner
                .environments
                .read()
                .unwrap_or_else(|p| p.into_inner());
            envs.values()
                .filter(|e| e.is_retained(now, retention))
                .map(|e| e.environment_id.clone())
                .collect()
        };

        let mut environments = Vec::new();
        for env_id in candidate_ids {
            if can_observe_inner(&self.inner, session_id, &env_id) {
                let envs = self
                    .inner
                    .environments
                    .read()
                    .unwrap_or_else(|p| p.into_inner());
                if let Some(entry) = envs.get(&env_id) {
                    environments.push(entry.to_report());
                }
            }
        }
        environments.sort_by(|a, b| a.environment_id.0.cmp(&b.environment_id.0));

        Ok(EnvironmentListResponse {
            environments,
            templates,
        })
    }

    /// Initiate removal of `environment_id` by `session_id` (RFC 0006 §9).
    ///
    /// Idempotent on `Removing`, `Removed`, and `Failed`. Rejects host-managed
    /// environments with [`Error::EnvironmentHostManaged`].
    pub async fn remove(
        &self,
        session_id: &SessionId,
        environment_id: &str,
    ) -> Result<EnvironmentReport> {
        if !self.has_create_support() {
            // Check whether host-managed or unobservable first vs not_implemented:
            // RFC 0006 §1 says hosts with only host-managed environments omit `create`
            // and `environment.remove` fails with `not_implemented`.
            return Err(Error::NotImplemented("environment.remove"));
        }

        if !can_observe_inner(&self.inner, session_id, environment_id) {
            record_denied_audit(
                &self.inner.sessions,
                session_id,
                EnvironmentOperation::Remove,
                None,
                Some(environment_id.to_owned()),
                "not_found",
            );
            return Err(Error::EnvironmentNotFound {
                environment_id: environment_id.to_owned(),
            });
        }

        let (host_managed, current_report, current_state) = {
            let envs = self
                .inner
                .environments
                .read()
                .unwrap_or_else(|p| p.into_inner());
            let Some(entry) = envs.get(environment_id) else {
                return Err(Error::EnvironmentNotFound {
                    environment_id: environment_id.to_owned(),
                });
            };
            (entry.host_managed, entry.to_report(), entry.state)
        };

        if host_managed {
            record_denied_audit(
                &self.inner.sessions,
                session_id,
                EnvironmentOperation::Remove,
                None,
                Some(environment_id.to_owned()),
                "environment_host_managed",
            );
            return Err(Error::EnvironmentHostManaged {
                environment_id: environment_id.to_owned(),
            });
        }

        if !self.can_remove(session_id, environment_id) {
            record_denied_audit(
                &self.inner.sessions,
                session_id,
                EnvironmentOperation::Remove,
                None,
                Some(environment_id.to_owned()),
                "forbidden",
            );
            return Err(Error::CapabilityDenied {
                required: format!("environment.remove({environment_id})"),
            });
        }

        if matches!(
            current_state,
            EnvironmentState::Removing | EnvironmentState::Removed | EnvironmentState::Failed
        ) {
            return Ok(current_report);
        }

        Ok(self
            .begin_remove(
                environment_id,
                EnvironmentRemoveReason::Client,
                Some(session_id.clone()),
            )
            .await
            .unwrap_or(current_report))
    }

    /// Transition all environments owned by `session_id` to `Removing` with
    /// reason [`EnvironmentRemoveReason::OwnerEnded`].
    fn evict_stale_entries(&self, closed_session_id: Option<&SessionId>) {
        let now = Instant::now();
        let retention = *self
            .inner
            .ended_retention
            .read()
            .unwrap_or_else(|p| p.into_inner());
        {
            let mut envs = self
                .inner
                .environments
                .write()
                .unwrap_or_else(|p| p.into_inner());
            envs.retain(|_, entry| entry.is_retained(now, retention));
        }
        {
            let mut idem = self
                .inner
                .idempotency
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            idem.retain(|(sid, _), _| {
                if closed_session_id == Some(sid) {
                    return false;
                }
                self.inner.sessions.get(sid).is_some_and(|s| {
                    let g = s.read().unwrap_or_else(|p| p.into_inner());
                    !g.is_closing() && !g.is_expired()
                })
            });
        }
        {
            let mut limiters = self
                .inner
                .rate_limiters
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            limiters.retain(|sid, _| {
                if closed_session_id == Some(sid) {
                    return false;
                }
                self.inner.sessions.get(sid).is_some_and(|s| {
                    let g = s.read().unwrap_or_else(|p| p.into_inner());
                    !g.is_closing() && !g.is_expired()
                })
            });
        }
    }

    pub fn on_owner_session_closed(&self, session_id: &SessionId) {
        self.evict_stale_entries(Some(session_id));
        let owned_ids: Vec<String> = {
            let envs = self
                .inner
                .environments
                .read()
                .unwrap_or_else(|p| p.into_inner());
            envs.values()
                .filter(|e| {
                    !e.host_managed
                        && e.owner_session_id.as_ref() == Some(session_id)
                        && matches!(
                            e.state,
                            EnvironmentState::Creating | EnvironmentState::Running
                        )
                })
                .map(|e| e.environment_id.clone())
                .collect()
        };

        for env_id in owned_ids {
            let reg = self.clone();
            if let Ok(handle) = tokio::runtime::Handle::try_current() {
                handle.spawn(async move {
                    let _ = reg
                        .begin_remove(&env_id, EnvironmentRemoveReason::OwnerEnded, None)
                        .await;
                });
            } else {
                // Synchronous fallback outside Tokio runtime: transition state and fire hooks.
                self.begin_remove_sync(&env_id, EnvironmentRemoveReason::OwnerEnded, None);
            }
        }
    }

    /// Async variant of [`on_owner_session_closed`](Self::on_owner_session_closed) that
    /// awaits `Removing`/`Removed` transitions and stop hooks before returning.
    pub async fn on_owner_session_closed_async(&self, session_id: &SessionId) {
        let owned_ids: Vec<String> = {
            let envs = self
                .inner
                .environments
                .read()
                .unwrap_or_else(|p| p.into_inner());
            envs.values()
                .filter(|e| {
                    !e.host_managed
                        && e.owner_session_id.as_ref() == Some(session_id)
                        && matches!(
                            e.state,
                            EnvironmentState::Creating | EnvironmentState::Running
                        )
                })
                .map(|e| e.environment_id.clone())
                .collect()
        };

        for env_id in owned_ids {
            let _ = self
                .begin_remove(&env_id, EnvironmentRemoveReason::OwnerEnded, None)
                .await;
        }
    }

    /// Returns `true` if `session_id` holds observe authority over `environment_id`.
    pub fn can_observe(&self, session_id: &SessionId, environment_id: &str) -> bool {
        can_observe_inner(&self.inner, session_id, environment_id)
    }

    /// Returns `true` if `session_id` holds bind authority over `environment_id`.
    pub fn can_bind(&self, session_id: &SessionId, environment_id: &str) -> bool {
        let (retained, owner) = {
            let now = Instant::now();
            let retention = *self
                .inner
                .ended_retention
                .read()
                .unwrap_or_else(|p| p.into_inner());
            let envs = self
                .inner
                .environments
                .read()
                .unwrap_or_else(|p| p.into_inner());
            let Some(entry) = envs.get(environment_id) else {
                return false;
            };
            (
                entry.is_retained(now, retention),
                entry.owner_session_id.clone(),
            )
        };
        if !retained {
            return false;
        }
        if owner.as_ref() == Some(session_id) {
            return true;
        }
        let Some(handle) = self.inner.sessions.get(session_id) else {
            return false;
        };
        let guard = handle.read().unwrap_or_else(|p| p.into_inner());
        !guard.is_closing()
            && !guard.is_expired()
            && guard
                .capabilities
                .permits(&RuntimeCapability::EnvironmentBind(
                    environment_id.to_owned(),
                ))
    }

    /// Returns `true` if `session_id` holds remove authority over `environment_id`.
    pub fn can_remove(&self, session_id: &SessionId, environment_id: &str) -> bool {
        let (retained, owner) = {
            let now = Instant::now();
            let retention = *self
                .inner
                .ended_retention
                .read()
                .unwrap_or_else(|p| p.into_inner());
            let envs = self
                .inner
                .environments
                .read()
                .unwrap_or_else(|p| p.into_inner());
            let Some(entry) = envs.get(environment_id) else {
                return false;
            };
            (
                entry.is_retained(now, retention),
                entry.owner_session_id.clone(),
            )
        };
        if !retained {
            return false;
        }
        if owner.as_ref() == Some(session_id) {
            return true;
        }
        let Some(handle) = self.inner.sessions.get(session_id) else {
            return false;
        };
        let guard = handle.read().unwrap_or_else(|p| p.into_inner());
        !guard.is_closing()
            && !guard.is_expired()
            && guard
                .capabilities
                .permits(&RuntimeCapability::EnvironmentRemove(
                    environment_id.to_owned(),
                ))
    }

    /// Returns `true` if `parent_session_id` is the owner of the environment named
    /// by `cap` (`EnvironmentObserve(id)`, `EnvironmentBind(id)`, or
    /// `EnvironmentRemove(id)`), allowing delegation of that grant even though
    /// owner authority is not stored in `parent.capabilities` (RFC 0006 §3).
    #[must_use]
    pub fn owner_can_delegate_environment_grant(
        &self,
        parent_session_id: &SessionId,
        cap: &RuntimeCapability,
    ) -> bool {
        let env_id = match cap {
            RuntimeCapability::EnvironmentObserve(id)
            | RuntimeCapability::EnvironmentBind(id)
            | RuntimeCapability::EnvironmentRemove(id) => id.as_str(),
            _ => return false,
        };
        let now = Instant::now();
        let retention = *self
            .inner
            .ended_retention
            .read()
            .unwrap_or_else(|p| p.into_inner());
        let envs = self
            .inner
            .environments
            .read()
            .unwrap_or_else(|p| p.into_inner());
        let Some(entry) = envs.get(env_id) else {
            return false;
        };
        entry.is_retained(now, retention)
            && !entry.host_managed
            && entry.owner_session_id.as_ref() == Some(parent_session_id)
    }

    /// Return a lightweight metadata snapshot for `environment_id` if retained.
    pub fn get_environment_binding_snapshot(
        &self,
        environment_id: &str,
    ) -> Result<EnvironmentBindingSnapshot> {
        let now = Instant::now();
        let retention = *self
            .inner
            .ended_retention
            .read()
            .unwrap_or_else(|p| p.into_inner());
        let envs = self
            .inner
            .environments
            .read()
            .unwrap_or_else(|p| p.into_inner());
        let Some(entry) = envs.get(environment_id) else {
            return Err(Error::EnvironmentNotFound {
                environment_id: environment_id.to_owned(),
            });
        };
        if !entry.is_retained(now, retention) {
            return Err(Error::EnvironmentNotFound {
                environment_id: environment_id.to_owned(),
            });
        }
        let has_shares = !entry.shares.is_empty();
        let grants_enforced =
            !has_shares || entry.guarantees.iter().any(|g| g == "env.host_ipc_none");
        Ok(EnvironmentBindingSnapshot {
            environment_id: entry.environment_id.clone(),
            generation: entry.generation,
            host_managed: entry.host_managed,
            state: entry.state,
            tier: entry.tier,
            guarantees: entry.guarantees.clone(),
            grants_enforced,
        })
    }

    /// Return the bound environment metadata for `session_id` if its `resources`
    /// contain an `"environment"` resource, verifying that it is [`EnvironmentState::Running`]
    /// and matches any stamped `(environment_id, generation)` on the session.
    pub fn get_bound_environment_for_session(
        &self,
        session_id: &SessionId,
    ) -> Result<Option<BoundEnvironmentInfo>> {
        let (resources, session_ws, stamped_env) = {
            let handle = self
                .inner
                .sessions
                .get(session_id)
                .ok_or_else(|| Error::SessionNotFound(session_id.clone()))?;
            let guard = handle.read().unwrap_or_else(|p| p.into_inner());
            (
                guard.resources.clone(),
                guard.workspace.clone(),
                guard.bound_environment.clone(),
            )
        };

        let env_refs: Vec<&str> = resources
            .iter()
            .filter(|r| r.kind == "environment")
            .map(|r| r.id.as_str())
            .collect();
        if env_refs.is_empty() {
            return Ok(None);
        }
        if env_refs.len() > 1 {
            return Err(Error::resource_limit(
                "max_environments_per_session",
                "a session may bind at most one environment",
            ));
        }

        let env_id = env_refs[0];
        let now = Instant::now();
        let retention = *self
            .inner
            .ended_retention
            .read()
            .unwrap_or_else(|p| p.into_inner());
        let envs = self
            .inner
            .environments
            .read()
            .unwrap_or_else(|p| p.into_inner());
        let Some(entry) = envs.get(env_id) else {
            return Err(Error::EnvironmentNotFound {
                environment_id: env_id.to_owned(),
            });
        };
        if !entry.is_retained(now, retention) {
            return Err(Error::EnvironmentNotFound {
                environment_id: env_id.to_owned(),
            });
        }
        if let Some((stamped_id, stamped_gen)) = stamped_env
            && (stamped_id != env_id || entry.generation != stamped_gen)
        {
            return Err(Error::ResourceUnavailable {
                reason: format!(
                    "environment `{env_id}` generation mismatch (bound {stamped_id}:{stamped_gen}, current {}:{})",
                    entry.environment_id, entry.generation
                ),
            });
        }

        match entry.state {
            EnvironmentState::Running => {
                let Some(handle) = entry.handle.as_ref().map(Arc::clone) else {
                    return Err(Error::ResourceUnavailable {
                        reason: format!("environment `{env_id}` has no active handle"),
                    });
                };
                let has_shares = !entry.shares.is_empty();
                let grants_enforced =
                    !has_shares || entry.guarantees.iter().any(|g| g == "env.host_ipc_none");
                let default_cwd = session_ws
                    .as_ref()
                    .and_then(|ws| container_path_for_host(ws.root(), &entry.shares))
                    .unwrap_or_else(|| entry.template.workdir.clone());

                Ok(Some(BoundEnvironmentInfo {
                    environment_id: entry.environment_id.clone(),
                    generation: entry.generation,
                    tier: entry.tier,
                    guarantees: entry.guarantees.clone(),
                    grants_enforced,
                    runs_inside: entry.runs_inside.clone(),
                    default_cwd,
                    resolved_grants: entry.resolved_grants.clone(),
                    shares: entry.shares.clone(),
                    has_network: entry.has_network,
                    handle,
                    proxy: entry.proxy.as_ref().map(Arc::clone),
                }))
            }
            EnvironmentState::Creating => Err(Error::EnvironmentNotReady {
                environment_id: env_id.to_owned(),
            }),
            EnvironmentState::Failed | EnvironmentState::Removing | EnvironmentState::Removed => {
                Err(Error::ResourceUnavailable {
                    reason: format!("environment `{env_id}` is in state {:?}", entry.state),
                })
            }
        }
    }

    /// Enforce the RFC 0006 §2 binding invariant: `caller_caps` (resolved against
    /// `caller_workspace`) must cover every grant of `environment_id`.
    ///
    /// Returns [`Error::EnvironmentGrantMismatch`] with `uncovered: Some(...)`
    /// only if `observer_session_id` can observe `environment_id`, and `None` otherwise.
    pub fn check_binding_invariant(
        &self,
        environment_id: &str,
        observer_session_id: &SessionId,
        caller_caps: &CapabilitySet,
        caller_workspace: Option<&Workspace>,
    ) -> Result<()> {
        self.check_binding_invariant_inner(environment_id, caller_caps, caller_workspace, || {
            self.can_observe(observer_session_id, environment_id)
        })
    }

    /// Enforce the RFC 0006 §2 binding invariant before a session id exists (e.g. `session.open`),
    /// using an explicit `caller_can_observe` flag for redacting `uncovered`.
    pub fn check_binding_invariant_for_caps(
        &self,
        env_id: &str,
        caller_can_observe: bool,
        caps: &CapabilitySet,
        workspace: Option<&Workspace>,
    ) -> Result<()> {
        self.check_binding_invariant_inner(env_id, caps, workspace, || caller_can_observe)
    }

    fn check_binding_invariant_inner(
        &self,
        environment_id: &str,
        caller_caps: &CapabilitySet,
        caller_workspace: Option<&Workspace>,
        can_observe: impl FnOnce() -> bool,
    ) -> Result<()> {
        let resolved_grants = {
            let now = Instant::now();
            let retention = *self
                .inner
                .ended_retention
                .read()
                .unwrap_or_else(|p| p.into_inner());
            let envs = self
                .inner
                .environments
                .read()
                .unwrap_or_else(|p| p.into_inner());
            let Some(entry) = envs.get(environment_id) else {
                return Err(Error::EnvironmentNotFound {
                    environment_id: environment_id.to_owned(),
                });
            };
            if !entry.is_retained(now, retention) {
                return Err(Error::EnvironmentNotFound {
                    environment_id: environment_id.to_owned(),
                });
            }
            entry.resolved_grants.clone()
        };

        let uncovered =
            check_grants_cover_environment(caller_caps, caller_workspace, &resolved_grants);
        if uncovered.is_empty() {
            return Ok(());
        }

        Err(Error::EnvironmentGrantMismatch {
            uncovered: if can_observe() { Some(uncovered) } else { None },
        })
    }

    /// Register a per-tree egress credential on the environment's shared proxy, if active.
    pub fn register_egress_tree(
        &self,
        environment_id: &str,
        owner: EgressOwner,
        session_id: SessionId,
    ) -> Result<Option<(String, EnvironmentTreeGuard)>> {
        let proxy = {
            let envs = self
                .inner
                .environments
                .read()
                .unwrap_or_else(|p| p.into_inner());
            let Some(entry) = envs.get(environment_id) else {
                return Err(Error::EnvironmentNotFound {
                    environment_id: environment_id.to_owned(),
                });
            };
            entry.proxy.as_ref().map(Arc::clone)
        };
        let Some(proxy) = proxy else {
            return Ok(None);
        };
        let registered = proxy.register_tree(owner, session_id, self.inner.sessions.clone())?;
        Ok(Some(registered))
    }

    /// Reconcile existing provider containers at startup and start host-managed
    /// environments (RFC 0006 §§8.2, 9).
    pub async fn startup_reconcile(
        &self,
        host_id: &str,
        durable: bool,
        restored_sessions: &HashSet<SessionId>,
    ) -> Result<()> {
        *self
            .inner
            .host_id
            .write()
            .unwrap_or_else(|p| p.into_inner()) = host_id.to_owned();

        let providers: Vec<(String, Arc<dyn EnvironmentProvider>)> = {
            let guard = self
                .inner
                .providers
                .read()
                .unwrap_or_else(|p| p.into_inner());
            guard
                .iter()
                .map(|(k, v)| (k.clone(), Arc::clone(v)))
                .collect()
        };

        let policy = {
            self.inner
                .policy
                .read()
                .unwrap_or_else(|p| p.into_inner())
                .clone()
        };

        let mut handled_host_envs: HashSet<String> = HashSet::new();
        let mut min_next_gen_for_host_env: HashMap<String, u64> = HashMap::new();

        for (_prov_id, provider) in providers {
            let records = match provider.existing(host_id).await {
                Ok(recs) => recs,
                Err(err) => {
                    log_host(
                        &self.inner,
                        &format!(
                            "failed to list existing environments for provider `{}`: {err}",
                            provider.id()
                        ),
                    );
                    continue;
                }
            };

            for record in records {
                if !record.host_managed {
                    self.reconcile_session_record(
                        &provider,
                        &record,
                        &policy,
                        durable,
                        restored_sessions,
                    )
                    .await;
                } else {
                    self.reconcile_host_record(
                        &provider,
                        &record,
                        &policy,
                        &mut handled_host_envs,
                        &mut min_next_gen_for_host_env,
                    )
                    .await;
                }
            }
        }

        // Start any configured host-managed environments not yet running/scheduled.
        for host_cfg in &policy.host_environments {
            if handled_host_envs.contains(&host_cfg.id) {
                continue;
            }
            let generation = min_next_gen_for_host_env
                .get(&host_cfg.id)
                .copied()
                .unwrap_or(1);
            self.start_host_environment(host_cfg, generation).await;
        }

        Ok(())
    }

    async fn reconcile_session_record(
        &self,
        provider: &Arc<dyn EnvironmentProvider>,
        record: &EnvironmentRecord,
        policy: &EnvironmentPolicy,
        durable: bool,
        restored_sessions: &HashSet<SessionId>,
    ) {
        let should_keep = durable
            && record
                .owner_session_id
                .as_ref()
                .is_some_and(|sid| restored_sessions.contains(sid));

        if !should_keep {
            if let Err(err) = provider.remove_unadopted(record).await {
                log_host(
                    &self.inner,
                    &format!(
                        "skipping session-created environment `{}` during sweep: {err}",
                        record.environment_id
                    ),
                );
            }
            return;
        }

        // Durable host with restored owner session: check template & config_hash.
        let Some(tpl_cfg) = policy
            .environment_templates
            .iter()
            .find(|t| t.name == record.template && t.provider == provider.id())
        else {
            let _ = provider.remove_unadopted(record).await;
            return;
        };

        let Ok(probe) = self.probe_template(&tpl_cfg.name).await else {
            return;
        };
        if !probe.available {
            return;
        }

        let (resolved_grants, shares) = match tpl_cfg
            .max_capabilities
            .iter()
            .map(|c| RuntimeCapability::parse_str(&c.0))
            .collect::<Result<Vec<_>>>()
            .and_then(|caps| resolve_and_pin_shares(&caps, None, false))
        {
            Ok(p) => (p.resolved_grants, p.shares),
            Err(_) => (Vec::new(), Vec::new()),
        };
        let _ = &shares;
        let has_network = resolved_grants
            .iter()
            .any(|g| matches!(g, ResolvedEnvGrant::NetConnect { .. }));
        let (proxy, sock_path) =
            match self.setup_proxy_if_needed(&record.environment_id, has_network, &resolved_grants)
            {
                Ok(pair) => pair,
                Err(err) => {
                    log_host(
                        &self.inner,
                        &format!(
                            "failed to start proxy for adopted session environment `{}`: {err}",
                            record.environment_id
                        ),
                    );
                    let _ = provider.remove_unadopted(record).await;
                    return;
                }
            };
        let mut adopt_record = record.clone();
        adopt_record.egress_socket_path = sock_path;

        match provider.adopt(&adopt_record).await {
            Ok(handle) => {
                let validation = handle.validation().clone();
                let handle_arc: Arc<dyn EnvironmentHandle> = Arc::from(handle);
                if let Err(check_err) =
                    validate_instance_result(&validation, &[], &probe.guarantees, &[])
                {
                    log_host(
                        &self.inner,
                        &format!(
                            "adopted session environment `{}` failed validation ({check_err:?}); removing",
                            record.environment_id
                        ),
                    );
                    drop(proxy);
                    let _ = handle_arc.remove().await;
                    return;
                }
                let template = tpl_cfg.to_template();
                let cap_set = CapabilitySet::from_wire(&tpl_cfg.max_capabilities)
                    .unwrap_or_else(|_| CapabilitySet::new(Vec::new()));
                let grants_reports = crate::capability::evaluate_grants_with_context(
                    &cap_set,
                    probe.tier,
                    None,
                    false,
                    false,
                    false,
                    &[],
                    crate::EgressAvailability::Available,
                    Some(crate::BoundEnvironmentContext {
                        guarantees: &validation.guarantees,
                        grants_enforced: true,
                    }),
                )
                .unwrap_or_default();
                let mut envs = self
                    .inner
                    .environments
                    .write()
                    .unwrap_or_else(|p| p.into_inner());
                let entry = EnvironmentEntry {
                    environment_id: record.environment_id.clone(),
                    generation: record.generation,
                    template: template.clone(),
                    host_managed: false,
                    owner_session_id: record.owner_session_id.clone(),
                    root_session_id: record
                        .owner_session_id
                        .as_ref()
                        .map(|s| root_session_id(&self.inner.sessions, s)),
                    state: EnvironmentState::Running,
                    tier: probe.tier,
                    resolved_grants,
                    shares: Vec::new(),
                    has_network,
                    grants_reports,
                    guarantees: validation.guarantees,
                    expected_guarantees: probe.guarantees,
                    required_guarantees: Vec::new(),
                    runs_inside: probe.runs_inside,
                    limits: EnvironmentLimits {
                        cpus: template.cpus,
                        memory_bytes: template.memory_bytes,
                        pids: template.pids,
                        disk_bytes: template.disk_bytes,
                    },
                    created_at_millis: now_millis(),
                    error: None,
                    provider_released: false,
                    ended_at: None,
                    state_revision: 1,
                    notify: Arc::new(Notify::new()),
                    cancel_create: Arc::new(Notify::new()),
                    handle: Some(Arc::clone(&handle_arc)),
                    proxy: None,
                    backoff_secs: DEFAULT_RETRY_INTERVAL_SECS,
                };
                envs.insert(record.environment_id.clone(), entry);
                drop(envs);

                self.spawn_lost_watcher(
                    record.environment_id.clone(),
                    record.generation,
                    handle_arc,
                );
            }
            Err(err) => {
                log_host(
                    &self.inner,
                    &format!(
                        "failed to adopt durable environment `{}`: {err}",
                        record.environment_id
                    ),
                );
            }
        }
    }

    async fn reconcile_host_record(
        &self,
        provider: &Arc<dyn EnvironmentProvider>,
        record: &EnvironmentRecord,
        policy: &EnvironmentPolicy,
        handled_host_envs: &mut HashSet<String>,
        min_next_gen: &mut HashMap<String, u64>,
    ) {
        let Some(host_cfg) = policy
            .host_environments
            .iter()
            .find(|h| h.id == record.environment_id)
        else {
            // Host-managed environment removed from config: remove without full adopt.
            let _ = provider.remove_unadopted(record).await;
            return;
        };

        let Some(tpl_cfg) = policy
            .environment_templates
            .iter()
            .find(|t| t.name == host_cfg.template)
        else {
            let _ = provider.remove_unadopted(record).await;
            return;
        };

        let Ok(prepared) = self.prepare_host_environment(host_cfg, tpl_cfg).await else {
            return;
        };

        if record.config_hash != prepared.config_hash || record.template != host_cfg.template {
            // Config changed: remove old container and recreate with generation + 1.
            let _ = provider.remove_unadopted(record).await;
            let next_g = record.generation.saturating_add(1);
            min_next_gen
                .entry(host_cfg.id.clone())
                .and_modify(|g| *g = (*g).max(next_g))
                .or_insert(next_g);
            return;
        }

        let proxy_res = self.setup_proxy_if_needed(
            &host_cfg.id,
            prepared.has_network,
            &prepared.resolved_grants,
        );
        let (proxy, sock_path) = match proxy_res {
            Ok(pair) => pair,
            Err(err) => {
                log_host(
                    &self.inner,
                    &format!(
                        "failed to start proxy for adopted host environment `{}`: {err}",
                        host_cfg.id
                    ),
                );
                let _ = provider.remove_unadopted(record).await;
                return;
            }
        };
        let mut adopt_record = record.clone();
        adopt_record.egress_socket_path = sock_path;

        // Try adopting matching host-managed container.
        match provider.adopt(&adopt_record).await {
            Ok(handle) => {
                let handle_arc: Arc<dyn EnvironmentHandle> = Arc::from(handle);
                let validation = handle_arc.validation().clone();
                if let Err(check_err) = validate_instance_result(
                    &validation,
                    &prepared.shares,
                    &prepared.expected_guarantees,
                    &[],
                ) {
                    log_host(
                        &self.inner,
                        &format!(
                            "adopted host environment `{}` failed validation ({check_err:?}); recreating",
                            host_cfg.id
                        ),
                    );
                    drop(proxy);
                    let _ = handle_arc.remove().await;
                    let next_g = record.generation.saturating_add(1);
                    min_next_gen
                        .entry(host_cfg.id.clone())
                        .and_modify(|g| *g = (*g).max(next_g))
                        .or_insert(next_g);
                    return;
                }

                let effective_guarantees: Vec<String> = prepared
                    .expected_guarantees
                    .iter()
                    .filter(|g| validation.guarantees.iter().any(|vg| vg == *g))
                    .cloned()
                    .collect();
                let grants_reports = populate_grant_reports(
                    &prepared.resolved_grants,
                    !prepared.shares.is_empty(),
                    &effective_guarantees,
                );

                let notify = Arc::new(Notify::new());
                let entry = EnvironmentEntry {
                    environment_id: host_cfg.id.clone(),
                    generation: record.generation,
                    template: prepared.template.clone(),
                    host_managed: true,
                    owner_session_id: None,
                    root_session_id: None,
                    state: EnvironmentState::Running,
                    tier: prepared.probe.tier,
                    resolved_grants: prepared.resolved_grants,
                    shares: prepared.shares,
                    has_network: prepared.has_network,
                    grants_reports,
                    guarantees: effective_guarantees,
                    expected_guarantees: prepared.expected_guarantees,
                    required_guarantees: Vec::new(),
                    runs_inside: prepared.probe.runs_inside,
                    limits: prepared.limits,
                    created_at_millis: now_millis(),
                    error: None,
                    provider_released: false,
                    ended_at: None,
                    state_revision: 1,
                    notify,
                    cancel_create: Arc::new(Notify::new()),
                    handle: Some(Arc::clone(&handle_arc)),
                    proxy,
                    backoff_secs: self
                        .inner
                        .retry_interval
                        .read()
                        .unwrap_or_else(|p| p.into_inner())
                        .as_secs()
                        .max(1),
                };

                {
                    let mut envs = self
                        .inner
                        .environments
                        .write()
                        .unwrap_or_else(|p| p.into_inner());
                    envs.insert(host_cfg.id.clone(), entry);
                }
                notify_state_changed(&self.inner, environment_uri(&host_cfg.id), 1);
                handled_host_envs.insert(host_cfg.id.clone());
                self.spawn_lost_watcher(host_cfg.id.clone(), record.generation, handle_arc);
            }
            Err(err) => {
                // Lock contention / AdoptFailed: leave container untouched, mark Failed(AdoptFailed), retry adoption.
                if is_adopt_lock_error(&err) {
                    let initial_backoff = self
                        .inner
                        .retry_interval
                        .read()
                        .unwrap_or_else(|p| p.into_inner())
                        .as_secs()
                        .max(1);
                    let entry = EnvironmentEntry {
                        environment_id: host_cfg.id.clone(),
                        generation: record.generation,
                        template: prepared.template.clone(),
                        host_managed: true,
                        owner_session_id: None,
                        root_session_id: None,
                        state: EnvironmentState::Failed,
                        tier: prepared.probe.tier,
                        resolved_grants: prepared.resolved_grants,
                        shares: prepared.shares,
                        has_network: prepared.has_network,
                        grants_reports: Vec::new(),
                        guarantees: Vec::new(),
                        expected_guarantees: prepared.expected_guarantees,
                        required_guarantees: Vec::new(),
                        runs_inside: prepared.probe.runs_inside,
                        limits: prepared.limits,
                        created_at_millis: now_millis(),
                        error: Some(failure_error_detail(
                            EnvironmentFailureCause::AdoptFailed,
                            None,
                            &err.to_string(),
                        )),
                        provider_released: false,
                        ended_at: Some(Instant::now()),
                        state_revision: 1,
                        notify: Arc::new(Notify::new()),
                        cancel_create: Arc::new(Notify::new()),
                        handle: None,
                        proxy: None,
                        backoff_secs: initial_backoff,
                    };
                    {
                        let mut envs = self
                            .inner
                            .environments
                            .write()
                            .unwrap_or_else(|p| p.into_inner());
                        envs.insert(host_cfg.id.clone(), entry);
                    }
                    log_host(
                        &self.inner,
                        &format!(
                            "host environment `{}` adoption failed ({}); scheduling retry",
                            host_cfg.id, err
                        ),
                    );
                    handled_host_envs.insert(host_cfg.id.clone());
                    let reg = self.clone();
                    let prov = Arc::clone(provider);
                    let rec = record.clone();
                    let cfg = host_cfg.clone();
                    tokio::spawn(async move {
                        reg.retry_host_adopt_loop(prov, rec, cfg, initial_backoff)
                            .await;
                    });
                } else {
                    log_host(
                        &self.inner,
                        &format!(
                            "host environment `{}` adoption failed ({err}); recreating",
                            host_cfg.id
                        ),
                    );
                    let next_g = record.generation.saturating_add(1);
                    min_next_gen
                        .entry(host_cfg.id.clone())
                        .and_modify(|g| *g = (*g).max(next_g))
                        .or_insert(next_g);
                }
            }
        }
    }

    async fn prepare_host_environment(
        &self,
        host_cfg: &HostEnvironmentConfig,
        tpl_cfg: &EnvironmentTemplateConfig,
    ) -> Result<PreparedHostEnv> {
        host_cfg.validate()?;
        let probe = self.probe_template(&tpl_cfg.name).await?;
        if !probe.available {
            return Err(Error::EnvironmentBackendUnavailable {
                reason: probe
                    .reason
                    .unwrap_or_else(|| "template probe failed".to_owned()),
            });
        }
        let parsed = validate_create_grants(&host_cfg.capabilities)?;
        let pinned = resolve_and_pin_shares(&parsed, None, false)?;
        let max_caps = CapabilitySet::from_wire(&tpl_cfg.max_capabilities)?;
        let uncovered = check_grants_cover_environment(&max_caps, None, &pinned.resolved_grants);
        if !uncovered.is_empty() {
            return Err(Error::EnvironmentPolicyDenied {
                reason: format!(
                    "host environment `{}` exceeds template max_capabilities: {}",
                    host_cfg.id,
                    uncovered.join(", ")
                ),
            });
        }
        let has_network = pinned
            .resolved_grants
            .iter()
            .any(|g| matches!(g, ResolvedEnvGrant::NetConnect { .. }));
        let expected_guarantees: Vec<String> = probe
            .guarantees
            .iter()
            .filter(|g| !(has_network && g.as_str() == "env.network_none"))
            .cloned()
            .collect();
        let template = tpl_cfg.to_template();
        let config_hash = compute_config_hash(&template, &pinned.resolved_grants);
        let limits = EnvironmentLimits {
            cpus: template.cpus,
            memory_bytes: template.memory_bytes,
            pids: template.pids,
            disk_bytes: template.disk_bytes,
        };
        Ok(PreparedHostEnv {
            template,
            probe,
            resolved_grants: pinned.resolved_grants,
            shares: pinned.shares,
            has_network,
            expected_guarantees,
            config_hash,
            limits,
        })
    }

    async fn start_host_environment(&self, host_cfg: &HostEnvironmentConfig, generation: u64) {
        let generation = {
            let mut gens = self
                .inner
                .last_host_generations
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            let prev = gens.get(&host_cfg.id).copied().unwrap_or(0);
            let next = generation.max(prev.saturating_add(1));
            gens.insert(host_cfg.id.clone(), next);
            next
        };
        let tpl_cfg = {
            let policy = self.inner.policy.read().unwrap_or_else(|p| p.into_inner());
            policy
                .environment_templates
                .iter()
                .find(|t| t.name == host_cfg.template)
                .cloned()
        };
        let Some(tpl_cfg) = tpl_cfg else {
            log_host(
                &self.inner,
                &format!(
                    "host environment `{}` references unknown template `{}`",
                    host_cfg.id, host_cfg.template
                ),
            );
            return;
        };

        let prepared = match self.prepare_host_environment(host_cfg, &tpl_cfg).await {
            Ok(p) => p,
            Err(err) => {
                log_host(
                    &self.inner,
                    &format!(
                        "host environment `{}` validation failed: {err}",
                        host_cfg.id
                    ),
                );
                return;
            }
        };

        let Some(provider) = self.get_provider(&tpl_cfg.provider) else {
            log_host(
                &self.inner,
                &format!(
                    "provider `{}` missing for host environment `{}`",
                    tpl_cfg.provider, host_cfg.id
                ),
            );
            return;
        };

        let initial_grants: Vec<GrantReport> = prepared
            .resolved_grants
            .iter()
            .map(|g| GrantReport {
                grant: g.wire_grant().clone(),
                enforced_by: grant_enforced_by(g),
                guarantees: Vec::new(),
            })
            .collect();

        let cancel_create = Arc::new(Notify::new());
        {
            let policy = self.inner.policy.read().unwrap_or_else(|p| p.into_inner());
            let mut envs = self
                .inner
                .environments
                .write()
                .unwrap_or_else(|p| p.into_inner());
            if let Err(err) = check_quotas(
                &envs,
                &policy,
                &prepared.template,
                None,
                true,
                Some(&host_cfg.id),
            ) {
                drop(envs);
                log_host(
                    &self.inner,
                    &format!(
                        "host environment `{}` exceeded host quota at startup: {err}",
                        host_cfg.id
                    ),
                );
                return;
            }

            let entry = EnvironmentEntry {
                environment_id: host_cfg.id.clone(),
                generation,
                template: prepared.template.clone(),
                host_managed: true,
                owner_session_id: None,
                root_session_id: None,
                state: EnvironmentState::Creating,
                tier: prepared.probe.tier,
                resolved_grants: prepared.resolved_grants.clone(),
                shares: prepared.shares.clone(),
                has_network: prepared.has_network,
                grants_reports: initial_grants,
                guarantees: Vec::new(),
                expected_guarantees: prepared.expected_guarantees,
                required_guarantees: Vec::new(),
                runs_inside: prepared.probe.runs_inside,
                limits: prepared.limits,
                created_at_millis: now_millis(),
                error: None,
                provider_released: false,
                ended_at: None,
                state_revision: 1,
                notify: Arc::new(Notify::new()),
                cancel_create: Arc::clone(&cancel_create),
                handle: None,
                proxy: None,
                backoff_secs: self
                    .inner
                    .retry_interval
                    .read()
                    .unwrap_or_else(|p| p.into_inner())
                    .as_secs()
                    .max(1),
            };
            envs.insert(host_cfg.id.clone(), entry);
        }
        notify_state_changed(&self.inner, environment_uri(&host_cfg.id), 1);

        let host_id = self
            .inner
            .host_id
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .clone();
        let spec = EnvironmentSpec {
            host_id,
            environment_id: host_cfg.id.clone(),
            generation,
            template: prepared.template,
            config_hash: prepared.config_hash,
            host_managed: true,
            owner_session_id: None,
            shares: prepared.shares,
            has_network: prepared.has_network,
            egress_socket_path: None,
        };

        let reg = self.clone();
        tokio::spawn(async move {
            reg.run_creation_task(provider, spec, generation, cancel_create)
                .await;
        });
    }

    async fn run_creation_task(
        &self,
        provider: Arc<dyn EnvironmentProvider>,
        mut spec: EnvironmentSpec,
        generation: u64,
        cancel_create: Arc<Notify>,
    ) {
        let env_id = spec.environment_id.clone();
        let (proxy, sock_path) = match self.setup_proxy_if_needed(
            &env_id,
            spec.has_network,
            &self.get_resolved_grants(&env_id),
        ) {
            Ok(pair) => pair,
            Err(err) => {
                self.fail_environment(
                    &env_id,
                    generation,
                    EnvironmentFailureCause::StartFailed,
                    None,
                    &err.to_string(),
                    true,
                )
                .await;
                return;
            }
        };
        spec.egress_socket_path = sock_path;
        {
            let mut envs = self
                .inner
                .environments
                .write()
                .unwrap_or_else(|p| p.into_inner());
            if let Some(entry) = envs.get_mut(&env_id)
                && entry.generation == generation
                && entry.state == EnvironmentState::Creating
            {
                entry.proxy = proxy;
            }
        }

        let timeout_dur = Duration::from_millis(spec.template.create_timeout_ms);
        let provider_clone = Arc::clone(&provider);
        let spec_clone = spec.clone();
        let mut create_task = tokio::spawn(async move { provider_clone.create(spec_clone).await });
        let create_outcome = tokio::select! {
            biased;
            _ = cancel_create.notified() => {
                // Cancelled during Creating (either environment.remove or owner_ended).
                let inner = Arc::clone(&self.inner);
                let eid = env_id.clone();
                tokio::spawn(async move {
                    if let Ok(Ok(handle)) = create_task.await {
                        let _ = handle.remove().await;
                    }
                    let mut envs = inner.environments.write().unwrap_or_else(|p| p.into_inner());
                    if let Some(entry) = envs.get_mut(&eid)
                        && entry.generation == generation
                    {
                        entry.provider_released = true;
                    }
                });
                return;
            }
            res = tokio::time::timeout(timeout_dur, &mut create_task) => res,
        };

        let handle = match create_outcome {
            Ok(Ok(Ok(h))) => h,
            Ok(Ok(Err(err))) => {
                let (cause, check, msg) = match &err {
                    Error::EnvironmentValidationFailed { check, reason } => (
                        EnvironmentFailureCause::ValidationFailed,
                        Some(check.as_str()),
                        reason.clone(),
                    ),
                    Error::EnvironmentAgentProtocol { reason } => {
                        (EnvironmentFailureCause::AgentProtocol, None, reason.clone())
                    }
                    _ => (EnvironmentFailureCause::StartFailed, None, err.to_string()),
                };
                self.fail_environment(
                    &env_id,
                    generation,
                    cause,
                    check.map(str::to_owned),
                    &msg,
                    true,
                )
                .await;
                return;
            }
            Ok(Err(join_err)) => {
                self.fail_environment(
                    &env_id,
                    generation,
                    EnvironmentFailureCause::StartFailed,
                    None,
                    &format!("creation task panicked: {join_err}"),
                    true,
                )
                .await;
                return;
            }
            Err(_) => {
                let inner = Arc::clone(&self.inner);
                let eid = env_id.clone();
                tokio::spawn(async move {
                    if let Ok(Ok(handle)) = create_task.await {
                        let _ = handle.remove().await;
                    }
                    let mut envs = inner
                        .environments
                        .write()
                        .unwrap_or_else(|p| p.into_inner());
                    if let Some(entry) = envs.get_mut(&eid)
                        && entry.generation == generation
                    {
                        entry.provider_released = true;
                    }
                });
                self.fail_environment(
                    &env_id,
                    generation,
                    EnvironmentFailureCause::CreateTimeout,
                    None,
                    "environment creation timed out",
                    false,
                )
                .await;
                return;
            }
        };

        let handle_arc: Arc<dyn EnvironmentHandle> = Arc::from(handle);
        let validation = handle_arc.validation().clone();

        // Check whether we were cancelled right as `provider.create` returned.
        let (still_creating, expected_guarantees, required_guarantees, shares) = {
            let envs = self
                .inner
                .environments
                .read()
                .unwrap_or_else(|p| p.into_inner());
            match envs.get(&env_id) {
                Some(entry)
                    if entry.generation == generation
                        && entry.state == EnvironmentState::Creating =>
                {
                    (
                        true,
                        entry.expected_guarantees.clone(),
                        entry.required_guarantees.clone(),
                        entry.shares.clone(),
                    )
                }
                _ => (false, Vec::new(), Vec::new(), Vec::new()),
            }
        };

        if !still_creating {
            let _ = handle_arc.remove().await;
            return;
        }

        // Validate instance result: shares verified + required guarantees.
        if let Err((check_name, msg)) = validate_instance_result(
            &validation,
            &shares,
            &expected_guarantees,
            &required_guarantees,
        ) {
            {
                let mut envs = self
                    .inner
                    .environments
                    .write()
                    .unwrap_or_else(|p| p.into_inner());
                if let Some(entry) = envs.get_mut(&env_id)
                    && entry.generation == generation
                {
                    entry.handle = Some(Arc::clone(&handle_arc));
                }
            }
            self.fail_environment(
                &env_id,
                generation,
                EnvironmentFailureCause::ValidationFailed,
                Some(check_name),
                &msg,
                false,
            )
            .await;
            return;
        }

        // Transition Creating -> Running.
        let effective_guarantees: Vec<String> = expected_guarantees
            .iter()
            .filter(|g| validation.guarantees.iter().any(|vg| vg == *g))
            .cloned()
            .collect();
        let has_shares = !shares.is_empty();

        let transition_info = {
            let mut envs = self
                .inner
                .environments
                .write()
                .unwrap_or_else(|p| p.into_inner());
            match envs.get_mut(&env_id) {
                Some(entry)
                    if entry.generation == generation
                        && entry.state == EnvironmentState::Creating =>
                {
                    entry.state = EnvironmentState::Running;
                    entry.guarantees = effective_guarantees.clone();
                    entry.grants_reports = populate_grant_reports(
                        &entry.resolved_grants,
                        has_shares,
                        &effective_guarantees,
                    );
                    entry.handle = Some(Arc::clone(&handle_arc));
                    entry.state_revision = entry.state_revision.saturating_add(1);
                    entry.backoff_secs = self
                        .inner
                        .retry_interval
                        .read()
                        .unwrap_or_else(|p| p.into_inner())
                        .as_secs()
                        .max(1);
                    let notify = Arc::clone(&entry.notify);
                    Some((
                        entry.host_managed,
                        entry.owner_session_id.clone(),
                        entry.template.name.clone(),
                        entry.state_revision,
                        notify,
                    ))
                }
                _ => None,
            }
        };

        let Some((host_managed, owner_sid, tpl_name, rev, notify)) = transition_info else {
            let _ = handle_arc.remove().await;
            return;
        };

        notify_state_changed(&self.inner, environment_uri(&env_id), rev);
        notify.notify_waiters();

        if host_managed {
            log_host(
                &self.inner,
                &format!("host environment `{env_id}` gen {generation} running"),
            );
        } else if let Some(sid) = owner_sid {
            record_audit(
                &self.inner.sessions,
                &sid,
                AuditEventKind::EnvironmentCreated {
                    environment_id: env_id.clone(),
                    generation,
                    template: tpl_name,
                },
            );
        }

        self.spawn_lost_watcher(env_id, generation, handle_arc);
    }

    fn spawn_lost_watcher(
        &self,
        env_id: String,
        generation: u64,
        handle: Arc<dyn EnvironmentHandle>,
    ) {
        let reg = self.clone();
        tokio::spawn(async move {
            let loss: EnvironmentLoss = handle.lost().await;
            reg.fail_environment(
                &env_id,
                generation,
                loss.cause,
                loss.check,
                &loss.message,
                false,
            )
            .await;
        });
    }

    async fn fail_environment(
        &self,
        env_id: &str,
        generation: u64,
        cause: EnvironmentFailureCause,
        check: Option<String>,
        message: &str,
        already_released: bool,
    ) {
        let transition = {
            let mut envs = self
                .inner
                .environments
                .write()
                .unwrap_or_else(|p| p.into_inner());
            let Some(entry) = envs.get_mut(env_id) else {
                return;
            };
            if entry.generation != generation
                || !matches!(
                    entry.state,
                    EnvironmentState::Creating | EnvironmentState::Running
                )
            {
                return;
            }
            let was_running = entry.state == EnvironmentState::Running;
            entry.state = EnvironmentState::Failed;
            entry.guarantees.clear();
            for gr in &mut entry.grants_reports {
                gr.guarantees.clear();
            }
            entry.error = Some(failure_error_detail(cause, check.as_deref(), message));
            entry.ended_at = Some(Instant::now());
            if already_released {
                entry.provider_released = true;
            }
            entry.state_revision = entry.state_revision.saturating_add(1);
            let handle = entry.handle.take();
            let proxy = entry.proxy.take();
            let notify = Arc::clone(&entry.notify);
            let cancel_create = Arc::clone(&entry.cancel_create);
            Some((
                was_running,
                entry.host_managed,
                entry.owner_session_id.clone(),
                entry.state_revision,
                entry.backoff_secs,
                handle,
                proxy,
                notify,
                cancel_create,
            ))
        };

        let Some((
            was_running,
            host_managed,
            owner_sid,
            rev,
            backoff_secs,
            handle,
            proxy,
            notify,
            cancel_create,
        )) = transition
        else {
            return;
        };

        cancel_create.notify_waiters();
        if was_running {
            fire_stop_hooks(
                &self.inner,
                env_id,
                generation,
                EnvironmentJobStopMode::Interrupted,
                ChannelCloseReason::Error,
            );
        }
        if let Some(proxy) = proxy {
            match Arc::try_unwrap(proxy) {
                Ok(p) => p.shutdown().await,
                Err(arc_p) => arc_p.trigger_shutdown(),
            }
        }
        notify_state_changed(&self.inner, environment_uri(env_id), rev);
        notify.notify_waiters();

        if host_managed {
            log_host(
                &self.inner,
                &format!(
                    "host environment `{env_id}` gen {generation} failed ({}): {message}",
                    wire_failure_cause(cause)
                ),
            );
        } else if let Some(sid) = owner_sid {
            record_audit(
                &self.inner.sessions,
                &sid,
                AuditEventKind::EnvironmentFailed {
                    environment_id: env_id.to_owned(),
                    generation,
                    cause: wire_failure_cause(cause).to_owned(),
                },
            );
        }

        if let Some(handle) = handle {
            let reg = self.clone();
            let id_owned = env_id.to_owned();
            tokio::spawn(async move {
                reg.release_handle_with_retry(&id_owned, generation, handle, false)
                    .await;
            });
        }

        if host_managed {
            let reg = self.clone();
            let id_owned = env_id.to_owned();
            tokio::spawn(async move {
                reg.schedule_host_recreate(id_owned, generation, backoff_secs)
                    .await;
            });
        }
    }

    async fn begin_remove(
        &self,
        env_id: &str,
        reason: EnvironmentRemoveReason,
        by_session_id: Option<SessionId>,
    ) -> Option<EnvironmentReport> {
        let transition = {
            let mut envs = self
                .inner
                .environments
                .write()
                .unwrap_or_else(|p| p.into_inner());
            let entry = envs.get_mut(env_id)?;
            if matches!(
                entry.state,
                EnvironmentState::Removing | EnvironmentState::Removed | EnvironmentState::Failed
            ) {
                return Some(entry.to_report());
            }
            let was_creating = entry.state == EnvironmentState::Creating;
            entry.state = EnvironmentState::Removing;
            entry.state_revision = entry.state_revision.saturating_add(1);
            let report = entry.to_report();
            let generation = entry.generation;
            let owner_sid = entry.owner_session_id.clone();
            let handle = entry.handle.take();
            let proxy = entry.proxy.take();
            let notify = Arc::clone(&entry.notify);
            let cancel_create = Arc::clone(&entry.cancel_create);
            Some((
                was_creating,
                generation,
                owner_sid,
                entry.state_revision,
                report,
                handle,
                proxy,
                notify,
                cancel_create,
            ))
        }?;

        let (
            was_creating,
            generation,
            owner_sid,
            rev,
            report,
            handle,
            proxy,
            notify,
            cancel_create,
        ) = transition;

        if was_creating {
            cancel_create.notify_waiters();
        }
        fire_stop_hooks(
            &self.inner,
            env_id,
            generation,
            EnvironmentJobStopMode::Killed,
            ChannelCloseReason::Revoked,
        );
        if let Some(proxy) = proxy {
            match Arc::try_unwrap(proxy) {
                Ok(p) => p.shutdown().await,
                Err(arc_p) => arc_p.trigger_shutdown(),
            }
        }
        notify_state_changed(&self.inner, environment_uri(env_id), rev);
        notify.notify_waiters();

        // Release provider resources; if no handle existed (cancelled during Creating),
        // complete Removing -> Removed immediately.
        let reg = self.clone();
        let id_owned = env_id.to_owned();
        tokio::spawn(async move {
            if let Some(handle) = handle {
                reg.release_handle_with_retry(&id_owned, generation, handle, true)
                    .await;
            } else {
                reg.mark_removed(&id_owned, generation);
            }
            if let Some(owner) = owner_sid {
                record_audit(
                    &reg.inner.sessions,
                    &owner,
                    AuditEventKind::EnvironmentRemoved {
                        environment_id: id_owned.clone(),
                        generation,
                        reason,
                        by_session_id: by_session_id.clone(),
                    },
                );
                if let Some(by) = by_session_id
                    && by != owner
                {
                    record_audit(
                        &reg.inner.sessions,
                        &by,
                        AuditEventKind::EnvironmentRemoved {
                            environment_id: id_owned,
                            generation,
                            reason,
                            by_session_id: Some(by.clone()),
                        },
                    );
                }
            }
        });

        Some(report)
    }

    fn begin_remove_sync(
        &self,
        env_id: &str,
        reason: EnvironmentRemoveReason,
        by_session_id: Option<SessionId>,
    ) {
        let info = {
            let mut envs = self
                .inner
                .environments
                .write()
                .unwrap_or_else(|p| p.into_inner());
            let Some(entry) = envs.get_mut(env_id) else {
                return;
            };
            if matches!(
                entry.state,
                EnvironmentState::Removing | EnvironmentState::Removed | EnvironmentState::Failed
            ) {
                return;
            }
            let handle = entry.handle.take();
            let proxy = entry.proxy.take();
            let has_resources = handle.is_some() || proxy.is_some();
            entry.state = EnvironmentState::Removed;
            entry.provider_released = !has_resources;
            entry.ended_at = Some(Instant::now());
            entry.state_revision = entry.state_revision.saturating_add(1);
            entry.cancel_create.notify_waiters();
            entry.notify.notify_waiters();
            (
                entry.generation,
                entry.owner_session_id.clone(),
                entry.state_revision,
                handle,
                proxy,
            )
        };
        let (generation, owner_sid, rev, handle, proxy) = info;
        if handle.is_some() || proxy.is_some() {
            let inner = Arc::clone(&self.inner);
            let eid = env_id.to_owned();
            tokio::spawn(async move {
                drop(proxy);
                if let Some(h) = handle {
                    let _ = h.remove().await;
                }
                let mut envs = inner
                    .environments
                    .write()
                    .unwrap_or_else(|p| p.into_inner());
                if let Some(entry) = envs.get_mut(&eid)
                    && entry.generation == generation
                {
                    entry.provider_released = true;
                }
            });
        }
        fire_stop_hooks(
            &self.inner,
            env_id,
            generation,
            EnvironmentJobStopMode::Killed,
            ChannelCloseReason::Revoked,
        );
        notify_state_changed(&self.inner, environment_uri(env_id), rev);
        if let Some(owner) = owner_sid {
            record_audit(
                &self.inner.sessions,
                &owner,
                AuditEventKind::EnvironmentRemoved {
                    environment_id: env_id.to_owned(),
                    generation,
                    reason,
                    by_session_id,
                },
            );
        }
    }

    async fn release_handle_with_retry(
        &self,
        env_id: &str,
        generation: u64,
        handle: Arc<dyn EnvironmentHandle>,
        transition_to_removed: bool,
    ) {
        let retry_dur = *self
            .inner
            .retry_interval
            .read()
            .unwrap_or_else(|p| p.into_inner());
        loop {
            match handle.remove().await {
                Ok(()) => {
                    if transition_to_removed {
                        self.mark_removed(env_id, generation);
                    } else {
                        let mut envs = self
                            .inner
                            .environments
                            .write()
                            .unwrap_or_else(|p| p.into_inner());
                        if let Some(entry) = envs.get_mut(env_id)
                            && entry.generation == generation
                        {
                            entry.provider_released = true;
                        }
                    }
                    return;
                }
                Err(err) => {
                    log_host(
                        &self.inner,
                        &format!("failed to remove environment `{env_id}`: {err}; retrying"),
                    );
                    tokio::time::sleep(retry_dur).await;
                }
            }
        }
    }

    fn mark_removed(&self, env_id: &str, generation: u64) {
        let updated = {
            let mut envs = self
                .inner
                .environments
                .write()
                .unwrap_or_else(|p| p.into_inner());
            let Some(entry) = envs.get_mut(env_id) else {
                return;
            };
            if entry.generation != generation {
                return;
            }
            entry.state = EnvironmentState::Removed;
            entry.provider_released = true;
            entry.ended_at = Some(Instant::now());
            entry.state_revision = entry.state_revision.saturating_add(1);
            Some((entry.state_revision, Arc::clone(&entry.notify)))
        };
        if let Some((rev, notify)) = updated {
            notify_state_changed(&self.inner, environment_uri(env_id), rev);
            notify.notify_waiters();
        }
    }

    fn schedule_host_recreate(
        &self,
        env_id: String,
        failed_generation: u64,
        backoff_secs: u64,
    ) -> BoxFuture<'_, ()> {
        Box::pin(async move {
            let max_backoff_secs = self
                .inner
                .max_backoff
                .read()
                .unwrap_or_else(|p| p.into_inner())
                .as_secs()
                .max(1);
            tokio::time::sleep(Duration::from_secs(backoff_secs)).await;

            let host_cfg = {
                let policy = self.inner.policy.read().unwrap_or_else(|p| p.into_inner());
                policy
                    .host_environments
                    .iter()
                    .find(|h| h.id == env_id)
                    .cloned()
            };
            let Some(host_cfg) = host_cfg else {
                return;
            };

            let next_backoff = backoff_secs.saturating_mul(2).min(max_backoff_secs);
            let should_recreate = {
                let mut envs = self
                    .inner
                    .environments
                    .write()
                    .unwrap_or_else(|p| p.into_inner());
                match envs.get_mut(&env_id) {
                    Some(entry)
                        if entry.host_managed
                            && entry.generation == failed_generation
                            && entry.state == EnvironmentState::Failed =>
                    {
                        entry.backoff_secs = next_backoff;
                        true
                    }
                    _ => false,
                }
            };
            if should_recreate {
                self.start_host_environment(&host_cfg, failed_generation.saturating_add(1))
                    .await;
            }
        })
    }

    async fn retry_host_adopt_loop(
        &self,
        provider: Arc<dyn EnvironmentProvider>,
        record: EnvironmentRecord,
        host_cfg: HostEnvironmentConfig,
        initial_backoff: u64,
    ) {
        let max_backoff = self
            .inner
            .max_backoff
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .as_secs()
            .max(1);
        let mut backoff = initial_backoff;
        loop {
            tokio::time::sleep(Duration::from_secs(backoff)).await;
            let still_failed_adopt = {
                let envs = self
                    .inner
                    .environments
                    .read()
                    .unwrap_or_else(|p| p.into_inner());
                envs.get(&host_cfg.id).is_some_and(|e| {
                    e.host_managed
                        && e.generation == record.generation
                        && e.state == EnvironmentState::Failed
                })
            };
            if !still_failed_adopt {
                return;
            }

            match provider.adopt(&record).await {
                Ok(handle) => {
                    let handle_arc: Arc<dyn EnvironmentHandle> = Arc::from(handle);
                    let validation = handle_arc.validation().clone();
                    let updated = {
                        let mut envs = self
                            .inner
                            .environments
                            .write()
                            .unwrap_or_else(|p| p.into_inner());
                        match envs.get_mut(&host_cfg.id) {
                            Some(entry)
                                if entry.host_managed
                                    && entry.generation == record.generation
                                    && entry.state == EnvironmentState::Failed =>
                            {
                                entry.state = EnvironmentState::Running;
                                entry.error = None;
                                entry.ended_at = None;
                                entry.guarantees = validation.guarantees;
                                entry.handle = Some(Arc::clone(&handle_arc));
                                entry.state_revision = entry.state_revision.saturating_add(1);
                                Some((entry.state_revision, Arc::clone(&entry.notify)))
                            }
                            _ => None,
                        }
                    };
                    if let Some((rev, notify)) = updated {
                        notify_state_changed(&self.inner, environment_uri(&host_cfg.id), rev);
                        notify.notify_waiters();
                        self.spawn_lost_watcher(host_cfg.id.clone(), record.generation, handle_arc);
                    }
                    return;
                }
                Err(err) => {
                    if !is_adopt_lock_error(&err) {
                        self.start_host_environment(&host_cfg, record.generation.saturating_add(1))
                            .await;
                        return;
                    }
                    backoff = backoff.saturating_mul(2).min(max_backoff);
                }
            }
        }
    }

    fn get_resolved_grants(&self, env_id: &str) -> Vec<ResolvedEnvGrant> {
        self.inner
            .environments
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .get(env_id)
            .map(|e| e.resolved_grants.clone())
            .unwrap_or_default()
    }

    fn setup_proxy_if_needed(
        &self,
        env_id: &str,
        has_network: bool,
        resolved_grants: &[ResolvedEnvGrant],
    ) -> Result<(Option<Arc<EgressProxyHandle>>, Option<PathBuf>)> {
        if !has_network {
            return Ok((None, None));
        }
        #[cfg(unix)]
        {
            let net_targets: Vec<NetConnectTarget> = resolved_grants
                .iter()
                .filter_map(|g| match g {
                    ResolvedEnvGrant::NetConnect { target, .. } => Some(target.clone()),
                    _ => None,
                })
                .collect();
            let sock_dir = self
                .inner
                .socket_dir
                .read()
                .unwrap_or_else(|p| p.into_inner())
                .clone();
            let sock_path = sock_dir.join(format!("axp-egress-{env_id}.sock"));
            let _ = std::fs::remove_file(&sock_path);
            let policy = self
                .inner
                .egress_policy
                .read()
                .unwrap_or_else(|p| p.into_inner())
                .clone();
            let state = self
                .inner
                .egress_state
                .read()
                .unwrap_or_else(|p| p.into_inner())
                .as_ref()
                .clone();
            let resolver = self
                .inner
                .dns_resolver
                .read()
                .unwrap_or_else(|p| p.into_inner())
                .clone();

            let proxy = EgressProxyHandle::spawn_environment_unix(
                sock_path.clone(),
                net_targets,
                policy,
                state,
                resolver,
                None,
            )?;
            Ok((Some(Arc::new(proxy)), Some(sock_path)))
        }
        #[cfg(not(unix))]
        {
            let _ = (env_id, resolved_grants);
            Err(Error::EnvironmentBackendUnavailable {
                reason: "environment egress proxy requires Unix domain sockets".to_owned(),
            })
        }
    }
}

struct PreparedHostEnv {
    template: EnvironmentTemplate,
    probe: ProbeReport,
    resolved_grants: Vec<ResolvedEnvGrant>,
    shares: Vec<ShareSpec>,
    has_network: bool,
    expected_guarantees: Vec<String>,
    config_hash: String,
    limits: EnvironmentLimits,
}

fn can_observe_inner(
    inner: &EnvironmentRegistryInner,
    session_id: &SessionId,
    environment_id: &str,
) -> bool {
    let (retained, owner) = {
        let now = Instant::now();
        let retention = *inner
            .ended_retention
            .read()
            .unwrap_or_else(|p| p.into_inner());
        let envs = inner.environments.read().unwrap_or_else(|p| p.into_inner());
        let Some(entry) = envs.get(environment_id) else {
            return false;
        };
        (
            entry.is_retained(now, retention),
            entry.owner_session_id.clone(),
        )
    };
    if !retained {
        return false;
    }
    if owner.as_ref() == Some(session_id) {
        return true;
    }
    let Some(handle) = inner.sessions.get(session_id) else {
        return false;
    };
    let guard = handle.read().unwrap_or_else(|p| p.into_inner());
    !guard.is_closing()
        && !guard.is_expired()
        && guard
            .capabilities
            .permits(&RuntimeCapability::EnvironmentObserve(
                environment_id.to_owned(),
            ))
}

fn root_session_id(sessions: &SessionStore, session_id: &SessionId) -> SessionId {
    let mut visited = HashSet::new();
    let mut cur = session_id.clone();
    while visited.insert(cur.clone()) {
        let Some(handle) = sessions.get(&cur) else {
            break;
        };
        let parent = {
            let guard = handle.read().unwrap_or_else(|p| p.into_inner());
            guard.parent_session_id.clone()
        };
        match parent {
            Some(p) => cur = p,
            None => break,
        }
    }
    cur
}

fn check_quotas(
    envs: &HashMap<String, EnvironmentEntry>,
    policy: &EnvironmentPolicy,
    template: &EnvironmentTemplate,
    root_sid: Option<&SessionId>,
    host_managed: bool,
    exclude_env_id: Option<&str>,
) -> Result<()> {
    let mut session_env_count = 0usize;
    let mut root_env_count = 0usize;
    let mut cpus_total = 0u64;
    let mut mem_total = 0u64;
    let mut disk_total = 0u64;

    for entry in envs.values() {
        if entry.provider_released || exclude_env_id == Some(entry.environment_id.as_str()) {
            continue;
        }
        if !entry.host_managed {
            session_env_count = session_env_count.saturating_add(1);
            if let Some(rsid) = root_sid
                && entry.root_session_id.as_ref() == Some(rsid)
            {
                root_env_count = root_env_count.saturating_add(1);
            }
        }
        cpus_total = cpus_total.saturating_add(u64::from(entry.limits.cpus));
        mem_total = mem_total.saturating_add(entry.limits.memory_bytes);
        if let Some(d) = entry.limits.disk_bytes {
            disk_total = disk_total.saturating_add(d);
        }
    }

    if !host_managed {
        if session_env_count >= policy.max_environments {
            return Err(Error::resource_limit(
                "max_environments",
                format!("max_environments ({}) exceeded", policy.max_environments),
            ));
        }
        if root_env_count >= policy.max_environments_per_root_session {
            return Err(Error::resource_limit(
                "max_environments_per_root_session",
                format!(
                    "max_environments_per_root_session ({}) exceeded",
                    policy.max_environments_per_root_session
                ),
            ));
        }
    }

    if cpus_total.saturating_add(u64::from(template.cpus)) > policy.max_environment_cpus_total {
        return Err(Error::resource_limit(
            "max_environment_cpus_total",
            format!(
                "max_environment_cpus_total ({}) exceeded",
                policy.max_environment_cpus_total
            ),
        ));
    }

    if mem_total.saturating_add(template.memory_bytes) > policy.max_environment_memory_bytes_total {
        return Err(Error::resource_limit(
            "max_environment_memory_bytes_total",
            format!(
                "max_environment_memory_bytes_total ({}) exceeded",
                policy.max_environment_memory_bytes_total
            ),
        ));
    }

    if let (Some(disk_limit), Some(new_disk)) =
        (policy.max_environment_disk_bytes_total, template.disk_bytes)
        && disk_total.saturating_add(new_disk) > disk_limit
    {
        return Err(Error::resource_limit(
            "max_environment_disk_bytes_total",
            format!("max_environment_disk_bytes_total ({disk_limit}) exceeded"),
        ));
    }

    Ok(())
}

fn check_required_guarantees(
    required: &[String],
    expected_env_guarantees: &[String],
    resolved_grants: &[ResolvedEnvGrant],
    has_shares: bool,
) -> Vec<String> {
    let mut missing = Vec::new();
    let ipc_none = expected_env_guarantees
        .iter()
        .any(|g| g == "env.host_ipc_none");

    for req in required {
        let ok = if req.starts_with("env.") {
            expected_env_guarantees.iter().any(|g| g == req)
        } else if req == "fs.read_scope" {
            (!has_shares || ipc_none)
                && resolved_grants
                    .iter()
                    .any(|g| matches!(g, ResolvedEnvGrant::FsRead { .. }))
        } else if req == "fs.write_scope" {
            (!has_shares || ipc_none)
                && resolved_grants
                    .iter()
                    .any(|g| matches!(g, ResolvedEnvGrant::FsWrite { .. }))
        } else if req == "net.egress_scope" {
            (!has_shares || ipc_none)
                && resolved_grants
                    .iter()
                    .any(|g| matches!(g, ResolvedEnvGrant::NetConnect { .. }))
        } else {
            false
        };
        if !ok && !missing.contains(req) {
            missing.push(req.clone());
        }
    }
    missing
}

fn validate_instance_result(
    validation: &super::provider::InstanceValidation,
    shares: &[ShareSpec],
    expected_guarantees: &[String],
    required_guarantees: &[String],
) -> std::result::Result<(), (String, String)> {
    for share in shares {
        let verified = validation.shares_verified.iter().any(|sv| {
            sv.container_path == share.container_path
                && sv.host_path == share.host_path
                && sv.verified
        });
        if !verified {
            return Err((
                "share_identity".to_owned(),
                format!(
                    "share identity verification failed for `{}`",
                    share.container_path.display()
                ),
            ));
        }
    }

    let effective: Vec<String> = expected_guarantees
        .iter()
        .filter(|g| validation.guarantees.iter().any(|vg| vg == *g))
        .cloned()
        .collect();
    let ipc_none = effective.iter().any(|g| g == "env.host_ipc_none");
    let has_shares = !shares.is_empty();

    for req in required_guarantees {
        let ok = if req.starts_with("env.") {
            effective.iter().any(|g| g == req)
        } else {
            !has_shares || ipc_none
        };
        if !ok {
            return Err((
                req.clone(),
                format!("required guarantee `{req}` failed instance validation"),
            ));
        }
    }

    Ok(())
}

fn grant_enforced_by(grant: &ResolvedEnvGrant) -> EnforcedBy {
    match grant {
        ResolvedEnvGrant::FsRead { .. } | ResolvedEnvGrant::FsWrite { .. } => EnforcedBy::Provider,
        ResolvedEnvGrant::NetConnect { .. } => EnforcedBy::Runtime,
    }
}

fn populate_grant_reports(
    resolved_grants: &[ResolvedEnvGrant],
    has_shares: bool,
    effective_guarantees: &[String],
) -> Vec<GrantReport> {
    let ipc_none = effective_guarantees
        .iter()
        .any(|g| g == "env.host_ipc_none");
    let allow_scope_guarantees = !has_shares || ipc_none;

    resolved_grants
        .iter()
        .map(|g| {
            let guarantees = if allow_scope_guarantees {
                match g {
                    ResolvedEnvGrant::FsRead { .. } => vec!["fs.read_scope".to_owned()],
                    ResolvedEnvGrant::FsWrite { .. } => vec!["fs.write_scope".to_owned()],
                    ResolvedEnvGrant::NetConnect { .. } => vec!["net.egress_scope".to_owned()],
                }
            } else {
                Vec::new()
            };
            GrantReport {
                grant: g.wire_grant().clone(),
                enforced_by: grant_enforced_by(g),
                guarantees,
            }
        })
        .collect()
}

/// Compute a deterministic SHA-256 hash covering `template` and `resolved_grants` (RFC 0006 §8.2).
pub fn compute_config_hash(
    template: &EnvironmentTemplate,
    resolved_grants: &[ResolvedEnvGrant],
) -> String {
    let mut buf = Vec::new();
    buf.extend_from_slice(template.name.as_bytes());
    buf.push(0);
    buf.extend_from_slice(template.provider.as_bytes());
    buf.push(0);
    buf.extend_from_slice(template.image.as_bytes());
    buf.push(0);
    buf.push(u8::from(template.allow_mutable_image));
    buf.extend_from_slice(match template.pull {
        super::provider::ImagePullPolicy::Never => b"never",
        super::provider::ImagePullPolicy::Missing => b"missing",
    });
    buf.push(0);
    buf.extend_from_slice(template.user.as_bytes());
    buf.push(0);
    buf.extend_from_slice(template.workdir.to_string_lossy().as_bytes());
    buf.push(0);
    buf.extend_from_slice(match template.rootfs {
        super::provider::RootfsMode::Writable => b"writable",
        super::provider::RootfsMode::ReadOnly => b"read-only",
    });
    buf.push(0);
    buf.extend_from_slice(&template.cpus.to_le_bytes());
    buf.extend_from_slice(&template.memory_bytes.to_le_bytes());
    buf.extend_from_slice(&template.pids.to_le_bytes());
    match template.disk_bytes {
        Some(d) => {
            buf.push(1);
            buf.extend_from_slice(&d.to_le_bytes());
        }
        None => buf.push(0),
    }
    buf.extend_from_slice(&template.create_timeout_ms.to_le_bytes());
    for cap in &template.max_capabilities {
        buf.extend_from_slice(cap.0.as_bytes());
        buf.push(0);
    }
    buf.push(0xff);
    for grant in resolved_grants {
        match grant {
            ResolvedEnvGrant::FsRead {
                host_path,
                container_path,
                ..
            } => {
                buf.extend_from_slice(b"r:");
                buf.extend_from_slice(host_path.to_string_lossy().as_bytes());
                buf.push(0);
                buf.extend_from_slice(container_path.to_string_lossy().as_bytes());
                buf.push(0);
            }
            ResolvedEnvGrant::FsWrite {
                host_path,
                container_path,
                ..
            } => {
                buf.extend_from_slice(b"w:");
                buf.extend_from_slice(host_path.to_string_lossy().as_bytes());
                buf.push(0);
                buf.extend_from_slice(container_path.to_string_lossy().as_bytes());
                buf.push(0);
            }
            ResolvedEnvGrant::NetConnect { target, .. } => {
                buf.extend_from_slice(b"n:");
                buf.extend_from_slice(target.to_string().as_bytes());
                buf.push(0);
            }
        }
    }
    sha256_hex(&buf)
}

fn template_config_hash(tpl: &EnvironmentTemplateConfig) -> String {
    let json = serde_json::to_vec(tpl).unwrap_or_default();
    sha256_hex(&json)
}

fn create_fingerprint(
    template: &str,
    capabilities: &[Capability],
    required_guarantees: Option<&[String]>,
) -> String {
    let mut buf = Vec::new();
    buf.extend_from_slice(template.as_bytes());
    buf.push(0);
    for c in capabilities {
        buf.extend_from_slice(c.0.as_bytes());
        buf.push(0);
    }
    buf.push(0xff);
    if let Some(reqs) = required_guarantees {
        for r in reqs {
            buf.extend_from_slice(r.as_bytes());
            buf.push(0);
        }
    }
    sha256_hex(&buf)
}

fn wire_failure_cause(cause: EnvironmentFailureCause) -> &'static str {
    cause.as_str()
}

fn failure_error_detail(
    cause: EnvironmentFailureCause,
    check: Option<&str>,
    message: &str,
) -> ErrorDetail {
    let mut details = serde_json::json!({
        "cause": wire_failure_cause(cause),
        "message": message,
    });
    if let Some(chk) = check
        && let Some(obj) = details.as_object_mut()
    {
        obj.insert(
            "check".to_owned(),
            serde_json::Value::String(chk.to_owned()),
        );
    }
    ErrorDetail {
        kind: match cause {
            EnvironmentFailureCause::CreateTimeout => ErrorKind::Timeout,
            EnvironmentFailureCause::AdoptFailed => ErrorKind::Conflict,
            _ => ErrorKind::Internal,
        },
        retryable: matches!(cause, EnvironmentFailureCause::AdoptFailed),
        retry_after_ms: None,
        field_path: None,
        details: Some(details),
    }
}

fn is_adopt_lock_error(err: &Error) -> bool {
    err.to_string().to_ascii_lowercase().contains("lock")
}

fn error_audit_reason(err: &Error) -> &'static str {
    match err {
        Error::EnvironmentGrantClass { .. } => "environment_grant_class",
        Error::EnvironmentPathReserved { .. } => "environment_path_reserved",
        Error::EnvironmentShareInvalid { .. } => "environment_share_invalid",
        Error::EnvironmentWriteWithoutRead { .. } => "environment_write_without_read",
        Error::EnvironmentCwdInvalid { .. } => "environment_cwd_invalid",
        Error::EnvironmentTemplateUnknown { .. } => "environment_template_unknown",
        Error::EnvironmentBackendUnavailable { .. } => "environment_backend_unavailable",
        Error::EnvironmentPolicyDenied { .. } => "environment_policy_denied",
        Error::DelegationWidens { .. } => "delegation_widens",
        Error::GuaranteeUnavailable { .. } => "guarantee_unavailable",
        Error::WorkspaceRequired => "workspace_required",
        _ => "invalid_params",
    }
}

fn notify_state_changed(inner: &EnvironmentRegistryInner, uri: String, revision: u64) {
    let store = inner
        .state_store
        .read()
        .unwrap_or_else(|p| p.into_inner())
        .as_ref()
        .and_then(WeakHostStateStore::upgrade);
    if let Some(store) = store {
        store.notify_changed(uri, ENVIRONMENT_STATE_CONTENT_TYPE, revision);
    }
}

fn fire_stop_hooks(
    inner: &EnvironmentRegistryInner,
    env_id: &str,
    generation: u64,
    job_mode: EnvironmentJobStopMode,
    channel_reason: ChannelCloseReason,
) {
    let jhook = inner
        .jobs_hook
        .read()
        .unwrap_or_else(|p| p.into_inner())
        .clone();
    if let Some(hook) = jhook {
        hook(env_id, generation, job_mode);
    }
    let chook = inner
        .channels_hook
        .read()
        .unwrap_or_else(|p| p.into_inner())
        .clone();
    if let Some(hook) = chook {
        hook(env_id, generation, channel_reason);
    }
}

fn record_audit(sessions: &SessionStore, session_id: &SessionId, kind: AuditEventKind) {
    if let Some(handle) = sessions.get(session_id) {
        handle
            .write()
            .unwrap_or_else(|p| p.into_inner())
            .record_audit(kind);
    }
}

fn record_denied_audit(
    sessions: &SessionStore,
    session_id: &SessionId,
    operation: EnvironmentOperation,
    template: Option<String>,
    environment_id: Option<String>,
    reason: &str,
) {
    record_audit(
        sessions,
        session_id,
        AuditEventKind::EnvironmentDenied {
            operation,
            template,
            environment_id,
            reason: reason.to_owned(),
        },
    );
}

fn log_host(inner: &EnvironmentRegistryInner, msg: &str) {
    let hook = inner
        .host_log_hook
        .read()
        .unwrap_or_else(|p| p.into_inner())
        .clone();
    if let Some(hook) = hook {
        hook(msg);
    } else {
        eprintln!("[axp-env] {msg}");
    }
}

fn now_millis() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::CapToken;
    use crate::environment::config::validate_environment_share_path;
    use crate::environment::provider::{EnvironmentProcess, InstanceValidation, ShareVerification};
    use crate::session::SessionOptions;

    struct MockHandle {
        validation: InstanceValidation,
        lost_notify: Arc<Notify>,
        remove_calls: Arc<AtomicU64>,
        fail_remove_once: Arc<std::sync::atomic::AtomicBool>,
    }

    impl EnvironmentHandle for MockHandle {
        fn validation(&self) -> &InstanceValidation {
            &self.validation
        }

        fn spawn(
            &self,
            _spec: EnvironmentExec,
        ) -> BoxFuture<'_, Result<Box<dyn EnvironmentProcess>>> {
            Box::pin(async { Err(Error::NotImplemented("mock spawn")) })
        }

        fn lost(&self) -> BoxFuture<'_, EnvironmentLoss> {
            let notify = Arc::clone(&self.lost_notify);
            Box::pin(async move {
                notify.notified().await;
                EnvironmentLoss {
                    cause: EnvironmentFailureCause::Lost,
                    check: None,
                    message: "mock lost".to_owned(),
                }
            })
        }

        fn remove(&self) -> BoxFuture<'_, Result<()>> {
            let calls = Arc::clone(&self.remove_calls);
            let fail_once = Arc::clone(&self.fail_remove_once);
            Box::pin(async move {
                calls.fetch_add(1, Ordering::Relaxed);
                if fail_once.swap(false, Ordering::AcqRel) {
                    return Err(Error::ExecutionFailed {
                        reason: "transient remove error".to_owned(),
                    });
                }
                Ok(())
            })
        }
    }

    #[derive(Clone)]
    struct MockProvider {
        id: String,
        probe_available: bool,
        created_specs: Arc<Mutex<Vec<EnvironmentSpec>>>,
        existing_records: Arc<Mutex<Vec<EnvironmentRecord>>>,
        adopt_error: Arc<Mutex<Option<String>>>,
        remove_calls: Arc<AtomicU64>,
        fail_remove_once: Arc<std::sync::atomic::AtomicBool>,
        lost_notifies: Arc<Mutex<HashMap<String, Arc<Notify>>>>,
    }

    impl MockProvider {
        fn new(id: &str) -> Self {
            Self {
                id: id.to_owned(),
                probe_available: true,
                created_specs: Arc::new(Mutex::new(Vec::new())),
                existing_records: Arc::new(Mutex::new(Vec::new())),
                adopt_error: Arc::new(Mutex::new(None)),
                remove_calls: Arc::new(AtomicU64::new(0)),
                fail_remove_once: Arc::new(std::sync::atomic::AtomicBool::new(false)),
                lost_notifies: Arc::new(Mutex::new(HashMap::new())),
            }
        }
    }

    impl EnvironmentProvider for MockProvider {
        fn id(&self) -> &str {
            &self.id
        }

        fn probe<'a>(&'a self, _template: &'a EnvironmentTemplate) -> BoxFuture<'a, ProbeReport> {
            let avail = self.probe_available;
            Box::pin(async move {
                if avail {
                    ProbeReport::ok(
                        EnforcementTier::Container,
                        vec![
                            "env.process_isolation".to_owned(),
                            "env.host_fs_scope".to_owned(),
                            "env.host_ipc_none".to_owned(),
                            "env.network_none".to_owned(),
                        ],
                        vec!["command".to_owned(), "terminal".to_owned()],
                    )
                } else {
                    ProbeReport::unavailable("mock unavailable")
                }
            })
        }

        fn create(
            &self,
            spec: EnvironmentSpec,
        ) -> BoxFuture<'_, Result<Box<dyn EnvironmentHandle>>> {
            let created_specs = Arc::clone(&self.created_specs);
            let remove_calls = Arc::clone(&self.remove_calls);
            let fail_remove_once = Arc::clone(&self.fail_remove_once);
            let lost_notifies = Arc::clone(&self.lost_notifies);
            Box::pin(async move {
                let shares_verified = spec
                    .shares
                    .iter()
                    .map(|s| ShareVerification {
                        host_path: s.host_path.clone(),
                        container_path: s.container_path.clone(),
                        verified: true,
                    })
                    .collect();
                let mut guarantees = vec![
                    "env.process_isolation".to_owned(),
                    "env.host_fs_scope".to_owned(),
                    "env.host_ipc_none".to_owned(),
                ];
                if !spec.has_network {
                    guarantees.push("env.network_none".to_owned());
                }
                let lost_notify = Arc::new(Notify::new());
                lost_notifies
                    .lock()
                    .unwrap()
                    .insert(spec.environment_id.clone(), Arc::clone(&lost_notify));
                created_specs.lock().unwrap().push(spec);
                Ok(Box::new(MockHandle {
                    validation: InstanceValidation {
                        guarantees,
                        checks_run: vec!["mock_check".to_owned()],
                        shares_verified,
                    },
                    lost_notify,
                    remove_calls,
                    fail_remove_once,
                }) as Box<dyn EnvironmentHandle>)
            })
        }

        fn existing<'a>(
            &'a self,
            _host_id: &'a str,
        ) -> BoxFuture<'a, Result<Vec<EnvironmentRecord>>> {
            let recs = self.existing_records.lock().unwrap().clone();
            Box::pin(async move { Ok(recs) })
        }

        fn adopt<'a>(
            &'a self,
            record: &'a EnvironmentRecord,
        ) -> BoxFuture<'a, Result<Box<dyn EnvironmentHandle>>> {
            let err_opt = self.adopt_error.lock().unwrap().clone();
            let remove_calls = Arc::clone(&self.remove_calls);
            let fail_remove_once = Arc::clone(&self.fail_remove_once);
            let lost_notifies = Arc::clone(&self.lost_notifies);
            let env_id = record.environment_id.clone();
            Box::pin(async move {
                if let Some(msg) = err_opt {
                    return Err(Error::ExecutionFailed { reason: msg });
                }
                let lost_notify = Arc::new(Notify::new());
                lost_notifies
                    .lock()
                    .unwrap()
                    .insert(env_id, Arc::clone(&lost_notify));
                Ok(Box::new(MockHandle {
                    validation: InstanceValidation {
                        guarantees: vec![
                            "env.process_isolation".to_owned(),
                            "env.host_fs_scope".to_owned(),
                            "env.host_ipc_none".to_owned(),
                            "env.network_none".to_owned(),
                        ],
                        checks_run: vec!["mock_adopt".to_owned()],
                        shares_verified: Vec::new(),
                    },
                    lost_notify,
                    remove_calls,
                    fail_remove_once,
                }) as Box<dyn EnvironmentHandle>)
            })
        }
    }

    fn base_template(name: &str, max_caps: Vec<Capability>) -> EnvironmentTemplateConfig {
        EnvironmentTemplateConfig {
            name: name.to_owned(),
            description: "Test template".to_owned(),
            provider: "mock".to_owned(),
            image: "ghcr.io/example/dev@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef".to_owned(),
            allow_mutable_image: false,
            pull: super::super::provider::ImagePullPolicy::Never,
            user: "1000:1000".to_owned(),
            workdir: "/".to_owned(),
            rootfs: super::super::provider::RootfsMode::Writable,
            cpus: 2,
            memory_bytes: 1_073_741_824,
            pids: 256,
            disk_bytes: None,
            max_capabilities: max_caps,
            create_timeout_ms: 5_000,
        }
    }

    #[test]
    fn reserved_path_validation_rules() {
        for rejected in [
            "/",
            "/axp",
            "/axp/control.sock",
            "/bin",
            "/dev",
            "/dev/shm/x",
            "/etc",
            "/lib",
            "/lib32",
            "/lib64",
            "/proc",
            "/proc/1",
            "/run",
            "/sbin",
            "/sys",
            "/sys/kernel",
            "/tmp",
            "/usr",
            "/var",
            "/workspace",
        ] {
            assert!(
                matches!(
                    validate_environment_share_path(Path::new(rejected)),
                    Err(Error::EnvironmentPathReserved { .. })
                ),
                "expected `{rejected}` to be rejected"
            );
        }

        for allowed in [
            "/var/data",
            "/tmp/project",
            "/workspace/sub",
            "/projects/app",
        ] {
            assert!(
                validate_environment_share_path(Path::new(allowed)).is_ok(),
                "expected `{allowed}` to be allowed"
            );
        }
    }

    #[test]
    fn share_resolution_and_sibling_default_workspace_grant_coverage() {
        let dir1 = tempfile::tempdir().unwrap();
        let dir2 = tempfile::tempdir().unwrap();
        let ws_owner = Workspace::new(dir1.path()).unwrap();
        let ws_sibling = Workspace::new(dir2.path()).unwrap();

        let caps = validate_create_grants(&[
            Capability("fs.read($workspace)".into()),
            Capability("fs.write($workspace)".into()),
            Capability("net.connect(=index.crates.io:443)".into()),
        ])
        .unwrap();

        let pinned = resolve_and_pin_shares(&caps, Some(&ws_owner), true).unwrap();
        assert_eq!(pinned.shares.len(), 1);
        assert_eq!(pinned.shares[0].host_path, ws_owner.root());
        assert_eq!(pinned.shares[0].container_path, PathBuf::from("/workspace"));
        assert!(pinned.shares[0].writable);
        assert_eq!(
            pinned.resolved_grants[0].wire_grant(),
            &Capability("fs.read($workspace)".into())
        );

        // Owner workspace covers it
        let owner_caps = CapabilitySet::from_wire(&[
            Capability("fs.read($workspace)".into()),
            Capability("fs.write($workspace)".into()),
            Capability("net.connect(=index.crates.io:443)".into()),
        ])
        .unwrap();
        assert!(
            check_grants_cover_environment(&owner_caps, Some(&ws_owner), &pinned.resolved_grants)
                .is_empty()
        );

        // Sibling with its own default workspace does NOT cover owner's resolved host path
        let uncovered =
            check_grants_cover_environment(&owner_caps, Some(&ws_sibling), &pinned.resolved_grants);
        assert_eq!(
            uncovered,
            vec![
                "fs.read($workspace)".to_owned(),
                "fs.write($workspace)".to_owned(),
            ]
        );
    }

    #[test]
    fn validate_create_grants_rejects_bad_classes_and_write_without_read() {
        assert!(matches!(
            validate_create_grants(&[Capability("proc.spawn".into())]),
            Err(Error::EnvironmentGrantClass { .. })
        ));
        assert!(matches!(
            validate_create_grants(&[Capability("fs.write(/projects/app)".into())]),
            Err(Error::EnvironmentWriteWithoutRead { .. })
        ));
    }

    #[tokio::test]
    async fn lifecycle_idempotency_quotas_rate_limit_and_binding_invariant() {
        let dir_ws = tempfile::tempdir().unwrap();
        let ws = Workspace::new(dir_ws.path()).unwrap();
        let proj = dir_ws.path().join("proj");
        std::fs::create_dir(&proj).unwrap();

        let sessions = SessionStore::new();
        let owner_sid = SessionId("s_owner".into());
        let child_sid = SessionId("s_child".into());
        let outsider_sid = SessionId("s_outsider".into());

        let owner_caps = CapabilitySet::from_wire(&[
            Capability("environment.create(dev)".into()),
            Capability("fs.read($workspace)".into()),
            Capability("fs.write($workspace)".into()),
        ])
        .unwrap();
        sessions
            .open_with_options(
                owner_sid.clone(),
                Some(ws.clone()),
                EnforcementTier::KernelLsm,
                owner_caps,
                CapToken::generate().unwrap(),
                SessionOptions {
                    opaque_workspace: true,
                    ..SessionOptions::default()
                },
            )
            .unwrap();

        let policy = EnvironmentPolicy {
            environment_templates: vec![base_template(
                "dev",
                vec![
                    Capability(format!("fs.read({})", ws.root().display())),
                    Capability(format!("fs.write({})", ws.root().display())),
                ],
            )],
            max_environments: 2,
            max_environments_per_root_session: 2,
            max_environment_cpus_total: 4,
            max_environment_memory_bytes_total: 4_294_967_296,
            environment_create_rate_per_minute: 2,
            ..EnvironmentPolicy::default()
        };

        let registry = EnvironmentRegistry::new(sessions.clone(), policy);
        let state = HostStateStore::new();
        registry.set_state_store(&state);
        let provider = Arc::new(MockProvider::new("mock"));
        registry.register_provider(provider.clone()).unwrap();

        assert!(registry.has_environments_or_templates());

        // Create with idempotency key
        let r1 = registry
            .create_environment(
                &owner_sid,
                "dev",
                &[
                    Capability("fs.read($workspace/proj)".into()),
                    Capability("fs.write($workspace/proj)".into()),
                ],
                Some(&["env.host_ipc_none".to_owned()]),
                Some("k1"),
            )
            .await
            .unwrap();
        assert_eq!(r1.state, EnvironmentState::Creating);

        // Retrying with same key + fingerprint returns same environment without consuming quota/rate
        let r1_dup = registry
            .create_environment(
                &owner_sid,
                "dev",
                &[
                    Capability("fs.read($workspace/proj)".into()),
                    Capability("fs.write($workspace/proj)".into()),
                ],
                Some(&["env.host_ipc_none".to_owned()]),
                Some("k1"),
            )
            .await
            .unwrap();
        assert_eq!(r1_dup.environment_id, r1.environment_id);

        // Same key with different fingerprint -> IdempotencyConflict
        assert!(matches!(
            registry
                .create_environment(
                    &owner_sid,
                    "dev",
                    &[Capability("fs.read($workspace/proj)".into())],
                    None,
                    Some("k1"),
                )
                .await,
            Err(Error::IdempotencyConflict)
        ));

        // Wait until Running
        let running = registry
            .status(&owner_sid, &r1.environment_id.0, Some(5_000))
            .await
            .unwrap();
        assert_eq!(running.state, EnvironmentState::Running);
        assert!(running.guarantees.contains(&"env.host_ipc_none".to_owned()));
        assert!(
            running.grants[0]
                .guarantees
                .contains(&"fs.read_scope".to_owned())
        );

        // State entry published and observable only to owner
        let uri = environment_uri(&r1.environment_id.0);
        let state_entry = state.read(&uri).unwrap();
        assert!(state_entry.revision >= 2);
        let sp = registry.state_provider();
        assert!(sp.can_observe(&owner_sid, &uri));
        assert!(!sp.can_observe(&outsider_sid, &uri));

        // Child session with partial grants fails binding invariant with uncovered list when observable,
        // and without uncovered list when unobservable.
        sessions
            .open_delegated(
                child_sid.clone(),
                owner_sid.clone(),
                Some(ws.clone()),
                EnforcementTier::Container,
                CapabilitySet::from_wire(&[
                    Capability(format!("environment.bind({})", r1.environment_id.0)),
                    Capability("fs.read($workspace/proj)".into()),
                ])
                .unwrap(),
                CapToken::generate().unwrap(),
                SessionOptions::default(),
                None,
            )
            .unwrap();
        sessions
            .open(
                outsider_sid.clone(),
                None,
                EnforcementTier::Container,
                CapabilitySet::default(),
                CapToken::generate().unwrap(),
            )
            .unwrap();

        let child_caps = sessions
            .get(&child_sid)
            .unwrap()
            .read()
            .unwrap()
            .capabilities
            .clone();
        match registry.check_binding_invariant(
            &r1.environment_id.0,
            &child_sid,
            &child_caps,
            Some(&ws),
        ) {
            Err(Error::EnvironmentGrantMismatch { uncovered: Some(u) }) => {
                assert_eq!(u, vec!["fs.write($workspace/proj)".to_owned()]);
            }
            other => panic!("expected Some uncovered, got {other:?}"),
        }
        match registry.check_binding_invariant(
            &r1.environment_id.0,
            &outsider_sid,
            &CapabilitySet::default(),
            None,
        ) {
            Err(Error::EnvironmentGrantMismatch { uncovered: None }) => {}
            other => panic!("expected None uncovered, got {other:?}"),
        }

        // Second create uses 2nd rate token and reaches max_environments = 2
        let r2 = registry
            .create_environment(&owner_sid, "dev", &[], None, None)
            .await
            .unwrap();
        let _ = registry
            .status(&owner_sid, &r2.environment_id.0, Some(5_000))
            .await
            .unwrap();

        // Third create hits quota (max_environments)
        assert!(matches!(
            registry
                .create_environment(&owner_sid, "dev", &[], None, None)
                .await,
            Err(Error::ResourceLimit { limit, .. }) if limit == "max_environments"
        ));

        // Remove r2 (frees quota), then 3rd create hits rate limit (rate = 2/min)
        registry
            .remove(&owner_sid, &r2.environment_id.0)
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(matches!(
            registry
                .create_environment(&owner_sid, "dev", &[], None, None)
                .await,
            Err(Error::ResourceLimit { limit, .. }) if limit == "environment_create_rate_per_minute"
        ));

        // Owner session close removes r1
        let stopped_jobs = Arc::new(Mutex::new(Vec::new()));
        let stopped_jobs_clone = Arc::clone(&stopped_jobs);
        registry.set_jobs_hook(Arc::new(move |id, generation, mode| {
            stopped_jobs_clone
                .lock()
                .unwrap()
                .push((id.to_owned(), generation, mode));
        }));
        registry.on_owner_session_closed(&owner_sid);
        tokio::time::sleep(Duration::from_millis(50)).await;
        let final_r1 = registry
            .status(&owner_sid, &r1.environment_id.0, None)
            .await
            .unwrap();
        assert_eq!(final_r1.state, EnvironmentState::Removed);
        assert_eq!(
            stopped_jobs.lock().unwrap().as_slice(),
            &[(r1.environment_id.0, 1, EnvironmentJobStopMode::Killed)]
        );
    }

    #[tokio::test]
    async fn startup_reconcile_sweeps_session_and_recreates_mismatched_host_env() {
        let sessions = SessionStore::new();
        let kept_sid = SessionId("s_kept".into());
        let observer_sid = SessionId("s_obs".into());
        sessions
            .open(
                kept_sid.clone(),
                None,
                EnforcementTier::KernelLsm,
                CapabilitySet::default(),
                CapToken::generate().unwrap(),
            )
            .unwrap();
        sessions
            .open(
                observer_sid.clone(),
                None,
                EnforcementTier::Container,
                CapabilitySet::from_wire(&[
                    Capability("environment.bind(agent-box)".into()),
                    Capability("environment.remove(agent-box)".into()),
                ])
                .unwrap(),
                CapToken::generate().unwrap(),
            )
            .unwrap();

        let policy = EnvironmentPolicy {
            environment_templates: vec![base_template("dev", vec![])],
            host_environments: vec![HostEnvironmentConfig {
                id: "agent-box".to_owned(),
                template: "dev".to_owned(),
                capabilities: Vec::new(),
            }],
            ..EnvironmentPolicy::default()
        };

        let registry = EnvironmentRegistry::new(sessions, policy);
        let provider = Arc::new(MockProvider::new("mock"));
        *provider.existing_records.lock().unwrap() = vec![
            EnvironmentRecord {
                environment_id: "env_stale".to_owned(),
                generation: 1,
                template: "dev".to_owned(),
                config_hash: "h".to_owned(),
                host_managed: false,
                owner_session_id: Some(SessionId("s_gone".into())),
                egress_socket_path: None,
            },
            EnvironmentRecord {
                environment_id: "env_kept".to_owned(),
                generation: 1,
                template: "dev".to_owned(),
                config_hash: "h".to_owned(),
                host_managed: false,
                owner_session_id: Some(kept_sid.clone()),
                egress_socket_path: None,
            },
            EnvironmentRecord {
                environment_id: "agent-box".to_owned(),
                generation: 2,
                template: "dev".to_owned(),
                config_hash: "outdated-hash".to_owned(),
                host_managed: true,
                owner_session_id: None,
                egress_socket_path: None,
            },
        ];
        registry.register_provider(provider.clone()).unwrap();

        let restored = HashSet::from([kept_sid.clone()]);
        registry
            .startup_reconcile("host-1", true, &restored)
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;

        // env_stale was swept (removed), env_kept was adopted as Running,
        // and agent-box was removed & recreated at generation 3!
        assert!(
            matches!(
                registry.status(&kept_sid, "env_stale", None).await,
                Err(Error::EnvironmentNotFound { .. })
            ),
            "stale session environment should be swept"
        );
        let kept_rep = registry.status(&kept_sid, "env_kept", None).await.unwrap();
        assert_eq!(kept_rep.state, EnvironmentState::Running);

        let host_rep = registry
            .status(&observer_sid, "agent-box", Some(1_000))
            .await
            .unwrap();
        assert_eq!(host_rep.state, EnvironmentState::Running);
        assert_eq!(host_rep.generation, 3);
        assert!(host_rep.host_managed);

        // Removing host-managed environment fails with EnvironmentHostManaged even with remove grant
        assert!(matches!(
            registry.remove(&observer_sid, "agent-box").await,
            Err(Error::EnvironmentHostManaged { .. })
        ));
    }
}
