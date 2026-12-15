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
use tokio::sync::{Notify, OwnedSemaphorePermit, Semaphore};
use tokio::time::Instant;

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

use super::config::{EnvironmentPolicy, EnvironmentTemplateConfig, validate_create_grants};
use super::guest::{guest_join, guest_join_host, guest_share_path};
use super::lifecycle::OwnedTempDir;
use super::provider::{
    EnvironmentExec, EnvironmentHandle, EnvironmentProvider, EnvironmentSpec, EnvironmentTemplate,
    ProbeReport, ShareSpec,
};
use super::shares::{
    ResolvedEnvGrant, check_grants_cover_environment, resolve_and_pin_shares_with_policy,
};
use super::state::{
    ENVIRONMENT_STATE_CONTENT_TYPE, EnvironmentStateProvider, EnvironmentStateSource,
    environment_uri,
};

pub(super) const DEFAULT_ENDED_RETENTION_SECS: u64 = 600;
pub(super) const DEFAULT_RETRY_INTERVAL_SECS: u64 = 30;
pub(super) const DEFAULT_MAX_BACKOFF_SECS: u64 = 600;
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
    /// Whether the environment's provider survives runtime restart and can be adopted.
    pub survives_restart: bool,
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
        return Ok(guest_join(&container_ws, rel));
    }
    if raw.starts_with('/') {
        Ok(PathBuf::from(raw))
    } else {
        Ok(guest_join(&bound.default_cwd, raw))
    }
}

/// Path inside the environment of `host`, which a share covers.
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
    let mount = guest_share_path(&share.container_path);
    if rel.as_os_str().is_empty() {
        Some(mount)
    } else {
        Some(guest_join_host(&mount, rel))
    }
}

#[derive(Clone)]
pub(super) struct CachedProbe {
    template_hash: String,
    report: ProbeReport,
}

pub(super) enum EnvIdempotencyEntry {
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

pub(super) struct RateTokenBucket {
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

pub(super) struct EnvironmentEntry {
    pub(super) environment_id: String,
    pub(super) generation: u64,
    pub(super) template: EnvironmentTemplate,
    pub(super) host_managed: bool,
    pub(super) owner_session_id: Option<SessionId>,
    pub(super) root_session_id: Option<SessionId>,
    pub(super) state: EnvironmentState,
    pub(super) tier: EnforcementTier,
    pub(super) resolved_grants: Vec<ResolvedEnvGrant>,
    pub(super) shares: Vec<ShareSpec>,
    pub(super) has_network: bool,
    pub(super) grants_reports: Vec<GrantReport>,
    pub(super) guarantees: Vec<String>,
    pub(super) expected_guarantees: Vec<String>,
    pub(super) required_guarantees: Vec<String>,
    pub(super) runs_inside: Vec<String>,
    pub(super) limits: EnvironmentLimits,
    pub(super) memory_overhead_bytes: u64,
    pub(super) created_at_millis: u64,
    pub(super) error: Option<ErrorDetail>,
    pub(super) provider_released: bool,
    pub(super) ended_at: Option<Instant>,
    pub(super) state_revision: u64,
    pub(super) notify: Arc<Notify>,
    pub(super) cancel_create: Arc<Notify>,
    pub(super) handle: Option<Arc<dyn EnvironmentHandle>>,
    pub(super) proxy: Option<Arc<EgressProxyHandle>>,
    pub(super) backoff_secs: u64,
}

impl EnvironmentEntry {
    pub(super) fn is_retained(&self, now: Instant, retention: Duration) -> bool {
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

    pub(super) fn to_report(&self) -> EnvironmentReport {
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

pub(super) struct EnvironmentRegistryInner {
    pub(super) sessions: SessionStore,
    pub(super) policy: RwLock<EnvironmentPolicy>,
    pub(super) providers: RwLock<HashMap<String, Arc<dyn EnvironmentProvider>>>,
    pub(super) probe_cache: RwLock<HashMap<String, CachedProbe>>,
    pub(super) environments: RwLock<HashMap<String, EnvironmentEntry>>,
    pub(super) create_semaphore: RwLock<Arc<Semaphore>>,
    pub(super) last_host_generations: Mutex<HashMap<String, u64>>,
    pub(super) idempotency: Mutex<HashMap<(SessionId, String), EnvIdempotencyEntry>>,
    pub(super) rate_limiters: Mutex<HashMap<SessionId, RateTokenBucket>>,
    pub(super) next_env_id: AtomicU64,
    pub(super) state_store: RwLock<Option<WeakHostStateStore>>,
    pub(super) jobs_hook: RwLock<Option<EnvironmentJobsHook>>,
    pub(super) channels_hook: RwLock<Option<EnvironmentChannelsHook>>,
    pub(super) host_log_hook: RwLock<Option<EnvironmentHostLogHook>>,
    pub(super) egress_policy: RwLock<EgressPolicy>,
    pub(super) egress_state: RwLock<Arc<EgressRuntimeState>>,
    pub(super) dns_resolver: RwLock<Arc<dyn DnsResolver>>,
    pub(super) socket_dir: RwLock<PathBuf>,
    pub(super) _temp_socket_dir: Mutex<Option<OwnedTempDir>>,
    pub(super) ended_retention: RwLock<Duration>,
    pub(super) retry_interval: RwLock<Duration>,
    pub(super) max_backoff: RwLock<Duration>,
    pub(super) host_id: RwLock<String>,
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
    pub(super) inner: Arc<EnvironmentRegistryInner>,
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
        let creating_permits = policy.max_environments_creating.max(1);

        Self {
            inner: Arc::new(EnvironmentRegistryInner {
                sessions,
                policy: RwLock::new(policy),
                providers: RwLock::new(HashMap::new()),
                probe_cache: RwLock::new(HashMap::new()),
                environments: RwLock::new(HashMap::new()),
                create_semaphore: RwLock::new(Arc::new(Semaphore::new(creating_permits))),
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

    pub(super) fn create_semaphore(&self) -> Arc<Semaphore> {
        Arc::clone(
            &self
                .inner
                .create_semaphore
                .read()
                .unwrap_or_else(|p| p.into_inner()),
        )
    }

    /// Return the live provider handle for `env_id`, if present and running.
    pub fn get_handle(&self, env_id: &str) -> Option<Arc<dyn EnvironmentHandle>> {
        self.inner
            .environments
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .get(env_id)
            .and_then(|e| e.handle.clone())
    }

    /// The state and live handle of `env_id` at `generation`, for a process
    /// tree that outlived a runtime restart (RFC 0009 §11).
    #[cfg(unix)]
    pub(crate) fn kept_tree_environment(
        &self,
        env_id: &str,
        generation: u64,
    ) -> Option<(EnvironmentState, Option<Arc<dyn EnvironmentHandle>>)> {
        self.inner
            .environments
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .get(env_id)
            .filter(|e| e.generation == generation)
            .map(|e| (e.state, e.handle.clone()))
    }

    /// Replace the active [`EnvironmentPolicy`], invalidating any stale probe cache entries.
    pub fn set_policy(&self, policy: EnvironmentPolicy) {
        let creating_permits = policy.max_environments_creating.max(1);
        *self.inner.policy.write().unwrap_or_else(|p| p.into_inner()) = policy;
        *self
            .inner
            .create_semaphore
            .write()
            .unwrap_or_else(|p| p.into_inner()) = Arc::new(Semaphore::new(creating_permits));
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
            return Err(Error::EnvironmentBackendUnavailable {
                reason,
                cause: None,
            });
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
                cause: None,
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

        let policy_snapshot = self
            .inner
            .policy
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .clone();
        let pinned = match resolve_and_pin_shares_with_policy(
            &parsed_caps,
            session_ws.as_ref(),
            session_opaque_ws,
            &tpl_cfg.provider,
            &policy_snapshot,
        ) {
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

        if let Err(err) = provider.validate_shares(&pinned.shares) {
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
        if !probe.shares_supported && !pinned.shares.is_empty() {
            record_denied_audit(
                &self.inner.sessions,
                session_id,
                EnvironmentOperation::Create,
                Some(template_name.to_owned()),
                None,
                "environment_backend_unavailable",
            );
            return Err(Error::EnvironmentBackendUnavailable {
                reason: format!(
                    "template `{template_name}` does not support host directory shares"
                ),
                cause: Some("share_identity_unsupported".to_owned()),
            });
        }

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

        let memory_overhead_bytes = provider.memory_overhead_bytes();
        let (state_uri, cancel_create, report, create_permit) = {
            let policy = self.inner.policy.read().unwrap_or_else(|p| p.into_inner());
            let mut envs = self
                .inner
                .environments
                .write()
                .unwrap_or_else(|p| p.into_inner());

            if let Err(err) = check_quotas(
                &envs,
                &policy,
                &template,
                memory_overhead_bytes,
                Some(&root_sid),
                false,
                None,
            ) {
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

            let create_permit: OwnedSemaphorePermit =
                match self.create_semaphore().try_acquire_owned() {
                    Ok(p) => p,
                    Err(_) => {
                        drop(envs);
                        record_denied_audit(
                            &self.inner.sessions,
                            session_id,
                            EnvironmentOperation::Create,
                            Some(template_name.to_owned()),
                            None,
                            "max_environments_creating",
                        );
                        return Err(Error::resource_limit(
                            "max_environments_creating",
                            format!(
                                "max_environments_creating ({}) exceeded",
                                policy.max_environments_creating
                            ),
                        ));
                    }
                };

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
                memory_overhead_bytes,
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
            (
                environment_uri(&env_id),
                cancel_create,
                report,
                create_permit,
            )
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
            egress_proxy: None,
        };

        let registry = self.clone();
        tokio::spawn(async move {
            registry
                .run_creation_task(provider, spec, 1, cancel_create, Some(create_permit))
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
                        survives_restart: probe.survives_restart,
                        shares_supported: probe.shares_supported,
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
        let provider_name = entry.template.provider.clone();
        let environment_id = entry.environment_id.clone();
        let generation = entry.generation;
        let host_managed = entry.host_managed;
        let state = entry.state;
        let tier = entry.tier;
        let guarantees = entry.guarantees.clone();
        drop(envs);
        let survives_restart = self
            .inner
            .providers
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .get(&provider_name)
            .is_some_and(|p| p.survives_restart());
        Ok(EnvironmentBindingSnapshot {
            environment_id,
            generation,
            host_managed,
            state,
            tier,
            guarantees,
            grants_enforced,
            survives_restart,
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

    /// Register a restored tree under the proxy credential it already has, so
    /// its egress works again after a restart (RFC 0009 §10). Returns `None`
    /// when the environment has no egress proxy.
    #[cfg(unix)]
    pub(crate) fn restore_egress_tree(
        &self,
        environment_id: &str,
        owner: EgressOwner,
        session_id: SessionId,
        password: String,
    ) -> Result<Option<EnvironmentTreeGuard>> {
        let proxy = self
            .inner
            .environments
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .get(environment_id)
            .and_then(|entry| entry.proxy.clone());
        proxy
            .map(|p| {
                p.register_tree_with_password(
                    owner,
                    session_id,
                    self.inner.sessions.clone(),
                    password,
                )
            })
            .transpose()
    }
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

pub(super) fn root_session_id(sessions: &SessionStore, session_id: &SessionId) -> SessionId {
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

pub(super) fn check_quotas(
    envs: &HashMap<String, EnvironmentEntry>,
    policy: &EnvironmentPolicy,
    template: &EnvironmentTemplate,
    new_memory_overhead_bytes: u64,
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
        mem_total = mem_total
            .saturating_add(entry.limits.memory_bytes)
            .saturating_add(entry.memory_overhead_bytes);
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

    if mem_total
        .saturating_add(template.memory_bytes)
        .saturating_add(new_memory_overhead_bytes)
        > policy.max_environment_memory_bytes_total
    {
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

pub(super) fn check_required_guarantees(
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

pub(super) fn validate_instance_result(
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

pub(super) fn grant_enforced_by(grant: &ResolvedEnvGrant) -> EnforcedBy {
    match grant {
        ResolvedEnvGrant::FsRead { .. } | ResolvedEnvGrant::FsWrite { .. } => EnforcedBy::Provider,
        ResolvedEnvGrant::NetConnect { .. } => EnforcedBy::Runtime,
    }
}

pub(super) fn populate_grant_reports(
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

pub(super) fn template_config_hash(tpl: &EnvironmentTemplateConfig) -> String {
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

pub(super) fn wire_failure_cause(cause: EnvironmentFailureCause) -> &'static str {
    cause.as_str()
}

pub(super) fn failure_error_detail(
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

pub(super) fn is_adopt_lock_error(err: &Error) -> bool {
    err.to_string().to_ascii_lowercase().contains("lock")
}

pub(super) fn error_audit_reason(err: &Error) -> &'static str {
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

pub(super) fn notify_state_changed(inner: &EnvironmentRegistryInner, uri: String, revision: u64) {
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

pub(super) fn fire_stop_hooks(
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

pub(super) fn record_audit(sessions: &SessionStore, session_id: &SessionId, kind: AuditEventKind) {
    if let Some(handle) = sessions.get(session_id) {
        handle
            .read()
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

pub(super) fn log_host(inner: &EnvironmentRegistryInner, msg: &str) {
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

pub(super) fn now_millis() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

#[cfg(test)]
pub(super) mod tests {
    use super::super::provider::{BoxFuture, EnvironmentLoss, EnvironmentRecord};
    use super::*;
    use crate::auth::CapToken;
    use crate::environment::config::{HostEnvironmentConfig, validate_environment_share_path};
    use crate::environment::provider::{EnvironmentProcess, InstanceValidation, ShareVerification};
    use crate::environment::shares::resolve_and_pin_shares;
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
    pub(in crate::environment) struct MockProvider {
        id: String,
        probe_available: bool,
        created_specs: Arc<Mutex<Vec<EnvironmentSpec>>>,
        pub(in crate::environment) existing_records: Arc<Mutex<Vec<EnvironmentRecord>>>,
        #[allow(clippy::type_complexity)]
        pub(in crate::environment) adopted_trees: Arc<Mutex<Vec<(String, HashSet<String>)>>>,
        adopt_error: Arc<Mutex<Option<String>>>,
        remove_calls: Arc<AtomicU64>,
        fail_remove_once: Arc<std::sync::atomic::AtomicBool>,
        lost_notifies: Arc<Mutex<HashMap<String, Arc<Notify>>>>,
    }

    impl MockProvider {
        pub(in crate::environment) fn new(id: &str) -> Self {
            Self {
                id: id.to_owned(),
                probe_available: true,
                created_specs: Arc::new(Mutex::new(Vec::new())),
                existing_records: Arc::new(Mutex::new(Vec::new())),
                adopted_trees: Arc::new(Mutex::new(Vec::new())),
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

        fn adopt_with_restored_trees<'a>(
            &'a self,
            record: &'a EnvironmentRecord,
            restored_tree_ids: &'a HashSet<String>,
        ) -> BoxFuture<'a, Result<Box<dyn EnvironmentHandle>>> {
            self.adopted_trees
                .lock()
                .unwrap()
                .push((record.environment_id.clone(), restored_tree_ids.clone()));
            self.adopt(record)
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

    pub(in crate::environment) fn base_template(
        name: &str,
        max_caps: Vec<Capability>,
    ) -> EnvironmentTemplateConfig {
        EnvironmentTemplateConfig {
            name: name.to_owned(),
            description: "Test template".to_owned(),
            provider: "mock".to_owned(),
            image: "ghcr.io/example/dev@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef".to_owned(),
            allow_mutable_image: false,
            pull: super::super::provider::ImagePullPolicy::Never,
            allow_mutable_image_set: false,
            pull_set: false,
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

        let allowed_paths: &[&str] = if cfg!(windows) {
            &[r"C:\data", r"C:\workspace\sub"]
        } else {
            &[
                "/var/data",
                "/tmp/project",
                "/workspace/sub",
                "/projects/app",
            ]
        };
        for allowed in allowed_paths {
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

    #[test]
    fn vm_template_and_config_file_validation() {
        use super::super::config::EnvironmentConfigFile;

        let valid_hash = "a".repeat(64);
        let valid_json = format!(
            r#"{{
                "name": "vm-dev",
                "provider": "vz",
                "image": "sha256:{valid_hash}",
                "cpus": 1,
                "memory_bytes": 536870912,
                "rootfs": "writable",
                "disk_bytes": 1073741824
            }}"#
        );
        let valid: EnvironmentTemplateConfig = serde_json::from_str(&valid_json).unwrap();
        valid.validate().unwrap();

        let valid_ro_json = format!(
            r#"{{
                "name": "vm-ro",
                "provider": "hcs",
                "image": "sha256:{valid_hash}",
                "cpus": 1,
                "memory_bytes": 536870912,
                "rootfs": "read-only"
            }}"#
        );
        let valid_ro: EnvironmentTemplateConfig = serde_json::from_str(&valid_ro_json).unwrap();
        valid_ro.validate().unwrap();

        // Bad image
        let bad_img: EnvironmentTemplateConfig = serde_json::from_str(
            &valid_json.replace(&format!("sha256:{valid_hash}"), "alpine:3.21"),
        )
        .unwrap();
        assert!(bad_img.validate().is_err());

        // allow_mutable_image: false still rejected when explicitly present
        let mut_false =
            valid_json.replace(r#""cpus": 1"#, r#""allow_mutable_image": false, "cpus": 1"#);
        let mut_tpl: EnvironmentTemplateConfig = serde_json::from_str(&mut_false).unwrap();
        assert!(mut_tpl.validate().is_err());

        // pull: "never" still rejected when explicitly present
        let pull_never = valid_json.replace(r#""cpus": 1"#, r#""pull": "never", "cpus": 1"#);
        let pull_tpl: EnvironmentTemplateConfig = serde_json::from_str(&pull_never).unwrap();
        assert!(pull_tpl.validate().is_err());

        // Bad cpus (0 or > logical_cpus)
        let zero_cpus: EnvironmentTemplateConfig =
            serde_json::from_str(&valid_json.replace(r#""cpus": 1"#, r#""cpus": 0"#)).unwrap();
        assert!(zero_cpus.validate().is_err());
        let too_many_cpus: EnvironmentTemplateConfig =
            serde_json::from_str(&valid_json.replace(r#""cpus": 1"#, r#""cpus": 999999"#)).unwrap();
        assert!(too_many_cpus.validate().is_err());

        // Bad memory_bytes (< 512 MiB or not multiple of 1 MiB)
        let small_mem: EnvironmentTemplateConfig =
            serde_json::from_str(&valid_json.replace("536870912", "268435456")).unwrap();
        assert!(small_mem.validate().is_err());
        let unaligned_mem: EnvironmentTemplateConfig =
            serde_json::from_str(&valid_json.replace("536870912", "536870913")).unwrap();
        assert!(unaligned_mem.validate().is_err());

        // writable without disk_bytes
        let writable_no_disk: EnvironmentTemplateConfig =
            serde_json::from_str(&valid_json.replace(
                r#",
                "disk_bytes": 1073741824"#,
                "",
            ))
            .unwrap();
        assert!(writable_no_disk.validate().is_err());

        // read-only with disk_bytes
        let ro_with_disk: EnvironmentTemplateConfig = serde_json::from_str(
            &valid_ro_json.replace(r#""read-only""#, r#""read-only", "disk_bytes": 1024"#),
        )
        .unwrap();
        assert!(ro_with_disk.validate().is_err());

        // vm_kit_override_sha256 validation
        let good_cfg = EnvironmentConfigFile {
            vm_kit_override_sha256: Some(valid_hash),
            ..EnvironmentConfigFile::default()
        };
        good_cfg.validate().unwrap();
        let bad_cfg = EnvironmentConfigFile {
            vm_kit_override_sha256: Some("not-hex".to_owned()),
            ..EnvironmentConfigFile::default()
        };
        assert!(bad_cfg.validate().is_err());
    }

    #[derive(Clone)]
    struct SlowVmProvider {
        id: String,
        active_creating: Arc<std::sync::atomic::AtomicUsize>,
        max_creating_seen: Arc<std::sync::atomic::AtomicUsize>,
        gate: Arc<Notify>,
        shares_supported: bool,
        survives_restart: bool,
        overhead_bytes: u64,
        existing_records: Arc<Mutex<Vec<EnvironmentRecord>>>,
        remove_lock_held: Arc<std::sync::atomic::AtomicBool>,
    }

    impl SlowVmProvider {
        fn new(id: &str) -> Self {
            Self {
                id: id.to_owned(),
                active_creating: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
                max_creating_seen: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
                gate: Arc::new(Notify::new()),
                shares_supported: true,
                survives_restart: true,
                overhead_bytes: super::super::config::VM_MEMORY_OVERHEAD_BYTES,
                existing_records: Arc::new(Mutex::new(Vec::new())),
                remove_lock_held: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            }
        }
    }

    impl EnvironmentProvider for SlowVmProvider {
        fn id(&self) -> &str {
            &self.id
        }

        fn survives_restart(&self) -> bool {
            self.survives_restart
        }

        fn memory_overhead_bytes(&self) -> u64 {
            self.overhead_bytes
        }

        fn probe<'a>(&'a self, _template: &'a EnvironmentTemplate) -> BoxFuture<'a, ProbeReport> {
            let survives = self.survives_restart;
            let shares = self.shares_supported;
            Box::pin(async move {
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
                .with_survives_restart(survives)
                .with_shares_supported(shares)
            })
        }

        fn create(
            &self,
            spec: EnvironmentSpec,
        ) -> BoxFuture<'_, Result<Box<dyn EnvironmentHandle>>> {
            let active = Arc::clone(&self.active_creating);
            let max_seen = Arc::clone(&self.max_creating_seen);
            let gate = Arc::clone(&self.gate);
            Box::pin(async move {
                let cur = active.fetch_add(1, Ordering::SeqCst) + 1;
                max_seen.fetch_max(cur, Ordering::SeqCst);
                gate.notified().await;
                active.fetch_sub(1, Ordering::SeqCst);
                let shares_verified = spec
                    .shares
                    .iter()
                    .map(|s| ShareVerification {
                        host_path: s.host_path.clone(),
                        container_path: s.container_path.clone(),
                        verified: true,
                    })
                    .collect();
                Ok(Box::new(MockHandle {
                    validation: InstanceValidation {
                        checks_run: Vec::new(),
                        shares_verified,
                        guarantees: vec![
                            "env.process_isolation".to_owned(),
                            "env.host_fs_scope".to_owned(),
                            "env.host_ipc_none".to_owned(),
                            "env.network_none".to_owned(),
                        ],
                    },
                    remove_calls: Arc::new(AtomicU64::new(0)),
                    fail_remove_once: Arc::new(std::sync::atomic::AtomicBool::new(false)),
                    lost_notify: Arc::new(Notify::new()),
                }) as Box<dyn EnvironmentHandle>)
            })
        }

        fn existing<'a>(
            &'a self,
            _host_id: &'a str,
        ) -> BoxFuture<'a, Result<Vec<EnvironmentRecord>>> {
            let recs = Arc::clone(&self.existing_records);
            Box::pin(async move { Ok(recs.lock().unwrap().clone()) })
        }

        fn adopt<'a>(
            &'a self,
            _record: &'a EnvironmentRecord,
        ) -> BoxFuture<'a, Result<Box<dyn EnvironmentHandle>>> {
            Box::pin(async {
                Err(Error::ExecutionFailed {
                    reason: "adopt not supported".to_owned(),
                })
            })
        }

        fn remove_unadopted<'a>(
            &'a self,
            record: &'a EnvironmentRecord,
        ) -> BoxFuture<'a, Result<()>> {
            let recs = Arc::clone(&self.existing_records);
            let lock_held = Arc::clone(&self.remove_lock_held);
            let id = record.environment_id.clone();
            Box::pin(async move {
                if lock_held.load(Ordering::SeqCst) {
                    return Err(Error::ExecutionFailed {
                        reason: "environment_adopt_failed: lock held".to_owned(),
                    });
                }
                recs.lock().unwrap().retain(|r| r.environment_id != id);
                Ok(())
            })
        }
    }

    #[tokio::test]
    async fn max_environments_creating_caps_session_and_queues_host_managed() {
        let sessions = SessionStore::new();
        let sid = SessionId("s_1".into());
        sessions
            .open(
                sid.clone(),
                None,
                EnforcementTier::KernelLsm,
                CapabilitySet::from_wire(&[Capability("environment.create(dev)".into())]).unwrap(),
                CapToken::generate().unwrap(),
            )
            .unwrap();

        let policy = EnvironmentPolicy {
            environment_templates: vec![base_template("dev", vec![])],
            max_environments: 16,
            max_environments_per_root_session: 16,
            max_environments_creating: 4,
            max_environment_cpus_total: 64,
            max_environment_memory_bytes_total: 64 * 1024 * 1024 * 1024,
            environment_create_rate_per_minute: 100,
            ..EnvironmentPolicy::default()
        };
        let registry = EnvironmentRegistry::new(sessions.clone(), policy);
        let provider = Arc::new(SlowVmProvider::new("mock"));
        registry.register_provider(provider.clone()).unwrap();

        for _ in 0..4 {
            let r = registry
                .create_environment(&sid, "dev", &[], None, None)
                .await
                .unwrap();
            assert_eq!(r.state, EnvironmentState::Creating);
        }
        // 5th session create fails with max_environments_creating
        let err = registry
            .create_environment(&sid, "dev", &[], None, None)
            .await
            .unwrap_err();
        assert!(
            matches!(&err, Error::ResourceLimit { limit, .. } if limit == "max_environments_creating"),
            "unexpected err: {err:?}"
        );

        // Release the 4 session creates
        tokio::task::yield_now().await;
        provider.gate.notify_waiters();
        tokio::time::sleep(Duration::from_millis(50)).await;

        // 6 host-managed envs all start with at most 4 concurrent
        provider.max_creating_seen.store(0, Ordering::SeqCst);
        let host_envs: Vec<HostEnvironmentConfig> = (0..6)
            .map(|i| HostEnvironmentConfig {
                id: format!("host-{i}"),
                template: "dev".to_owned(),
                capabilities: Vec::new(),
            })
            .collect();
        registry.set_policy(EnvironmentPolicy {
            environment_templates: vec![base_template("dev", vec![])],
            host_environments: host_envs,
            max_environments: 16,
            max_environments_per_root_session: 16,
            max_environments_creating: 4,
            max_environment_cpus_total: 64,
            max_environment_memory_bytes_total: 64 * 1024 * 1024 * 1024,
            environment_create_rate_per_minute: 100,
            ..EnvironmentPolicy::default()
        });
        registry
            .startup_reconcile("h1", false, &HashSet::new())
            .await
            .expect("startup_reconcile");
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(provider.max_creating_seen.load(Ordering::SeqCst) <= 4);

        // Unblock batches until all 6 finish
        for _ in 0..4 {
            provider.gate.notify_waiters();
            tokio::time::sleep(Duration::from_millis(30)).await;
        }
        let obs_sid = SessionId("s_obs".into());
        let obs_caps: Vec<Capability> = (0..6)
            .map(|i| Capability(format!("environment.observe(host-{i})")))
            .collect();
        sessions
            .open(
                obs_sid.clone(),
                None,
                EnforcementTier::KernelLsm,
                CapabilitySet::from_wire(&obs_caps).unwrap(),
                CapToken::generate().unwrap(),
            )
            .unwrap();
        for i in 0..6 {
            let rep = registry
                .status(&obs_sid, &format!("host-{i}"), None)
                .await
                .unwrap();
            assert_eq!(rep.state, EnvironmentState::Running);
        }
    }

    #[tokio::test]
    async fn vm_memory_overhead_counted_against_total_memory_quota() {
        let sessions = SessionStore::new();
        let sid = SessionId("s_mem".into());
        sessions
            .open(
                sid.clone(),
                None,
                EnforcementTier::KernelLsm,
                CapabilitySet::from_wire(&[Capability("environment.create(vm)".into())]).unwrap(),
                CapToken::generate().unwrap(),
            )
            .unwrap();

        let mut tpl = base_template("vm", vec![]);
        tpl.memory_bytes = 512 * 1024 * 1024;
        // Total = 1 GiB + 256 MiB: fits 1 VM (512 + 256 = 768 MiB), rejects 2nd (1536 MiB > 1280 MiB).
        let policy = EnvironmentPolicy {
            environment_templates: vec![tpl],
            max_environment_memory_bytes_total: 1024 * 1024 * 1024 + 256 * 1024 * 1024,
            ..EnvironmentPolicy::default()
        };
        let registry = EnvironmentRegistry::new(sessions, policy);
        let provider = Arc::new(SlowVmProvider::new("mock"));
        registry.register_provider(provider.clone()).unwrap();

        let _r1 = registry
            .create_environment(&sid, "vm", &[], None, None)
            .await
            .unwrap();
        let err = registry
            .create_environment(&sid, "vm", &[], None, None)
            .await
            .unwrap_err();
        assert!(
            matches!(&err, Error::ResourceLimit { limit, .. } if limit == "max_environment_memory_bytes_total"),
            "unexpected err: {err:?}"
        );
        provider.gate.notify_waiters();
    }

    #[test]
    fn reserved_path_by_identity_enforces_state_config_exe_and_parents() {
        use super::super::config::check_reserved_path_by_identity;

        let tmp = tempfile::tempdir().unwrap();
        let parent_dir = tmp.path().join("axp-home");
        let state_root = parent_dir.join("state");
        let state_sub = state_root.join("images");
        let config_dir = tmp.path().join("cfg");
        let exe_dir = tmp.path().join("bin");
        let ok_dir = tmp.path().join("work");
        for d in [&state_sub, &config_dir, &exe_dir, &ok_dir] {
            std::fs::create_dir_all(d).unwrap();
        }

        let policy = EnvironmentPolicy {
            reserved_state_root: Some(state_root.clone()),
            reserved_config_dirs: vec![config_dir.clone()],
            reserved_executable_dir: Some(exe_dir.clone()),
            ..EnvironmentPolicy::default()
        };

        // State root & subdirs & parent denied for read and write
        assert!(matches!(
            check_reserved_path_by_identity(&state_root, false, "oci", &policy),
            Err(Error::EnvironmentPathReserved { .. })
        ));
        assert!(matches!(
            check_reserved_path_by_identity(&state_sub, false, "oci", &policy),
            Err(Error::EnvironmentPathReserved { .. })
        ));
        assert!(matches!(
            check_reserved_path_by_identity(&parent_dir, false, "oci", &policy),
            Err(Error::EnvironmentPathReserved { .. })
        ));

        // Config dir denied for read and write
        assert!(matches!(
            check_reserved_path_by_identity(&config_dir, false, "oci", &policy),
            Err(Error::EnvironmentPathReserved { .. })
        ));

        // Executable dir: read allowed, write denied
        check_reserved_path_by_identity(&exe_dir, false, "oci", &policy).unwrap();
        assert!(matches!(
            check_reserved_path_by_identity(&exe_dir, true, "oci", &policy),
            Err(Error::EnvironmentPathReserved { .. })
        ));

        // Unrelated dir allowed
        check_reserved_path_by_identity(&ok_dir, true, "oci", &policy).unwrap();
    }

    #[tokio::test]
    async fn shares_unsupported_rejects_fs_read_with_cause() {
        let tmp = tempfile::tempdir().unwrap();
        let share_dir = tmp.path().join("proj");
        std::fs::create_dir_all(&share_dir).unwrap();

        let sessions = SessionStore::new();
        let sid = SessionId("s_share".into());
        let cap = Capability(format!("fs.read({})", share_dir.display()));
        sessions
            .open(
                sid.clone(),
                None,
                EnforcementTier::KernelLsm,
                CapabilitySet::from_wire(&[
                    Capability("environment.create(vm)".into()),
                    cap.clone(),
                ])
                .unwrap(),
                CapToken::generate().unwrap(),
            )
            .unwrap();

        let policy = EnvironmentPolicy {
            environment_templates: vec![base_template("vm", vec![cap.clone()])],
            ..EnvironmentPolicy::default()
        };
        let registry = EnvironmentRegistry::new(sessions, policy);
        let mut provider = SlowVmProvider::new("mock");
        provider.shares_supported = false;
        let provider = Arc::new(provider);
        registry.register_provider(provider).unwrap();

        let list = registry.list(&sid).await.unwrap();
        assert_eq!(list.templates.len(), 1);
        assert!(!list.templates[0].shares_supported);

        let err = registry
            .create_environment(&sid, "vm", &[cap], None, None)
            .await
            .unwrap_err();
        assert!(
            matches!(
                &err,
                Error::EnvironmentBackendUnavailable { cause: Some(c), .. }
                    if c == "share_identity_unsupported"
            ),
            "unexpected err: {err:?}"
        );
    }
}
