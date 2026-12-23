//! Embeddable AXP runtime facade.
//!
//! [`AxpRuntime`] composes [`SessionStore`], [`JobStore`], [`JobEngine`],
//! [`ProviderRegistry`], and [`ArtifactStore`] behind a single in-process API
//! without requiring HTTP, JSON-RPC, or wire capability tokens.

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::sync::{
    Arc, Mutex, MutexGuard, RwLock,
    atomic::{AtomicU64, AtomicUsize, Ordering},
};
use std::time::{Duration, SystemTime};

use axp_proto::{
    ApprovalDecision, Capability, CapabilityDetail, ChannelBindingSpec, ChannelCloseReason,
    ChannelCloseResponse, ChannelId, ChannelListResponse, ChannelOpenResponse, ChannelRole,
    ChannelState, ChannelStatusResponse, DescribeBatchResponse, EnforcementTier, EnvironmentState,
    IndexResponse, JobAttachRequest, JobCancelRequest, JobCancelResponse, JobId, JobPayload,
    JobRespondRequest, JobRespondResponse, JobStartRequest, JobStartResponse, JobStatusRequest,
    JobStatusResponse, LeaseAcquireResponse, LeaseActor, LeaseId, LeaseMode, LeaseReleaseResponse,
    LeaseRenewResponse, ResourceRef, SessionId, StateListResponse, StateReadBatchResponse,
    StateReadResponse,
};
use tokio::sync::Notify;

use crate::{
    ArtifactStore, AuditEvent, BoundEnvironmentContext, CHANNEL_STATE_URI_PREFIX, CapToken,
    CapabilitySet, ChannelAttachment, ChannelLimitsPolicy, ChannelRegistry, Error, HostStateStore,
    JobEngine, JobEventStream, JobLogStream, JobStore, Provider, ProviderRegistry, Result,
    RuntimeCapability, SessionOptions, SessionStore, StateUriFilter, TerminalScreenStore,
    Workspace, builtin_registry,
    environment::{
        ENVIRONMENT_STATE_URI_PREFIX, EnvironmentPolicy, EnvironmentRegistry, parse_environment_uri,
    },
    parse_channel_state_uri, parse_lease_uri,
};

mod durable_restore;

pub use durable_restore::{RestorePolicy, RestoredState};

const MAX_DESCRIBE_BATCH_NAMES: usize = 50;
/// Maximum number of state URIs accepted by [`AxpRuntime::read_state_batch`].
pub const MAX_STATE_READ_BATCH_URIS: usize = 50;
/// Maximum byte length accepted for a job or channel `idempotency_key`.
pub const MAX_IDEMPOTENCY_KEY_BYTES: usize = 256;
/// Default maximum number of idempotency keys retained per session (jobs and channels each).
pub const DEFAULT_MAX_IDEMPOTENCY_KEYS_PER_SESSION: usize = 1_024;

struct BoundedIdempotencyMap<V> {
    entries: HashMap<(SessionId, String), V>,
    counts_by_session: HashMap<SessionId, usize>,
}

impl<V> Default for BoundedIdempotencyMap<V> {
    fn default() -> Self {
        Self {
            entries: HashMap::new(),
            counts_by_session: HashMap::new(),
        }
    }
}

impl<V> BoundedIdempotencyMap<V> {
    fn new() -> Self {
        Self::default()
    }

    fn get(&self, key: &(SessionId, String)) -> Option<&V> {
        self.entries.get(key)
    }

    fn get_mut(&mut self, key: &(SessionId, String)) -> Option<&mut V> {
        self.entries.get_mut(key)
    }

    #[cfg(test)]
    fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    fn session_count(&self, session_id: &SessionId) -> usize {
        self.counts_by_session.get(session_id).copied().unwrap_or(0)
    }

    fn insert_if_absent(&mut self, key: (SessionId, String), value: V) -> bool {
        use std::collections::hash_map::Entry;
        let session_id = key.0.clone();
        match self.entries.entry(key) {
            Entry::Vacant(slot) => {
                slot.insert(value);
                *self.counts_by_session.entry(session_id).or_insert(0) += 1;
                true
            }
            Entry::Occupied(_) => false,
        }
    }

    fn insert_replace(&mut self, key: (SessionId, String), value: V) {
        use std::collections::hash_map::Entry;
        let session_id = key.0.clone();
        match self.entries.entry(key) {
            Entry::Vacant(slot) => {
                slot.insert(value);
                *self.counts_by_session.entry(session_id).or_insert(0) += 1;
            }
            Entry::Occupied(mut slot) => {
                slot.insert(value);
            }
        }
    }

    fn remove_entry(&mut self, key: &(SessionId, String)) -> Option<V> {
        let removed = self.entries.remove(key)?;
        if let Some(count) = self.counts_by_session.get_mut(&key.0) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                self.counts_by_session.remove(&key.0);
            }
        }
        Some(removed)
    }

    fn purge_session(&mut self, session_id: &SessionId, mut on_remove: impl FnMut(&V)) {
        self.entries.retain(|(sid, _), entry| {
            if sid == session_id {
                on_remove(entry);
                false
            } else {
                true
            }
        });
        self.counts_by_session.remove(session_id);
    }
}

enum IdempotencyEntry {
    Pending(Arc<Notify>, String),
    Ready(JobId, String),
}

type IdempotencyMap = BoundedIdempotencyMap<IdempotencyEntry>;

/// Refuses the catch-all tier that response types use for a newer server.
///
/// An embedder skips the JSON layer, so this check stands in for the request parser.
fn refuse_unknown_tier(tier: EnforcementTier) -> Result<()> {
    if tier == EnforcementTier::Unknown {
        return Err(Error::InvalidParams {
            reason: "unknown variant `unknown`, expected one of `kernel-lsm`, `container`, \
                     `process-token`, `dev-none`"
                .to_owned(),
        });
    }
    Ok(())
}

fn lock_idempotency(mutex: &Mutex<IdempotencyMap>) -> MutexGuard<'_, IdempotencyMap> {
    mutex.lock().unwrap_or_else(|p| p.into_inner())
}

struct PendingGuard<'a> {
    idempotency: &'a Mutex<IdempotencyMap>,
    key: (SessionId, String),
    notify: Arc<Notify>,
    armed: bool,
}

impl Drop for PendingGuard<'_> {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        let should_remove = {
            let mut map = lock_idempotency(self.idempotency);
            let should_remove = matches!(
                map.get(&self.key),
                Some(IdempotencyEntry::Pending(current, _))
                    if Arc::ptr_eq(current, &self.notify)
            );
            if should_remove {
                map.remove_entry(&self.key);
            }
            should_remove
        };
        if should_remove {
            self.notify.notify_waiters();
        }
    }
}

enum ChannelIdempotencyEntry {
    Pending(Arc<Notify>, String),
    Ready(Box<ChannelOpenResponse>, String),
}

type ChannelIdempotencyMap = BoundedIdempotencyMap<ChannelIdempotencyEntry>;

fn lock_channel_idempotency(
    mutex: &Mutex<ChannelIdempotencyMap>,
) -> MutexGuard<'_, ChannelIdempotencyMap> {
    mutex.lock().unwrap_or_else(|p| p.into_inner())
}

struct ChannelPendingGuard<'a> {
    idempotency: &'a Mutex<ChannelIdempotencyMap>,
    key: (SessionId, String),
    notify: Arc<Notify>,
    armed: bool,
}

impl Drop for ChannelPendingGuard<'_> {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        let should_remove = {
            let mut map = lock_channel_idempotency(self.idempotency);
            let should_remove = matches!(
                map.get(&self.key),
                Some(ChannelIdempotencyEntry::Pending(current, _))
                    if Arc::ptr_eq(current, &self.notify)
            );
            if should_remove {
                map.remove_entry(&self.key);
            }
            should_remove
        };
        if should_remove {
            self.notify.notify_waiters();
        }
    }
}

/// Result of delegating an attenuated child session.
#[derive(Debug)]
pub struct DelegatedSession {
    pub session_id: SessionId,
    pub granted_tier: EnforcementTier,
    pub cap_token: CapToken,
    pub resources: Vec<axp_proto::ResourceRef>,
    pub grants: Vec<axp_proto::GrantReport>,
}

/// Embeddable runtime owning session, job, provider, and artifact state.
///
/// Cheap to clone — all clones share the same underlying stores and engine.
#[derive(Clone)]
pub struct AxpRuntime {
    sessions: SessionStore,
    jobs: JobStore,
    engine: JobEngine,
    registry: Arc<RwLock<ProviderRegistry>>,
    artifacts: ArtifactStore,
    state: HostStateStore,
    channels: ChannelRegistry,
    environments: EnvironmentRegistry,
    terminal_screens: Arc<TerminalScreenStore>,
    egress_policy: Arc<RwLock<crate::EgressPolicy>>,
    egress_state: Arc<crate::EgressRuntimeState>,
    session_counter: Arc<AtomicU64>,
    idempotency: Arc<Mutex<IdempotencyMap>>,
    channel_idempotency: Arc<Mutex<ChannelIdempotencyMap>>,
    max_idempotency_keys_per_session: Arc<AtomicUsize>,
    /// What the environment hooks act on. The hooks hold it weakly: the
    /// environment registry is reachable from the engine and the channel
    /// registry, so a strong reference would keep the runtime alive forever.
    hook_targets: Arc<HookTargets>,
    /// Abort handles for background session-expiry timers so [`Self::shutdown`]
    /// releases runtime clones (and any durable store lock) immediately.
    expiry_tasks: Arc<Mutex<Vec<tokio::task::AbortHandle>>>,
}

/// The parts of a runtime that environment hooks stop or close.
struct HookTargets {
    engine: RwLock<JobEngine>,
    channels: ChannelRegistry,
}

impl std::fmt::Debug for HookTargets {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HookTargets").finish_non_exhaustive()
    }
}

impl AxpRuntime {
    /// Create a runtime pre-populated with [`builtin_registry()`].
    pub fn new() -> Self {
        Self::with_registry(builtin_registry())
    }

    /// Create a runtime backed by a caller-supplied [`ProviderRegistry`].
    pub fn with_registry(registry: ProviderRegistry) -> Self {
        let sessions = SessionStore::new();
        let jobs = JobStore::new();
        let registry = Arc::new(RwLock::new(registry));
        let artifacts = ArtifactStore::new();
        let state = HostStateStore::new();
        let channels = ChannelRegistry::new(sessions.clone(), ChannelLimitsPolicy::default());
        channels.set_state_store(state.clone());
        state.register_provider("channel_leases", Arc::new(channels.lease_state_provider()));
        let terminal_screens = Arc::new(TerminalScreenStore::new(state.clone()));
        state.register_provider("terminal_screens", terminal_screens.clone());
        channels.set_terminal_screens(Arc::clone(&terminal_screens));

        {
            let screens = Arc::clone(&terminal_screens);
            let owner_lookup = channels.weak_owner_lookup();
            let sessions_ref = sessions.clone();
            channels.set_open_hook(Some(Arc::new(move |channel_id, kind, cols, rows| {
                if kind != "terminal" {
                    return;
                }
                let Some(owner_id) = owner_lookup(channel_id) else {
                    return;
                };
                let should_register = sessions_ref.get(&owner_id).is_some_and(|handle| {
                    let guard = handle.read().unwrap_or_else(|p| p.into_inner());
                    guard.has_profile(axp_proto::PROFILE_TERMINAL)
                        && guard.has_profile(axp_proto::PROFILE_STATE)
                });
                if should_register {
                    screens.register(channel_id, cols, rows);
                }
            })));
        }
        {
            let screens = Arc::clone(&terminal_screens);
            channels.set_down_chunk_hook(Some(Arc::new(move |channel_id, seq, bytes| {
                screens.on_down_chunk(channel_id, seq, bytes);
            })));
        }
        {
            let screens = Arc::clone(&terminal_screens);
            channels.set_resize_hook(Some(Arc::new(move |channel_id, cols, rows| {
                screens.on_resize(channel_id, cols, rows);
            })));
        }
        {
            let screens = Arc::clone(&terminal_screens);
            channels.set_close_hook(Some(Arc::new(move |channel_id| {
                screens.remove(channel_id);
            })));
        }

        let default_egress_policy = crate::EgressPolicy::default();
        let soft_nofile = axp_sandbox::raise_nofile_soft_limit().or(Some(1024));
        let egress_state = Arc::new(crate::EgressRuntimeState::with_soft_nofile(
            &default_egress_policy,
            soft_nofile,
        ));
        let environments = EnvironmentRegistry::new(sessions.clone(), EnvironmentPolicy::default());
        environments.set_state_store(&state);
        environments.set_egress_config(
            default_egress_policy.clone(),
            Arc::clone(&egress_state),
            egress_state.resolver(),
        );
        let egress_policy = Arc::new(RwLock::new(default_egress_policy));
        channels.set_egress_state(Arc::clone(&egress_state));
        channels.set_environments(environments.clone());

        let engine = JobEngine::new(sessions.clone(), jobs.clone(), Arc::clone(&registry))
            .with_artifacts(artifacts.clone())
            .with_egress_policy(Arc::clone(&egress_policy))
            .with_egress_state(Arc::clone(&egress_state))
            .with_environments(environments.clone());
        #[cfg(windows)]
        channels.set_windows_sandboxes(engine.windows_sandboxes());

        let hook_targets = Arc::new(HookTargets {
            engine: RwLock::new(engine.clone()),
            channels: channels.clone(),
        });
        {
            let targets = Arc::downgrade(&hook_targets);
            environments.set_jobs_hook(Arc::new(move |env_id, generation, mode| {
                if let Some(t) = targets.upgrade() {
                    let engine = t.engine.read().unwrap_or_else(|p| p.into_inner()).clone();
                    engine.stop_jobs_for_environment(env_id, generation, mode);
                }
            }));
        }
        {
            let targets = Arc::downgrade(&hook_targets);
            environments.set_channels_hook(Arc::new(move |env_id, generation, reason| {
                if let Some(t) = targets.upgrade() {
                    t.channels
                        .close_channels_for_environment(env_id, generation, reason);
                }
            }));
        }

        Self {
            sessions,
            jobs,
            engine,
            registry,
            artifacts,
            state,
            channels,
            environments,
            terminal_screens,
            egress_policy,
            egress_state,
            session_counter: Arc::new(AtomicU64::new(1)),
            idempotency: Arc::new(Mutex::new(BoundedIdempotencyMap::new())),
            channel_idempotency: Arc::new(Mutex::new(BoundedIdempotencyMap::new())),
            max_idempotency_keys_per_session: Arc::new(AtomicUsize::new(
                DEFAULT_MAX_IDEMPOTENCY_KEYS_PER_SESSION,
            )),
            hook_targets,
            expiry_tasks: Arc::new(Mutex::new(Vec::new())),
        }
    }

    /// Replace the runtime's [`ArtifactStore`] (e.g. with a disk-backed or custom backend)
    /// before serving or starting jobs.
    #[must_use]
    pub fn with_artifacts(mut self, artifacts: ArtifactStore) -> Self {
        // Swap the store only: the engine keeps its config and every handle
        // it shares with earlier clones, such as the job id counter.
        self.engine = self.engine.with_artifacts(artifacts.clone());
        self.sync_hook_engine();
        self.artifacts = artifacts;
        self
    }

    /// Configure the runtime's [`ChannelLimitsPolicy`] (builder form).
    #[must_use]
    pub fn with_channel_policy(self, policy: ChannelLimitsPolicy) -> Self {
        self.channels.set_policy(policy);
        self
    }

    /// Configure capabilities whose matching jobs require pre-spawn approval
    /// (`axp serve --approve <CAP>`).
    pub fn set_approve_capabilities(&self, caps: CapabilitySet) {
        self.engine.set_approve_capabilities(caps);
    }

    /// Set the resource limits applied to every sandboxed job and terminal
    /// (`axp serve --job-limit`).
    pub fn set_job_limits(&self, limits: axp_sandbox::ResourceLimits) {
        self.engine.set_job_limits(limits);
        self.channels.set_job_limits(limits);
    }

    /// Builder form of [`Self::set_approve_capabilities`].
    #[must_use]
    pub fn with_approve_capabilities(self, caps: CapabilitySet) -> Self {
        self.set_approve_capabilities(caps);
        self
    }

    /// Replace the runtime's active [`ChannelLimitsPolicy`] for newly opened channels.
    pub fn set_channel_policy(&self, policy: ChannelLimitsPolicy) {
        self.channels.set_policy(policy);
    }

    /// Configure the maximum number of idempotency keys retained per session
    /// for jobs and channels independently (builder form).
    ///
    /// Values less than `1` are clamped to `1`.
    #[must_use]
    pub fn with_max_idempotency_keys_per_session(self, max: usize) -> Self {
        self.set_max_idempotency_keys_per_session(max);
        self
    }

    /// Update the maximum number of idempotency keys retained per session
    /// for jobs and channels independently.
    ///
    /// Values less than `1` are clamped to `1`.
    pub fn set_max_idempotency_keys_per_session(&self, max: usize) {
        self.max_idempotency_keys_per_session
            .store(max.max(1), Ordering::Relaxed);
    }

    /// Configure the maximum number of finished jobs retained per session (builder form).
    ///
    /// A value of `0` disables finished-job retention.
    #[must_use]
    pub fn with_max_retained_jobs_per_session(self, max: usize) -> Self {
        self.set_max_retained_jobs_per_session(max);
        self
    }

    /// Update the maximum number of finished jobs retained per session.
    ///
    /// A value of `0` disables finished-job retention.
    pub fn set_max_retained_jobs_per_session(&self, max: usize) {
        self.engine.set_max_retained_jobs_per_session(max);
    }

    /// Configure the maximum number of open sessions tracked by this runtime (builder form).
    ///
    /// Values less than `1` are clamped to `1`.
    #[must_use]
    pub fn with_max_sessions(self, max: usize) -> Self {
        self.sessions.set_max_sessions(max);
        self
    }

    /// Validate and replace the runtime's active [`ChannelLimitsPolicy`] for newly opened channels.
    pub fn try_set_channel_policy(&self, policy: ChannelLimitsPolicy) -> Result<()> {
        self.channels.try_set_policy(policy)
    }

    /// Configure the runtime's [`EgressPolicy`](crate::EgressPolicy) (builder form).
    #[must_use]
    pub fn with_egress_policy(self, policy: crate::EgressPolicy) -> Self {
        self.set_egress_policy(policy);
        self
    }

    /// Read a snapshot of the runtime's active [`EgressPolicy`](crate::EgressPolicy).
    pub fn egress_policy(&self) -> crate::EgressPolicy {
        self.egress_policy
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }

    /// Replace the runtime's active [`EgressPolicy`](crate::EgressPolicy).
    pub fn set_egress_policy(&self, policy: crate::EgressPolicy) {
        self.egress_state.update_policy(&policy);
        self.channels.set_egress_policy(policy.clone());
        self.environments.set_egress_config(
            policy.clone(),
            Arc::clone(&self.egress_state),
            self.egress_state.resolver(),
        );
        *self
            .egress_policy
            .write()
            .unwrap_or_else(|p| p.into_inner()) = policy;
    }

    /// Borrow the runtime's [`EgressRuntimeState`](crate::EgressRuntimeState).
    pub fn egress_state(&self) -> &Arc<crate::EgressRuntimeState> {
        &self.egress_state
    }

    /// Replace the runtime's [`EgressRuntimeState`](crate::EgressRuntimeState) (builder form).
    #[must_use]
    pub fn with_egress_state(mut self, state: Arc<crate::EgressRuntimeState>) -> Self {
        self.channels.set_egress_state(Arc::clone(&state));
        self.environments.set_egress_config(
            self.egress_policy(),
            Arc::clone(&state),
            state.resolver(),
        );
        self.engine = self.engine.with_egress_state(Arc::clone(&state));
        self.sync_hook_engine();
        self.egress_state = state;
        self
    }

    /// Set the wall-clock limit of one job. `None` removes the limit.
    #[must_use]
    pub fn with_job_timeout(mut self, timeout: Option<std::time::Duration>) -> Self {
        self.engine = self.engine.clone().with_job_timeout(timeout);
        self.sync_hook_engine();
        self
    }

    /// Configure the maximum number of objects walked during a Windows ACL grant.
    #[must_use]
    pub fn with_max_grant_walk_objects(mut self, max: usize) -> Self {
        self.set_max_grant_walk_objects(max);
        self
    }

    /// Set the maximum number of objects walked during a Windows ACL grant.
    pub fn set_max_grant_walk_objects(&mut self, max: usize) {
        self.engine.set_max_grant_walk_objects(max);
        self.sync_hook_engine();
    }

    /// Configure additional reserved directories for Windows ACL grants.
    #[must_use]
    pub fn with_reserved_extra_dirs(mut self, dirs: Vec<std::path::PathBuf>) -> Self {
        self.set_reserved_extra_dirs(dirs);
        self
    }

    /// Set additional reserved directories for Windows ACL grants.
    pub fn set_reserved_extra_dirs(&mut self, dirs: Vec<std::path::PathBuf>) {
        self.engine.set_reserved_extra_dirs(dirs);
        self.sync_hook_engine();
    }

    /// Point the environment hooks at the current engine.
    fn sync_hook_engine(&self) {
        *self
            .hook_targets
            .engine
            .write()
            .unwrap_or_else(|p| p.into_inner()) = self.engine.clone();
    }

    /// Initialize the Windows sandbox startup probe and orphan sweep.
    ///
    /// No-op on non-Windows hosts.
    pub async fn init_windows_sandbox(
        &self,
        mode: axp_sandbox::WindowsAppContainerMode,
        durable_host: bool,
        restored_session_ids: &std::collections::BTreeSet<String>,
    ) {
        #[cfg(target_os = "windows")]
        {
            let (_axp_root, _journal_dir, state_root) =
                match axp_sandbox::windows::journal::default_axp_dirs() {
                    Ok(dirs) => dirs,
                    Err(err) => {
                        axp_sandbox::windows::log_line(&format!(
                            "Windows sandbox startup skipped: cannot find the state directory: {err}"
                        ));
                        return;
                    }
                };
            crate::windows_host::update_windows_host_config(|cfg| cfg.durable_host = durable_host);
            let host = crate::windows_host::windows_host_config();
            let mut dirs = vec![state_root];
            dirs.extend(host.reserved_extra_dirs.iter().cloned());
            let (probe_mode, restored_profiles) =
                axp_sandbox::windows::init_windows_sandbox_restoring(
                    mode,
                    &host.host_id,
                    &dirs,
                    durable_host,
                    restored_session_ids,
                )
                .await;
            self.engine
                .adopt_restored_windows_sessions(restored_profiles)
                .await;
            axp_sandbox::windows::log_line(&format!(
                "Windows sandbox startup finished: mode {probe_mode:?}"
            ));
        }
        #[cfg(not(target_os = "windows"))]
        {
            let _ = (mode, durable_host, restored_session_ids);
        }
    }

    /// Query outbound egress enforcement availability for `tier` (RFC 0005 §§1, 7, 8).
    pub async fn egress_availability(&self, tier: EnforcementTier) -> crate::EgressAvailability {
        self.egress_availability_for_session(tier, false).await
    }

    /// Query outbound egress enforcement availability for a session, bypassing
    /// host `probe_egress(Container)` when bound to an environment at `Container` tier.
    pub async fn egress_availability_for_session(
        &self,
        tier: EnforcementTier,
        is_bound_env: bool,
    ) -> crate::EgressAvailability {
        if self.egress_state.is_unavailable() {
            crate::EgressAvailability::DescriptorLimit
        } else if cfg!(target_os = "windows") && tier == EnforcementTier::ProcessToken {
            crate::EgressAvailability::BackendUnavailable
        } else if (is_bound_env && tier == EnforcementTier::Container)
            || axp_sandbox::probe_egress(tier).await
        {
            crate::EgressAvailability::Available
        } else {
            crate::EgressAvailability::BackendUnavailable
        }
    }

    /// Borrow the runtime's [`ChannelRegistry`].
    pub fn channels(&self) -> &ChannelRegistry {
        &self.channels
    }

    /// Borrow the runtime's [`EnvironmentRegistry`].
    pub fn environments(&self) -> &EnvironmentRegistry {
        &self.environments
    }

    /// Borrow the runtime's [`TerminalScreenStore`].
    pub fn terminal_screens(&self) -> &Arc<TerminalScreenStore> {
        &self.terminal_screens
    }

    /// Borrow the runtime's [`SessionStore`].
    pub fn sessions(&self) -> &SessionStore {
        &self.sessions
    }

    /// Borrow the runtime's [`JobStore`].
    pub fn jobs(&self) -> &JobStore {
        &self.jobs
    }

    /// Borrow the runtime's [`JobEngine`].
    pub fn engine(&self) -> &JobEngine {
        &self.engine
    }

    /// Borrow the shared [`ProviderRegistry`] handle.
    pub fn registry(&self) -> &Arc<RwLock<ProviderRegistry>> {
        &self.registry
    }

    /// Borrow the runtime's [`ArtifactStore`].
    pub fn artifacts(&self) -> &ArtifactStore {
        &self.artifacts
    }

    /// Borrow the runtime's [`HostStateStore`].
    pub fn state(&self) -> &HostStateStore {
        &self.state
    }

    /// Borrow the monotonic session-id counter.
    pub fn session_counter(&self) -> &Arc<AtomicU64> {
        &self.session_counter
    }

    /// Register a capability provider with the runtime's registry.
    pub fn register_provider(&self, provider: Arc<dyn Provider>) -> Result<()> {
        let mut reg = self.registry.write().unwrap_or_else(|p| p.into_inner());
        reg.register(provider)
    }

    /// Atomically allocate the next session id formatted as `s_<n>`.
    ///
    /// # Errors
    ///
    /// On a durable host, returns [`Error::DurableState`] when the id cannot
    /// be reserved in the store, so a restart could issue it again.
    pub fn next_session_id(&self) -> Result<SessionId> {
        let n = self.session_counter.fetch_add(1, Ordering::Relaxed);
        self.sessions
            .note_issued_id(crate::durable::IdKind::Session, n)?;
        Ok(SessionId(format!("s_{n}")))
    }

    /// Open a new session optionally scoped to `workspace`, returning its id and minted [`CapToken`].
    pub fn open_session(
        &self,
        workspace: Option<Workspace>,
        tier: EnforcementTier,
        capabilities: CapabilitySet,
        mut options: SessionOptions,
    ) -> Result<(SessionId, CapToken)> {
        refuse_unknown_tier(tier)?;
        crate::session::require_supported_protocol_version(&options.protocol_version)?;
        let capabilities = capabilities.resolve_workspace(workspace.as_ref())?;
        if let Some(durable) = self.sessions.durable() {
            crate::capability::check_grants_against_state_dir(
                &capabilities,
                workspace.as_ref(),
                options.opaque_workspace,
                durable.dir(),
            )?;
        }

        let env_refs: Vec<&ResourceRef> = options
            .resources
            .iter()
            .filter(|r| r.kind == "environment")
            .collect();
        if !env_refs.is_empty() {
            if !options
                .negotiated_profiles
                .contains_key(axp_proto::PROFILE_ENVIRONMENT)
            {
                return Err(Error::ResourceKindUnsupported {
                    kind: "environment".to_owned(),
                });
            }
            if env_refs.len() > 1 {
                return Err(Error::resource_limit(
                    "max_environments_per_session",
                    "a session may bind at most one environment",
                ));
            }
            let env_id = &env_refs[0].id;
            let snap = self.environments.get_environment_binding_snapshot(env_id)?;
            if !snap.host_managed {
                return Err(Error::EnvironmentNotFound {
                    environment_id: env_id.clone(),
                });
            }
            let can_observe =
                capabilities.permits(&RuntimeCapability::EnvironmentObserve(env_id.clone()));
            if !capabilities.permits(&RuntimeCapability::EnvironmentBind(env_id.clone())) {
                if !can_observe {
                    return Err(Error::EnvironmentNotFound {
                        environment_id: env_id.clone(),
                    });
                }
                return Err(Error::CapabilityDenied {
                    required: format!("environment.bind({env_id})"),
                });
            }
            match snap.state {
                EnvironmentState::Running => {}
                EnvironmentState::Creating => {
                    return Err(Error::EnvironmentNotReady {
                        environment_id: env_id.clone(),
                    });
                }
                EnvironmentState::Failed
                | EnvironmentState::Removing
                | EnvironmentState::Removed => {
                    return Err(Error::ResourceUnavailable {
                        reason: format!("environment `{env_id}` is in state {:?}", snap.state),
                    });
                }
            }
            if tier != snap.tier {
                return Err(Error::EnvironmentTierMismatch {
                    requested: tier,
                    environment: snap.tier,
                });
            }
            self.environments.check_binding_invariant_for_caps(
                env_id,
                can_observe,
                &capabilities,
                workspace.as_ref(),
            )?;
            options.bound_environment = Some((env_id.clone(), snap.generation));
        }

        let max_sessions = self.sessions.max_sessions();
        if self.sessions.len() >= max_sessions {
            return Err(Error::resource_limit(
                "max_sessions",
                format!("maximum open sessions ({max_sessions}) reached"),
            ));
        }

        let cap_token = CapToken::generate()?;
        let id = self.next_session_id()?;
        self.sessions.open_with_options(
            id.clone(),
            workspace,
            tier,
            capabilities,
            cap_token.clone(),
            options,
        )?;
        Ok((id, cap_token))
    }

    /// Delegate an attenuated child session linked to `parent_id`.
    ///
    /// Empty `capabilities` produces [`CapabilitySet::default()`] (least privilege).
    /// Setting `allow_in_process_providers == Some(true)` when the parent disallows
    /// in-process providers fails with [`Error::CapabilityDenied`]. Child expiration
    /// is capped by the parent's `expires_at`.
    pub fn delegate_session(
        &self,
        parent_id: &SessionId,
        capabilities: &[Capability],
        ttl_secs: Option<u64>,
        allow_in_process_providers: Option<bool>,
    ) -> Result<(SessionId, EnforcementTier, CapToken)> {
        let delegated = self.delegate_session_with_resources(
            parent_id,
            capabilities,
            None,
            ttl_secs,
            allow_in_process_providers,
            true,
        )?;
        Ok((
            delegated.session_id,
            delegated.granted_tier,
            delegated.cap_token,
        ))
    }

    /// Delegate an attenuated child session linked to `parent_session_id` with optional
    /// resource attenuation (protocol `0.2.0`) and grant evaluation.
    pub fn delegate_session_with_resources(
        &self,
        parent_session_id: &SessionId,
        capabilities: &[Capability],
        resources: Option<&[ResourceRef]>,
        ttl_secs: Option<u64>,
        allow_in_process_providers: Option<bool>,
        enforce_artifact_read_grant: bool,
    ) -> Result<DelegatedSession> {
        let (
            parent_workspace,
            tier,
            parent_caps,
            parent_allow_in_process,
            parent_expires_at,
            parent_idle_timeout,
            parent_protocol_version,
            parent_profiles,
            parent_has_terminal_profile,
            parent_resources,
            parent_opaque_workspace,
            parent_durable,
            parent_extensions,
        ) = {
            let parent = self
                .sessions
                .get(parent_session_id)
                .ok_or_else(|| Error::SessionNotFound(parent_session_id.clone()))?;
            let guard = parent.read().unwrap_or_else(|p| p.into_inner());
            if guard.closing || guard.is_expired() {
                return Err(Error::SessionNotFound(parent_session_id.clone()));
            }
            (
                guard.workspace.clone(),
                guard.tier,
                guard.capabilities.clone(),
                guard.allow_in_process_providers,
                guard.expires_at,
                guard.idle_timeout,
                guard.protocol_version.clone(),
                guard.negotiated_profiles.clone(),
                guard.has_profile(axp_proto::PROFILE_TERMINAL),
                guard.resources.clone(),
                guard.opaque_workspace,
                guard.durable,
                Arc::clone(&guard.extensions),
            )
        };

        let (child_workspace, child_resources) = match resources {
            None => (parent_workspace, parent_resources),
            Some(req_refs) => {
                let has_env_profile = parent_profiles.contains_key(axp_proto::PROFILE_ENVIRONMENT);
                let default_host = parent_resources.first().and_then(|r| r.host.as_deref());
                let mut bound = Vec::with_capacity(req_refs.len());
                for req in req_refs {
                    if req.kind == "environment" && !has_env_profile {
                        return Err(Error::ResourceKindUnsupported {
                            kind: req.kind.clone(),
                        });
                    }
                    let resolved_host = req.host.as_deref().or(default_host);
                    let matched = parent_resources.iter().find(|p| {
                        p.kind == req.kind
                            && p.id == req.id
                            && match (resolved_host, p.host.as_deref()) {
                                (Some(rh), Some(ph)) => rh == ph,
                                (None, None) => true,
                                _ => false,
                            }
                    });
                    if let Some(parent_res) = matched {
                        if !bound.contains(parent_res) {
                            bound.push(parent_res.clone());
                        }
                    } else if req.kind == "environment" {
                        if let Some(host) = req.host.as_deref() {
                            if let Some(dh) = default_host {
                                if host != dh {
                                    return Err(Error::DelegationWidens {
                                        reason: format!(
                                            "resource `{}:{}` targets non-local host `{host}`",
                                            req.kind, req.id
                                        ),
                                        uncovered: None,
                                    });
                                }
                            } else {
                                return Err(Error::DelegationWidens {
                                    reason: format!(
                                        "resource `{}:{}` targets non-local host `{host}`",
                                        req.kind, req.id
                                    ),
                                    uncovered: None,
                                });
                            }
                        }
                        if !self.environments.can_bind(parent_session_id, &req.id) {
                            return Err(Error::EnvironmentNotFound {
                                environment_id: req.id.clone(),
                            });
                        }
                        let mut env_ref = req.clone();
                        if env_ref.host.is_none() {
                            env_ref.host = resolved_host.map(str::to_owned);
                        }
                        if !bound.contains(&env_ref) {
                            bound.push(env_ref);
                        }
                    } else {
                        return Err(Error::DelegationWidens {
                            reason: format!(
                                "resource `{}:{}` is not bound to parent session",
                                req.kind, req.id
                            ),
                            uncovered: None,
                        });
                    }
                }
                let has_workspace = bound.iter().any(|r| r.kind == "workspace");
                let ws = if has_workspace {
                    parent_workspace
                } else {
                    None
                };
                (ws, bound)
            }
        };

        let env_refs: Vec<&ResourceRef> = child_resources
            .iter()
            .filter(|r| r.kind == "environment")
            .collect();
        if env_refs.len() > 1 {
            return Err(Error::resource_limit(
                "max_environments_per_session",
                "a session may bind at most one environment",
            ));
        }

        let child_caps = attenuate_delegated_capabilities(
            capabilities,
            &parent_caps,
            child_workspace.as_ref(),
            parent_has_terminal_profile,
            Some((&self.environments, parent_session_id)),
        )?;
        if let Some(durable) = self.sessions.durable() {
            crate::capability::check_grants_against_state_dir(
                &child_caps,
                child_workspace.as_ref(),
                parent_opaque_workspace,
                durable.dir(),
            )?;
        }

        let (child_tier, child_bound_env, env_snap) = if let Some(env_res) = env_refs.first() {
            if !child_caps.permits(&RuntimeCapability::EnvironmentBind(env_res.id.clone())) {
                return Err(Error::CapabilityDenied {
                    required: format!("environment.bind({})", env_res.id),
                });
            }
            let snap = self
                .environments
                .get_environment_binding_snapshot(&env_res.id)?;
            match snap.state {
                EnvironmentState::Running => {}
                EnvironmentState::Creating => {
                    return Err(Error::EnvironmentNotReady {
                        environment_id: env_res.id.clone(),
                    });
                }
                EnvironmentState::Failed
                | EnvironmentState::Removing
                | EnvironmentState::Removed => {
                    return Err(Error::ResourceUnavailable {
                        reason: format!(
                            "environment `{}` is in state {:?}",
                            env_res.id, snap.state
                        ),
                    });
                }
            }
            self.environments.check_binding_invariant(
                &env_res.id,
                parent_session_id,
                &child_caps,
                child_workspace.as_ref(),
            )?;
            let binding = (env_res.id.clone(), snap.generation);
            (snap.tier, Some(binding), Some(snap))
        } else {
            (tier, None, None)
        };
        refuse_unknown_tier(child_tier)?;
        // RFC 0003 §4: instance-scoped channel grants require the named channel
        // to be reachable from the parent when the grant is issued.
        for cap in child_caps.grants() {
            match cap {
                RuntimeCapability::ChannelControl {
                    kind,
                    channel_id: Some(cid),
                }
                | RuntimeCapability::ChannelObserve {
                    kind,
                    channel_id: Some(cid),
                }
                | RuntimeCapability::ChannelTakeover {
                    kind,
                    channel_id: Some(cid),
                } if !self.channels.is_channel_reachable_of_kind(
                    &self.sessions,
                    parent_session_id,
                    cid,
                    kind,
                ) =>
                {
                    return Err(Error::ChannelNotFound {
                        channel_id: cid.clone(),
                    });
                }
                _ => {}
            }
        }
        let child_allow_in_process = match (parent_allow_in_process, allow_in_process_providers) {
            (false, Some(true)) => {
                return Err(Error::CapabilityDenied {
                    required: "in_process_providers".to_owned(),
                });
            }
            (_, Some(allow)) => allow,
            (parent_allow, None) => parent_allow,
        };
        let egress_avail = if child_tier == EnforcementTier::DevNone {
            crate::EgressAvailability::BackendUnavailable
        } else if self.egress_state.is_unavailable() {
            crate::EgressAvailability::DescriptorLimit
        } else if (child_bound_env.is_some() && child_tier == EnforcementTier::Container)
            || parent_caps
                .grants()
                .iter()
                .any(|g| matches!(g, RuntimeCapability::NetConnect(_)))
        {
            crate::EgressAvailability::Available
        } else {
            crate::EgressAvailability::BackendUnavailable
        };
        let bound_ctx = env_snap.as_ref().map(|snap| BoundEnvironmentContext {
            guarantees: &snap.guarantees,
            grants_enforced: snap.grants_enforced,
        });
        let grant_reports = crate::capability::evaluate_grants_with_context(
            &child_caps,
            child_tier,
            child_workspace.as_ref(),
            parent_opaque_workspace,
            enforce_artifact_read_grant,
            parent_has_terminal_profile,
            &[],
            egress_avail,
            bound_ctx,
        )?;
        let child_expires_at = compute_child_expiry(ttl_secs, parent_expires_at);

        let max_sessions = self.sessions.max_sessions();
        if self.sessions.len() >= max_sessions {
            return Err(Error::resource_limit(
                "max_sessions",
                format!("maximum open sessions ({max_sessions}) reached"),
            ));
        }

        let cap_token = CapToken::generate()?;
        let child_id = self.next_session_id()?;
        self.sessions.open_delegated_with_extensions(
            child_id.clone(),
            parent_session_id.clone(),
            child_workspace,
            child_tier,
            child_caps,
            cap_token.clone(),
            SessionOptions {
                allow_in_process_providers: child_allow_in_process,
                protocol_version: parent_protocol_version,
                negotiated_profiles: parent_profiles,
                resources: child_resources.clone(),
                opaque_workspace: parent_opaque_workspace,
                idle_timeout: parent_idle_timeout,
                max_egress_audit_events: self.egress_policy().max_egress_audit_events,
                bound_environment: child_bound_env,
                ephemeral_workspace: None,
                // A child outlives a restart only when its parent does.
                durable: parent_durable,
            },
            child_expires_at,
            parent_extensions,
        )?;

        if let Err(err) = self.active_session(parent_session_id) {
            let _ = self.sessions.close(&child_id);
            return Err(err);
        }

        if let Some(exp) = child_expires_at
            && let Ok(handle) = tokio::runtime::Handle::try_current()
        {
            let runtime_clone = self.clone();
            let child_id_clone = child_id.clone();
            let join = handle.spawn(async move {
                let delay = exp
                    .duration_since(std::time::SystemTime::now())
                    .unwrap_or_default();
                tokio::time::sleep(delay).await;
                let _ = runtime_clone.close_session_async(&child_id_clone).await;
            });
            let mut tasks = self.expiry_tasks.lock().unwrap_or_else(|p| p.into_inner());
            tasks.retain(|h| !h.is_finished());
            tasks.push(join.abort_handle());
        }

        Ok(DelegatedSession {
            session_id: child_id,
            granted_tier: child_tier,
            cap_token,
            resources: child_resources,
            grants: grant_reports,
        })
    }

    /// Create the Windows sandbox of an opened session (RFC 0007 §§2, 5).
    ///
    /// Call it after `open_session` or `delegate_session` and close the session
    /// when it returns an error. It returns `true` when the AppContainer profile
    /// took over `ephemeral_workspace` and removes it at teardown. It is a no-op
    /// on other hosts and for tiers that need no sandbox object.
    pub async fn prepare_session_sandbox(
        &self,
        session_id: &SessionId,
        ephemeral_workspace: Option<std::path::PathBuf>,
        parent: Option<&SessionId>,
    ) -> Result<bool> {
        #[cfg(target_os = "windows")]
        {
            self.engine
                .prepare_windows_session(session_id, ephemeral_workspace, parent)
                .await
        }
        #[cfg(not(target_os = "windows"))]
        {
            let _ = (session_id, ephemeral_workspace, parent);
            Ok(false)
        }
    }

    /// Close a live session and all delegated child sessions recursively,
    /// cancelling all running jobs and purging idempotency entries.
    ///
    /// Returns the total number of running jobs signalled for cancellation.
    pub fn close_session(&self, session_id: &SessionId) -> Result<usize> {
        self.sessions.mark_closing(session_id)?;

        let mut total_cancelled = 0usize;
        let mut queue = VecDeque::new();
        let mut visited = HashSet::new();
        visited.insert(session_id.clone());
        queue.push_back(session_id.clone());

        while let Some(current_id) = queue.pop_front() {
            let is_root = current_id == *session_id;
            if !is_root {
                let _ = self.sessions.mark_closing(&current_id);
            }

            for child_id in self.sessions.child_ids(&current_id) {
                if visited.insert(child_id.clone()) {
                    queue.push_back(child_id);
                }
            }

            self.environments.on_owner_session_closed(&current_id);
            total_cancelled += self.engine.cancel_for_session(&current_id);
            self.channels.on_session_closed(&current_id);
            let close_res = self.sessions.close(&current_id);
            self.engine.release_windows_session(&current_id);
            if is_root {
                close_res?;
            }
            self.purge_idempotency_for_session(&current_id);
            self.engine
                .jobs()
                .evict_terminal_for_session(&current_id, 0);
        }
        self.state.wake_subscribers();

        Ok(total_cancelled)
    }

    /// Async session close awaiting all running jobs and channels (including
    /// egress proxy teardown) BEFORE recording `SessionClosed` on each session.
    pub async fn close_session_async(&self, session_id: &SessionId) -> Result<usize> {
        self.sessions.mark_closing(session_id)?;

        let mut total_cancelled = 0usize;
        let mut queue = VecDeque::new();
        let mut visited = HashSet::new();
        visited.insert(session_id.clone());
        queue.push_back(session_id.clone());

        while let Some(current_id) = queue.pop_front() {
            let is_root = current_id == *session_id;
            if !is_root {
                let _ = self.sessions.mark_closing(&current_id);
            }

            for child_id in self.sessions.child_ids(&current_id) {
                if visited.insert(child_id.clone()) {
                    queue.push_back(child_id);
                }
            }

            self.environments
                .on_owner_session_closed_async(&current_id)
                .await;
            total_cancelled += self.engine.cancel_for_session_and_wait(&current_id).await;
            self.channels.on_session_closed_and_wait(&current_id).await;
            let close_res = self.sessions.close(&current_id);
            self.engine.release_windows_session(&current_id);
            if is_root {
                close_res?;
            }
            self.purge_idempotency_for_session(&current_id);
            self.engine
                .jobs()
                .evict_terminal_for_session(&current_id, 0);
        }
        self.state.wake_subscribers();

        Ok(total_cancelled)
    }

    /// Scan live sessions and close any whose `expires_at` or `idle_timeout` has elapsed.
    ///
    /// Returns the identifiers of the expired sessions that were closed.
    pub fn reap_expired_session_ids(&self) -> Vec<SessionId> {
        let expired = self.sessions.expired_session_ids();
        let mut closed = Vec::new();
        for sid in expired {
            if self.close_session(&sid).is_ok() {
                closed.push(sid);
            }
        }
        closed
    }

    /// Scan live sessions and close any whose `expires_at` or `idle_timeout` has elapsed.
    ///
    /// Returns the number of expired sessions closed.
    pub fn reap_expired_sessions(&self) -> usize {
        self.reap_expired_session_ids().len()
    }

    /// Scan live sessions and close any whose `expires_at` or `idle_timeout` has elapsed,
    /// awaiting child process shutdown before removing durable session state.
    ///
    /// Returns the identifiers of the expired sessions that were closed.
    pub async fn reap_expired_session_ids_async(&self) -> Vec<SessionId> {
        let expired = self.sessions.expired_session_ids();
        let mut closed = Vec::new();
        for sid in expired {
            if self.close_session_async(&sid).await.is_ok() {
                closed.push(sid);
            }
        }
        closed
    }

    /// Scan live sessions and close any whose `expires_at` or `idle_timeout` has elapsed,
    /// awaiting child process shutdown before removing durable session state.
    ///
    /// Returns the number of expired sessions closed.
    pub async fn reap_expired_sessions_async(&self) -> usize {
        self.reap_expired_session_ids_async().await.len()
    }

    fn purge_idempotency_for_session(&self, session_id: &SessionId) {
        let waiters = {
            let mut map = lock_idempotency(&self.idempotency);
            let mut waiters = Vec::new();
            map.purge_session(session_id, |entry| {
                if let IdempotencyEntry::Pending(notify, _) = entry {
                    waiters.push(Arc::clone(notify));
                }
            });
            waiters
        };
        for notify in waiters {
            notify.notify_waiters();
        }
        let channel_waiters = {
            let mut map = lock_channel_idempotency(&self.channel_idempotency);
            let mut waiters = Vec::new();
            map.purge_session(session_id, |entry| {
                if let ChannelIdempotencyEntry::Pending(notify, _) = entry {
                    waiters.push(Arc::clone(notify));
                }
            });
            waiters
        };
        for notify in channel_waiters {
            notify.notify_waiters();
        }
    }

    fn active_session(&self, session_id: &SessionId) -> Result<Arc<RwLock<crate::Session>>> {
        let session = self
            .sessions
            .get(session_id)
            .ok_or_else(|| Error::SessionNotFound(session_id.clone()))?;
        let guard = session.read().unwrap_or_else(|p| p.into_inner());
        if guard.closing || guard.is_expired() {
            return Err(Error::SessionNotFound(session_id.clone()));
        }
        guard.touch();
        drop(guard);
        Ok(session)
    }

    fn session_capabilities(&self, session_id: &SessionId) -> Result<CapabilitySet> {
        let session = self.active_session(session_id)?;
        let guard = session.read().unwrap_or_else(|p| p.into_inner());
        Ok(guard.capabilities.clone())
    }

    /// Return the session-scoped capability index for `session_id`.
    pub fn index(&self, session_id: &SessionId) -> Result<IndexResponse> {
        self.index_filtered(session_id, None, None, None)
    }

    /// Return a filtered and paginated session-scoped capability index for `session_id`.
    pub fn index_filtered(
        &self,
        session_id: &SessionId,
        namespace: Option<&str>,
        cursor: Option<&str>,
        limit: Option<usize>,
    ) -> Result<IndexResponse> {
        self.index_filtered_with_query(session_id, namespace, None, cursor, limit)
    }

    /// Return a namespace- and keyword-filtered, paginated session-scoped capability index.
    pub fn index_filtered_with_query(
        &self,
        session_id: &SessionId,
        namespace: Option<&str>,
        query: Option<&str>,
        cursor: Option<&str>,
        limit: Option<usize>,
    ) -> Result<IndexResponse> {
        let capabilities = self.session_capabilities(session_id)?;
        let reg = self.registry.read().unwrap_or_else(|p| p.into_inner());
        reg.index_for_capabilities_filtered_with_query(
            &capabilities,
            namespace,
            query,
            cursor,
            limit,
        )
    }

    fn can_access_channel_state(&self, session_id: &SessionId, uri: &str) -> bool {
        can_access_state_in(
            &self.channels,
            &self.environments,
            &self.sessions,
            session_id,
            uri,
        )
    }

    fn state_uri_filter_for_session(&self, session_id: SessionId) -> StateUriFilter {
        let channels = self.channels.clone();
        let environments = self.environments.clone();
        let sessions = self.sessions.clone();
        Arc::new(move |uri: &str| {
            can_access_state_in(&channels, &environments, &sessions, &session_id, uri)
        })
    }

    /// List read-only host state summaries for an active session, optionally filtered by `prefix`.
    pub fn list_state(
        &self,
        session_id: &SessionId,
        prefix: Option<&str>,
    ) -> Result<StateListResponse> {
        let session = self.active_session(session_id)?;
        let is_v1 = session.read().unwrap_or_else(|p| p.into_inner()).is_v1();
        let entries: Vec<_> = self
            .state
            .list(prefix)
            .into_iter()
            .filter(|entry| self.can_access_channel_state(session_id, &entry.uri))
            .collect();
        if is_v1 {
            for entry in &entries {
                if entry.revision > axp_proto::MAX_SAFE_INTEGER {
                    return Err(Error::IntegerOutOfRange {
                        field_path: "revision".to_owned(),
                        value: entry.revision,
                    });
                }
            }
        }
        Ok(StateListResponse::new(entries))
    }

    /// Like [`Self::read_state`], and waits for a lease state that is not known
    /// yet because the keeper of a restored channel has not answered.
    ///
    /// # Errors
    ///
    /// Returns [`Error::KeeperNotReady`] when the keeper stays silent for 5
    /// seconds, and every error of [`Self::read_state`].
    pub async fn read_state_when_known(
        &self,
        session_id: &SessionId,
        uri: &str,
    ) -> Result<StateReadResponse> {
        match self.read_state(session_id, uri) {
            Err(Error::KeeperNotReady { channel_id }) => {
                self.channels.wait_lease_table(&channel_id).await?;
                self.read_state(session_id, uri)
            }
            result => result,
        }
    }

    /// Like [`Self::read_state_batch`], with the wait of
    /// [`Self::read_state_when_known`] for each lease state.
    ///
    /// # Errors
    ///
    /// Returns [`Error::KeeperNotReady`] when a keeper stays silent for 5
    /// seconds, and every error of [`Self::read_state_batch`].
    pub async fn read_state_batch_when_known(
        &self,
        session_id: &SessionId,
        uris: &[String],
    ) -> Result<StateReadBatchResponse> {
        loop {
            match self.read_state_batch(session_id, uris) {
                Err(Error::KeeperNotReady { channel_id }) => {
                    self.channels.wait_lease_table(&channel_id).await?;
                }
                result => return result,
            }
        }
    }

    /// Read one host state entry by `uri` for an active session.
    pub fn read_state(&self, session_id: &SessionId, uri: &str) -> Result<StateReadResponse> {
        let session = self.active_session(session_id)?;
        let is_v1 = session.read().unwrap_or_else(|p| p.into_inner()).is_v1();
        if !self.can_access_channel_state(session_id, uri) {
            return Err(Error::StateNotFound {
                uri: uri.to_owned(),
            });
        }
        let entry = if let Some(channel_id) = parse_lease_uri(uri) {
            self.channels.check_lease_known(&channel_id)?;
            self.channels
                .read_lease_state_entry(session_id, &channel_id)
                .ok_or_else(|| Error::StateNotFound {
                    uri: uri.to_owned(),
                })?
        } else {
            self.state.read(uri).ok_or_else(|| Error::StateNotFound {
                uri: uri.to_owned(),
            })?
        };
        if is_v1 && entry.revision > axp_proto::MAX_SAFE_INTEGER {
            return Err(Error::IntegerOutOfRange {
                field_path: "revision".to_owned(),
                value: entry.revision,
            });
        }
        Ok(entry)
    }

    /// Read up to 50 host state entries by URI for an active session.
    pub fn read_state_batch(
        &self,
        session_id: &SessionId,
        uris: &[String],
    ) -> Result<StateReadBatchResponse> {
        let session = self.active_session(session_id)?;
        let is_v1 = session.read().unwrap_or_else(|p| p.into_inner()).is_v1();
        if uris.len() > MAX_STATE_READ_BATCH_URIS {
            return Err(Error::InvalidParams {
                reason: format!(
                    "state.read_batch accepts at most {MAX_STATE_READ_BATCH_URIS} URIs, got {}",
                    uris.len()
                ),
            });
        }
        let mut entries = BTreeMap::new();
        for uri in uris {
            if entries.contains_key(uri) {
                continue;
            }
            if !self.can_access_channel_state(session_id, uri) {
                return Err(Error::StateNotFound { uri: uri.clone() });
            }
            let entry = if let Some(channel_id) = parse_lease_uri(uri) {
                self.channels.check_lease_known(&channel_id)?;
                self.channels
                    .read_lease_state_entry(session_id, &channel_id)
                    .ok_or_else(|| Error::StateNotFound { uri: uri.clone() })?
            } else {
                self.state
                    .read(uri)
                    .ok_or_else(|| Error::StateNotFound { uri: uri.clone() })?
            };
            if is_v1 && entry.revision > axp_proto::MAX_SAFE_INTEGER {
                return Err(Error::IntegerOutOfRange {
                    field_path: "revision".to_owned(),
                    value: entry.revision,
                });
            }
            entries.insert(uri.clone(), entry);
        }
        Ok(StateReadBatchResponse::new(entries))
    }

    /// Open a resumable state change stream for an active session, optionally filtered by `prefix`.
    ///
    /// Replays buffered [`axp_proto::StateChangeEvent`] entries with `seq >= from_seq`, then
    /// yields live updates until `session_id` closes/expires or the runtime shuts down.
    pub fn subscribe_state(
        &self,
        session_id: &SessionId,
        prefix: Option<String>,
        from_seq: u64,
    ) -> Result<crate::StateEventStream> {
        self.active_session(session_id)?;
        let filter = self.state_uri_filter_for_session(session_id.clone());
        Ok(self
            .state
            .subscribe_for_session(self.sessions.clone(), session_id.clone(), prefix, from_seq)
            .with_uri_filter(filter))
    }

    /// Open a resumable state change stream for an active session, returning
    /// [`Error::ReplayGap`] if `from_seq` falls outside the retained replay window.
    pub fn subscribe_state_for_session_checked(
        &self,
        prefix: Option<String>,
        from_seq: u64,
        session_id: SessionId,
    ) -> Result<crate::StateEventStream> {
        self.active_session(&session_id)?;
        let filter = self.state_uri_filter_for_session(session_id.clone());
        self.state
            .try_subscribe_for_session(prefix, from_seq, self.sessions.clone(), session_id)
            .map(|stream| stream.with_uri_filter(filter))
    }

    /// Describe a single session-visible capability by exposed catalog `name`.
    pub fn describe(&self, session_id: &SessionId, name: &str) -> Result<CapabilityDetail> {
        let capabilities = self.session_capabilities(session_id)?;
        let reg = self.registry.read().unwrap_or_else(|p| p.into_inner());
        reg.describe_for_capabilities(name, &capabilities)
    }

    /// Describe up to 50 session-visible capabilities by exposed catalog name.
    pub fn describe_batch(
        &self,
        session_id: &SessionId,
        names: &[String],
    ) -> Result<DescribeBatchResponse> {
        if names.len() > MAX_DESCRIBE_BATCH_NAMES {
            return Err(Error::InvalidParams {
                reason: format!(
                    "describe_batch accepts at most {MAX_DESCRIBE_BATCH_NAMES} capability names, got {}",
                    names.len()
                ),
            });
        }
        let capabilities = self.session_capabilities(session_id)?;
        let reg = self.registry.read().unwrap_or_else(|p| p.into_inner());
        let mut details = BTreeMap::new();
        for name in names {
            if details.contains_key(name) {
                continue;
            }
            let detail = reg.describe_for_capabilities(name, &capabilities)?;
            details.insert(name.clone(), detail);
        }
        Ok(DescribeBatchResponse::new(details))
    }

    /// Start a job directly without wire token authentication.
    pub async fn start_job(&self, req: &JobStartRequest) -> Result<JobId> {
        self.start_job_idempotent(req, req.idempotency_key.as_deref())
            .await
    }

    /// Start a job and wait for inline completion when `req.wait_ms` is set.
    pub async fn start_job_response(&self, req: &JobStartRequest) -> Result<JobStartResponse> {
        let job_id = self.start_job(req).await?;
        if let Some(wait_ms) = req.wait_ms {
            self.wait_job_response(&req.session_id, &job_id, wait_ms)
                .await
        } else {
            Ok(JobStartResponse::new(job_id))
        }
    }

    /// Wait up to `wait_ms` (clamped to 30,000 ms) for `job_id` to complete.
    pub async fn wait_job_response(
        &self,
        session_id: &SessionId,
        job_id: &JobId,
        wait_ms: u64,
    ) -> Result<JobStartResponse> {
        self.engine
            .wait_for_completion(session_id, job_id, wait_ms)
            .await
    }

    /// Start a job with optional per-session single-flight idempotency deduplication.
    ///
    /// When `idempotency_key` is `Some(key)`, concurrent calls sharing the same
    /// `(session_id, key)` coalesce onto one in-flight `engine.start` call,
    /// subsequent calls return the cached [`JobId`], and failed starts clear the
    /// slot so retries can proceed.
    pub async fn start_job_idempotent(
        &self,
        req: &JobStartRequest,
        idempotency_key: Option<&str>,
    ) -> Result<JobId> {
        // The key the caller names is the one the job is admitted and stored
        // under, also when `req.idempotency_key` differs.
        let mut normalized;
        let req = if req.idempotency_key.as_deref() == idempotency_key {
            req
        } else {
            normalized = req.clone();
            normalized.idempotency_key = idempotency_key.map(str::to_owned);
            &normalized
        };
        let Some(key) = idempotency_key else {
            return self.engine.start(req).await;
        };
        if key.len() > MAX_IDEMPOTENCY_KEY_BYTES {
            return Err(Error::InvalidParams {
                reason: format!(
                    "idempotency_key exceeds maximum length of {MAX_IDEMPOTENCY_KEY_BYTES} bytes"
                ),
            });
        }

        let fingerprint = request_fingerprint(req);
        let map_key = (req.session_id.clone(), key.to_owned());
        loop {
            enum Action {
                Return(JobId),
                Conflict,
                LimitReached(usize),
                Wait(Arc<Notify>),
                Lead(Arc<Notify>),
            }

            let action = {
                let mut map = lock_idempotency(&self.idempotency);
                match map.get(&map_key) {
                    Some(IdempotencyEntry::Ready(job_id, fp)) => {
                        if fp == &fingerprint {
                            Action::Return(job_id.clone())
                        } else {
                            Action::Conflict
                        }
                    }
                    Some(IdempotencyEntry::Pending(notify, fp)) => {
                        if fp == &fingerprint {
                            Action::Wait(Arc::clone(notify))
                        } else {
                            Action::Conflict
                        }
                    }
                    None => {
                        let max = self
                            .max_idempotency_keys_per_session
                            .load(Ordering::Relaxed);
                        if map.session_count(&req.session_id) >= max {
                            Action::LimitReached(max)
                        } else {
                            let notify = Arc::new(Notify::new());
                            map.insert_if_absent(
                                map_key.clone(),
                                IdempotencyEntry::Pending(Arc::clone(&notify), fingerprint.clone()),
                            );
                            Action::Lead(notify)
                        }
                    }
                }
            };

            match action {
                Action::Return(job_id) => return Ok(job_id),
                Action::Conflict => return Err(Error::IdempotencyConflict),
                Action::LimitReached(max) => {
                    return Err(Error::resource_limit(
                        "max_idempotency_keys_per_session",
                        format!("maximum idempotency keys per session ({max}) reached"),
                    ));
                }
                Action::Wait(notify) => {
                    // Register before re-checking map state so a concurrent wake
                    // after dropping the lock above is never missed.
                    let notified = notify.notified();
                    tokio::pin!(notified);
                    notified.as_mut().enable();

                    {
                        let map = lock_idempotency(&self.idempotency);
                        match map.get(&map_key) {
                            Some(IdempotencyEntry::Pending(current, _))
                                if Arc::ptr_eq(current, &notify) => {}
                            _ => continue,
                        }
                    }

                    notified.await;
                }
                Action::Lead(notify) => {
                    let mut guard = PendingGuard {
                        idempotency: &self.idempotency,
                        key: map_key.clone(),
                        notify: Arc::clone(&notify),
                        armed: true,
                    };

                    match self.engine.start(req).await {
                        Ok(job_id) => {
                            {
                                let mut map = lock_idempotency(&self.idempotency);
                                if let Some(entry) = map.get_mut(&map_key).filter(|entry| {
                                    matches!(
                                        entry,
                                        IdempotencyEntry::Pending(current, _)
                                            if Arc::ptr_eq(current, &notify)
                                    )
                                }) {
                                    *entry = IdempotencyEntry::Ready(
                                        job_id.clone(),
                                        fingerprint.clone(),
                                    );
                                }
                            }
                            guard.armed = false;
                            notify.notify_waiters();
                            return Ok(job_id);
                        }
                        Err(err) => {
                            drop(guard);
                            return Err(err);
                        }
                    }
                }
            }
        }
    }

    /// Return current status and log sequence count for a job owned by `session_id`.
    pub fn job_status(&self, session_id: &SessionId, job_id: &JobId) -> Result<JobStatusResponse> {
        self.engine.status(&JobStatusRequest::new(
            session_id.clone(),
            String::new(),
            job_id.clone(),
        ))
    }

    /// Cancel a running job owned by `session_id`.
    pub fn cancel_job(&self, session_id: &SessionId, job_id: &JobId) -> Result<JobCancelResponse> {
        self.engine.cancel(&JobCancelRequest::new(
            session_id.clone(),
            String::new(),
            job_id.clone(),
        ))
    }

    /// Attach to a job's log stream starting from sequence `from_offset`.
    pub fn attach_job(
        &self,
        session_id: &SessionId,
        job_id: &JobId,
        from_offset: u64,
    ) -> Result<JobLogStream> {
        self.engine.attach(
            &JobAttachRequest::new(session_id.clone(), String::new(), job_id.clone())
                .with_from_offset(from_offset),
        )
    }

    /// Attach to a job's structured event stream starting from sequence `from_offset`.
    pub fn attach_job_events(
        &self,
        session_id: &SessionId,
        job_id: &JobId,
        from_offset: u64,
    ) -> Result<JobEventStream> {
        self.engine.attach_events(
            &JobAttachRequest::new(session_id.clone(), String::new(), job_id.clone())
                .with_from_offset(from_offset),
        )
    }

    /// Resolve a pending approval prompt for a job owned by `session_id`.
    pub fn respond_approval(
        &self,
        session_id: &SessionId,
        job_id: &JobId,
        approval_id: impl Into<String>,
        decision: ApprovalDecision,
        input: Option<serde_json::Value>,
    ) -> Result<JobRespondResponse> {
        let mut req = JobRespondRequest::new(
            session_id.clone(),
            String::new(),
            job_id.clone(),
            approval_id,
            decision,
        );
        req.input = input;
        self.engine.respond(&req)
    }

    fn active_channel_session_caps(&self, session_id: &SessionId) -> Result<CapabilitySet> {
        let session = self.active_session(session_id)?;
        let guard = session.read().unwrap_or_else(|p| p.into_inner());
        if !guard.has_profile(axp_proto::PROFILE_CHANNEL) {
            return Err(Error::ProfileUnavailable {
                missing: vec![axp_proto::PROFILE_CHANNEL.to_owned()],
            });
        }
        Ok(guard.capabilities.clone())
    }

    /// Open a session-scoped channel (RFC 0003 §3, §7) with optional single-flight
    /// per-session idempotency deduplication.
    pub async fn open_channel(
        &self,
        session_id: &SessionId,
        kind: &str,
        resource: Option<ResourceRef>,
        params: Option<serde_json::Value>,
        bindings: Vec<ChannelBindingSpec>,
        idempotency_key: Option<&str>,
    ) -> Result<ChannelOpenResponse> {
        // Ensure session is active and has negotiated `axp.channel` before consulting idempotency.
        {
            let session = self.active_session(session_id)?;
            let guard = session.read().unwrap_or_else(|p| p.into_inner());
            if !guard.has_profile(axp_proto::PROFILE_CHANNEL) {
                return Err(Error::ProfileUnavailable {
                    missing: vec![axp_proto::PROFILE_CHANNEL.to_owned()],
                });
            }
        }

        let Some(key) = idempotency_key else {
            let resp = self
                .open_channel_inner(session_id, kind, resource, params, bindings, None)
                .await?;
            self.persist_channel_open(session_id, &resp, None).await?;
            return Ok(resp);
        };
        if key.len() > MAX_IDEMPOTENCY_KEY_BYTES {
            return Err(Error::InvalidParams {
                reason: format!(
                    "idempotency_key exceeds maximum length of {MAX_IDEMPOTENCY_KEY_BYTES} bytes"
                ),
            });
        }

        let fingerprint =
            channel_open_fingerprint(kind, resource.as_ref(), params.as_ref(), &bindings);
        let map_key = (session_id.clone(), key.to_owned());

        loop {
            enum Action {
                Return(Box<ChannelOpenResponse>),
                Conflict,
                LimitReached(usize),
                Wait(Arc<Notify>),
                Lead(Arc<Notify>),
            }

            let action = {
                let mut map = lock_channel_idempotency(&self.channel_idempotency);
                match map.get(&map_key) {
                    Some(ChannelIdempotencyEntry::Ready(recorded, fp)) => {
                        if fp == &fingerprint {
                            Action::Return(recorded.clone())
                        } else {
                            Action::Conflict
                        }
                    }
                    Some(ChannelIdempotencyEntry::Pending(notify, fp)) => {
                        if fp == &fingerprint {
                            Action::Wait(Arc::clone(notify))
                        } else {
                            Action::Conflict
                        }
                    }
                    None => {
                        let max = self
                            .max_idempotency_keys_per_session
                            .load(Ordering::Relaxed);
                        if map.session_count(session_id) >= max {
                            Action::LimitReached(max)
                        } else {
                            let notify = Arc::new(Notify::new());
                            map.insert_if_absent(
                                map_key.clone(),
                                ChannelIdempotencyEntry::Pending(
                                    Arc::clone(&notify),
                                    fingerprint.clone(),
                                ),
                            );
                            Action::Lead(notify)
                        }
                    }
                }
            };

            match action {
                Action::Return(mut recorded) => {
                    if let Some(ch) = self.channels.get(&recorded.channel_id) {
                        return Ok(ch.open_response());
                    }
                    recorded.state = ChannelState::Closed;
                    return Ok(*recorded);
                }
                Action::Conflict => return Err(Error::IdempotencyConflict),
                Action::LimitReached(max) => {
                    return Err(Error::resource_limit(
                        "max_idempotency_keys_per_session",
                        format!("maximum idempotency keys per session ({max}) reached"),
                    ));
                }
                Action::Wait(notify) => {
                    let notified = notify.notified();
                    tokio::pin!(notified);
                    notified.as_mut().enable();

                    {
                        let map = lock_channel_idempotency(&self.channel_idempotency);
                        match map.get(&map_key) {
                            Some(ChannelIdempotencyEntry::Pending(current, _))
                                if Arc::ptr_eq(current, &notify) => {}
                            _ => continue,
                        }
                    }

                    notified.await;
                }
                Action::Lead(notify) => {
                    let mut guard = ChannelPendingGuard {
                        idempotency: &self.channel_idempotency,
                        key: map_key.clone(),
                        notify: Arc::clone(&notify),
                        armed: true,
                    };

                    let idempotency = Some((key.to_owned(), fingerprint.clone()));
                    let opened = match self.write_ahead_channel(
                        session_id,
                        kind,
                        &bindings,
                        idempotency.clone(),
                    ) {
                        Err(err) => Err(err),
                        Ok(reserved) => {
                            match self
                                .open_channel_inner(
                                    session_id,
                                    kind,
                                    resource,
                                    params,
                                    bindings,
                                    reserved.as_ref().map(|(_, id)| id.clone()),
                                )
                                .await
                            {
                                Ok(resp) => self
                                    .persist_channel_open(session_id, &resp, idempotency)
                                    .await
                                    .map(|()| resp),
                                Err(err) => {
                                    // Nothing started: the record goes, so a
                                    // retry under the key opens a channel.
                                    if let Some((store, id)) = &reserved
                                        && let Err(undo) = store.remove_channel(session_id, id)
                                    {
                                        crate::durable::log_line(&format!(
                                            "cannot remove the record of channel `{}` that never opened: {undo}",
                                            id.as_str()
                                        ));
                                    }
                                    Err(err)
                                }
                            }
                        }
                    };
                    match opened {
                        Ok(resp) => {
                            {
                                let mut map = lock_channel_idempotency(&self.channel_idempotency);
                                if let Some(entry) = map.get_mut(&map_key).filter(|entry| {
                                    matches!(
                                        entry,
                                        ChannelIdempotencyEntry::Pending(current, _)
                                            if Arc::ptr_eq(current, &notify)
                                    )
                                }) {
                                    *entry = ChannelIdempotencyEntry::Ready(
                                        Box::new(resp.clone()),
                                        fingerprint.clone(),
                                    );
                                }
                            }
                            guard.armed = false;
                            notify.notify_waiters();
                            return Ok(resp);
                        }
                        Err(err) => {
                            drop(guard);
                            return Err(err);
                        }
                    }
                }
            }
        }
    }

    /// On a durable host, store a channel that just opened, with the
    /// idempotency key it opened under. When the write fails, the channel
    /// closes and the open fails: a durable host keeps every channel it
    /// reports.
    async fn persist_channel_open(
        &self,
        session_id: &SessionId,
        resp: &ChannelOpenResponse,
        idempotency: Option<(String, String)>,
    ) -> Result<()> {
        let Some(store) = self.sessions.durable_for(session_id) else {
            return Ok(());
        };
        let Some(channel) = self.channels.get(&resp.channel_id) else {
            return Ok(());
        };
        let record = crate::durable::ChannelRecord {
            owner_session_id: session_id.clone(),
            open: resp.clone(),
            resource: channel.resource().cloned(),
            environment_binding: channel
                .environment_binding()
                .map(|(id, g)| (id.to_owned(), g)),
            idempotency,
            close_reason: None,
            detail: None,
            down_seq: 0,
            up_seq: 0,
            keeper: channel.keeper_ref(),
            env_tree_id: channel.env_tree_id(),
        };
        if let Err(err) = store.put_channel(&record) {
            channel
                .close_and_wait(ChannelCloseReason::Interrupted)
                .await;
            return Err(err);
        }
        // A channel that closed before its record existed wrote no close.
        channel.persist_close();
        Ok(())
    }

    /// On a durable host, store a channel open under an idempotency key
    /// before the channel starts (RFC 0003 host restart). A crash before the
    /// open finishes then leaves a record that a restart reports as an
    /// `interrupted` channel, and a retry under the key starts nothing.
    /// Returns the store and the reserved channel id.
    fn write_ahead_channel(
        &self,
        session_id: &SessionId,
        kind: &str,
        bindings: &[ChannelBindingSpec],
        idempotency: Option<(String, String)>,
    ) -> Result<Option<(Arc<crate::durable::DurableStore>, ChannelId)>> {
        let Some(store) = self.sessions.durable_for(session_id) else {
            return Ok(None);
        };
        let channel_id = self.channels.reserve_channel_id()?;
        let record = crate::durable::ChannelRecord {
            owner_session_id: session_id.clone(),
            open: ChannelOpenResponse {
                channel_id: channel_id.clone(),
                kind: kind.to_owned(),
                state: ChannelState::Open,
                directions: axp_proto::ChannelDirections {
                    down: None,
                    up: None,
                },
                binding: bindings
                    .first()
                    .cloned()
                    .unwrap_or_else(ChannelBindingSpec::ws),
                limits: self.channels.policy().to_proto_limits(),
            },
            resource: None,
            environment_binding: None,
            idempotency,
            close_reason: None,
            detail: None,
            down_seq: 0,
            up_seq: 0,
            keeper: None,
            env_tree_id: None,
        };
        store.put_channel(&record)?;
        Ok(Some((store, channel_id)))
    }

    async fn open_channel_inner(
        &self,
        session_id: &SessionId,
        kind: &str,
        resource: Option<ResourceRef>,
        params: Option<serde_json::Value>,
        bindings: Vec<ChannelBindingSpec>,
        reserved_id: Option<ChannelId>,
    ) -> Result<ChannelOpenResponse> {
        let (
            has_channel_profile,
            has_terminal_profile,
            has_lease_profile,
            workspace,
            tier,
            capabilities,
            session_resources,
            opaque_workspace,
        ) = {
            let session = self.active_session(session_id)?;
            let guard = session.read().unwrap_or_else(|p| p.into_inner());
            (
                guard.has_profile(axp_proto::PROFILE_CHANNEL),
                guard.has_profile(axp_proto::PROFILE_TERMINAL),
                guard.has_profile(axp_proto::PROFILE_LEASE),
                guard.workspace.clone(),
                guard.tier,
                guard.capabilities.clone(),
                guard.resources.clone(),
                guard.opaque_workspace,
            )
        };

        if !has_channel_profile {
            return Err(Error::ProfileUnavailable {
                missing: vec![axp_proto::PROFILE_CHANNEL.to_owned()],
            });
        }
        if kind != "terminal" || !has_terminal_profile {
            return Err(Error::ChannelKindUnsupported {
                kind: kind.to_owned(),
            });
        }

        let offered = if bindings.is_empty() {
            vec![ChannelBindingSpec::ws()]
        } else {
            bindings
        };
        let selected_binding = offered
            .iter()
            .find(|b| b.binding == "ws")
            .map(|_| ChannelBindingSpec {
                binding: "ws".to_owned(),
                path: Some(crate::channel::DEFAULT_WS_BINDING_PATH.to_owned()),
                params: None,
            })
            .ok_or_else(|| Error::BindingUnsupported {
                reason: "no supported channel binding offered (supported: ws)".to_owned(),
            })?;

        if let Some(req_res) = &resource {
            let default_host = session_resources.first().and_then(|r| r.host.as_deref());
            let resolved_host = req_res.host.as_deref().or(default_host);
            let bound = session_resources.iter().any(|p| {
                p.kind == req_res.kind
                    && p.id == req_res.id
                    && match (resolved_host, p.host.as_deref()) {
                        (Some(rh), Some(ph)) => rh == ph,
                        (None, None) => true,
                        _ => false,
                    }
            });
            if !bound {
                return Err(Error::ResourceUnavailable {
                    reason: format!(
                        "resource `{}:{}` is not bound to session",
                        req_res.kind, req_res.id
                    ),
                });
            }
        }

        if !capabilities.permits(&RuntimeCapability::ChannelOpen {
            kind: "terminal".to_owned(),
        }) {
            return Err(Error::CapabilityDenied {
                required: "channel.open(terminal)".to_owned(),
            });
        }
        if !capabilities.permits(&RuntimeCapability::ProcSpawn) {
            return Err(Error::CapabilityDenied {
                required: "proc.spawn".to_owned(),
            });
        }
        let bound_env = self
            .environments
            .get_bound_environment_for_session(session_id)?;
        if let Some(env) = &bound_env {
            self.environments.check_binding_invariant(
                &env.environment_id,
                session_id,
                &capabilities,
                workspace.as_ref(),
            )?;
            if let Some(ws) = workspace.as_ref() {
                ws.verify_identity()?;
            }
        } else {
            let ws = workspace.as_ref().ok_or(Error::WorkspaceRequired)?;
            ws.verify_identity()?;
        }

        let opened = self
            .channels
            .open_terminal_channel(
                session_id,
                workspace.as_ref(),
                tier,
                &capabilities,
                opaque_workspace,
                has_lease_profile,
                resource,
                params,
                selected_binding,
                bound_env,
                reserved_id,
            )
            .await?;
        // A session that closed while the terminal started did not see it, so
        // the terminal ends here. One that closes later finds it.
        if let Err(err) = self.active_session(session_id) {
            self.channels.on_session_closed_and_wait(session_id).await;
            return Err(err);
        }
        Ok(opened)
    }

    /// Return current status for a reachable channel covered by a `channel.observe`
    /// or `channel.control` grant.
    pub fn channel_status(
        &self,
        session_id: &SessionId,
        channel_id: &ChannelId,
    ) -> Result<ChannelStatusResponse> {
        let caps = self.active_channel_session_caps(session_id)?;
        self.channels.channel_status(session_id, &caps, channel_id)
    }

    /// Like [`Self::channel_status`], and waits up to 5 seconds for a lease
    /// state that is not known yet because the keeper of a restored channel has
    /// not answered. The status has no `lease` when the keeper stays silent.
    ///
    /// # Errors
    ///
    /// Returns every error of [`Self::channel_status`].
    pub async fn channel_status_when_known(
        &self,
        session_id: &SessionId,
        channel_id: &ChannelId,
    ) -> Result<ChannelStatusResponse> {
        // The access check comes first, so a wait reveals no channel.
        self.channel_status(session_id, channel_id)?;
        let _ = self.channels.wait_lease_table(channel_id).await;
        self.channel_status(session_id, channel_id)
    }

    /// List all reachable channels covered by `session_id`'s grants, optionally
    /// filtered by `kind_filter`.
    pub fn list_channels(
        &self,
        session_id: &SessionId,
        kind_filter: Option<&str>,
    ) -> Result<ChannelListResponse> {
        let caps = self.active_channel_session_caps(session_id)?;
        Ok(self.channels.list_channels(session_id, &caps, kind_filter))
    }

    /// Close a reachable channel covered by a `channel.control` grant (`SIGHUP` -> grace -> `SIGKILL`).
    pub async fn close_channel(
        &self,
        session_id: &SessionId,
        channel_id: &ChannelId,
    ) -> Result<ChannelCloseResponse> {
        let caps = self.active_channel_session_caps(session_id)?;
        self.channels
            .close_channel(session_id, &caps, channel_id)
            .await
    }

    /// Attach to a reachable channel as `Control` or `Observe`, optionally replaying from `from_seq`.
    pub async fn attach_channel(
        &self,
        session_id: &SessionId,
        channel_id: &ChannelId,
        role: ChannelRole,
        from_seq: Option<u64>,
    ) -> Result<ChannelAttachment> {
        self.attach_channel_with_epoch(session_id, channel_id, role, from_seq, None)
            .await
    }

    /// Attach to a reachable channel with an optional prior `control_epoch` for
    /// lease-managed reattach settlement (RFC 0004 §4).
    pub async fn attach_channel_with_epoch(
        &self,
        session_id: &SessionId,
        channel_id: &ChannelId,
        role: ChannelRole,
        from_seq: Option<u64>,
        control_epoch: Option<u64>,
    ) -> Result<ChannelAttachment> {
        let (caps, lease_aware) = {
            let session = self.active_session(session_id)?;
            let guard = session.read().unwrap_or_else(|p| p.into_inner());
            if !guard.has_profile(axp_proto::PROFILE_CHANNEL) {
                return Err(Error::ProfileUnavailable {
                    missing: vec![axp_proto::PROFILE_CHANNEL.to_owned()],
                });
            }
            (
                guard.capabilities.clone(),
                guard.has_profile(axp_proto::PROFILE_LEASE),
            )
        };
        self.channels
            .attach_channel(
                session_id,
                &caps,
                channel_id,
                role,
                from_seq,
                lease_aware,
                control_epoch,
            )
            .await
    }

    fn active_lease_session_caps(&self, session_id: &SessionId) -> Result<CapabilitySet> {
        let session = self.active_session(session_id)?;
        let guard = session.read().unwrap_or_else(|p| p.into_inner());
        if !guard.has_profile(axp_proto::PROFILE_LEASE) {
            return Err(Error::ProfileUnavailable {
                missing: vec![axp_proto::PROFILE_LEASE.to_owned()],
            });
        }
        Ok(guard.capabilities.clone())
    }

    /// Acquire, request, or take over a control lease on `channel_id` (RFC 0004 §3).
    pub async fn lease_acquire(
        &self,
        session_id: &SessionId,
        channel_id: &ChannelId,
        mode: LeaseMode,
        ttl_ms: Option<u64>,
        actor: Option<LeaseActor>,
        note: Option<String>,
    ) -> Result<LeaseAcquireResponse> {
        let caps = self.active_lease_session_caps(session_id)?;
        self.channels
            .lease_acquire(session_id, &caps, channel_id, mode, ttl_ms, actor, note)
            .await
    }

    /// Renew a held control lease owned by `session_id` (RFC 0004 §3).
    pub async fn lease_renew(
        &self,
        session_id: &SessionId,
        lease_id: &LeaseId,
        ttl_ms: Option<u64>,
    ) -> Result<LeaseRenewResponse> {
        self.active_lease_session_caps(session_id)?;
        self.channels
            .lease_renew(session_id, lease_id, ttl_ms)
            .await
    }

    /// Release a held lease or cancel a pending lease request owned by `session_id` (RFC 0004 §3, §4).
    pub async fn lease_release(
        &self,
        session_id: &SessionId,
        lease_id: &LeaseId,
        restore: bool,
    ) -> Result<LeaseReleaseResponse> {
        self.active_lease_session_caps(session_id)?;
        self.channels
            .lease_release(session_id, lease_id, restore)
            .await
    }

    /// Return all audit events currently retained for `session_id`.
    pub fn audit_events(&self, session_id: &SessionId) -> Result<Vec<AuditEvent>> {
        let session = self
            .sessions
            .get(session_id)
            .ok_or_else(|| Error::SessionNotFound(session_id.clone()))?;
        let guard = session.read().unwrap_or_else(|p| p.into_inner());
        Ok(guard.audit_events().iter().cloned().collect())
    }

    /// Cancel all active jobs and close all non-detached channels across all sessions.
    pub fn shutdown(&self) -> usize {
        for handle in self
            .expiry_tasks
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .drain(..)
        {
            handle.abort();
        }
        self.state.close_subscribers();
        self.channels.close_all(ChannelCloseReason::Interrupted);
        self.engine.shutdown_all()
    }
}

impl Default for AxpRuntime {
    fn default() -> Self {
        Self::new()
    }
}

fn can_access_state_in(
    channels: &ChannelRegistry,
    environments: &EnvironmentRegistry,
    sessions: &SessionStore,
    session_id: &SessionId,
    uri: &str,
) -> bool {
    if uri.starts_with(CHANNEL_STATE_URI_PREFIX) {
        let Some(channel_id) = parse_channel_state_uri(uri) else {
            return false;
        };
        return channels.can_access_channel(
            sessions,
            session_id,
            &channel_id,
            ChannelRole::Observe,
        );
    }
    if uri.starts_with(ENVIRONMENT_STATE_URI_PREFIX) {
        let Some(env_id) = parse_environment_uri(uri) else {
            return false;
        };
        return environments.can_observe(session_id, env_id);
    }
    true
}

#[derive(Debug, PartialEq, serde::Serialize)]
enum CanonicalValue {
    Null,
    Bool(bool),
    Number(serde_json::Number),
    String(String),
    Array(Vec<CanonicalValue>),
    Object(BTreeMap<String, CanonicalValue>),
}

impl CanonicalValue {
    fn from_json(val: &serde_json::Value) -> Self {
        match val {
            serde_json::Value::Null => Self::Null,
            serde_json::Value::Bool(b) => Self::Bool(*b),
            serde_json::Value::Number(n) => Self::Number(n.clone()),
            serde_json::Value::String(s) => Self::String(s.clone()),
            serde_json::Value::Array(arr) => Self::Array(arr.iter().map(Self::from_json).collect()),
            serde_json::Value::Object(map) => Self::Object(
                map.iter()
                    .map(|(k, v)| (k.clone(), Self::from_json(v)))
                    .collect(),
            ),
        }
    }
}

#[derive(serde::Serialize)]
enum CanonicalPayload<'a> {
    Command {
        command: &'a str,
    },
    Code {
        code: &'a str,
        lang: Option<&'a str>,
    },
    Capability {
        name: &'a str,
        params: CanonicalValue,
    },
}

#[derive(serde::Serialize)]
struct CanonicalJobRequest<'a> {
    payload: CanonicalPayload<'a>,
    cwd: Option<&'a str>,
    capabilities: &'a [Capability],
    dry_run: bool,
    expected_revision: Option<&'a str>,
}

pub(crate) fn request_fingerprint(req: &JobStartRequest) -> String {
    let payload = match &req.payload {
        JobPayload::Command { command } => CanonicalPayload::Command { command },
        JobPayload::Code { code, lang } => CanonicalPayload::Code {
            code,
            lang: lang.as_deref(),
        },
        JobPayload::Capability { name, params } => CanonicalPayload::Capability {
            name,
            params: CanonicalValue::from_json(params),
        },
        _ => CanonicalPayload::Command { command: "" },
    };
    let canonical = CanonicalJobRequest {
        payload,
        cwd: req.cwd.as_deref(),
        capabilities: &req.capabilities,
        dry_run: req.dry_run,
        expected_revision: req.expected_revision.as_deref(),
    };
    let bytes = serde_json::to_vec(&canonical).unwrap_or_default();
    crate::artifact::sha256_hex(&bytes)
}

#[derive(serde::Serialize)]
struct CanonicalChannelBinding<'a> {
    binding: &'a str,
    path: Option<&'a str>,
    params: Option<CanonicalValue>,
}

#[derive(serde::Serialize)]
struct CanonicalChannelOpenRequest<'a> {
    kind: &'a str,
    resource: Option<&'a ResourceRef>,
    params: Option<CanonicalValue>,
    bindings: Vec<CanonicalChannelBinding<'a>>,
}

fn channel_open_fingerprint(
    kind: &str,
    resource: Option<&ResourceRef>,
    params: Option<&serde_json::Value>,
    bindings: &[ChannelBindingSpec],
) -> String {
    let canonical = CanonicalChannelOpenRequest {
        kind,
        resource,
        params: params.map(CanonicalValue::from_json),
        bindings: bindings
            .iter()
            .map(|b| CanonicalChannelBinding {
                binding: &b.binding,
                path: b.path.as_deref(),
                params: b.params.as_ref().map(CanonicalValue::from_json),
            })
            .collect(),
    };
    let bytes = serde_json::to_vec(&canonical).unwrap_or_default();
    crate::artifact::sha256_hex(&bytes)
}

fn attenuate_delegated_capabilities(
    requested: &[Capability],
    parent_caps: &CapabilitySet,
    child_workspace: Option<&Workspace>,
    has_terminal_profile: bool,
    env_owner_check: Option<(&EnvironmentRegistry, &SessionId)>,
) -> Result<CapabilitySet> {
    if requested.is_empty() {
        return Ok(CapabilitySet::default());
    }
    let mut attenuated = Vec::with_capacity(requested.len());
    for wire_cap in requested {
        let rc = RuntimeCapability::parse(wire_cap)?;
        let resolved = CapabilitySet::new(vec![rc]).resolve_workspace(child_workspace)?;
        let expanded =
            crate::capability::expand_channel_capabilities(&resolved, has_terminal_profile);
        for cap in expanded.grants() {
            let permitted = parent_caps.permits(cap)
                || env_owner_check
                    .is_some_and(|(reg, pid)| reg.owner_can_delegate_environment_grant(pid, cap));
            if !permitted {
                if matches!(
                    cap,
                    RuntimeCapability::ChannelOpen { .. }
                        | RuntimeCapability::ChannelControl { .. }
                        | RuntimeCapability::ChannelObserve { .. }
                        | RuntimeCapability::ChannelTakeover { .. }
                        | RuntimeCapability::EnvironmentCreate(_)
                        | RuntimeCapability::EnvironmentObserve(_)
                        | RuntimeCapability::EnvironmentBind(_)
                        | RuntimeCapability::EnvironmentRemove(_)
                ) {
                    return Err(Error::DelegationWidens {
                        reason: format!("capability `{cap}` exceeds parent session grants"),
                        uncovered: None,
                    });
                }
                return Err(Error::CapabilityDenied {
                    required: wire_cap.0.clone(),
                });
            }
            if !attenuated.contains(cap) {
                attenuated.push(cap.clone());
            }
        }
    }
    Ok(CapabilitySet::new(attenuated))
}

fn compute_child_expiry(
    ttl_secs: Option<u64>,
    parent_expires_at: Option<SystemTime>,
) -> Option<SystemTime> {
    let child_exp = ttl_secs.and_then(|secs| {
        let now = SystemTime::now();
        now.checked_add(Duration::from_secs(secs))
            .or_else(|| now.checked_add(Duration::from_secs(u64::from(u32::MAX))))
    });
    match (child_exp, parent_expires_at) {
        (Some(c), Some(p)) => Some(c.min(p)),
        (Some(c), None) => Some(c),
        (None, Some(p)) => Some(p),
        (None, None) => None,
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use axp_proto::{EnforcedBy, JobPayload, JobStatusProto};

    use super::*;
    use crate::{AuditEventKind, InProcessOutput, InProcessProvider, JobStatus, RuntimeCapability};

    fn make_greet_provider(started: Option<Arc<Notify>>) -> Arc<dyn Provider> {
        let mut builder = InProcessProvider::builder("embed").capability(
            "greet",
            "Return a greeting string for embedded tests",
            "greet(name: string): string",
            serde_json::json!({
                "type": "object",
                "properties": { "name": { "type": "string" } },
                "required": ["name"],
                "additionalProperties": false
            }),
            |params, _ctx| {
                Box::pin(async move {
                    let name = params
                        .get("name")
                        .and_then(|v| v.as_str())
                        .unwrap_or("world");
                    Ok(InProcessOutput::text(format!("hello {name}")))
                })
            },
        );

        if let Some(started_notify) = started {
            builder = builder.capability(
                "wait_cancel",
                "Block until cooperatively cancelled by runtime",
                "wait_cancel(): string",
                serde_json::json!({"type": "object", "additionalProperties": false}),
                move |_params, ctx| {
                    let started_notify = Arc::clone(&started_notify);
                    Box::pin(async move {
                        started_notify.notify_one();
                        ctx.cancel_token.cancelled().await;
                        Ok(InProcessOutput::default())
                    })
                },
            );
        }

        Arc::new(builder.build().expect("valid in-process provider"))
    }

    async fn wait_for_terminal(runtime: &AxpRuntime, job_id: &JobId) -> JobStatus {
        let handle = runtime.jobs().get(job_id).expect("job exists");
        for _ in 0..200 {
            let status = handle
                .read()
                .unwrap_or_else(|p| p.into_inner())
                .status
                .clone();
            if status.is_terminal() {
                return status;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("job {job_id:?} did not reach terminal state");
    }

    #[tokio::test]
    async fn embedded_workflow_and_close_session_cancels_running_jobs() {
        let runtime = AxpRuntime::new();
        let started = Arc::new(Notify::new());
        runtime
            .register_provider(make_greet_provider(Some(Arc::clone(&started))))
            .expect("register provider");

        let dir = tempfile::tempdir().expect("tempdir");
        let caps = CapabilitySet::new(vec![
            RuntimeCapability::Tool("greet".into()),
            RuntimeCapability::Tool("wait_cancel".into()),
        ]);
        let (sid, _token) = runtime
            .open_session(
                Some(Workspace::new(dir.path()).expect("workspace")),
                EnforcementTier::DevNone,
                caps,
                SessionOptions {
                    allow_in_process_providers: true,
                    ..SessionOptions::default()
                },
            )
            .expect("open session");

        let idx = runtime.index(&sid).expect("index");
        let names: Vec<&str> = idx.entries.iter().map(|e| e.name.as_str()).collect();
        assert!(names.contains(&"greet"), "missing greet in {names:?}");
        assert!(
            names.contains(&"wait_cancel"),
            "missing wait_cancel in {names:?}"
        );

        let detail = runtime.describe(&sid, "greet").expect("describe");
        assert_eq!(detail.signature, "greet(name: string): string");

        let greet_req = JobStartRequest::new(
            sid.clone(),
            String::new(),
            JobPayload::Capability {
                name: "greet".into(),
                params: serde_json::json!({ "name": "axp" }),
            },
        );
        let greet_id = runtime.start_job(&greet_req).await.expect("start greet");

        let mut stream = runtime.attach_job(&sid, &greet_id, 0).expect("attach");
        let mut output = Vec::new();
        while let Some(frame) = stream.next().await {
            output.extend_from_slice(&frame.data);
        }
        assert_eq!(output, b"hello axp");

        let status = runtime.job_status(&sid, &greet_id).expect("status");
        assert_eq!(status.status, JobStatusProto::Exited { code: 0 });
        assert!(
            !runtime
                .cancel_job(&sid, &greet_id)
                .expect("cancel finished")
                .ok
        );

        let events = runtime.audit_events(&sid).expect("audit_events");
        assert!(
            events
                .iter()
                .any(|e| matches!(e.kind, AuditEventKind::SessionOpened))
        );
        assert!(events.iter().any(
            |e| matches!(e.kind, AuditEventKind::JobStarted { ref job_id } if job_id == &greet_id)
        ));
        assert!(
            events
                .iter()
                .any(|e| matches!(e.kind, AuditEventKind::JobFinished { ref job_id, .. } if job_id == &greet_id))
        );

        let wait_started = started.notified();
        tokio::pin!(wait_started);
        let wait_req = JobStartRequest::new(
            sid.clone(),
            String::new(),
            JobPayload::Capability {
                name: "wait_cancel".into(),
                params: serde_json::json!({}),
            },
        );
        let wait_id = runtime
            .start_job(&wait_req)
            .await
            .expect("start wait_cancel");
        wait_started.await;
        let wait_handle = runtime
            .jobs()
            .get(&wait_id)
            .expect("job exists before close");
        let cancelled = runtime.close_session(&sid).expect("close_session");
        assert_eq!(cancelled, 1);
        let mut final_status = JobStatus::Running;
        for _ in 0..200 {
            final_status = wait_handle
                .read()
                .unwrap_or_else(|p| p.into_inner())
                .status
                .clone();
            if final_status.is_terminal() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        assert_eq!(final_status, JobStatus::Killed);
        // Once the cancelled job finishes on a closed session, JobStore must reclaim it.
        assert!(runtime.jobs().get(&wait_id).is_none());
        assert!(matches!(
            runtime.audit_events(&sid),
            Err(Error::SessionNotFound(_))
        ));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn start_job_idempotent_deduplicates_sequential_and_concurrent_calls() {
        let runtime = AxpRuntime::new();
        runtime
            .register_provider(make_greet_provider(None))
            .expect("register provider");

        let dir = tempfile::tempdir().expect("tempdir");
        let caps = CapabilitySet::new(vec![RuntimeCapability::Tool("greet".into())]);
        let (sid, _token) = runtime
            .open_session(
                Some(Workspace::new(dir.path()).expect("workspace")),
                EnforcementTier::DevNone,
                caps,
                SessionOptions {
                    allow_in_process_providers: true,
                    ..SessionOptions::default()
                },
            )
            .expect("open session");

        let req = JobStartRequest::new(
            sid.clone(),
            String::new(),
            JobPayload::Capability {
                name: "greet".into(),
                params: serde_json::json!({ "name": "idem" }),
            },
        );

        let first = runtime
            .start_job_idempotent(&req, Some("seq-key"))
            .await
            .expect("first sequential start");
        let second = runtime
            .start_job_idempotent(&req, Some("seq-key"))
            .await
            .expect("second sequential start");
        assert_eq!(first, second);
        assert_eq!(runtime.jobs().list_for_session(&sid).len(), 1);

        let barrier = Arc::new(tokio::sync::Barrier::new(8));
        let mut tasks = Vec::new();
        for _ in 0..8 {
            let rt = runtime.clone();
            let req_clone = req.clone();
            let barrier_clone = Arc::clone(&barrier);
            tasks.push(tokio::spawn(async move {
                barrier_clone.wait().await;
                rt.start_job_idempotent(&req_clone, Some("concurrent-key"))
                    .await
            }));
        }

        let mut ids = Vec::new();
        for task in tasks {
            ids.push(task.await.expect("join").expect("idempotent start"));
        }
        assert!(ids.iter().all(|id| *id == ids[0]));
        assert_eq!(runtime.jobs().list_for_session(&sid).len(), 2);

        // Verify deterministic single-flight waiting when an entry is Pending.
        let pending_notify = Arc::new(Notify::new());
        {
            let mut map = runtime
                .idempotency
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            map.insert_replace(
                (sid.clone(), "pending-key".to_owned()),
                IdempotencyEntry::Pending(Arc::clone(&pending_notify), request_fingerprint(&req)),
            );
        }
        let rt_waiter = runtime.clone();
        let req_waiter = req.clone();
        let waiter = tokio::spawn(async move {
            rt_waiter
                .start_job_idempotent(&req_waiter, Some("pending-key"))
                .await
        });
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert!(!waiter.is_finished(), "waiter must block while Pending");

        let expected_id = JobId("j_ready_999".to_owned());
        {
            let mut map = runtime
                .idempotency
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            map.insert_replace(
                (sid.clone(), "pending-key".to_owned()),
                IdempotencyEntry::Ready(expected_id.clone(), request_fingerprint(&req)),
            );
        }
        pending_notify.notify_waiters();
        assert_eq!(
            waiter.await.expect("join waiter").expect("ready job"),
            expected_id
        );
    }

    #[tokio::test]
    async fn failed_start_does_not_poison_idempotency_key_and_close_clears_cache() {
        let runtime = AxpRuntime::new();
        runtime
            .register_provider(make_greet_provider(None))
            .expect("register provider");

        let dir = tempfile::tempdir().expect("tempdir");
        let caps = CapabilitySet::new(vec![RuntimeCapability::Tool("greet".into())]);
        let (sid, _token) = runtime
            .open_session(
                Some(Workspace::new(dir.path()).expect("workspace")),
                EnforcementTier::DevNone,
                caps,
                SessionOptions {
                    allow_in_process_providers: true,
                    ..SessionOptions::default()
                },
            )
            .expect("open session");

        // Invalid params fail schema validation before spawning a job.
        let bad_req = JobStartRequest::new(
            sid.clone(),
            String::new(),
            JobPayload::Capability {
                name: "greet".into(),
                params: serde_json::json!({}),
            },
        );
        let err = runtime
            .start_job_idempotent(&bad_req, Some("retry-key"))
            .await
            .expect_err("invalid params must fail");
        assert!(matches!(err, Error::SchemaValidation { .. }));

        // Retrying with the same key and valid params must succeed cleanly.
        let good_req = JobStartRequest::new(
            sid.clone(),
            String::new(),
            JobPayload::Capability {
                name: "greet".into(),
                params: serde_json::json!({ "name": "ok" }),
            },
        );
        let job_id = runtime
            .start_job_idempotent(&good_req, Some("retry-key"))
            .await
            .expect("retry after failure succeeds");
        assert_eq!(
            wait_for_terminal(&runtime, &job_id).await,
            JobStatus::Exited { code: 0 }
        );

        runtime.close_session(&sid).expect("close_session");
        assert!(
            runtime
                .idempotency
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .is_empty(),
            "close_session must purge idempotency entries"
        );

        let after_close = runtime
            .start_job_idempotent(&good_req, Some("retry-key"))
            .await
            .expect_err("closed session must not return cached job_id");
        assert!(matches!(after_close, Error::SessionNotFound(_)));
    }

    #[tokio::test]
    async fn shutdown_cancels_active_jobs() {
        let runtime = AxpRuntime::new();
        let started = Arc::new(Notify::new());
        runtime
            .register_provider(make_greet_provider(Some(Arc::clone(&started))))
            .expect("register provider");

        let dir = tempfile::tempdir().expect("tempdir");
        let caps = CapabilitySet::new(vec![RuntimeCapability::Tool("wait_cancel".into())]);
        let (sid, _token) = runtime
            .open_session(
                Some(Workspace::new(dir.path()).expect("workspace")),
                EnforcementTier::DevNone,
                caps,
                SessionOptions {
                    allow_in_process_providers: true,
                    ..SessionOptions::default()
                },
            )
            .expect("open session");

        let wait_started = started.notified();
        tokio::pin!(wait_started);
        let req = JobStartRequest::new(
            sid,
            String::new(),
            JobPayload::Capability {
                name: "wait_cancel".into(),
                params: serde_json::json!({}),
            },
        );
        let job_id = runtime.start_job(&req).await.expect("start job");
        wait_started.await;

        assert_eq!(runtime.shutdown(), 1);
        assert_eq!(
            wait_for_terminal(&runtime, &job_id).await,
            JobStatus::Killed
        );
    }

    #[tokio::test]
    async fn structured_events_hitl_approval_dry_run_and_revision_conflict() {
        use std::sync::atomic::{AtomicBool, Ordering};

        use axp_proto::JobEventFrame;
        use bytes::Bytes;

        let dry_run_called = Arc::new(AtomicBool::new(false));
        let dry_run_called_clone = Arc::clone(&dry_run_called);
        let handler_called = Arc::new(AtomicBool::new(false));
        let handler_called_clone = Arc::clone(&handler_called);

        let provider = InProcessProvider::builder("sim")
            .capability(
                "solve",
                "Run solver with progress, artifact, and approval prompt",
                "solve(steps: number): object",
                serde_json::json!({
                    "type": "object",
                    "properties": { "steps": { "type": "integer" } },
                    "required": ["steps"],
                    "additionalProperties": false
                }),
                move |params, ctx| {
                    let dry_run_called_clone = Arc::clone(&dry_run_called_clone);
                    let handler_called_clone = Arc::clone(&handler_called_clone);
                    Box::pin(async move {
                        if ctx.dry_run {
                            dry_run_called_clone.store(true, Ordering::Release);
                            return Ok(InProcessOutput::json(&serde_json::json!({
                                "dry_run": true,
                                "steps": params["steps"],
                            }))?
                            .with_revision("rev_preview"));
                        }
                        handler_called_clone.store(true, Ordering::Release);
                        let emitter = ctx.emitter.expect("emitter must be wired");
                        emitter.emit_progress(
                            25.0,
                            "assembling",
                            Some(serde_json::json!({ "steps": params["steps"] })),
                        );
                        let art = emitter
                            .emit_artifact(
                                "application/octet-stream",
                                Bytes::from_static(b"mesh-data"),
                            )
                            .expect("emit artifact");
                        let approval = emitter
                            .request_approval(
                                "Overwrite mesh",
                                "Updates mesh state",
                                Some(serde_json::json!({ "type": "object" })),
                            )
                            .await?;
                        assert_eq!(approval.decision, ApprovalDecision::Approve);
                        assert_eq!(approval.input, Some(serde_json::json!({ "note": "ok" })));
                        Ok(InProcessOutput::default()
                            .with_result(serde_json::json!({ "artifact_id": art.id }))
                            .with_revision("rev_2")
                            .with_undo_token("undo_1"))
                    })
                },
            )
            .build()
            .expect("valid provider");

        let runtime = AxpRuntime::new();
        runtime
            .register_provider(Arc::new(provider))
            .expect("register provider");

        let dir = tempfile::tempdir().expect("tempdir");
        let caps = CapabilitySet::new(vec![RuntimeCapability::Tool("solve".into())]);
        let (sid, _token) = runtime
            .open_session(
                Some(Workspace::new(dir.path()).expect("workspace")),
                EnforcementTier::DevNone,
                caps,
                SessionOptions {
                    allow_in_process_providers: true,
                    ..SessionOptions::default()
                },
            )
            .expect("open session");

        // 1. expected_revision mismatch before any revision is set returns RevisionConflict.
        let conflict_err = runtime
            .start_job(
                &JobStartRequest::new(
                    sid.clone(),
                    String::new(),
                    JobPayload::Capability {
                        name: "solve".into(),
                        params: serde_json::json!({ "steps": 4 }),
                    },
                )
                .with_expected_revision("rev_1"),
            )
            .await
            .expect_err("stale revision must fail");
        assert!(matches!(
            conflict_err,
            Error::RevisionConflict { ref expected, current: None } if expected == "rev_1"
        ));

        // 2. dry_run passes ctx.dry_run=true to handler without approval or revision mutation.
        let dry_id = runtime
            .start_job(
                &JobStartRequest::new(
                    sid.clone(),
                    String::new(),
                    JobPayload::Capability {
                        name: "solve".into(),
                        params: serde_json::json!({ "steps": 4 }),
                    },
                )
                .with_dry_run(true),
            )
            .await
            .expect("dry_run succeeds");
        let dry_resp = runtime
            .wait_job_response(&sid, &dry_id, 2_000)
            .await
            .expect("wait dry_run");
        assert_eq!(dry_resp.status, Some(JobStatusProto::Exited { code: 0 }));
        assert!(
            dry_run_called.load(Ordering::Acquire),
            "dry_run must invoke in-process handler with ctx.dry_run = true"
        );
        assert!(
            !handler_called.load(Ordering::Acquire),
            "dry_run must not enter live execution or request approval"
        );
        let mut dry_stream = runtime
            .attach_job_events(&sid, &dry_id, 0)
            .expect("attach dry events");
        let mut dry_frames = Vec::new();
        while let Some(frame) = dry_stream.next().await {
            dry_frames.push(frame);
        }
        assert_eq!(dry_frames.len(), 2);
        assert!(matches!(
            &dry_frames[0],
            JobEventFrame::Result { value, revision: Some(rev), .. }
                if value["dry_run"] == true && value["steps"] == 4 && rev == "rev_preview"
        ));
        assert!(matches!(
            &dry_frames[1],
            JobEventFrame::Terminal {
                status: JobStatusProto::Exited { code: 0 },
                ..
            }
        ));
        assert_eq!(
            runtime
                .sessions()
                .get(&sid)
                .expect("session")
                .read()
                .unwrap_or_else(|p| p.into_inner())
                .current_revision,
            None
        );

        // 3. Full run: Progress -> Artifact -> AwaitingApproval -> respond_approval -> Result -> Terminal.
        let job_id = runtime
            .start_job(&JobStartRequest::new(
                sid.clone(),
                String::new(),
                JobPayload::Capability {
                    name: "solve".into(),
                    params: serde_json::json!({ "steps": 8 }),
                },
            ))
            .await
            .expect("start solve");

        let mut stream = runtime
            .attach_job_events(&sid, &job_id, 0)
            .expect("attach job events");

        let progress = tokio::time::timeout(Duration::from_secs(2), stream.next())
            .await
            .expect("progress timeout")
            .expect("progress frame");
        assert!(matches!(
            progress,
            JobEventFrame::Progress {
                seq: 1,
                percent,
                ..
            } if (percent - 25.0).abs() < f32::EPSILON
        ));

        let artifact = tokio::time::timeout(Duration::from_secs(2), stream.next())
            .await
            .expect("artifact timeout")
            .expect("artifact frame");
        let artifact_id = match artifact {
            JobEventFrame::Artifact {
                seq: 2,
                artifact_id,
                byte_len: 9,
                ..
            } => artifact_id,
            other => panic!("expected Artifact frame, got {other:?}"),
        };
        assert_eq!(
            runtime
                .artifacts()
                .get(&artifact_id)
                .expect("shared artifact stored")
                .data
                .as_ref(),
            b"mesh-data"
        );

        let awaiting = tokio::time::timeout(Duration::from_secs(2), stream.next())
            .await
            .expect("awaiting timeout")
            .expect("awaiting frame");
        let approval_id = match awaiting {
            JobEventFrame::AwaitingApproval {
                seq: 3,
                approval_id,
                ..
            } => approval_id,
            other => panic!("expected AwaitingApproval frame, got {other:?}"),
        };

        let status = runtime.job_status(&sid, &job_id).expect("status");
        assert_eq!(
            status.status,
            JobStatusProto::AwaitingApproval {
                approval_id: approval_id.clone(),
                summary: "Overwrite mesh".into(),
            }
        );

        let respond = runtime
            .respond_approval(
                &sid,
                &job_id,
                &approval_id,
                ApprovalDecision::Approve,
                Some(serde_json::json!({ "note": "ok" })),
            )
            .expect("respond approval");
        assert!(respond.ok);

        let result_frame = tokio::time::timeout(Duration::from_secs(2), stream.next())
            .await
            .expect("result timeout")
            .expect("result frame");
        assert!(matches!(
            &result_frame,
            JobEventFrame::Result {
                seq: 4,
                revision: Some(rev),
                undo_token: Some(undo),
                ..
            } if rev == "rev_2" && undo == "undo_1"
        ));

        let terminal_frame = tokio::time::timeout(Duration::from_secs(2), stream.next())
            .await
            .expect("terminal timeout")
            .expect("terminal frame");
        assert!(matches!(
            terminal_frame,
            JobEventFrame::Terminal {
                seq: 5,
                status: JobStatusProto::Exited { code: 0 },
                ..
            }
        ));
        assert!(stream.next().await.is_none());

        // Session current_revision updated to rev_2; matching expected_revision passes, mismatch conflicts.
        let conflict_after = runtime
            .start_job(
                &JobStartRequest::new(
                    sid.clone(),
                    String::new(),
                    JobPayload::Capability {
                        name: "solve".into(),
                        params: serde_json::json!({ "steps": 1 }),
                    },
                )
                .with_dry_run(true)
                .with_expected_revision("rev_1"),
            )
            .await
            .expect_err("old revision must conflict");
        assert!(matches!(
            conflict_after,
            Error::RevisionConflict {
                ref expected,
                current: Some(ref cur)
            } if expected == "rev_1" && cur == "rev_2"
        ));

        let matching_ok = runtime
            .start_job(
                &JobStartRequest::new(
                    sid.clone(),
                    String::new(),
                    JobPayload::Capability {
                        name: "solve".into(),
                        params: serde_json::json!({ "steps": 1 }),
                    },
                )
                .with_dry_run(true)
                .with_expected_revision("rev_2"),
            )
            .await
            .expect("matching revision succeeds");
        assert_eq!(
            wait_for_terminal(&runtime, &matching_ok).await,
            JobStatus::Exited { code: 0 }
        );
        assert_eq!(
            runtime
                .sessions()
                .get(&sid)
                .expect("session")
                .read()
                .unwrap_or_else(|p| p.into_inner())
                .current_revision
                .as_deref(),
            Some("rev_2")
        );

        let audit = runtime.audit_events(&sid).expect("audit");
        assert!(
            audit
                .iter()
                .any(|e| matches!(e.kind, AuditEventKind::ApprovalRequested { .. }))
        );
        assert!(audit.iter().any(|e| matches!(
            e.kind,
            AuditEventKind::ApprovalResponded {
                decision: ApprovalDecision::Approve,
                ..
            }
        )));
    }

    #[tokio::test]
    async fn cancelling_while_awaiting_approval_wakes_handler_with_job_cancelled() {
        use axp_proto::JobEventFrame;

        let got_cancelled = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let got_cancelled_clone = Arc::clone(&got_cancelled);

        let provider = InProcessProvider::builder("sim")
            .capability(
                "pause_for_approval",
                "Wait on approval prompt until approved or cancelled",
                "pause_for_approval(): object",
                serde_json::json!({"type": "object"}),
                move |_params, ctx| {
                    let got_cancelled_clone = Arc::clone(&got_cancelled_clone);
                    Box::pin(async move {
                        let emitter = ctx.emitter.expect("emitter");
                        let res = emitter
                            .request_approval("Proceed", "Mutates state", None)
                            .await;
                        if matches!(res, Err(Error::JobCancelled)) {
                            got_cancelled_clone.store(true, std::sync::atomic::Ordering::Release);
                        }
                        res.map(|_| InProcessOutput::default())
                    })
                },
            )
            .build()
            .expect("valid provider");

        let runtime = AxpRuntime::new();
        runtime
            .register_provider(Arc::new(provider))
            .expect("register");

        let dir = tempfile::tempdir().expect("tempdir");
        let (sid, _) = runtime
            .open_session(
                Some(Workspace::new(dir.path()).expect("workspace")),
                EnforcementTier::DevNone,
                CapabilitySet::new(vec![RuntimeCapability::Tool("pause_for_approval".into())]),
                SessionOptions {
                    allow_in_process_providers: true,
                    ..SessionOptions::default()
                },
            )
            .expect("open session");

        let job_id = runtime
            .start_job(&JobStartRequest::new(
                sid.clone(),
                String::new(),
                JobPayload::Capability {
                    name: "pause_for_approval".into(),
                    params: serde_json::json!({}),
                },
            ))
            .await
            .expect("start job");

        let mut events = runtime
            .attach_job_events(&sid, &job_id, 0)
            .expect("attach events");
        let first = tokio::time::timeout(Duration::from_secs(2), events.next())
            .await
            .expect("awaiting timeout")
            .expect("awaiting frame");
        assert!(matches!(first, JobEventFrame::AwaitingApproval { .. }));

        let cancelled = runtime.cancel_job(&sid, &job_id).expect("cancel job");
        assert!(cancelled.ok);
        assert_eq!(
            wait_for_terminal(&runtime, &job_id).await,
            JobStatus::Killed
        );
        let terminal = tokio::time::timeout(Duration::from_secs(2), events.next())
            .await
            .expect("terminal timeout")
            .expect("terminal frame");
        assert!(matches!(
            terminal,
            JobEventFrame::Terminal {
                status: JobStatusProto::Killed,
                ..
            }
        ));
        assert!(
            got_cancelled.load(std::sync::atomic::Ordering::Acquire),
            "handler must wake with Error::JobCancelled"
        );
    }

    #[tokio::test]
    async fn delegate_session_attenuates_caps_ttl_in_process_and_revokes_recursively() {
        let runtime = AxpRuntime::new();
        let started = Arc::new(Notify::new());
        runtime
            .register_provider(make_greet_provider(Some(Arc::clone(&started))))
            .expect("register provider");

        let dir = tempfile::tempdir().expect("tempdir");
        let parent_caps = CapabilitySet::new(vec![
            RuntimeCapability::Tool("greet".into()),
            RuntimeCapability::Tool("wait_cancel".into()),
            RuntimeCapability::FsRead(dir.path().to_path_buf()),
        ]);
        let (parent_id, _parent_tok) = runtime
            .open_session(
                Some(Workspace::new(dir.path()).expect("workspace")),
                EnforcementTier::DevNone,
                parent_caps,
                SessionOptions {
                    allow_in_process_providers: false,
                    ..SessionOptions::default()
                },
            )
            .expect("open parent");

        // Widening allow_in_process_providers from false to true must fail.
        let widen_err = runtime
            .delegate_session(
                &parent_id,
                &[Capability("tool:greet".into())],
                Some(60),
                Some(true),
            )
            .expect_err("widening allow_in_process_providers must fail");
        assert!(matches!(widen_err, Error::CapabilityDenied { .. }));

        // Widening capabilities beyond parent must fail.
        let cap_err = runtime
            .delegate_session(
                &parent_id,
                &[Capability("proc.spawn".into())],
                Some(60),
                None,
            )
            .expect_err("widening capabilities must fail");
        assert!(matches!(cap_err, Error::CapabilityDenied { .. }));

        // Empty capabilities fails closed with zero grants.
        let (empty_child, _, _) = runtime
            .delegate_session(&parent_id, &[], Some(60), None)
            .expect("empty delegation succeeds");
        assert!(
            runtime
                .index(&empty_child)
                .expect("empty child index")
                .entries
                .is_empty()
        );

        // Parent with allow_in_process_providers = true and a capped TTL.
        let (inproc_parent, _inproc_tok) = runtime
            .open_session(
                Some(Workspace::new(dir.path()).expect("workspace")),
                EnforcementTier::DevNone,
                CapabilitySet::new(vec![
                    RuntimeCapability::Tool("greet".into()),
                    RuntimeCapability::Tool("wait_cancel".into()),
                ]),
                SessionOptions {
                    allow_in_process_providers: true,
                    ..SessionOptions::default()
                },
            )
            .expect("open in-process parent");

        let (child_id, child_tier, child_tok) = runtime
            .delegate_session(
                &inproc_parent,
                &[Capability("tool:wait_cancel".into())],
                Some(30),
                None,
            )
            .expect("delegate child");
        assert_eq!(child_tier, EnforcementTier::DevNone);
        assert!(runtime.sessions().authorize(&child_id, child_tok.expose()));

        // Grandchild requesting longer TTL is capped by child's expires_at.
        let (grandchild_id, _, grandchild_tok) = runtime
            .delegate_session(
                &child_id,
                &[Capability("tool:wait_cancel".into())],
                Some(3600),
                Some(true),
            )
            .expect("delegate grandchild");
        let child_exp = runtime
            .sessions()
            .get(&child_id)
            .unwrap()
            .read()
            .unwrap()
            .expires_at
            .expect("child expires_at");
        let grandchild_exp = runtime
            .sessions()
            .get(&grandchild_id)
            .unwrap()
            .read()
            .unwrap()
            .expires_at
            .expect("grandchild expires_at");
        assert!(
            grandchild_exp <= child_exp,
            "grandchild TTL must not exceed parent expiration"
        );
        assert!(
            runtime
                .sessions()
                .authorize(&grandchild_id, grandchild_tok.expose())
        );

        // Expired delegated session is rejected by authorize and engine.start.
        let (expired_id, _, expired_tok) = runtime
            .delegate_session(
                &inproc_parent,
                &[Capability("tool:greet".into())],
                Some(0),
                None,
            )
            .expect("delegate immediate expiry");
        assert!(
            !runtime
                .sessions()
                .authorize(&expired_id, expired_tok.expose()),
            "ttl_secs = 0 session must be immediately expired"
        );
        let expired_start = runtime
            .start_job(&JobStartRequest::new(
                expired_id.clone(),
                String::new(),
                JobPayload::Capability {
                    name: "greet".into(),
                    params: serde_json::json!({ "name": "late" }),
                },
            ))
            .await
            .expect_err("expired session start_job must fail");
        assert!(matches!(expired_start, Error::SessionNotFound(_)));

        // Start a running job in grandchild, then close root parent -> recursively cancels & revokes.
        let wait_started = started.notified();
        tokio::pin!(wait_started);
        let job_id = runtime
            .start_job(&JobStartRequest::new(
                grandchild_id.clone(),
                String::new(),
                JobPayload::Capability {
                    name: "wait_cancel".into(),
                    params: serde_json::json!({}),
                },
            ))
            .await
            .expect("start grandchild job");
        wait_started.await;

        let cancelled = runtime
            .close_session(&inproc_parent)
            .expect("close root parent");
        assert_eq!(cancelled, 1);
        assert_eq!(
            wait_for_terminal(&runtime, &job_id).await,
            JobStatus::Killed
        );
        assert!(runtime.sessions().get(&inproc_parent).is_none());
        assert!(runtime.sessions().get(&child_id).is_none());
        assert!(runtime.sessions().get(&grandchild_id).is_none());
        assert!(!runtime.sessions().authorize(&child_id, child_tok.expose()));
        assert!(
            !runtime
                .sessions()
                .authorize(&grandchild_id, grandchild_tok.expose())
        );
    }

    #[test]
    fn runtime_index_filtered_and_state_ops_work_for_active_sessions() {
        let runtime = AxpRuntime::new();
        let dir = tempfile::tempdir().expect("tempdir");
        let caps = CapabilitySet::new(vec![
            RuntimeCapability::Tool("git_diff".into()),
            RuntimeCapability::Tool("git_log".into()),
            RuntimeCapability::Tool("read_file".into()),
        ]);
        let (sid, _tok) = runtime
            .open_session(
                Some(Workspace::new(dir.path()).expect("workspace")),
                EnforcementTier::DevNone,
                caps,
                SessionOptions::default(),
            )
            .expect("open session");

        let page1 = runtime
            .index_filtered(&sid, Some("native"), None, Some(2))
            .expect("page 1");
        assert_eq!(
            page1
                .entries
                .iter()
                .map(|e| e.name.as_str())
                .collect::<Vec<_>>(),
            vec!["git_diff", "git_log"]
        );
        assert_eq!(page1.next_cursor.as_deref(), Some("2"));

        let page2 = runtime
            .index_filtered(&sid, Some("native"), page1.next_cursor.as_deref(), Some(2))
            .expect("page 2");
        assert_eq!(
            page2
                .entries
                .iter()
                .map(|e| e.name.as_str())
                .collect::<Vec<_>>(),
            vec!["read_file"]
        );
        assert_eq!(page2.next_cursor, None);

        runtime.state().set(
            "state://mesh/1",
            "application/json",
            serde_json::json!({"v": 1}),
        );
        runtime.state().set(
            "state://solver/1",
            "application/json",
            serde_json::json!({"v": 2}),
        );

        let list = runtime
            .list_state(&sid, Some("state://mesh/"))
            .expect("list_state");
        assert_eq!(list.entries.len(), 1);
        assert_eq!(list.entries[0].uri, "state://mesh/1");
        assert_eq!(list.entries[0].revision, 1);

        let entry = runtime
            .read_state(&sid, "state://mesh/1")
            .expect("read_state");
        assert_eq!(entry.value, serde_json::json!({"v": 1}));

        let missing = runtime
            .read_state(&sid, "state://missing")
            .expect_err("missing state must fail");
        assert!(matches!(missing, Error::StateNotFound { ref uri } if uri == "state://missing"));
    }

    fn make_discovery_provider() -> Arc<dyn Provider> {
        use crate::{CapabilityDescriptor, ExecutionSpec, NativeProvider};

        let descriptor = |name: &str, desc: &str, sig: &str| CapabilityDescriptor {
            name: name.to_owned(),
            desc: desc.to_owned(),
            signature: sig.to_owned(),
            schema: serde_json::json!({
                "type": "object",
                "properties": { "target": { "type": "string" } },
                "additionalProperties": false
            }),
            exec: ExecutionSpec {
                program: "true".into(),
                args_template: Vec::new(),
            },
        };
        let provider = NativeProvider::new(
            "eng",
            vec![
                descriptor(
                    "fea_mesh",
                    "Generate finite element mesh from CAD geometry",
                    "fea_mesh(target: string): object",
                ),
                descriptor(
                    "fea_solve",
                    "Solve linear structural step on prepared mesh",
                    "fea_solve(target: string): object",
                ),
                descriptor(
                    "stress_eval",
                    "Evaluate stress tensor from FEA displacement field",
                    "stress_eval(target: string): object",
                ),
                descriptor(
                    "material_lookup",
                    "Look up isotropic material stiffness and density values",
                    "material_lookup(target: string): object",
                ),
                descriptor(
                    "thermal_step",
                    "Compute steady heat flux from MATERIAL properties",
                    "thermal_step(target: string): object",
                ),
                descriptor(
                    "hidden_fea",
                    "Hidden FEA tool that must stay invisible to session",
                    "hidden_fea(target: string): object",
                ),
            ],
        )
        .expect("valid native discovery provider");
        Arc::new(provider)
    }

    #[test]
    fn runtime_index_filtered_with_query_matches_name_and_desc_with_pagination() {
        let runtime = AxpRuntime::new();
        runtime
            .register_provider(make_discovery_provider())
            .expect("register provider");

        let dir = tempfile::tempdir().expect("tempdir");
        let caps = CapabilitySet::new(vec![
            RuntimeCapability::Tool("fea_mesh".into()),
            RuntimeCapability::Tool("fea_solve".into()),
            RuntimeCapability::Tool("stress_eval".into()),
            RuntimeCapability::Tool("material_lookup".into()),
            RuntimeCapability::Tool("thermal_step".into()),
        ]);
        let (sid, _tok) = runtime
            .open_session(
                Some(Workspace::new(dir.path()).expect("workspace")),
                EnforcementTier::DevNone,
                caps,
                SessionOptions::default(),
            )
            .expect("open session");

        let p1 = runtime
            .index_filtered_with_query(&sid, Some("eng"), Some("  fea  "), None, Some(2))
            .expect("query page 1");
        assert_eq!(
            p1.entries
                .iter()
                .map(|e| e.name.as_str())
                .collect::<Vec<_>>(),
            vec!["fea_mesh", "fea_solve"]
        );
        assert_eq!(p1.next_cursor.as_deref(), Some("2"));

        let p2 = runtime
            .index_filtered_with_query(
                &sid,
                Some("eng"),
                Some("fea"),
                p1.next_cursor.as_deref(),
                Some(2),
            )
            .expect("query page 2");
        assert_eq!(
            p2.entries
                .iter()
                .map(|e| e.name.as_str())
                .collect::<Vec<_>>(),
            vec!["stress_eval"]
        );
        assert_eq!(p2.next_cursor, None);

        let mat = runtime
            .index_filtered_with_query(&sid, Some("eng"), Some("MATERIAL"), None, None)
            .expect("material query");
        assert_eq!(
            mat.entries
                .iter()
                .map(|e| e.name.as_str())
                .collect::<Vec<_>>(),
            vec!["material_lookup", "thermal_step"]
        );

        let blank = runtime
            .index_filtered_with_query(&sid, Some("eng"), Some("   "), None, None)
            .expect("blank query treated as unfiltered");
        assert_eq!(blank.entries.len(), 5);
    }

    #[test]
    fn runtime_index_filtered_with_query_tokenizes_and_ranks_by_match_count() {
        use crate::{CapabilityDescriptor, ExecutionSpec, NativeProvider};

        let runtime = AxpRuntime::new();
        runtime
            .register_provider(make_discovery_provider())
            .expect("register discovery provider");

        let extra_provider = NativeProvider::new(
            "solvers",
            vec![CapabilityDescriptor {
                name: "solve_5000".to_owned(),
                desc: "Run FEA job on 5000 element structural model".to_owned(),
                signature: "solve_5000(target: string): object".to_owned(),
                schema: serde_json::json!({
                    "type": "object",
                    "properties": { "target": { "type": "string" } },
                    "additionalProperties": false
                }),
                exec: ExecutionSpec {
                    program: "true".into(),
                    args_template: Vec::new(),
                },
            }],
        )
        .expect("valid extra provider");
        runtime
            .register_provider(Arc::new(extra_provider))
            .expect("register extra provider");

        let dir = tempfile::tempdir().expect("tempdir");
        let caps = CapabilitySet::new(vec![
            RuntimeCapability::Tool("fea_mesh".into()),
            RuntimeCapability::Tool("fea_solve".into()),
            RuntimeCapability::Tool("stress_eval".into()),
            RuntimeCapability::Tool("material_lookup".into()),
            RuntimeCapability::Tool("thermal_step".into()),
            RuntimeCapability::Tool("solve_5000".into()),
        ]);
        let (sid, _tok) = runtime
            .open_session(
                Some(Workspace::new(dir.path()).expect("workspace")),
                EnforcementTier::DevNone,
                caps,
                SessionOptions::default(),
            )
            .expect("open session");

        let mat_or_fea = runtime
            .index_filtered_with_query(&sid, None, Some("material FEA"), None, None)
            .expect("multi-word OR query");
        assert_eq!(
            mat_or_fea
                .entries
                .iter()
                .map(|e| e.name.as_str())
                .collect::<Vec<_>>(),
            vec![
                "fea_mesh",
                "fea_solve",
                "material_lookup",
                "solve_5000",
                "stress_eval",
                "thermal_step",
            ]
        );

        let ranked = runtime
            .index_filtered_with_query(&sid, None, Some("FEA 5000 element"), None, None)
            .expect("ranked multi-word query");
        assert_eq!(
            ranked
                .entries
                .iter()
                .map(|e| e.name.as_str())
                .collect::<Vec<_>>(),
            vec!["solve_5000", "fea_mesh", "fea_solve", "stress_eval"]
        );

        let p1 = runtime
            .index_filtered_with_query(&sid, None, Some("FEA 5000 element"), None, Some(2))
            .expect("ranked page 1");
        assert_eq!(
            p1.entries
                .iter()
                .map(|e| e.name.as_str())
                .collect::<Vec<_>>(),
            vec!["solve_5000", "fea_mesh"]
        );
        assert_eq!(p1.next_cursor.as_deref(), Some("2"));

        let p2 = runtime
            .index_filtered_with_query(
                &sid,
                None,
                Some("FEA 5000 element"),
                p1.next_cursor.as_deref(),
                Some(2),
            )
            .expect("ranked page 2");
        assert_eq!(
            p2.entries
                .iter()
                .map(|e| e.name.as_str())
                .collect::<Vec<_>>(),
            vec!["fea_solve", "stress_eval"]
        );
        assert_eq!(p2.next_cursor, None);
    }

    #[test]
    fn runtime_read_state_batch_reads_multiple_and_enforces_limits_and_missing() {
        let runtime = AxpRuntime::new();
        let dir = tempfile::tempdir().expect("tempdir");
        let (sid, _tok) = runtime
            .open_session(
                Some(Workspace::new(dir.path()).expect("workspace")),
                EnforcementTier::DevNone,
                CapabilitySet::default(),
                SessionOptions::default(),
            )
            .expect("open session");

        runtime.state().set(
            "state://mesh/1",
            "application/json",
            serde_json::json!({"elements": 5000}),
        );
        runtime.state().set(
            "state://solver/tol",
            "application/json",
            serde_json::json!({"tol": 1e-6}),
        );

        let batch = runtime
            .read_state_batch(
                &sid,
                &[
                    "state://mesh/1".to_owned(),
                    "state://solver/tol".to_owned(),
                    "state://mesh/1".to_owned(),
                ],
            )
            .expect("batch state read");
        assert_eq!(batch.entries.len(), 2);
        assert_eq!(
            batch.entries["state://mesh/1"].value,
            serde_json::json!({"elements": 5000})
        );
        assert_eq!(
            batch.entries["state://solver/tol"].value,
            serde_json::json!({"tol": 1e-6})
        );

        let empty = runtime.read_state_batch(&sid, &[]).expect("empty batch");
        assert!(empty.entries.is_empty());

        let exact_cap = vec!["state://mesh/1".to_owned(); MAX_STATE_READ_BATCH_URIS];
        let at_limit = runtime
            .read_state_batch(&sid, &exact_cap)
            .expect("50 URIs allowed");
        assert_eq!(at_limit.entries.len(), 1);

        let over_limit = vec!["state://mesh/1".to_owned(); MAX_STATE_READ_BATCH_URIS + 1];
        let limit_err = runtime
            .read_state_batch(&sid, &over_limit)
            .expect_err("51 URIs must fail");
        assert!(matches!(limit_err, Error::InvalidParams { .. }));

        let missing_err = runtime
            .read_state_batch(
                &sid,
                &["state://mesh/1".to_owned(), "state://missing".to_owned()],
            )
            .expect_err("missing URI must fail");
        assert!(
            matches!(missing_err, Error::StateNotFound { ref uri } if uri == "state://missing")
        );

        runtime.close_session(&sid).expect("close session");
        let closed_err = runtime
            .read_state_batch(&sid, &["state://mesh/1".to_owned()])
            .expect_err("closed session must fail");
        assert!(matches!(closed_err, Error::SessionNotFound(_)));
    }

    #[test]
    fn runtime_describe_batch_returns_multiple_and_hides_ungranted() {
        let runtime = AxpRuntime::new();
        runtime
            .register_provider(make_discovery_provider())
            .expect("register provider");

        let dir = tempfile::tempdir().expect("tempdir");
        let caps = CapabilitySet::new(vec![
            RuntimeCapability::Tool("fea_mesh".into()),
            RuntimeCapability::Tool("material_lookup".into()),
        ]);
        let (sid, _tok) = runtime
            .open_session(
                Some(Workspace::new(dir.path()).expect("workspace")),
                EnforcementTier::DevNone,
                caps,
                SessionOptions::default(),
            )
            .expect("open session");

        let batch = runtime
            .describe_batch(
                &sid,
                &[
                    "fea_mesh".to_owned(),
                    "material_lookup".to_owned(),
                    "fea_mesh".to_owned(),
                ],
            )
            .expect("batch describe");
        assert_eq!(batch.capabilities.len(), 2);
        assert_eq!(
            batch.capabilities["fea_mesh"].signature,
            "fea_mesh(target: string): object"
        );
        assert_eq!(
            batch.capabilities["material_lookup"].signature,
            "material_lookup(target: string): object"
        );

        let empty = runtime.describe_batch(&sid, &[]).expect("empty batch");
        assert!(empty.capabilities.is_empty());

        let exact_cap = vec!["fea_mesh".to_owned(); MAX_DESCRIBE_BATCH_NAMES];
        let at_limit = runtime
            .describe_batch(&sid, &exact_cap)
            .expect("50 names allowed");
        assert_eq!(at_limit.capabilities.len(), 1);

        let over_limit = vec!["fea_mesh".to_owned(); MAX_DESCRIBE_BATCH_NAMES + 1];
        let err = runtime
            .describe_batch(&sid, &over_limit)
            .expect_err("51 names must fail");
        assert!(matches!(err, Error::InvalidParams { .. }));

        let ungranted_err = runtime
            .describe_batch(&sid, &["fea_mesh".to_owned(), "hidden_fea".to_owned()])
            .expect_err("ungranted must fail");
        let unknown_err = runtime
            .describe_batch(&sid, &["fea_mesh".to_owned(), "missing_tool".to_owned()])
            .expect_err("unknown must fail");
        assert!(matches!(
            ungranted_err,
            Error::CapabilityNotFound { ref name } if name == "hidden_fea"
        ));
        assert!(matches!(
            unknown_err,
            Error::CapabilityNotFound { ref name } if name == "missing_tool"
        ));
        assert_eq!(
            ungranted_err.to_string().replace("hidden_fea", "<CAP>"),
            unknown_err.to_string().replace("missing_tool", "<CAP>"),
        );
    }

    #[tokio::test]
    async fn start_job_response_handles_wait_ms_some_and_none() {
        use bytes::Bytes;

        let release = crate::CancellationToken::new();
        let release_clone = release.clone();
        let provider = InProcessProvider::builder("sim")
            .capability(
                "fast_meta",
                "Emit artifact and return structured result immediately",
                "fast_meta(): object",
                serde_json::json!({ "type": "object" }),
                |_params, ctx| {
                    Box::pin(async move {
                        let emitter = ctx.emitter.expect("emitter must be wired");
                        emitter
                            .emit_artifact("text/plain", Bytes::from_static(b"inline-art"))
                            .expect("emit artifact");
                        Ok(InProcessOutput::json(&serde_json::json!({ "done": true }))?
                            .with_revision("rev_inline")
                            .with_undo_token("undo_inline"))
                    })
                },
            )
            .capability(
                "gated",
                "Wait on test signal before returning greeting",
                "gated(): string",
                serde_json::json!({ "type": "object" }),
                move |_params, _ctx| {
                    let release_clone = release_clone.clone();
                    Box::pin(async move {
                        release_clone.cancelled().await;
                        Ok(InProcessOutput::text("released"))
                    })
                },
            )
            .build()
            .expect("valid provider");

        let runtime = AxpRuntime::new();
        runtime
            .register_provider(Arc::new(provider))
            .expect("register provider");

        let dir = tempfile::tempdir().expect("tempdir");
        let caps = CapabilitySet::new(vec![
            RuntimeCapability::Tool("fast_meta".into()),
            RuntimeCapability::Tool("gated".into()),
        ]);
        let (sid, _tok) = runtime
            .open_session(
                Some(Workspace::new(dir.path()).expect("workspace")),
                EnforcementTier::DevNone,
                caps,
                SessionOptions {
                    allow_in_process_providers: true,
                    ..SessionOptions::default()
                },
            )
            .expect("open session");

        let wait_resp = runtime
            .start_job_response(
                &JobStartRequest::new(
                    sid.clone(),
                    String::new(),
                    JobPayload::Capability {
                        name: "fast_meta".into(),
                        params: serde_json::json!({}),
                    },
                )
                .with_wait_ms(2_000),
            )
            .await
            .expect("start_job_response with wait_ms");
        assert_eq!(wait_resp.status, Some(JobStatusProto::Exited { code: 0 }));
        assert_eq!(wait_resp.result, Some(serde_json::json!({ "done": true })));
        assert_eq!(wait_resp.revision.as_deref(), Some("rev_inline"));
        assert_eq!(wait_resp.undo_token.as_deref(), Some("undo_inline"));
        assert_eq!(wait_resp.artifacts.len(), 1);
        assert_eq!(wait_resp.artifacts[0].media_type, "text/plain");
        assert_eq!(wait_resp.artifacts[0].byte_len, 10);

        let async_resp = runtime
            .start_job_response(&JobStartRequest::new(
                sid,
                String::new(),
                JobPayload::Capability {
                    name: "gated".into(),
                    params: serde_json::json!({}),
                },
            ))
            .await
            .expect("start_job_response without wait_ms");
        assert_eq!(async_resp.status, None);
        assert_eq!(async_resp.result, None);
        assert_eq!(async_resp.revision, None);
        assert_eq!(async_resp.undo_token, None);
        assert!(async_resp.artifacts.is_empty());

        release.cancel();
        assert_eq!(
            wait_for_terminal(&runtime, &async_resp.job_id).await,
            JobStatus::Exited { code: 0 }
        );
    }

    /// A runtime with one capability `run` and a session that may call it.
    fn runtime_with_run_capability<H>(handler: H) -> (AxpRuntime, SessionId)
    where
        H: for<'a> Fn(
                &'a serde_json::Value,
                crate::InvocationContext,
            ) -> crate::InProcessFuture<'a>
            + Send
            + Sync
            + 'static,
    {
        let provider = InProcessProvider::builder("sync")
            .capability(
                "run",
                "Run synchronous work",
                "run(): string",
                serde_json::json!({"type": "object", "additionalProperties": false}),
                handler,
            )
            .build()
            .expect("valid provider");
        let runtime = AxpRuntime::new();
        runtime
            .register_provider(Arc::new(provider))
            .expect("register provider");
        let (session_id, _token) = runtime
            .open_session(
                None,
                EnforcementTier::DevNone,
                CapabilitySet::new(vec![RuntimeCapability::Tool("run".into())]),
                SessionOptions {
                    allow_in_process_providers: true,
                    ..SessionOptions::default()
                },
            )
            .expect("open session");
        (runtime, session_id)
    }

    fn run_request(session_id: &SessionId, wait_ms: Option<u64>) -> JobStartRequest {
        let mut req = JobStartRequest::new(
            session_id.clone(),
            String::new(),
            JobPayload::Capability {
                name: "run".into(),
                params: serde_json::json!({}),
            },
        );
        req.wait_ms = wait_ms;
        req
    }

    /// A handler can panic before it returns its future. The job must fail, not
    /// stay `running` for ever.
    #[tokio::test]
    async fn in_process_handler_that_panics_before_its_future_fails_the_job() {
        let (runtime, session_id) = runtime_with_run_capability(|_params, _ctx| {
            panic!("panicked before the future");
        });

        let job_id = runtime
            .start_job(&run_request(&session_id, None))
            .await
            .expect("start job");
        match wait_for_terminal(&runtime, &job_id).await {
            JobStatus::Failed { reason, .. } => {
                assert!(reason.contains("panicked before the future"), "{reason}");
            }
            other => panic!("expected failed, got {other:?}"),
        }
    }

    /// `wait_ms` bounds the response even when the handler never yields.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn wait_ms_bounds_the_response_for_a_handler_that_never_yields() {
        let (release, gate) = std::sync::mpsc::channel::<()>();
        let gate = std::sync::Mutex::new(gate);
        let (runtime, session_id) = runtime_with_run_capability(move |_params, _ctx| {
            // The timeout only ends the test when `wait_ms` is not honoured.
            let released = gate
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .recv_timeout(Duration::from_secs(5))
                .is_ok();
            Box::pin(async move { Ok(InProcessOutput::text(format!("released={released}"))) })
        });

        let pending = runtime
            .start_job_response(&run_request(&session_id, Some(20)))
            .await
            .expect("start job");
        assert_eq!(
            pending.status, None,
            "the response came only after the handler ended"
        );

        release.send(()).expect("handler still waits");
        assert_eq!(
            wait_for_terminal(&runtime, &pending.job_id).await,
            JobStatus::Exited { code: 0 }
        );
    }

    #[tokio::test]
    async fn start_job_response_with_wait_ms_returns_early_on_awaiting_approval() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut registry = ProviderRegistry::new();
        let provider = InProcessProvider::builder("hitl")
            .capability(
                "needs_ok",
                "Pauses for approval then returns ok",
                "needs_ok(): object",
                serde_json::json!({"type": "object"}),
                |_params, ctx| {
                    Box::pin(async move {
                        let emitter = ctx.emitter.expect("emitter must be wired");
                        let reply = emitter
                            .request_approval("Approve action", "Applies change", None)
                            .await?;
                        InProcessOutput::json(&serde_json::json!({
                            "approved": reply.decision == axp_proto::ApprovalDecision::Approve
                        }))
                    })
                },
            )
            .build()
            .expect("valid provider");
        registry.register(Arc::new(provider)).expect("register");

        let runtime = AxpRuntime::with_registry(registry);
        let (sid, _token) = runtime
            .open_session(
                Some(Workspace::new(dir.path()).expect("workspace")),
                EnforcementTier::DevNone,
                CapabilitySet::new(vec![RuntimeCapability::Tool("needs_ok".into())]),
                SessionOptions {
                    allow_in_process_providers: true,
                    ..SessionOptions::default()
                },
            )
            .expect("open session");

        let started = tokio::time::Instant::now();
        let resp = runtime
            .start_job_response(
                &JobStartRequest::new(
                    sid.clone(),
                    String::new(),
                    JobPayload::Capability {
                        name: "needs_ok".into(),
                        params: serde_json::json!({}),
                    },
                )
                .with_wait_ms(5_000),
            )
            .await
            .expect("start_job_response");
        assert!(
            started.elapsed() < std::time::Duration::from_secs(2),
            "wait_ms must return immediately on AwaitingApproval, took {:?}",
            started.elapsed()
        );
        let approval_id = match resp.status {
            Some(JobStatusProto::AwaitingApproval {
                approval_id,
                summary,
            }) => {
                assert_eq!(summary, "Approve action");
                approval_id
            }
            other => panic!("expected AwaitingApproval, got {other:?}"),
        };

        runtime
            .respond_approval(
                &sid,
                &resp.job_id,
                approval_id,
                axp_proto::ApprovalDecision::Approve,
                None,
            )
            .expect("respond approval");
        assert_eq!(
            wait_for_terminal(&runtime, &resp.job_id).await,
            JobStatus::Exited { code: 0 }
        );
    }

    #[tokio::test]
    async fn start_job_idempotent_rejects_mismatched_payload_and_ignores_json_key_order() {
        let runtime = AxpRuntime::new();
        runtime
            .register_provider(make_greet_provider(None))
            .expect("register provider");

        let caps = CapabilitySet::new(vec![RuntimeCapability::Tool("greet".into())]);
        let (sid, _token) = runtime
            .open_session(
                None,
                EnforcementTier::DevNone,
                caps,
                SessionOptions {
                    allow_in_process_providers: true,
                    protocol_version: axp_proto::PROTOCOL_VERSION.to_owned(),
                    ..SessionOptions::default()
                },
            )
            .expect("open session");

        let mut map_a = serde_json::Map::new();
        map_a.insert("a".into(), serde_json::json!(1));
        map_a.insert("b".into(), serde_json::json!(2));
        let mut map_b = serde_json::Map::new();
        map_b.insert("b".into(), serde_json::json!(2));
        map_b.insert("a".into(), serde_json::json!(1));

        assert_eq!(
            CanonicalValue::from_json(&serde_json::Value::Object(map_a)),
            CanonicalValue::from_json(&serde_json::Value::Object(map_b)),
        );

        let req1 = JobStartRequest::new(
            sid.clone(),
            String::new(),
            JobPayload::Capability {
                name: "greet".into(),
                params: serde_json::json!({ "name": "alpha" }),
            },
        );
        let mut req2 = req1.clone();
        req2.payload = JobPayload::Capability {
            name: "greet".into(),
            params: serde_json::json!({ "name": "beta" }),
        };

        let id = runtime
            .start_job_idempotent(&req1, Some("idem-conflict"))
            .await
            .expect("initial start succeeds");
        assert_eq!(
            runtime
                .start_job_idempotent(&req1, Some("idem-conflict"))
                .await
                .expect("matching retry returns same id"),
            id
        );
        let err = runtime
            .start_job_idempotent(&req2, Some("idem-conflict"))
            .await
            .expect_err("different payload with same idempotency key must conflict");
        assert!(matches!(err, Error::IdempotencyConflict));
    }

    #[test]
    fn delegate_session_with_resources_enforces_version_attenuation_and_grants() {
        let runtime = AxpRuntime::new();
        let dir = tempfile::tempdir().expect("tempdir");
        let ws = Workspace::new(dir.path()).expect("workspace");
        let ws_id = ws.root().to_string_lossy().into_owned();

        let bound_ref = ResourceRef::workspace(ws_id.clone()).with_host("h_1");
        let (v02_parent, _) = runtime
            .open_session(
                Some(ws),
                EnforcementTier::DevNone,
                CapabilitySet::new(vec![
                    RuntimeCapability::FsReadWorkspace(std::path::PathBuf::new()),
                    RuntimeCapability::Tool("greet".into()),
                ]),
                SessionOptions {
                    allow_in_process_providers: false,
                    protocol_version: axp_proto::PROTOCOL_VERSION.to_owned(),
                    negotiated_profiles: BTreeMap::new(),
                    resources: vec![bound_ref.clone()],
                    opaque_workspace: true,
                    idle_timeout: None,
                    ..SessionOptions::default()
                },
            )
            .expect("open v0.2 parent");

        // Unbound resource must fail with DelegationWidens.
        let widen_err = runtime
            .delegate_session_with_resources(
                &v02_parent,
                &[],
                Some(&[ResourceRef::workspace("/other/ws")]),
                None,
                None,
                true,
            )
            .expect_err("unbound resource must fail");
        assert!(matches!(widen_err, Error::DelegationWidens { .. }));

        // Dropping workspace resource drops child workspace and rejects $workspace grant.
        let dropped_ws_cap_err = runtime
            .delegate_session_with_resources(
                &v02_parent,
                &[Capability("fs.read($workspace)".into())],
                Some(&[]),
                None,
                None,
                true,
            )
            .expect_err("$workspace without workspace resource must fail");
        assert!(matches!(dropped_ws_cap_err, Error::WorkspaceRequired));

        // Dropping workspace with non-workspace tool succeeds with workspace=None.
        let DelegatedSession {
            session_id: no_ws_child,
            resources: no_ws_resources,
            grants: no_ws_grants,
            ..
        } = runtime
            .delegate_session_with_resources(
                &v02_parent,
                &[Capability("tool:greet".into())],
                Some(&[]),
                None,
                None,
                true,
            )
            .expect("delegate without workspace");
        assert!(no_ws_resources.is_empty());
        assert!(
            runtime
                .sessions()
                .get(&no_ws_child)
                .expect("child")
                .read()
                .unwrap()
                .workspace
                .is_none()
        );
        assert_eq!(no_ws_grants.len(), 1);
        assert_eq!(no_ws_grants[0].enforced_by, EnforcedBy::Runtime);

        // Omitting host resolves from parent and rewrites $workspace grant on opaque workspace.
        let DelegatedSession {
            session_id: ws_child,
            resources: ws_resources,
            grants: ws_grants,
            ..
        } = runtime
            .delegate_session_with_resources(
                &v02_parent,
                &[Capability("fs.read($workspace/sub)".into())],
                Some(&[ResourceRef::workspace(ws_id)]),
                None,
                None,
                true,
            )
            .expect("delegate keeping workspace");
        assert_eq!(ws_resources, vec![bound_ref]);
        assert!(
            runtime
                .sessions()
                .get(&ws_child)
                .expect("ws child")
                .read()
                .unwrap()
                .workspace
                .is_some()
        );
        assert_eq!(ws_grants.len(), 1);
        assert_eq!(ws_grants[0].grant.as_str(), "fs.read($workspace/sub)");
        assert_eq!(ws_grants[0].enforced_by, EnforcedBy::None);
    }

    #[tokio::test]
    #[cfg_attr(windows, ignore = "needs a Unix shell and programs")]
    async fn delegated_session_ttl_expiry_cancels_running_job() {
        let dir = tempfile::tempdir().expect("tempdir");
        let ws = Workspace::new(dir.path()).expect("workspace");
        let runtime = AxpRuntime::new();
        let (parent_id, _parent_token) = runtime
            .open_session(
                Some(ws),
                EnforcementTier::DevNone,
                CapabilitySet::new(vec![RuntimeCapability::ProcSpawn]),
                SessionOptions::default(),
            )
            .expect("open parent");

        let delegated = runtime
            .delegate_session_with_resources(
                &parent_id,
                &[axp_proto::Capability("proc.spawn".into())],
                None,
                Some(1),
                None,
                false,
            )
            .expect("delegate with 1s ttl");

        let job_id = runtime
            .start_job(&JobStartRequest::new(
                delegated.session_id.clone(),
                delegated.cap_token.expose().to_owned(),
                JobPayload::Command {
                    command: "sleep 10".to_owned(),
                },
            ))
            .await
            .expect("start sleep job");

        let mut stream = runtime
            .attach_job(&delegated.session_id, &job_id, 0)
            .expect("attach job");

        // Stream must terminate promptly when the 1s TTL expires and cancels the job.
        let drain = tokio::time::timeout(std::time::Duration::from_secs(4), async {
            while stream.next().await.is_some() {}
        })
        .await;
        assert!(drain.is_ok(), "stream did not close on TTL expiry");
        for _ in 0..25 {
            if runtime.sessions().get(&delegated.session_id).is_none() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        assert!(
            runtime.sessions().get(&delegated.session_id).is_none(),
            "expired delegated session should be closed"
        );
    }

    #[tokio::test]
    async fn delegated_session_inherits_idle_timeout_and_reap_cascades_to_children_and_jobs() {
        let dir = tempfile::tempdir().unwrap();
        let ws = crate::Workspace::new(dir.path()).unwrap();
        let runtime = AxpRuntime::new();
        let idle = std::time::Duration::from_millis(90);
        let (parent_id, _parent_token) = runtime
            .open_session(
                Some(ws),
                EnforcementTier::DevNone,
                CapabilitySet::new(vec![RuntimeCapability::ProcSpawn]),
                SessionOptions {
                    idle_timeout: Some(idle),
                    ..Default::default()
                },
            )
            .expect("open parent");

        let delegated = runtime
            .delegate_session_with_resources(
                &parent_id,
                &[axp_proto::Capability("proc.spawn".into())],
                None,
                None,
                None,
                false,
            )
            .expect("delegate child");

        let child_handle = runtime
            .sessions()
            .get(&delegated.session_id)
            .expect("child session exists");
        assert_eq!(child_handle.read().unwrap().idle_timeout, Some(idle));

        // Start a long-running job on the child session.
        let job_id = runtime
            .start_job(&JobStartRequest::new(
                delegated.session_id.clone(),
                delegated.cap_token.expose().to_owned(),
                JobPayload::Command {
                    command: "sleep 10".to_owned(),
                },
            ))
            .await
            .expect("start sleep job");

        let mut stream = runtime
            .attach_job(&delegated.session_id, &job_id, 0)
            .expect("attach job");

        // Wait past idle timeout, then reap.
        tokio::time::sleep(std::time::Duration::from_millis(120)).await;
        let reaped = runtime.reap_expired_session_ids();
        assert!(
            reaped.contains(&parent_id),
            "expected parent session to be reaped, got: {reaped:?}"
        );
        assert!(runtime.sessions().get(&parent_id).is_none());
        assert!(
            runtime.sessions().get(&delegated.session_id).is_none(),
            "child session should cascade-close when parent is reaped"
        );

        let drain = tokio::time::timeout(std::time::Duration::from_secs(2), async {
            while stream.next().await.is_some() {}
        })
        .await;
        assert!(drain.is_ok(), "child job stream should close on cascade");
    }

    #[test]
    fn open_session_refuses_the_unknown_tier() {
        let runtime = AxpRuntime::new();
        let err = runtime
            .open_session(
                None,
                EnforcementTier::Unknown,
                CapabilitySet::default(),
                SessionOptions {
                    protocol_version: axp_proto::PROTOCOL_VERSION_0_2.to_owned(),
                    opaque_workspace: true,
                    ..SessionOptions::default()
                },
            )
            .expect_err("unknown tier must be refused");
        assert!(matches!(err, Error::InvalidParams { .. }), "{err:?}");
    }

    #[test]
    fn open_session_refuses_an_unsupported_protocol_version() {
        let runtime = AxpRuntime::new();
        for version in [axp_proto::PROTOCOL_VERSION_0_1, "2.0.0", ""] {
            let err = runtime
                .open_session(
                    None,
                    EnforcementTier::DevNone,
                    CapabilitySet::default(),
                    SessionOptions {
                        protocol_version: version.to_owned(),
                        opaque_workspace: true,
                        ..SessionOptions::default()
                    },
                )
                .expect_err("unsupported version must be refused");
            assert!(
                matches!(err, Error::UnsupportedProtocolVersion { .. }),
                "{version:?}: {err:?}"
            );
        }
        for version in [axp_proto::PROTOCOL_VERSION_0_2, axp_proto::PROTOCOL_VERSION] {
            runtime
                .open_session(
                    None,
                    EnforcementTier::DevNone,
                    CapabilitySet::default(),
                    SessionOptions {
                        opaque_workspace: true,
                        ..SessionOptions::for_protocol_version(version)
                    },
                )
                .expect("supported version opens");
        }
    }

    #[test]
    fn environment_resource_needs_the_profile_on_every_supported_version() {
        let runtime = AxpRuntime::new();
        for version in [axp_proto::PROTOCOL_VERSION_0_2, axp_proto::PROTOCOL_VERSION] {
            let err = runtime
                .open_session(
                    None,
                    EnforcementTier::DevNone,
                    CapabilitySet::default(),
                    SessionOptions {
                        protocol_version: version.to_owned(),
                        resources: vec![ResourceRef::new("environment", "env_1")],
                        opaque_workspace: true,
                        ..SessionOptions::default()
                    },
                )
                .expect_err("environment resource without the profile must be refused");
            assert!(
                matches!(err, Error::ResourceKindUnsupported { .. }),
                "{version}: {err:?}"
            );
        }
    }

    #[test]
    fn bounded_idempotency_map_maintains_exact_counts() {
        let mut map: BoundedIdempotencyMap<u32> = BoundedIdempotencyMap::new();
        let s1 = SessionId("s_1".to_owned());
        let s2 = SessionId("s_2".to_owned());

        assert!(map.insert_if_absent((s1.clone(), "k1".to_owned()), 1));
        assert!(!map.insert_if_absent((s1.clone(), "k1".to_owned()), 99));
        assert_eq!(map.session_count(&s1), 1);

        // Replacing an existing entry must not drift counts.
        map.insert_replace((s1.clone(), "k1".to_owned()), 2);
        assert_eq!(map.get(&(s1.clone(), "k1".to_owned())), Some(&2));
        assert_eq!(map.session_count(&s1), 1);

        // Inserting a new entry via insert_replace increments count.
        map.insert_replace((s1.clone(), "k2".to_owned()), 3);
        map.insert_replace((s2.clone(), "k1".to_owned()), 4);
        assert_eq!(map.session_count(&s1), 2);
        assert_eq!(map.session_count(&s2), 1);

        // Removing an absent key never underflows or drifts counts.
        assert_eq!(map.remove_entry(&(s1.clone(), "missing".to_owned())), None);
        assert_eq!(map.session_count(&s1), 2);

        // Purging s1 drops only s1 entries and zeroes its count.
        let mut seen = Vec::new();
        map.purge_session(&s1, |v| seen.push(*v));
        seen.sort_unstable();
        assert_eq!(seen, vec![2, 3]);
        assert_eq!(map.session_count(&s1), 0);
        assert_eq!(map.session_count(&s2), 1);

        // Racing PendingGuard::drop after purge_session must be a no-op.
        assert_eq!(map.remove_entry(&(s1.clone(), "k1".to_owned())), None);
        assert_eq!(map.session_count(&s1), 0);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn oversized_idempotency_key_rejected_for_jobs_and_channels() {
        let runtime = AxpRuntime::new();
        runtime
            .register_provider(make_greet_provider(None))
            .expect("register provider");

        let dir = tempfile::tempdir().expect("tempdir");
        let caps = CapabilitySet::new(vec![RuntimeCapability::Tool("greet".into())]);
        let mut negotiated_profiles = BTreeMap::new();
        negotiated_profiles.insert(
            axp_proto::PROFILE_CHANNEL.to_owned(),
            axp_proto::NegotiatedProfile::new("0.1"),
        );
        let (sid, _token) = runtime
            .open_session(
                Some(Workspace::new(dir.path()).expect("workspace")),
                EnforcementTier::DevNone,
                caps,
                SessionOptions {
                    allow_in_process_providers: true,
                    negotiated_profiles,
                    ..SessionOptions::default()
                },
            )
            .expect("open session");

        let over_key = "k".repeat(MAX_IDEMPOTENCY_KEY_BYTES + 1);
        let req = JobStartRequest::new(
            sid.clone(),
            String::new(),
            JobPayload::Capability {
                name: "greet".into(),
                params: serde_json::json!({ "name": "bound" }),
            },
        );
        let err = runtime
            .start_job_idempotent(&req, Some(&over_key))
            .await
            .expect_err("oversized job key must be rejected");
        assert!(matches!(err, Error::InvalidParams { .. }), "{err:?}");

        let ch_err = runtime
            .open_channel(&sid, "terminal", None, None, Vec::new(), Some(&over_key))
            .await
            .expect_err("oversized channel key must be rejected");
        assert!(matches!(ch_err, Error::InvalidParams { .. }), "{ch_err:?}");

        let exact_key = "k".repeat(MAX_IDEMPOTENCY_KEY_BYTES);
        runtime
            .start_job_idempotent(&req, Some(&exact_key))
            .await
            .expect("exact MAX_IDEMPOTENCY_KEY_BYTES key must succeed");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn job_idempotency_cap_allows_retries_and_releases_failed_starts() {
        let runtime = AxpRuntime::new().with_max_idempotency_keys_per_session(2);
        runtime
            .register_provider(make_greet_provider(None))
            .expect("register provider");

        let dir = tempfile::tempdir().expect("tempdir");
        let caps = CapabilitySet::new(vec![RuntimeCapability::Tool("greet".into())]);
        let (sid, _token) = runtime
            .open_session(
                Some(Workspace::new(dir.path()).expect("workspace")),
                EnforcementTier::DevNone,
                caps,
                SessionOptions {
                    allow_in_process_providers: true,
                    ..SessionOptions::default()
                },
            )
            .expect("open session");

        let req_a = JobStartRequest::new(
            sid.clone(),
            String::new(),
            JobPayload::Capability {
                name: "greet".into(),
                params: serde_json::json!({ "name": "a" }),
            },
        );
        let req_b = JobStartRequest::new(
            sid.clone(),
            String::new(),
            JobPayload::Capability {
                name: "greet".into(),
                params: serde_json::json!({ "name": "b" }),
            },
        );
        let bad_req = JobStartRequest::new(
            sid.clone(),
            String::new(),
            JobPayload::Capability {
                name: "missing_cap".into(),
                params: serde_json::json!({}),
            },
        );

        let j1 = runtime
            .start_job_idempotent(&req_a, Some("k1"))
            .await
            .expect("first key");
        // Failed start must release its slot so k2 can still proceed.
        assert!(
            runtime
                .start_job_idempotent(&bad_req, Some("k-fail"))
                .await
                .is_err()
        );
        let _j2 = runtime
            .start_job_idempotent(&req_b, Some("k2"))
            .await
            .expect("second key after failed start");

        // Retry of existing key succeeds even at cap.
        let j1_retry = runtime
            .start_job_idempotent(&req_a, Some("k1"))
            .await
            .expect("retry at cap");
        assert_eq!(j1_retry, j1);

        // Conflicting retry of existing key still reports IdempotencyConflict at cap.
        let conflict = runtime
            .start_job_idempotent(&req_b, Some("k1"))
            .await
            .expect_err("conflict at cap");
        assert!(
            matches!(conflict, Error::IdempotencyConflict),
            "{conflict:?}"
        );

        // New key at cap is rejected with ResourceLimit.
        let err = runtime
            .start_job_idempotent(&req_a, Some("k3"))
            .await
            .expect_err("third key must hit cap");
        assert!(
            matches!(err, Error::ResourceLimit { ref limit, .. } if limit == "max_idempotency_keys_per_session"),
            "{err:?}"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn channel_idempotency_cap_allows_retries_and_rejects_new_keys() {
        let runtime = AxpRuntime::new().with_max_idempotency_keys_per_session(1);
        let mut negotiated_profiles = BTreeMap::new();
        negotiated_profiles.insert(
            axp_proto::PROFILE_CHANNEL.to_owned(),
            axp_proto::NegotiatedProfile::new("0.1"),
        );
        let (sid, _token) = runtime
            .open_session(
                None,
                EnforcementTier::DevNone,
                CapabilitySet::default(),
                SessionOptions {
                    opaque_workspace: true,
                    negotiated_profiles,
                    ..SessionOptions::default()
                },
            )
            .expect("open session");

        let fp = channel_open_fingerprint("terminal", None, None, &[]);
        let recorded = ChannelOpenResponse {
            channel_id: ChannelId("ch_existing".to_owned()),
            kind: "terminal".to_owned(),
            state: ChannelState::Open,
            directions: axp_proto::ChannelDirections {
                down: None,
                up: None,
            },
            binding: ChannelBindingSpec::ws(),
            limits: runtime.channels.policy().to_proto_limits(),
        };
        {
            let mut map = lock_channel_idempotency(&runtime.channel_idempotency);
            map.insert_if_absent(
                (sid.clone(), "ck1".to_owned()),
                ChannelIdempotencyEntry::Ready(Box::new(recorded), fp),
            );
        }

        // Retry of existing channel key succeeds even at cap.
        let retry = runtime
            .open_channel(&sid, "terminal", None, None, Vec::new(), Some("ck1"))
            .await
            .expect("retry existing channel key at cap");
        assert_eq!(retry.channel_id.as_str(), "ch_existing");
        assert_eq!(retry.state, ChannelState::Closed);

        // Conflicting retry still reports IdempotencyConflict at cap.
        let conflict = runtime
            .open_channel(&sid, "other", None, None, Vec::new(), Some("ck1"))
            .await
            .expect_err("conflict at cap");
        assert!(
            matches!(conflict, Error::IdempotencyConflict),
            "{conflict:?}"
        );

        // New channel key at cap is rejected with ResourceLimit.
        let err = runtime
            .open_channel(&sid, "terminal", None, None, Vec::new(), Some("ck2"))
            .await
            .expect_err("new channel key must hit cap");
        assert!(
            matches!(err, Error::ResourceLimit { ref limit, .. } if limit == "max_idempotency_keys_per_session"),
            "{err:?}"
        );
    }

    #[test]
    fn with_max_sessions_enforces_limit_before_allocating_ids() {
        let runtime = AxpRuntime::new().with_max_sessions(1);
        let (sid, _token) = runtime
            .open_session(
                None,
                EnforcementTier::DevNone,
                CapabilitySet::default(),
                SessionOptions {
                    opaque_workspace: true,
                    ..SessionOptions::default()
                },
            )
            .expect("first session opens");
        let counter_after_first = runtime.session_counter.load(Ordering::SeqCst);

        let err = runtime
            .open_session(
                None,
                EnforcementTier::DevNone,
                CapabilitySet::default(),
                SessionOptions {
                    opaque_workspace: true,
                    ..SessionOptions::default()
                },
            )
            .expect_err("second session hits max_sessions");
        assert!(
            matches!(err, Error::ResourceLimit { ref limit, .. } if limit == "max_sessions"),
            "{err:?}"
        );
        assert_eq!(
            runtime.session_counter.load(Ordering::SeqCst),
            counter_after_first,
            "fast-path check must reject before allocating a session id"
        );

        let delegate_err = runtime
            .delegate_session(&sid, &[], None, None)
            .expect_err("delegated session hits max_sessions");
        assert!(
            matches!(delegate_err, Error::ResourceLimit { ref limit, .. } if limit == "max_sessions"),
            "{delegate_err:?}"
        );
        assert_eq!(
            runtime.session_counter.load(Ordering::SeqCst),
            counter_after_first,
            "delegate fast-path check must reject before allocating a session id"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn with_max_retained_jobs_per_session_configures_engine() {
        let runtime = AxpRuntime::new().with_max_retained_jobs_per_session(0);
        runtime
            .register_provider(make_greet_provider(None))
            .expect("register provider");

        let dir = tempfile::tempdir().expect("tempdir");
        let caps = CapabilitySet::new(vec![RuntimeCapability::Tool("greet".into())]);
        let (sid, _token) = runtime
            .open_session(
                Some(Workspace::new(dir.path()).expect("workspace")),
                EnforcementTier::DevNone,
                caps,
                SessionOptions {
                    allow_in_process_providers: true,
                    ..SessionOptions::default()
                },
            )
            .expect("open session");

        let req = JobStartRequest::new(
            sid.clone(),
            String::new(),
            JobPayload::Capability {
                name: "greet".into(),
                params: serde_json::json!({ "name": "no-retain" }),
            },
        );
        let job_id = runtime.start_job(&req).await.expect("start job");
        for _ in 0..200 {
            if runtime.jobs().get(&job_id).is_none() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        assert!(
            runtime.jobs().get(&job_id).is_none(),
            "finished unkeyed job must not be retained when max_retained_jobs_per_session is 0"
        );
    }
}
