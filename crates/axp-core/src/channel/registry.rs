//! Thread-safe channel registry, session reachability, and slot reservation.

use std::collections::{HashMap, HashSet, VecDeque};
use std::path::PathBuf;
use std::sync::atomic::Ordering;
use std::sync::{
    Arc, Mutex, RwLock, Weak,
    atomic::{AtomicU64, AtomicUsize},
};
use std::time::Duration;

use axp_proto::{
    ChannelBindingSpec, ChannelCloseReason, ChannelCloseResponse, ChannelDirectionSpec,
    ChannelDirections, ChannelId, ChannelListResponse, ChannelOpenResponse, ChannelRole,
    ChannelStatusResponse, DeliveryClass, EnforcementTier, LeaseAcquireResponse, LeaseActor,
    LeaseId, LeaseMode, LeaseReleaseResponse, LeaseRenewResponse, ResourceRef, SessionId,
    StateEntry,
};

use super::lease::LeaseStateProvider;
use super::record_session_audit;
use super::{
    Channel, ChannelAttachment, ChannelCloseHook, ChannelLimitsPolicy, ChannelOpenHook,
    DownChunkHook, TerminalResizeHook, has_covering_grant, required_grant_string, terminal,
};
use crate::AuditEventKind;
#[cfg(unix)]
use crate::egress::EgressProxyHandle;
use crate::egress::{EgressOwner, EgressPolicy, EgressRuntimeState, proxy_env_vars};
use crate::environment::{
    BoundEnvironmentInfo, EnvironmentExec, EnvironmentRegistry, ProcessOutput, TerminalSize,
};
use crate::state_store::WeakHostStateStore;
use crate::{
    CapabilitySet, Error, HostStateStore, Result, RuntimeCapability, SessionStore, Workspace,
};

/// Returns `true` if `potential_ancestor` is a strict ancestor of `node` in the
/// session delegation tree.
fn is_strict_ancestor(
    sessions: &SessionStore,
    potential_ancestor: &SessionId,
    node: &SessionId,
) -> bool {
    let mut visited = HashSet::new();
    let mut current = node.clone();
    while visited.insert(current.clone()) {
        let Some(handle) = sessions.get(&current) else {
            return false;
        };
        let parent = {
            let guard = handle.read().unwrap_or_else(|p| p.into_inner());
            guard.parent_session_id.clone()
        };
        match parent {
            Some(p) if p == *potential_ancestor => return true,
            Some(p) => current = p,
            None => return false,
        }
    }
    false
}

/// Returns `true` if `caller` can reach channels owned by `owner` (RFC 0003 §4).
///
/// A session reaches channels owned by itself, its ancestor sessions, and its
/// descendant sessions, and never channels in sibling or unrelated sessions.
#[must_use]
pub fn is_session_reachable(
    sessions: &SessionStore,
    caller: &SessionId,
    owner: &SessionId,
) -> bool {
    if caller == owner {
        return true;
    }
    is_strict_ancestor(sessions, owner, caller) || is_strict_ancestor(sessions, caller, owner)
}

struct OpenSlotGuard<'a> {
    reserved: &'a Mutex<HashMap<SessionId, (usize, usize)>>,
    session_id: SessionId,
    bytes: usize,
}

impl Drop for OpenSlotGuard<'_> {
    fn drop(&mut self) {
        let mut map = self.reserved.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(entry) = map.get_mut(&self.session_id) {
            entry.0 = entry.0.saturating_sub(1);
            entry.1 = entry.1.saturating_sub(self.bytes);
            if entry.0 == 0 && entry.1 == 0 {
                map.remove(&self.session_id);
            }
        }
    }
}

#[cfg_attr(not(unix), allow(dead_code))]
struct ChannelKeeperSlotGuard(Arc<AtomicUsize>);

impl Drop for ChannelKeeperSlotGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

#[cfg(unix)]
struct KeeperDirGuard(Option<PathBuf>);

#[cfg(unix)]
impl Drop for KeeperDirGuard {
    fn drop(&mut self) {
        if let Some(dir) = self.0.take() {
            let _ = std::fs::remove_dir_all(dir);
        }
    }
}

#[derive(Debug, Clone)]
struct ReattachConfig {
    reattach_window: Duration,
    max_keepers: usize,
    keeper_exe: Option<PathBuf>,
}

impl Default for ReattachConfig {
    fn default() -> Self {
        Self {
            reattach_window: Duration::ZERO,
            max_keepers: crate::keeper::DEFAULT_MAX_KEEPERS,
            keeper_exe: None,
        }
    }
}

/// Thread-safe registry of live and retained-closed [`Channel`] instances.
///
/// Cheap to clone — all clones share the same underlying map, policy, and hooks.
#[derive(Clone)]
pub struct ChannelRegistry {
    sessions: SessionStore,
    policy: Arc<RwLock<ChannelLimitsPolicy>>,
    channels: Arc<RwLock<HashMap<ChannelId, Arc<Channel>>>>,
    reserved: Arc<Mutex<HashMap<SessionId, (usize, usize)>>>,
    counter: Arc<AtomicU64>,
    next_lease_id: Arc<AtomicU64>,
    lease_index: Arc<RwLock<HashMap<LeaseId, ChannelId>>>,
    takeover_history: Arc<Mutex<HashMap<SessionId, VecDeque<tokio::time::Instant>>>>,
    state_store: Arc<RwLock<Option<WeakHostStateStore>>>,
    down_chunk_hook: Arc<RwLock<Option<DownChunkHook>>>,
    resize_hook: Arc<RwLock<Option<TerminalResizeHook>>>,
    open_hook: Arc<RwLock<Option<ChannelOpenHook>>>,
    close_hook: Arc<RwLock<Option<ChannelCloseHook>>>,
    screens: Arc<RwLock<Option<Arc<super::TerminalScreenStore>>>>,
    #[cfg_attr(not(unix), allow(dead_code))]
    egress_policy: Arc<RwLock<EgressPolicy>>,
    #[cfg_attr(not(unix), allow(dead_code))]
    egress_state: Arc<RwLock<Arc<EgressRuntimeState>>>,
    environments: Arc<RwLock<Option<EnvironmentRegistry>>>,
    reattach: Arc<RwLock<ReattachConfig>>,
    active_keepers: Arc<AtomicUsize>,
    /// Windows sandbox of each session, shared with the job engine.
    #[cfg(windows)]
    sandboxes: Arc<RwLock<crate::job::SessionSandboxes>>,
}

impl std::fmt::Debug for ChannelRegistry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let count = self
            .channels
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .len();
        f.debug_struct("ChannelRegistry")
            .field("channel_count", &count)
            .finish()
    }
}

impl ChannelRegistry {
    /// Create a new empty registry backed by `sessions` and `policy`.
    #[must_use]
    pub fn new(sessions: SessionStore, policy: ChannelLimitsPolicy) -> Self {
        let default_egress = EgressPolicy::default();
        Self {
            sessions,
            policy: Arc::new(RwLock::new(policy)),
            channels: Arc::new(RwLock::new(HashMap::new())),
            reserved: Arc::new(Mutex::new(HashMap::new())),
            counter: Arc::new(AtomicU64::new(1)),
            next_lease_id: Arc::new(AtomicU64::new(1)),
            lease_index: Arc::new(RwLock::new(HashMap::new())),
            takeover_history: Arc::new(Mutex::new(HashMap::new())),
            state_store: Arc::new(RwLock::new(None)),
            down_chunk_hook: Arc::new(RwLock::new(None)),
            resize_hook: Arc::new(RwLock::new(None)),
            open_hook: Arc::new(RwLock::new(None)),
            close_hook: Arc::new(RwLock::new(None)),
            screens: Arc::new(RwLock::new(None)),
            egress_state: Arc::new(RwLock::new(Arc::new(EgressRuntimeState::new(
                &default_egress,
            )))),
            egress_policy: Arc::new(RwLock::new(default_egress)),
            environments: Arc::new(RwLock::new(None)),
            reattach: Arc::new(RwLock::new(ReattachConfig::default())),
            active_keepers: Arc::new(AtomicUsize::new(0)),
            #[cfg(windows)]
            sandboxes: Arc::new(RwLock::new(Arc::new(Mutex::new(HashMap::new())))),
        }
    }

    /// Configure reattach-running keeper supervision for terminal channels
    /// (RFC 0009 §§3, 8).
    pub fn set_reattach_config(&self, window: Duration, max_keepers: usize, keeper_exe: PathBuf) {
        let mut cfg = self.reattach.write().unwrap_or_else(|p| p.into_inner());
        cfg.reattach_window = window;
        cfg.max_keepers = max_keepers;
        cfg.keeper_exe = Some(keeper_exe);
    }

    /// Builder variant of [`Self::set_reattach_config`].
    #[must_use]
    pub fn with_reattach_config(
        self,
        window: Duration,
        max_keepers: usize,
        keeper_exe: PathBuf,
    ) -> Self {
        self.set_reattach_config(window, max_keepers, keeper_exe);
        self
    }

    /// Configured reattach window (`Duration::ZERO` when disabled).
    #[must_use]
    pub fn reattach_window(&self) -> Duration {
        self.reattach
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .reattach_window
    }

    /// Configured maximum concurrent keeper count.
    #[must_use]
    pub fn max_keepers(&self) -> usize {
        self.reattach
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .max_keepers
    }

    /// Configured staged keeper executable path, if set.
    #[must_use]
    pub fn keeper_exe(&self) -> Option<PathBuf> {
        self.reattach
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .keeper_exe
            .clone()
    }

    /// Current number of active keeper-supervised terminal channels.
    #[must_use]
    pub fn active_keepers(&self) -> usize {
        self.active_keepers.load(Ordering::Acquire)
    }

    #[cfg(unix)]
    fn try_acquire_keeper_slot(&self, max_keepers: usize) -> Option<ChannelKeeperSlotGuard> {
        let mut cur = self.active_keepers.load(Ordering::Acquire);
        loop {
            if cur >= max_keepers {
                return None;
            }
            match self.active_keepers.compare_exchange_weak(
                cur,
                cur + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return Some(ChannelKeeperSlotGuard(Arc::clone(&self.active_keepers))),
                Err(actual) => cur = actual,
            }
        }
    }

    /// Share the job engine's per-session Windows sandboxes with terminals.
    #[cfg(windows)]
    pub(crate) fn set_windows_sandboxes(&self, sandboxes: crate::job::SessionSandboxes) {
        *self.sandboxes.write().unwrap_or_else(|p| p.into_inner()) = sandboxes;
    }

    pub(crate) fn set_environments(&self, environments: EnvironmentRegistry) {
        *self.environments.write().unwrap_or_else(|p| p.into_inner()) = Some(environments.clone());
        let snapshot: Vec<Arc<Channel>> = self
            .channels
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .values()
            .cloned()
            .collect();
        for ch in snapshot {
            ch.set_environments(Some(environments.clone()));
        }
    }

    pub(crate) fn set_egress_policy(&self, policy: EgressPolicy) {
        *self
            .egress_policy
            .write()
            .unwrap_or_else(|p| p.into_inner()) = policy;
    }

    pub(crate) fn set_egress_state(&self, state: Arc<EgressRuntimeState>) {
        *self.egress_state.write().unwrap_or_else(|p| p.into_inner()) = state;
    }

    pub(crate) fn set_state_store(&self, state: HostStateStore) {
        let weak = state.downgrade();
        *self.state_store.write().unwrap_or_else(|p| p.into_inner()) = Some(weak.clone());
        let snapshot: Vec<Arc<Channel>> = self
            .channels
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .values()
            .cloned()
            .collect();
        for ch in snapshot {
            ch.set_state_store(Some(weak.clone()));
        }
    }

    pub(crate) fn lease_state_provider(&self) -> LeaseStateProvider {
        LeaseStateProvider::new(Arc::downgrade(&self.channels))
    }

    /// Project `state://channel/<id>/lease` for `viewer` if `channel_id` is open and lease-managed.
    #[must_use]
    pub fn read_lease_state_entry(
        &self,
        viewer: &SessionId,
        channel_id: &ChannelId,
    ) -> Option<StateEntry> {
        let ch = self.get(channel_id)?;
        ch.read_lease_state_entry(viewer)
    }

    /// Return a clone of the current [`ChannelLimitsPolicy`].
    #[must_use]
    pub fn policy(&self) -> ChannelLimitsPolicy {
        self.policy
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }

    /// Replace the active [`ChannelLimitsPolicy`] used for newly opened channels.
    pub fn set_policy(&self, policy: ChannelLimitsPolicy) {
        *self.policy.write().unwrap_or_else(|p| p.into_inner()) = policy;
    }

    /// Validate and replace the active [`ChannelLimitsPolicy`] used for newly opened channels.
    pub fn try_set_policy(&self, policy: ChannelLimitsPolicy) -> Result<()> {
        policy.validate()?;
        *self.policy.write().unwrap_or_else(|p| p.into_inner()) = policy;
        Ok(())
    }

    /// Register a global `on_down_chunk` hook installed on newly opened channels.
    pub fn set_down_chunk_hook(&self, hook: Option<DownChunkHook>) {
        *self
            .down_chunk_hook
            .write()
            .unwrap_or_else(|p| p.into_inner()) = hook;
    }

    /// Register a global terminal resize hook installed on newly opened channels.
    pub fn set_resize_hook(&self, hook: Option<TerminalResizeHook>) {
        *self.resize_hook.write().unwrap_or_else(|p| p.into_inner()) = hook;
    }

    /// Register a global channel-open hook invoked when a channel opens.
    pub fn set_open_hook(&self, hook: Option<ChannelOpenHook>) {
        *self.open_hook.write().unwrap_or_else(|p| p.into_inner()) = hook;
    }

    /// Register a global channel-removal hook invoked when a channel is purged.
    pub fn set_close_hook(&self, hook: Option<ChannelCloseHook>) {
        *self.close_hook.write().unwrap_or_else(|p| p.into_inner()) = hook;
    }

    /// Attach the runtime [`TerminalScreenStore`] for snapshot hydration across restarts.
    pub fn set_terminal_screens(&self, screens: Arc<super::TerminalScreenStore>) {
        *self.screens.write().unwrap_or_else(|p| p.into_inner()) = Some(screens);
    }

    #[cfg_attr(not(unix), allow(dead_code))]
    fn session_has_terminal_snapshot(&self, session_id: &SessionId) -> bool {
        self.sessions.get(session_id).is_some_and(|handle| {
            let guard = handle.read().unwrap_or_else(|p| p.into_inner());
            guard.has_profile(axp_proto::PROFILE_TERMINAL)
                && guard.has_profile(axp_proto::PROFILE_STATE)
        })
    }

    /// Weak owner-session lookup helper avoiding `Arc` cycles when captured by
    /// a [`ChannelOpenHook`] installed on this registry.
    pub(crate) fn weak_owner_lookup(
        &self,
    ) -> impl Fn(&ChannelId) -> Option<SessionId> + Send + Sync + 'static + use<> {
        let weak_channels: Weak<RwLock<HashMap<ChannelId, Arc<Channel>>>> =
            Arc::downgrade(&self.channels);
        move |channel_id: &ChannelId| {
            let map = weak_channels.upgrade()?;
            let guard = map.read().unwrap_or_else(|p| p.into_inner());
            guard
                .get(channel_id)
                .map(|ch| ch.owner_session_id().clone())
        }
    }

    /// Reserve the next channel id, for a durable open that stores its
    /// record before the channel starts.
    pub(crate) fn reserve_channel_id(&self) -> Result<ChannelId> {
        self.next_channel_id()
    }

    fn next_channel_id(&self) -> Result<ChannelId> {
        let n = self.counter.fetch_add(1, Ordering::Relaxed);
        self.sessions
            .note_issued_id(crate::durable::IdKind::Channel, n)?;
        Ok(ChannelId(format!("c_{n}")))
    }

    /// Start channel and lease id numbers at the floors a durable store keeps.
    pub(crate) fn raise_id_counters(&self, channel_floor: u64, lease_floor: u64) {
        self.counter.fetch_max(channel_floor, Ordering::SeqCst);
        self.next_lease_id.fetch_max(lease_floor, Ordering::SeqCst);
    }

    /// Insert channels rebuilt from durable records after a restart.
    pub(crate) fn insert_restored(&self, channels: Vec<Arc<Channel>>) {
        let mut map = self.channels.write().unwrap_or_else(|p| p.into_inner());
        for ch in channels {
            ch.set_lease_context(
                Arc::clone(&self.next_lease_id),
                None,
                Arc::clone(&self.lease_index),
            );
            map.insert(ch.id().clone(), ch);
        }
    }

    /// Look up a channel by identifier without performing access checks.
    #[must_use]
    pub fn get(&self, channel_id: &ChannelId) -> Option<Arc<Channel>> {
        self.channels
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .get(channel_id)
            .cloned()
    }

    /// Returns `true` if `channel_id` exists and is reachable from `caller`.
    #[must_use]
    pub fn is_channel_reachable(
        &self,
        sessions: &SessionStore,
        caller: &SessionId,
        channel_id: &ChannelId,
    ) -> bool {
        let Some(ch) = self.get(channel_id) else {
            return false;
        };
        is_session_reachable(sessions, caller, ch.owner_session_id())
    }

    /// Returns `true` if `channel_id` exists, has kind `kind`, and is reachable from `caller`.
    #[must_use]
    pub fn is_channel_reachable_of_kind(
        &self,
        sessions: &SessionStore,
        caller: &SessionId,
        channel_id: &ChannelId,
        kind: &str,
    ) -> bool {
        let Some(ch) = self.get(channel_id) else {
            return false;
        };
        ch.kind() == kind && is_session_reachable(sessions, caller, ch.owner_session_id())
    }

    /// Returns `true` if `caller` is active, reaches `channel_id`, and holds a
    /// covering grant for `role` (`Observe` is satisfied by either `ChannelObserve`
    /// or `ChannelControl`).
    #[must_use]
    pub fn can_access_channel(
        &self,
        sessions: &SessionStore,
        caller: &SessionId,
        channel_id: &ChannelId,
        role: ChannelRole,
    ) -> bool {
        let Some(ch) = self.get(channel_id) else {
            return false;
        };
        if !is_session_reachable(sessions, caller, ch.owner_session_id()) {
            return false;
        }
        let Some(handle) = sessions.get(caller) else {
            return false;
        };
        let guard = handle.read().unwrap_or_else(|p| p.into_inner());
        if guard.closing || guard.is_expired() {
            return false;
        }
        has_covering_grant(&guard.capabilities, ch.kind(), channel_id, role)
    }

    fn reserve_session_slot<'a>(
        &'a self,
        session_id: &SessionId,
        policy: &ChannelLimitsPolicy,
    ) -> Result<OpenSlotGuard<'a>> {
        let new_bytes = usize::try_from(policy.replay_bytes).unwrap_or(usize::MAX);
        let channels_guard = self.channels.read().unwrap_or_else(|p| p.into_inner());
        let mut reserved_guard = self.reserved.lock().unwrap_or_else(|p| p.into_inner());

        let mut open_count = 0usize;
        let mut buffered_bytes = 0usize;
        for ch in channels_guard.values() {
            if ch.owner_session_id() == session_id {
                if ch.is_open() {
                    open_count = open_count.saturating_add(1);
                }
                buffered_bytes = buffered_bytes.saturating_add(ch.retained_budget_bytes());
            }
        }
        let (pending_count, pending_bytes) =
            reserved_guard.get(session_id).copied().unwrap_or((0, 0));

        if open_count.saturating_add(pending_count) >= policy.max_open_channels_per_session {
            return Err(Error::resource_limit(
                "max_open_channels_per_session",
                format!(
                    "max_open_channels_per_session ({}) exceeded",
                    policy.max_open_channels_per_session
                ),
            ));
        }
        if buffered_bytes
            .saturating_add(pending_bytes)
            .saturating_add(new_bytes)
            > policy.max_buffered_bytes_per_session
        {
            let mut closed_retained: Vec<(u64, &str, &Arc<Channel>, usize)> = channels_guard
                .values()
                .filter_map(|ch| {
                    if ch.owner_session_id() == session_id && !ch.is_open() {
                        let budget = ch.retained_budget_bytes();
                        if budget > 0 {
                            let seq = ch
                                .channel_id
                                .0
                                .strip_prefix("c_")
                                .and_then(|s| s.parse::<u64>().ok())
                                .unwrap_or(u64::MAX);
                            return Some((seq, ch.channel_id.0.as_str(), ch, budget));
                        }
                    }
                    None
                })
                .collect();
            closed_retained.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(b.1)));
            for (_, _, ch, budget) in closed_retained {
                if buffered_bytes
                    .saturating_add(pending_bytes)
                    .saturating_add(new_bytes)
                    <= policy.max_buffered_bytes_per_session
                {
                    break;
                }
                ch.free_retention();
                buffered_bytes = buffered_bytes.saturating_sub(budget);
            }
        }
        if buffered_bytes
            .saturating_add(pending_bytes)
            .saturating_add(new_bytes)
            > policy.max_buffered_bytes_per_session
        {
            return Err(Error::resource_limit(
                "max_buffered_bytes_per_session",
                format!(
                    "max_buffered_bytes_per_session ({}) exceeded",
                    policy.max_buffered_bytes_per_session
                ),
            ));
        }

        let entry = reserved_guard.entry(session_id.clone()).or_insert((0, 0));
        entry.0 = entry.0.saturating_add(1);
        entry.1 = entry.1.saturating_add(new_bytes);
        drop(reserved_guard);
        drop(channels_guard);

        Ok(OpenSlotGuard {
            reserved: &self.reserved,
            session_id: session_id.clone(),
            bytes: new_bytes,
        })
    }

    /// Open a `"terminal"` channel after caller/profile/grant/binding validation.
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn open_terminal_channel(
        &self,
        session_id: &SessionId,
        workspace: Option<&Workspace>,
        tier: EnforcementTier,
        capabilities: &CapabilitySet,
        is_v0_2: bool,
        opaque_workspace: bool,
        owner_has_lease_profile: bool,
        resource: Option<ResourceRef>,
        params: Option<serde_json::Value>,
        selected_binding: ChannelBindingSpec,
        bound_env: Option<BoundEnvironmentInfo>,
        reserved_id: Option<ChannelId>,
    ) -> Result<ChannelOpenResponse> {
        let policy = self.policy();
        if let Some(env) = bound_env {
            let validated =
                terminal::parse_terminal_params_in_env(params, &policy, workspace, &env)?;
            let slot_guard = self.reserve_session_slot(session_id, &policy)?;
            let channel_id = match reserved_id {
                Some(id) => id,
                None => self.next_channel_id()?,
            };

            let env_reg = self
                .environments
                .read()
                .unwrap_or_else(|p| p.into_inner())
                .clone();
            let mut env_vars = vec![("TERM".to_owned(), validated.term.clone())];
            let (proxy_password, tree_guard) = if env.has_network {
                if let Some(reg) = &env_reg {
                    match reg.register_egress_tree(
                        &env.environment_id,
                        EgressOwner::Channel(channel_id.clone()),
                        session_id.clone(),
                    )? {
                        Some((pw, guard)) => {
                            env_vars.extend(
                                proxy_env_vars(3128, &pw)
                                    .into_iter()
                                    .map(|(k, v)| (k.to_owned(), v)),
                            );
                            (Some(pw), Some(guard))
                        }
                        None => (None, None),
                    }
                } else {
                    (None, None)
                }
            } else {
                (None, None)
            };
            for (k, v) in &validated.env {
                if env.has_network
                    && (k.eq_ignore_ascii_case("HTTP_PROXY")
                        || k.eq_ignore_ascii_case("HTTPS_PROXY")
                        || k.eq_ignore_ascii_case("ALL_PROXY")
                        || k.eq_ignore_ascii_case("NO_PROXY"))
                {
                    continue;
                }
                env_vars.push((k.clone(), v.clone()));
            }

            let mut proc = match env
                .spawn(EnvironmentExec {
                    argv: validated.argv,
                    env: env_vars,
                    cwd: validated.cwd,
                    tty: true,
                    terminal_size: Some(TerminalSize {
                        cols: validated.cols,
                        rows: validated.rows,
                    }),
                    stdin: true,
                    proxy_password,
                })
                .await
            {
                Ok(p) => p,
                Err(e) => {
                    if let Some(guard) = tree_guard {
                        guard.finish().await;
                    }
                    return Err(e);
                }
            };

            let stdin = proc.input();
            let term_out = match proc.output() {
                ProcessOutput::Terminal(t) => Some(t),
                ProcessOutput::Pipes { stdout, .. } => Some(stdout),
            };
            let (ctrl_tx, ctrl_rx) = tokio::sync::mpsc::unbounded_channel();
            let source: Arc<dyn super::ChannelSource> =
                Arc::new(terminal::EnvTerminalSource::new(stdin, ctrl_tx));

            let directions = ChannelDirections {
                down: Some(ChannelDirectionSpec {
                    delivery: DeliveryClass::reliable(),
                }),
                up: Some(ChannelDirectionSpec {
                    delivery: DeliveryClass::reliable(),
                }),
            };
            let down_hook = self
                .down_chunk_hook
                .read()
                .unwrap_or_else(|p| p.into_inner())
                .clone();
            let resize_hook = self
                .resize_hook
                .read()
                .unwrap_or_else(|p| p.into_inner())
                .clone();
            let state_store = self
                .state_store
                .read()
                .unwrap_or_else(|p| p.into_inner())
                .clone();

            let (channel, shutdown_rx) = match Channel::new_with_environment(
                channel_id.clone(),
                "terminal".to_owned(),
                session_id.clone(),
                resource,
                directions,
                selected_binding,
                policy,
                source,
                self.sessions.clone(),
                down_hook,
                resize_hook,
                true,
                owner_has_lease_profile,
                Some((env.environment_id.clone(), env.generation)),
            ) {
                Ok(pair) => pair,
                Err(e) => {
                    let _ = proc.kill_tree().await;
                    if let Some(guard) = tree_guard {
                        guard.finish().await;
                    }
                    return Err(e);
                }
            };
            channel.set_lease_context(
                Arc::clone(&self.next_lease_id),
                state_store,
                Arc::clone(&self.lease_index),
            );
            channel.set_environments(env_reg);

            {
                let mut map = self.channels.write().unwrap_or_else(|p| p.into_inner());
                map.insert(channel_id.clone(), Arc::clone(&channel));
            }
            drop(slot_guard);

            if channel.is_lease_managed() {
                channel.notify_lease_state_changed(1);
            }

            let open_hook = self
                .open_hook
                .read()
                .unwrap_or_else(|p| p.into_inner())
                .clone();
            if let Some(hook) = open_hook {
                hook(&channel_id, "terminal", validated.cols, validated.rows);
            }

            record_session_audit(
                &self.sessions,
                session_id,
                AuditEventKind::ChannelOpened {
                    channel_id: channel_id.clone(),
                    kind: "terminal".to_owned(),
                },
            );

            let pump_channel = Arc::clone(&channel);
            tokio::spawn(async move {
                terminal::run_env_terminal_pump(
                    pump_channel,
                    proc,
                    term_out,
                    ctrl_rx,
                    shutdown_rx,
                    tree_guard,
                )
                .await;
            });

            return Ok(channel.open_response());
        }

        let ws = workspace.ok_or(Error::WorkspaceRequired)?;
        let validated = terminal::parse_terminal_params(params, &policy, ws, opaque_workspace)?;
        let slot_guard = self.reserve_session_slot(session_id, &policy)?;

        #[cfg(not(any(unix, windows)))]
        {
            let _ = (
                tier,
                capabilities,
                is_v0_2,
                owner_has_lease_profile,
                resource,
                selected_binding,
                validated,
                slot_guard,
            );
            Err(terminal::spawn_terminal_unsupported())
        }

        #[cfg(any(unix, windows))]
        {
            #[cfg(unix)]
            {
                let reattach_cfg = self
                    .reattach
                    .read()
                    .unwrap_or_else(|p| p.into_inner())
                    .clone();
                if reattach_cfg.reattach_window > Duration::ZERO
                    && let Some(keeper_exe) = reattach_cfg.keeper_exe
                    && let Some(store) = self.sessions.durable_for(session_id)
                    && let Some(keeper_slot) =
                        self.try_acquire_keeper_slot(reattach_cfg.max_keepers)
                {
                    return self
                        .open_terminal_channel_via_keeper(
                            session_id,
                            ws,
                            tier,
                            capabilities,
                            is_v0_2,
                            owner_has_lease_profile,
                            resource,
                            selected_binding,
                            reserved_id,
                            policy,
                            validated,
                            slot_guard,
                            store,
                            keeper_exe,
                            reattach_cfg.reattach_window,
                            keeper_slot,
                        )
                        .await;
                }
            }

            let egress_policy = self
                .egress_policy
                .read()
                .unwrap_or_else(|p| p.into_inner())
                .clone();
            let egress_state =
                Arc::clone(&self.egress_state.read().unwrap_or_else(|p| p.into_inner()));
            let channel_id = match reserved_id {
                Some(id) => id,
                None => self.next_channel_id()?,
            };
            #[cfg(windows)]
            let sandboxes = self
                .sandboxes
                .read()
                .unwrap_or_else(|p| p.into_inner())
                .clone();
            #[cfg(windows)]
            let (source, pty_handle, windows_sandbox, windows_ended_by) =
                terminal::spawn_terminal_pty(
                    session_id,
                    &channel_id,
                    &sandboxes,
                    ws,
                    tier,
                    capabilities,
                    is_v0_2,
                    &validated,
                    &egress_policy,
                    &egress_state,
                )
                .await?;
            #[cfg(unix)]
            let spawn_log = match self.sessions.durable_for(session_id) {
                Some(store) => store.spawn_log(channel_id.as_str())?,
                None => None,
            };
            #[cfg(unix)]
            let (source, pty_handle, prepared_proxy) = terminal::spawn_terminal_pty(
                ws,
                tier,
                capabilities,
                is_v0_2,
                &validated,
                &egress_policy,
                &egress_state,
                spawn_log.as_ref(),
            )?;
            let directions = ChannelDirections {
                down: Some(ChannelDirectionSpec {
                    delivery: DeliveryClass::reliable(),
                }),
                up: Some(ChannelDirectionSpec {
                    delivery: DeliveryClass::reliable(),
                }),
            };
            let down_hook = self
                .down_chunk_hook
                .read()
                .unwrap_or_else(|p| p.into_inner())
                .clone();
            let resize_hook = self
                .resize_hook
                .read()
                .unwrap_or_else(|p| p.into_inner())
                .clone();
            let state_store = self
                .state_store
                .read()
                .unwrap_or_else(|p| p.into_inner())
                .clone();

            let (channel, shutdown_rx) = Channel::new(
                channel_id.clone(),
                "terminal".to_owned(),
                session_id.clone(),
                resource,
                directions,
                selected_binding,
                policy,
                source,
                self.sessions.clone(),
                down_hook,
                resize_hook,
                true,
                owner_has_lease_profile,
            )?;
            channel.set_lease_context(
                Arc::clone(&self.next_lease_id),
                state_store,
                Arc::clone(&self.lease_index),
            );

            // Insert channel into map and release the open reservation atomically.
            {
                let mut map = self.channels.write().unwrap_or_else(|p| p.into_inner());
                map.insert(channel_id.clone(), Arc::clone(&channel));
            }
            drop(slot_guard);

            if channel.is_lease_managed() {
                channel.notify_lease_state_changed(1);
            }

            let open_hook = self
                .open_hook
                .read()
                .unwrap_or_else(|p| p.into_inner())
                .clone();
            if let Some(hook) = open_hook {
                hook(&channel_id, "terminal", validated.cols, validated.rows);
            }

            record_session_audit(
                &self.sessions,
                session_id,
                AuditEventKind::ChannelOpened {
                    channel_id: channel_id.clone(),
                    kind: "terminal".to_owned(),
                },
            );

            #[cfg(unix)]
            let egress_proxy = prepared_proxy.map(|prep| {
                let resolver = egress_state.resolver();
                EgressProxyHandle::spawn(
                    prep.listeners,
                    EgressOwner::Channel(channel_id.clone()),
                    session_id.clone(),
                    self.sessions.clone(),
                    prep.grants,
                    prep.password,
                    prep.policy,
                    (*egress_state).clone(),
                    resolver,
                    Some(prep.fd_guard),
                )
            });

            let pump_channel = Arc::clone(&channel);
            #[cfg(unix)]
            tokio::spawn(async move {
                terminal::run_terminal_pump(pump_channel, pty_handle, shutdown_rx, egress_proxy)
                    .await;
            });
            #[cfg(windows)]
            tokio::spawn(async move {
                terminal::run_terminal_pump(
                    pump_channel,
                    pty_handle,
                    shutdown_rx,
                    windows_sandbox,
                    windows_ended_by,
                )
                .await;
            });

            Ok(channel.open_response())
        }
    }

    fn lookup_checked(
        &self,
        caller: &SessionId,
        caller_caps: &CapabilitySet,
        channel_id: &ChannelId,
        required_role: ChannelRole,
    ) -> Result<Arc<Channel>> {
        let channel = self.get(channel_id).ok_or_else(|| Error::ChannelNotFound {
            channel_id: channel_id.clone(),
        })?;
        if !is_session_reachable(&self.sessions, caller, channel.owner_session_id()) {
            return Err(Error::ChannelNotFound {
                channel_id: channel_id.clone(),
            });
        }
        if !has_covering_grant(caller_caps, channel.kind(), channel_id, required_role) {
            return Err(Error::CapabilityDenied {
                required: required_grant_string(channel.kind(), channel_id, required_role),
            });
        }
        Ok(channel)
    }

    /// Return current status of `channel_id` if reachable and covered by
    /// `ChannelObserve` or `ChannelControl`.
    pub fn channel_status(
        &self,
        caller: &SessionId,
        caller_caps: &CapabilitySet,
        channel_id: &ChannelId,
    ) -> Result<ChannelStatusResponse> {
        let ch = self.lookup_checked(caller, caller_caps, channel_id, ChannelRole::Observe)?;
        Ok(ch.status_snapshot(caller))
    }

    /// Return all reachable channels covered by `caller_caps` (`ChannelControl`
    /// or `ChannelObserve`), optionally filtered by `kind_filter`.
    pub fn list_channels(
        &self,
        caller: &SessionId,
        caller_caps: &CapabilitySet,
        kind_filter: Option<&str>,
    ) -> ChannelListResponse {
        let snapshot: Vec<Arc<Channel>> = {
            let map = self.channels.read().unwrap_or_else(|p| p.into_inner());
            map.values().cloned().collect()
        };
        let mut entries: Vec<ChannelStatusResponse> = snapshot
            .into_iter()
            .filter(|ch| {
                kind_filter.is_none_or(|k| ch.kind() == k)
                    && is_session_reachable(&self.sessions, caller, ch.owner_session_id())
                    && has_covering_grant(caller_caps, ch.kind(), ch.id(), ChannelRole::Observe)
            })
            .map(|ch| ch.status_snapshot(caller))
            .collect();
        entries.sort_by(|a, b| a.channel_id.0.cmp(&b.channel_id.0));
        ChannelListResponse { entries }
    }

    /// Close `channel_id` (`ChannelCloseReason::Client`), sending `SIGHUP` -> grace -> `SIGKILL`.
    pub async fn close_channel(
        &self,
        caller: &SessionId,
        caller_caps: &CapabilitySet,
        channel_id: &ChannelId,
    ) -> Result<ChannelCloseResponse> {
        let ch = self.lookup_checked(caller, caller_caps, channel_id, ChannelRole::Control)?;
        ch.close_and_wait(ChannelCloseReason::Client).await;
        Ok(ChannelCloseResponse { ok: true })
    }

    /// Attach to `channel_id` as `role`, optionally replaying from `from_seq`.
    #[allow(clippy::too_many_arguments)]
    pub fn attach_channel(
        &self,
        caller: &SessionId,
        caller_caps: &CapabilitySet,
        channel_id: &ChannelId,
        role: ChannelRole,
        from_seq: Option<u64>,
        lease_aware: bool,
        control_epoch: Option<u64>,
    ) -> Result<ChannelAttachment> {
        let ch = self.lookup_checked(caller, caller_caps, channel_id, role)?;
        if role == ChannelRole::Control {
            self.check_channel_env_binding(&ch, caller, caller_caps)?;
        }
        ch.attach(caller.clone(), role, from_seq, lease_aware, control_epoch)
    }

    fn check_channel_env_binding(
        &self,
        ch: &Channel,
        caller: &SessionId,
        caller_caps: &CapabilitySet,
    ) -> Result<()> {
        let Some((env_id, _)) = ch.environment_binding() else {
            return Ok(());
        };
        let Some(env_reg) = self
            .environments
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
        else {
            return Ok(());
        };
        let caller_ws = self.sessions.get(caller).and_then(|h| {
            h.read()
                .unwrap_or_else(|p| p.into_inner())
                .workspace
                .clone()
        });
        env_reg.check_binding_invariant(env_id, caller, caller_caps, caller_ws.as_ref())
    }

    /// Acquire (or request / take over) a control lease on `channel_id` (RFC 0004 §3).
    #[allow(clippy::too_many_arguments)]
    pub fn lease_acquire(
        &self,
        caller: &SessionId,
        caller_caps: &CapabilitySet,
        channel_id: &ChannelId,
        mode: LeaseMode,
        ttl_ms: Option<u64>,
        actor: Option<LeaseActor>,
        note: Option<String>,
    ) -> Result<LeaseAcquireResponse> {
        if ttl_ms == Some(0) {
            return Err(Error::InvalidParams {
                reason: "ttl_ms must be greater than 0".to_owned(),
            });
        }
        if let Some(n) = note.as_ref()
            && n.len() > 256
        {
            return Err(Error::InvalidParams {
                reason: "note must be at most 256 bytes of UTF-8".to_owned(),
            });
        }

        let ch = self.lookup_checked(caller, caller_caps, channel_id, ChannelRole::Control)?;
        if mode == LeaseMode::Takeover {
            let takeover_cap = RuntimeCapability::ChannelTakeover {
                kind: ch.kind().to_owned(),
                channel_id: Some(channel_id.clone()),
            };
            if !caller_caps.permits(&takeover_cap) {
                return Err(Error::CapabilityDenied {
                    required: format!("channel.takeover({},{channel_id})", ch.kind()),
                });
            }
        }
        if !ch.is_lease_managed() {
            return Err(Error::LeaseUnsupported {
                channel_id: channel_id.clone(),
            });
        }
        if !ch.is_open() {
            return Err(Error::ChannelClosed {
                channel_id: channel_id.clone(),
            });
        }
        self.check_channel_env_binding(&ch, caller, caller_caps)?;

        let reserved_takeover_ts = if mode == LeaseMode::Takeover && !ch.is_held_by(caller) {
            let max_per_min = ch.limits().max_takeovers_per_minute as usize;
            let now = tokio::time::Instant::now();
            let mut history = self
                .takeover_history
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            let entries = history.entry(caller.clone()).or_default();
            if let Some(cutoff) = now.checked_sub(Duration::from_secs(60)) {
                while entries.front().is_some_and(|&ts| ts <= cutoff) {
                    entries.pop_front();
                }
            }
            if entries.len() >= max_per_min {
                return Err(Error::resource_limit(
                    "max_takeovers_per_minute",
                    format!(
                        "max_takeovers_per_minute ({}) exceeded for session `{}`",
                        ch.limits().max_takeovers_per_minute,
                        caller.as_str()
                    ),
                ));
            }
            entries.push_back(now);
            Some(now)
        } else {
            None
        };

        let res = ch.lease_acquire(caller, mode, ttl_ms, actor, note);
        let rollback_reservation = match &res {
            Ok((_, consumed_takeover)) => !*consumed_takeover,
            Err(_) => true,
        };
        if rollback_reservation && let Some(ts) = reserved_takeover_ts {
            let mut history = self
                .takeover_history
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            if let Some(entries) = history.get_mut(caller)
                && let Some(idx) = entries.iter().rposition(|t| *t == ts)
            {
                entries.remove(idx);
            }
        }
        let (resp, _) = res?;
        Ok(resp)
    }

    /// Renew a held lease owned by `caller` (RFC 0004 §3).
    pub fn lease_renew(
        &self,
        caller: &SessionId,
        lease_id: &LeaseId,
        ttl_ms: Option<u64>,
    ) -> Result<LeaseRenewResponse> {
        if ttl_ms == Some(0) {
            return Err(Error::InvalidParams {
                reason: "ttl_ms must be greater than 0".to_owned(),
            });
        }
        let channel_id = {
            self.lease_index
                .read()
                .unwrap_or_else(|p| p.into_inner())
                .get(lease_id)
                .cloned()
        };
        let Some(channel_id) = channel_id else {
            return Err(Error::LeaseNotFound {
                lease_id: lease_id.clone(),
            });
        };
        let ch = {
            self.channels
                .read()
                .unwrap_or_else(|p| p.into_inner())
                .get(&channel_id)
                .cloned()
        };
        let Some(ch) = ch else {
            return Err(Error::LeaseNotFound {
                lease_id: lease_id.clone(),
            });
        };
        ch.lease_renew(caller, lease_id, ttl_ms)
    }

    /// Release a held lease or cancel a pending request owned by `caller` (RFC 0004 §3, §4).
    pub async fn lease_release(
        &self,
        caller: &SessionId,
        lease_id: &LeaseId,
        restore: bool,
    ) -> Result<LeaseReleaseResponse> {
        let channel_id = {
            self.lease_index
                .read()
                .unwrap_or_else(|p| p.into_inner())
                .get(lease_id)
                .cloned()
        };
        let Some(channel_id) = channel_id else {
            return Err(Error::LeaseNotFound {
                lease_id: lease_id.clone(),
            });
        };
        let target = {
            self.channels
                .read()
                .unwrap_or_else(|p| p.into_inner())
                .get(&channel_id)
                .cloned()
        };
        let Some(ch) = target else {
            return Err(Error::LeaseNotFound {
                lease_id: lease_id.clone(),
            });
        };
        ch.lease_release(caller, lease_id, restore).await
    }

    /// Session teardown hook invoked from `AxpRuntime::close_session`:
    ///
    /// 1. Closes every channel owned by `session_id` with [`ChannelCloseReason::SessionEnded`],
    ///    ending its leases and removing those channels from the registry.
    /// 2. Ends leases, stack entries, pending requests, and attachments held by
    ///    `session_id` on any other channel before the session's audit log closes.
    pub fn on_session_closed(&self, session_id: &SessionId) {
        let (owned, others): (Vec<Arc<Channel>>, Vec<Arc<Channel>>) = {
            let mut map = self.channels.write().unwrap_or_else(|p| p.into_inner());
            let mut owned = Vec::new();
            let mut others = Vec::new();
            let owned_ids: Vec<ChannelId> = map
                .iter()
                .filter(|(_, ch)| ch.owner_session_id() == session_id)
                .map(|(id, _)| id.clone())
                .collect();
            for id in owned_ids {
                if let Some(ch) = map.remove(&id) {
                    owned.push(ch);
                }
            }
            for ch in map.values() {
                others.push(Arc::clone(ch));
            }
            (owned, others)
        };

        self.takeover_history
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .remove(session_id);

        let close_hook = self
            .close_hook
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .clone();

        for ch in owned {
            ch.close_sync(ChannelCloseReason::SessionEnded);
            if let Some(hook) = &close_hook {
                hook(ch.id());
            }
        }

        for ch in others {
            ch.on_non_owner_session_closed(session_id);
        }
    }

    /// Async session teardown hook awaiting each owned channel's source &
    /// egress proxy shutdown so `EgressSummary` lands before `SessionClosed`.
    pub async fn on_session_closed_and_wait(&self, session_id: &SessionId) {
        let (owned, others): (Vec<Arc<Channel>>, Vec<Arc<Channel>>) = {
            let mut map = self.channels.write().unwrap_or_else(|p| p.into_inner());
            let mut owned = Vec::new();
            let mut others = Vec::new();
            let owned_ids: Vec<ChannelId> = map
                .iter()
                .filter(|(_, ch)| ch.owner_session_id() == session_id)
                .map(|(id, _)| id.clone())
                .collect();
            for id in owned_ids {
                if let Some(ch) = map.remove(&id) {
                    owned.push(ch);
                }
            }
            for ch in map.values() {
                others.push(Arc::clone(ch));
            }
            (owned, others)
        };

        self.takeover_history
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .remove(session_id);

        let close_hook = self
            .close_hook
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .clone();

        for ch in owned {
            ch.close_and_wait(ChannelCloseReason::SessionEnded).await;
            if let Some(hook) = &close_hook {
                hook(ch.id());
            }
        }

        for ch in others {
            ch.on_non_owner_session_closed(session_id);
        }
    }

    /// Close all channels bound to `(environment_id, generation)` with `reason`.
    pub fn close_channels_for_environment(
        &self,
        environment_id: &str,
        generation: u64,
        reason: ChannelCloseReason,
    ) -> usize {
        let matching: Vec<Arc<Channel>> = {
            let map = self.channels.read().unwrap_or_else(|p| p.into_inner());
            map.values()
                .filter(|ch| {
                    ch.environment_binding()
                        .is_some_and(|(eid, g)| eid == environment_id && g == generation)
                })
                .cloned()
                .collect()
        };
        let close_hook = self
            .close_hook
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .clone();
        let count = matching.len();
        for ch in matching {
            ch.close_sync(reason);
            if let Some(hook) = &close_hook {
                hook(ch.id());
            }
        }
        count
    }

    /// Detach all active keeper-backed terminal channels for clean restart
    /// shutdown, returning the number of detached channels (RFC 0009 §12).
    pub async fn detach_all(&self) -> usize {
        let targets: Vec<(Arc<Channel>, super::KeeperChannelBridge)> = {
            let map = self.channels.read().unwrap_or_else(|p| p.into_inner());
            map.values()
                .filter(|ch| ch.is_open())
                .filter_map(|ch| ch.keeper_bridge().map(|bridge| (Arc::clone(ch), bridge)))
                .collect()
        };
        let mut detached = 0usize;
        for (ch, bridge) in targets {
            ch.mark_detached_for_restart();
            let (ack_tx, ack_rx) = tokio::sync::oneshot::channel();
            if bridge.send(super::KeeperChannelCmd::Detach { ack_tx }) {
                let _ = tokio::time::timeout(Duration::from_secs(2), ack_rx).await;
            }
            detached += 1;
        }
        detached
    }

    /// Restore an open keeper-backed terminal channel after a server restart
    /// and spawn the background reconnect task (RFC 0009 §§8, 9, 12).
    pub fn restore_reattachable_channel(
        &self,
        record: &crate::durable::ChannelRecord,
        store: Arc<crate::durable::DurableStore>,
        reattach_window: Duration,
    ) -> crate::Result<()> {
        let Some(kref) = record.keeper.clone() else {
            return Err(Error::InvalidParams {
                reason: format!(
                    "channel `{}` has no keeper reference",
                    record.open.channel_id
                ),
            });
        };

        let down_hook = self
            .down_chunk_hook
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .clone();
        let resize_hook = self
            .resize_hook
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .clone();
        let state_store = self
            .state_store
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .clone();

        let (channel, shutdown_rx) = Channel::restored_reattachable(
            record.clone(),
            &self.policy(),
            self.sessions.clone(),
            down_hook,
            resize_hook,
        )?;
        channel.set_lease_context(
            Arc::clone(&self.next_lease_id),
            state_store,
            Arc::clone(&self.lease_index),
        );

        let (cmd_tx, cmd_rx) = tokio::sync::mpsc::unbounded_channel();
        channel.set_keeper_bridge(Some(super::KeeperChannelBridge::new(cmd_tx)));

        {
            let mut map = self.channels.write().unwrap_or_else(|p| p.into_inner());
            map.insert(channel.id().clone(), Arc::clone(&channel));
        }

        if record.open.kind == "terminal"
            && self.session_has_terminal_snapshot(&record.owner_session_id)
        {
            if let Some(screens) = self
                .screens
                .read()
                .unwrap_or_else(|p| p.into_inner())
                .clone()
            {
                screens.register(
                    channel.id(),
                    super::DEFAULT_TERMINAL_COLS,
                    super::DEFAULT_TERMINAL_ROWS,
                );
            } else if let Some(open_hook) = self
                .open_hook
                .read()
                .unwrap_or_else(|p| p.into_inner())
                .clone()
            {
                open_hook(
                    channel.id(),
                    "terminal",
                    super::DEFAULT_TERMINAL_COLS,
                    super::DEFAULT_TERMINAL_ROWS,
                );
            }
        }

        #[cfg(not(unix))]
        {
            let _ = (store, kref, reattach_window, cmd_rx, shutdown_rx);
            channel.transition_closed(ChannelCloseReason::Interrupted, None);
            channel.mark_source_finished();
            Ok(())
        }

        #[cfg(unix)]
        {
            self.active_keepers.fetch_add(1, Ordering::AcqRel);
            let slot_guard = ChannelKeeperSlotGuard(Arc::clone(&self.active_keepers));
            let registry = self.clone();
            let use_tokio_spawn = tokio::runtime::Handle::try_current()
                .is_ok_and(|h| h.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread);
            if use_tokio_spawn {
                tokio::spawn(async move {
                    registry
                        .reattach_keeper_channel_task(
                            channel,
                            store,
                            kref,
                            reattach_window,
                            cmd_rx,
                            shutdown_rx,
                            slot_guard,
                        )
                        .await;
                });
            } else {
                let _ = std::thread::Builder::new()
                    .name("axp-keeper-reattach".to_owned())
                    .spawn(move || {
                        if let Ok(rt) = tokio::runtime::Builder::new_current_thread()
                            .enable_all()
                            .build()
                        {
                            rt.block_on(registry.reattach_keeper_channel_task(
                                channel,
                                store,
                                kref,
                                reattach_window,
                                cmd_rx,
                                shutdown_rx,
                                slot_guard,
                            ));
                        }
                    });
            }
            Ok(())
        }
    }

    #[cfg(unix)]
    #[allow(clippy::too_many_arguments)]
    async fn open_terminal_channel_via_keeper(
        &self,
        session_id: &SessionId,
        ws: &Workspace,
        tier: EnforcementTier,
        capabilities: &CapabilitySet,
        is_v0_2: bool,
        owner_has_lease_profile: bool,
        resource: Option<ResourceRef>,
        selected_binding: ChannelBindingSpec,
        reserved_id: Option<ChannelId>,
        policy: ChannelLimitsPolicy,
        validated: terminal::ValidatedTerminalParams,
        slot_guard: OpenSlotGuard<'_>,
        store: Arc<crate::durable::DurableStore>,
        keeper_exe: PathBuf,
        reattach_window: Duration,
        keeper_slot: ChannelKeeperSlotGuard,
    ) -> Result<ChannelOpenResponse> {
        use crate::keeper::job_runner::KeeperSpawnRequest;
        use crate::keeper::protocol::KeeperSpawnSpec;
        use crate::keeper::records::{
            KeeperRef, create_keeper_dir, generate_keeper_key, sha256_hex, write_key_file,
        };
        use crate::keeper::terminal_runner::spawn_keeper_terminal;

        let egress_policy = self
            .egress_policy
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .clone();
        let egress_state = Arc::clone(&self.egress_state.read().unwrap_or_else(|p| p.into_inner()));
        let implicit_workspace_read = !is_v0_2;
        let sandbox_policy =
            crate::job::build_sandbox_policy(tier, Some(ws), capabilities, implicit_workspace_read)
                .with_tty(true);

        let use_egress = sandbox_policy.egress_proxy && tier != EnforcementTier::DevNone;
        let (fd_guard, password) = if use_egress {
            let fd_guard = egress_state
                .try_reserve_tree(3)
                .ok_or_else(|| Error::grant_unenforced_with_cause("net.connect", "egress_limit"))?;
            let password = crate::egress::generate_proxy_password()?;
            (Some(fd_guard), Some(password))
        } else {
            (None, None)
        };

        let first_net_grant = capabilities
            .grants()
            .iter()
            .find_map(|g| match g {
                RuntimeCapability::NetConnect(t) => Some(format!("net.connect({t})")),
                _ => None,
            })
            .unwrap_or_else(|| "net.connect".to_owned());

        let channel_id = match reserved_id {
            Some(id) => id,
            None => self.next_channel_id()?,
        };
        let owner = channel_id.as_str().to_owned();
        let key = generate_keeper_key()?;
        let key_sha256 = sha256_hex(&key);
        let keeper_dir = create_keeper_dir(store.dir(), &owner)?;
        let mut keeper_dir_guard = KeeperDirGuard(Some(keeper_dir.clone()));
        write_key_file(&keeper_dir, &key)?;

        let spawn_log_path = if cfg!(any(target_os = "linux", target_os = "macos")) {
            Some(store.dir().join("spawn").join(&owner))
        } else {
            None
        };

        let (session_expires_at_ms, session_idle_deadline_ms) =
            session_deadline_snapshot(&self.sessions, session_id);
        let terminal_snapshot = self
            .screens
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .is_some()
            && self.session_has_terminal_snapshot(session_id);

        let env_pairs = terminal::build_keeper_env_pairs(ws, &validated, use_egress);
        let spec = KeeperSpawnSpec {
            argv: validated.argv.clone(),
            env: env_pairs,
            cwd: validated.cwd.clone(),
            policy: sandbox_policy,
            tty: true,
            cols: validated.cols,
            rows: validated.rows,
            log_path: None,
            log_cap_bytes: None,
            spawn_log_path: spawn_log_path.clone(),
            terminal_retention_bytes: Some(
                usize::try_from(policy.replay_bytes).unwrap_or(usize::MAX),
            ),
            terminal_window_bytes: Some(usize::try_from(policy.window_bytes).unwrap_or(usize::MAX)),
            terminal_max_frame_bytes: Some(
                usize::try_from(policy.max_frame_bytes).unwrap_or(usize::MAX),
            ),
            terminal_snapshot,
            reattach_window_ms: u64::try_from(reattach_window.as_millis()).unwrap_or(u64::MAX),
            job_timeout_ms: None,
            session_expires_at_ms,
            session_idle_deadline_ms,
            egress_proxy: use_egress,
            egress_credential: password.clone(),
            windows_app_container: None,
        };

        let mut conn = spawn_keeper_terminal(KeeperSpawnRequest {
            keeper_exe,
            keeper_dir: keeper_dir.clone(),
            owner: owner.clone(),
            spec,
            first_net_grant: first_net_grant.clone(),
        })
        .await?;

        let egress_proxy = if use_egress {
            let mut tokio_listeners = Vec::with_capacity(conn.egress_listeners.len());
            for std_listener in conn.egress_listeners.drain(..) {
                if std_listener.set_nonblocking(true).is_err() {
                    let _ = crate::keeper::restart::stop_keeper_by_identity(
                        &keeper_dir,
                        spawn_log_path.as_deref(),
                        Duration::from_secs(2),
                    );
                    return Err(Error::grant_unenforced_with_cause(
                        &first_net_grant,
                        "egress_setup_failed",
                    ));
                }
                match tokio::net::TcpListener::from_std(std_listener) {
                    Ok(l) => tokio_listeners.push(l),
                    Err(_) => {
                        let _ = crate::keeper::restart::stop_keeper_by_identity(
                            &keeper_dir,
                            spawn_log_path.as_deref(),
                            Duration::from_secs(2),
                        );
                        return Err(Error::grant_unenforced_with_cause(
                            &first_net_grant,
                            "egress_setup_failed",
                        ));
                    }
                }
            }
            if tokio_listeners.is_empty() {
                let _ = crate::keeper::restart::stop_keeper_by_identity(
                    &keeper_dir,
                    spawn_log_path.as_deref(),
                    Duration::from_secs(2),
                );
                return Err(Error::grant_unenforced_with_cause(
                    &first_net_grant,
                    "egress_setup_failed",
                ));
            }
            let grants = capabilities
                .grants()
                .iter()
                .filter_map(|g| match g {
                    RuntimeCapability::NetConnect(t) => Some(t.clone()),
                    _ => None,
                })
                .collect();
            let resolver = egress_state.resolver();
            Some(EgressProxyHandle::spawn(
                tokio_listeners,
                EgressOwner::Channel(channel_id.clone()),
                session_id.clone(),
                self.sessions.clone(),
                grants,
                password.unwrap_or_default(),
                egress_policy,
                (*egress_state).clone(),
                resolver,
                fd_guard,
            ))
        } else {
            None
        };

        let directions = ChannelDirections {
            down: Some(ChannelDirectionSpec {
                delivery: DeliveryClass::reliable(),
            }),
            up: Some(ChannelDirectionSpec {
                delivery: DeliveryClass::reliable(),
            }),
        };
        let down_hook = self
            .down_chunk_hook
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .clone();
        let resize_hook = self
            .resize_hook
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .clone();
        let state_store = self
            .state_store
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .clone();

        let (channel, shutdown_rx) = Channel::new(
            channel_id.clone(),
            "terminal".to_owned(),
            session_id.clone(),
            resource.clone(),
            directions,
            selected_binding,
            policy,
            Arc::new(super::KeeperSource),
            self.sessions.clone(),
            down_hook,
            resize_hook,
            true,
            owner_has_lease_profile,
        )?;
        channel.set_lease_context(
            Arc::clone(&self.next_lease_id),
            state_store,
            Arc::clone(&self.lease_index),
        );

        let kref = KeeperRef {
            owner: owner.clone(),
            dir: keeper_dir.clone(),
            key_sha256,
            pipe_name: None,
        };
        let (cmd_tx, cmd_rx) = tokio::sync::mpsc::unbounded_channel();
        channel.set_keeper_bridge(Some(super::KeeperChannelBridge::new(cmd_tx)));
        channel.set_keeper_ref(Some(kref.clone()));

        let open_resp = channel.open_response();
        let record = crate::durable::ChannelRecord {
            owner_session_id: session_id.clone(),
            open: open_resp.clone(),
            resource,
            environment_binding: None,
            idempotency: None,
            close_reason: None,
            detail: None,
            down_seq: 0,
            up_seq: 0,
            keeper: Some(kref),
        };
        if let Err(err) = store.put_channel(&record) {
            let _ = crate::keeper::restart::stop_keeper_by_identity(
                &keeper_dir,
                spawn_log_path.as_deref(),
                Duration::from_secs(2),
            );
            channel.transition_closed(ChannelCloseReason::Interrupted, None);
            channel.mark_source_finished();
            return Err(err);
        }
        keeper_dir_guard.0 = None;

        {
            let mut map = self.channels.write().unwrap_or_else(|p| p.into_inner());
            map.insert(channel_id.clone(), Arc::clone(&channel));
        }
        drop(slot_guard);

        if channel.is_lease_managed() {
            channel.notify_lease_state_changed(1);
        }

        let open_hook = self
            .open_hook
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .clone();
        if let Some(hook) = open_hook {
            hook(&channel_id, "terminal", validated.cols, validated.rows);
        }

        record_session_audit(
            &self.sessions,
            session_id,
            AuditEventKind::ChannelOpened {
                channel_id: channel_id.clone(),
                kind: "terminal".to_owned(),
            },
        );

        let pump_channel = Arc::clone(&channel);
        let pump_sessions = self.sessions.clone();
        let use_tokio_spawn = tokio::runtime::Handle::current().runtime_flavor()
            == tokio::runtime::RuntimeFlavor::MultiThread;
        if use_tokio_spawn {
            tokio::spawn(async move {
                run_keeper_terminal_pump(
                    pump_channel,
                    pump_sessions,
                    conn.link,
                    cmd_rx,
                    shutdown_rx,
                    egress_proxy,
                    keeper_dir,
                    spawn_log_path,
                    keeper_slot,
                    Some(conn.keeper_child),
                )
                .await;
            });
        } else {
            let std_stream = conn.link.into_std().map_err(|e| Error::ExecutionFailed {
                reason: format!("failed converting keeper link to std stream: {e}"),
            })?;
            std_stream
                .set_nonblocking(true)
                .map_err(|e| Error::ExecutionFailed {
                    reason: format!("failed setting keeper link nonblocking: {e}"),
                })?;
            let _ = std::thread::Builder::new()
                .name("axp-keeper-pump".to_owned())
                .spawn(move || {
                    if let Ok(rt) = tokio::runtime::Builder::new_current_thread()
                        .enable_all()
                        .build()
                    {
                        rt.block_on(async move {
                            if let Ok(stream) = tokio::net::UnixStream::from_std(std_stream) {
                                run_keeper_terminal_pump(
                                    pump_channel,
                                    pump_sessions,
                                    stream,
                                    cmd_rx,
                                    shutdown_rx,
                                    egress_proxy,
                                    keeper_dir,
                                    spawn_log_path,
                                    keeper_slot,
                                    Some(conn.keeper_child),
                                )
                                .await;
                            }
                        });
                    }
                });
        }

        Ok(open_resp)
    }

    #[cfg(unix)]
    #[allow(clippy::too_many_arguments)]
    async fn reattach_keeper_channel_task(
        &self,
        channel: Arc<Channel>,
        store: Arc<crate::durable::DurableStore>,
        kref: crate::keeper::records::KeeperRef,
        reattach_window: Duration,
        cmd_rx: tokio::sync::mpsc::UnboundedReceiver<super::KeeperChannelCmd>,
        mut shutdown_rx: tokio::sync::watch::Receiver<Option<ChannelCloseReason>>,
        slot_guard: ChannelKeeperSlotGuard,
    ) {
        use crate::keeper::job_runner::{recv_control_buffered, send_control_async};
        use crate::keeper::link::{connect_and_authenticate, is_protocol_mismatch};
        use crate::keeper::protocol::KeeperControl;
        use crate::keeper::records::{KeeperExitReason, read_and_verify_exit, read_and_verify_key};
        use crate::keeper::restart::stop_keeper_by_identity;

        let spawn_log_path = store.dir().join("spawn").join(&kref.owner);

        let Ok(key) = read_and_verify_key(&kref.dir, &kref.key_sha256) else {
            let _ =
                stop_keeper_by_identity(&kref.dir, Some(&spawn_log_path), Duration::from_secs(5));
            channel.transition_closed(ChannelCloseReason::Interrupted, None);
            channel.mark_source_finished();
            return;
        };

        let deadline = tokio::time::Instant::now() + reattach_window;
        let mut backoff = Duration::from_millis(250);
        #[allow(clippy::type_complexity)]
        let mut connected: Option<(
            tokio::net::UnixStream,
            bool,
            u64,
            Option<String>,
            Option<String>,
            Vec<std::net::TcpListener>,
        )> = None;

        loop {
            let dir = kref.dir.clone();
            let attempt = tokio::task::spawn_blocking(move || -> Result<_> {
                let mut link = connect_and_authenticate(&dir, &key)?;
                let hello = link.recv_control()?;
                if !matches!(hello, KeeperControl::Hello { .. }) {
                    return Err(Error::ExecutionFailed {
                        reason: format!("expected keeper Hello, got {hello:?}"),
                    });
                }
                link.send_control(&KeeperControl::StatusReq)?;
                let status = link.recv_control()?;
                let KeeperControl::StatusResp {
                    running,
                    up_next_seq,
                    lease_table_json,
                    egress_credential,
                    ..
                } = status
                else {
                    return Err(Error::ExecutionFailed {
                        reason: format!("expected keeper StatusResp, got {status:?}"),
                    });
                };
                let mut listeners = Vec::new();
                if egress_credential.is_some()
                    && let Ok(fds) = link.recv_fds(4)
                {
                    for fd in fds {
                        listeners.push(std::net::TcpListener::from(fd));
                    }
                }
                let std_stream = link.into_stream();
                std_stream
                    .set_nonblocking(true)
                    .map_err(|e| Error::ExecutionFailed {
                        reason: format!("failed setting reattached keeper stream nonblocking: {e}"),
                    })?;
                Ok((
                    std_stream,
                    running,
                    up_next_seq,
                    lease_table_json,
                    egress_credential,
                    listeners,
                ))
            });

            tokio::select! {
                biased;
                _ = shutdown_rx.changed() => {
                    if shutdown_rx.borrow().is_some() {
                        let reason = shutdown_rx.borrow().unwrap_or(ChannelCloseReason::Interrupted);
                        let _ = stop_keeper_by_identity(
                            &kref.dir,
                            Some(&spawn_log_path),
                            Duration::from_secs(5),
                        );
                        channel.transition_closed(reason, None);
                        channel.mark_source_finished();
                        return;
                    }
                }
                res = attempt => {
                    match res {
                        Ok(Ok((std_stream, running, up_next_seq, lease_table_json, egress_cred, listeners))) => {
                            if let Ok(tokio_stream) = tokio::net::UnixStream::from_std(std_stream) {
                                connected = Some((tokio_stream, running, up_next_seq, lease_table_json, egress_cred, listeners));
                                break;
                            }
                        }
                        Ok(Err(err))
                            if matches!(err, Error::InvalidToken { .. })
                                || is_protocol_mismatch(&err) =>
                        {
                            break;
                        }
                        Ok(Err(_)) | Err(_) => {}
                    }
                }
            }

            let now = tokio::time::Instant::now();
            if now >= deadline {
                break;
            }
            let sleep_dur = backoff.min(deadline.saturating_duration_since(now));
            tokio::select! {
                biased;
                _ = shutdown_rx.changed() => {
                    if shutdown_rx.borrow().is_some() {
                        let reason = shutdown_rx.borrow().unwrap_or(ChannelCloseReason::Interrupted);
                        let _ = stop_keeper_by_identity(
                            &kref.dir,
                            Some(&spawn_log_path),
                            Duration::from_secs(5),
                        );
                        channel.transition_closed(reason, None);
                        channel.mark_source_finished();
                        return;
                    }
                }
                _ = tokio::time::sleep(sleep_dur) => {}
            }
            backoff = (backoff * 2).min(Duration::from_secs(5));
        }

        let Some((mut stream, running, up_next_seq, lease_table_json, egress_cred, listeners)) =
            connected
        else {
            let _ =
                stop_keeper_by_identity(&kref.dir, Some(&spawn_log_path), Duration::from_secs(5));
            channel.transition_closed(ChannelCloseReason::Interrupted, None);
            channel.mark_source_finished();
            return;
        };

        let pending_reattach_lease_commit = if let Some(table_json) = lease_table_json {
            channel
                .import_lease_table_json_for_reattach(&table_json)
                .ok()
                .flatten()
        } else {
            None
        };
        channel.sync_up_next_seq(up_next_seq);

        let mut read_buf = Vec::new();
        if let Some((table_json, new_epoch)) = pending_reattach_lease_commit.as_ref() {
            let _ = send_control_async(
                &mut stream,
                &KeeperControl::LeaseCommit {
                    table_json: table_json.clone(),
                    new_control_epoch: Some(*new_epoch),
                },
            )
            .await;
        }
        let _ =
            send_control_async(&mut stream, &KeeperControl::TerminalFetch { from_seq: 0 }).await;
        let _ = send_control_async(&mut stream, &KeeperControl::TerminalScreenReq).await;

        let mut got_screen = false;
        let mut got_lease_commit = pending_reattach_lease_commit.is_none();
        let mut exited_info: Option<(KeeperExitReason, Option<i32>, Option<i32>)> = None;
        loop {
            if got_screen && got_lease_commit {
                break;
            }
            match tokio::time::timeout(
                Duration::from_secs(5),
                recv_control_buffered(&mut stream, &mut read_buf),
            )
            .await
            {
                Ok(Ok(KeeperControl::TerminalScreenResp { screen_json })) => {
                    if self.session_has_terminal_snapshot(channel.owner_session_id())
                        && let Some(screens) = self
                            .screens
                            .read()
                            .unwrap_or_else(|p| p.into_inner())
                            .clone()
                    {
                        screens.hydrate_from_json(channel.id(), &screen_json);
                    }
                    got_screen = true;
                }
                Ok(Ok(KeeperControl::LeaseCommitted { .. })) => {
                    got_lease_commit = true;
                }
                Ok(Ok(KeeperControl::TerminalDown { seq, data })) => {
                    channel.push_down_chunk_at_seq(seq, bytes::Bytes::from(data));
                    let _ =
                        send_control_async(&mut stream, &KeeperControl::TerminalDownAck { seq })
                            .await;
                }
                Ok(Ok(KeeperControl::Exited {
                    reason,
                    exit_code,
                    signal,
                })) => {
                    exited_info = Some((reason, exit_code, signal));
                    break;
                }
                Ok(Ok(_)) => {}
                Ok(Err(_)) | Err(_) => break,
            }
        }

        if let Some((reason, exit_code, signal)) = exited_info {
            let (close_reason, detail) =
                map_keeper_exit_to_channel_close(reason, exit_code, signal);
            channel.transition_closed(close_reason, detail);
            channel.mark_source_finished();
            let _ = std::fs::remove_file(&spawn_log_path);
            return;
        }

        if !running {
            let (reason, exit_code, signal) =
                if let Ok(Some(rec)) = read_and_verify_exit(&kref.dir, &key, &kref.owner) {
                    (rec.reason, rec.exit_code, rec.signal)
                } else {
                    (KeeperExitReason::Exited, None, None)
                };
            let (close_reason, detail) =
                map_keeper_exit_to_channel_close(reason, exit_code, signal);
            channel.transition_closed(close_reason, detail);
            channel.mark_source_finished();
            let _ = std::fs::remove_file(&spawn_log_path);
            return;
        }

        let egress_proxy = if let Some(password) = egress_cred
            && !listeners.is_empty()
        {
            let egress_policy = self
                .egress_policy
                .read()
                .unwrap_or_else(|p| p.into_inner())
                .clone();
            let egress_state =
                Arc::clone(&self.egress_state.read().unwrap_or_else(|p| p.into_inner()));
            let mut tokio_listeners = Vec::with_capacity(listeners.len());
            for std_listener in listeners {
                if std_listener.set_nonblocking(true).is_ok()
                    && let Ok(l) = tokio::net::TcpListener::from_std(std_listener)
                {
                    tokio_listeners.push(l);
                }
            }
            if tokio_listeners.is_empty() {
                None
            } else {
                let grants = self
                    .sessions
                    .get(channel.owner_session_id())
                    .map(|h| {
                        h.read()
                            .unwrap_or_else(|p| p.into_inner())
                            .capabilities
                            .grants()
                            .iter()
                            .filter_map(|g| match g {
                                RuntimeCapability::NetConnect(t) => Some(t.clone()),
                                _ => None,
                            })
                            .collect()
                    })
                    .unwrap_or_default();
                let fd_guard = egress_state.try_reserve_tree(3);
                let resolver = egress_state.resolver();
                Some(EgressProxyHandle::spawn(
                    tokio_listeners,
                    EgressOwner::Channel(channel.id().clone()),
                    channel.owner_session_id().clone(),
                    self.sessions.clone(),
                    grants,
                    password,
                    egress_policy,
                    (*egress_state).clone(),
                    resolver,
                    fd_guard,
                ))
            }
        } else {
            None
        };

        run_keeper_terminal_pump(
            channel,
            self.sessions.clone(),
            stream,
            cmd_rx,
            shutdown_rx,
            egress_proxy,
            kref.dir,
            Some(spawn_log_path),
            slot_guard,
            None,
        )
        .await;
    }

    /// Close all live channels across all sessions (used on runtime shutdown).
    pub fn close_all(&self, reason: ChannelCloseReason) {
        let all: Vec<Arc<Channel>> = {
            let mut map = self.channels.write().unwrap_or_else(|p| p.into_inner());
            let ids: Vec<ChannelId> = map
                .iter()
                .filter(|(_, ch)| !ch.is_detached_for_restart())
                .map(|(id, _)| id.clone())
                .collect();
            let mut to_close = Vec::with_capacity(ids.len());
            for id in ids {
                if let Some(ch) = map.remove(&id) {
                    to_close.push(ch);
                }
            }
            to_close
        };
        let close_hook = self
            .close_hook
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .clone();
        for ch in all {
            ch.close_sync(reason);
            if let Some(hook) = &close_hook {
                hook(ch.id());
            }
        }
    }
}

#[cfg(unix)]
fn map_keeper_exit_to_channel_close(
    reason: crate::keeper::records::KeeperExitReason,
    exit_code: Option<i32>,
    signal: Option<i32>,
) -> (ChannelCloseReason, Option<serde_json::Value>) {
    use crate::keeper::records::KeeperExitReason;

    let close_reason = match reason {
        KeeperExitReason::Exited => ChannelCloseReason::SourceEnded,
        KeeperExitReason::Killed => ChannelCloseReason::Client,
        KeeperExitReason::SessionExpired => ChannelCloseReason::SessionEnded,
        KeeperExitReason::Interrupted => ChannelCloseReason::Interrupted,
        KeeperExitReason::TimedOut | KeeperExitReason::LogOverflow => ChannelCloseReason::Error,
    };
    let detail = if exit_code.is_some() || signal.is_some() {
        Some(serde_json::json!({
            "exit_code": exit_code,
            "signal": signal,
        }))
    } else {
        None
    };
    (close_reason, detail)
}

#[cfg(unix)]
fn terminal_signal_name(sig: axp_proto::TerminalSignal) -> &'static str {
    use axp_proto::TerminalSignal;
    match sig {
        TerminalSignal::Hup => "SIGHUP",
        TerminalSignal::Int => "SIGINT",
        TerminalSignal::Quit => "SIGQUIT",
        TerminalSignal::Term => "SIGTERM",
        TerminalSignal::Kill => "SIGKILL",
    }
}

#[cfg(unix)]
fn session_deadline_snapshot(
    sessions: &SessionStore,
    session_id: &SessionId,
) -> (Option<u64>, Option<u64>) {
    use crate::keeper::job_runner::system_time_to_unix_ms;

    let Some(session_handle) = sessions.get(session_id) else {
        return (None, None);
    };
    let s = session_handle.read().unwrap_or_else(|p| p.into_inner());
    let exp_ms = s.expires_at.map(system_time_to_unix_ms);
    let idle_ms = s.idle_timeout.map(|_| {
        let rec = s.to_record();
        rec.last_activity_ms
            .saturating_add(rec.idle_timeout_ms.unwrap_or(0))
            .saturating_add(30_000)
    });
    (exp_ms, idle_ms)
}

#[cfg(unix)]
fn should_send_deadlines(
    last: (Option<u64>, Option<u64>),
    current: (Option<u64>, Option<u64>),
    last_sent_at: tokio::time::Instant,
) -> bool {
    if current == last {
        return false;
    }
    let only_idle_extended = current.0 == last.0
        && matches!((last.1, current.1), (Some(prev), Some(next)) if next > prev);
    !(only_idle_extended && last_sent_at.elapsed() < Duration::from_secs(30))
}

#[cfg(unix)]
#[allow(clippy::too_many_arguments)]
async fn run_keeper_terminal_pump(
    channel: Arc<Channel>,
    sessions: SessionStore,
    mut stream: tokio::net::UnixStream,
    mut cmd_rx: tokio::sync::mpsc::UnboundedReceiver<super::KeeperChannelCmd>,
    mut shutdown_rx: tokio::sync::watch::Receiver<Option<ChannelCloseReason>>,
    egress_proxy: Option<EgressProxyHandle>,
    keeper_dir: PathBuf,
    spawn_log_path: Option<PathBuf>,
    _slot_guard: ChannelKeeperSlotGuard,
    mut keeper_child: Option<std::process::Child>,
) {
    use crate::keeper::job_runner::{recv_control_buffered, send_control_async};
    use crate::keeper::protocol::KeeperControl;
    use crate::keeper::records::KeeperExitReason;
    use crate::keeper::restart::stop_keeper_by_identity;

    let mut read_buf = Vec::new();
    let mut pending_up_acks: VecDeque<(u64, tokio::sync::oneshot::Sender<super::KeeperUpAck>)> =
        VecDeque::new();
    #[allow(clippy::type_complexity)]
    let mut pending_lease_commits: VecDeque<
        tokio::sync::oneshot::Sender<Result<(u64, Option<u64>)>>,
    > = VecDeque::new();
    let mut last_deadlines = session_deadline_snapshot(&sessions, channel.owner_session_id());
    let mut last_deadline_sent_at = tokio::time::Instant::now();
    let mut deadline_tick = tokio::time::interval_at(
        tokio::time::Instant::now() + Duration::from_secs(15),
        Duration::from_secs(15),
    );
    deadline_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    loop {
        let shutdown_reason = *shutdown_rx.borrow();
        if let Some(reason) = shutdown_reason {
            if !channel.is_detached_for_restart() {
                let kreason = match reason {
                    ChannelCloseReason::SessionEnded => KeeperExitReason::SessionExpired,
                    ChannelCloseReason::Interrupted => KeeperExitReason::Interrupted,
                    _ => KeeperExitReason::Killed,
                };
                let _ =
                    send_control_async(&mut stream, &KeeperControl::Kill { reason: kreason }).await;
                let _ = stop_keeper_by_identity(
                    &keeper_dir,
                    spawn_log_path.as_deref(),
                    Duration::from_secs(2),
                );
                channel.transition_closed(reason, None);
            }
            break;
        }

        tokio::select! {
            biased;
            _ = shutdown_rx.changed() => {
                let shutdown_reason = *shutdown_rx.borrow();
                if let Some(reason) = shutdown_reason {
                    if !channel.is_detached_for_restart() {
                        let kreason = match reason {
                            ChannelCloseReason::SessionEnded => KeeperExitReason::SessionExpired,
                            ChannelCloseReason::Interrupted => KeeperExitReason::Interrupted,
                            _ => KeeperExitReason::Killed,
                        };
                        let _ = send_control_async(
                            &mut stream,
                            &KeeperControl::Kill { reason: kreason },
                        )
                        .await;
                        let _ = stop_keeper_by_identity(
                            &keeper_dir,
                            spawn_log_path.as_deref(),
                            Duration::from_secs(2),
                        );
                        channel.transition_closed(reason, None);
                    }
                    break;
                }
            }
            cmd = cmd_rx.recv() => {
                let Some(cmd) = cmd else {
                    break;
                };
                match cmd {
                    super::KeeperChannelCmd::TerminalUp {
                        seq,
                        control_epoch,
                        data,
                        ack_tx,
                    } => {
                        let msg = KeeperControl::TerminalUp {
                            seq,
                            control_epoch,
                            data: data.to_vec(),
                        };
                        if let Err(e) = send_control_async(&mut stream, &msg).await {
                            let _ = ack_tx.send(super::KeeperUpAck::Io(std::io::Error::other(
                                e.to_string(),
                            )));
                        } else {
                            pending_up_acks.push_back((seq, ack_tx));
                        }
                    }
                    super::KeeperChannelCmd::Resize { cols, rows, ack_tx } => {
                        let res = send_control_async(
                            &mut stream,
                            &KeeperControl::TerminalResize { cols, rows },
                        )
                        .await
                        .map_err(|e| std::io::Error::other(e.to_string()));
                        let _ = ack_tx.send(res);
                    }
                    super::KeeperChannelCmd::Signal { signal, ack_tx } => {
                        let res = send_control_async(
                            &mut stream,
                            &KeeperControl::TerminalSignal {
                                signal: terminal_signal_name(signal).to_owned(),
                            },
                        )
                        .await
                        .map_err(|e| std::io::Error::other(e.to_string()));
                        let _ = ack_tx.send(res);
                    }
                    super::KeeperChannelCmd::LeaseCommit {
                        table_json,
                        new_control_epoch,
                        reply,
                    } => {
                        if let Err(e) = send_control_async(
                            &mut stream,
                            &KeeperControl::LeaseCommit {
                                table_json,
                                new_control_epoch,
                            },
                        )
                        .await
                        {
                            let _ = reply.send(Err(e));
                        } else {
                            pending_lease_commits.push_back(reply);
                        }
                    }
                    super::KeeperChannelCmd::Detach { ack_tx } => {
                        while let Some(reply) = pending_lease_commits.pop_front() {
                            let _ = reply.send(Err(Error::ExecutionFailed {
                                reason: "terminal keeper detached during LeaseCommit".to_owned(),
                            }));
                        }
                        while let Some((_, tx)) = pending_up_acks.pop_front() {
                            let _ = tx.send(super::KeeperUpAck::Io(std::io::Error::new(
                                std::io::ErrorKind::BrokenPipe,
                                "terminal keeper detached",
                            )));
                        }
                        let _ = send_control_async(&mut stream, &KeeperControl::Detach).await;
                        let _ = ack_tx.send(());
                        drop(egress_proxy);
                        return;
                    }
                }
            }
            res = recv_control_buffered(&mut stream, &mut read_buf) => {
                match res {
                    Ok(KeeperControl::TerminalDown { seq, data }) => {
                        channel.push_down_chunk_at_seq(seq, bytes::Bytes::from(data));
                        let _ = send_control_async(
                            &mut stream,
                            &KeeperControl::TerminalDownAck { seq },
                        )
                        .await;
                    }
                    Ok(KeeperControl::TerminalWritten { ack_seq }) => {
                        while let Some((seq, _)) = pending_up_acks.front() {
                            if *seq <= ack_seq {
                                if let Some((_, tx)) = pending_up_acks.pop_front() {
                                    let _ = tx.send(super::KeeperUpAck::Written);
                                }
                            } else {
                                break;
                            }
                        }
                    }
                    Ok(KeeperControl::TerminalUpRejected {
                        seq,
                        up_next_seq,
                        reason,
                    }) => {
                        if let Some(pos) = pending_up_acks.iter().position(|(s, _)| *s == seq)
                            && let Some((_, tx)) = pending_up_acks.remove(pos)
                        {
                            let ack = match reason.as_str() {
                                "duplicate" => super::KeeperUpAck::Duplicate,
                                "stale_epoch" => super::KeeperUpAck::FencedOrDiscarded,
                                _ => super::KeeperUpAck::Rejected {
                                    up_next_seq,
                                    reason,
                                },
                            };
                            let _ = tx.send(ack);
                        }
                    }
                    Ok(KeeperControl::LeaseCommitted {
                        control_epoch,
                        epoch_end_seq,
                    }) => {
                        if let Some(end_seq) = epoch_end_seq {
                            let mut kept = VecDeque::with_capacity(pending_up_acks.len());
                            while let Some((seq, tx)) = pending_up_acks.pop_front() {
                                if seq >= end_seq {
                                    let _ = tx.send(super::KeeperUpAck::FencedOrDiscarded);
                                } else {
                                    kept.push_back((seq, tx));
                                }
                            }
                            pending_up_acks = kept;
                        }
                        if let Some(reply) = pending_lease_commits.pop_front() {
                            let _ = reply.send(Ok((control_epoch, epoch_end_seq)));
                        }
                    }
                    Ok(KeeperControl::Exited {
                        reason,
                        exit_code,
                        signal,
                    }) => {
                        while let Some(reply) = pending_lease_commits.pop_front() {
                            let _ = reply.send(Err(Error::ExecutionFailed {
                                reason: "terminal keeper exited".to_owned(),
                            }));
                        }
                        while let Some((_, tx)) = pending_up_acks.pop_front() {
                            let _ = tx.send(super::KeeperUpAck::Io(std::io::Error::new(
                                std::io::ErrorKind::BrokenPipe,
                                "terminal keeper exited",
                            )));
                        }
                        let (close_reason, detail) =
                            map_keeper_exit_to_channel_close(reason, exit_code, signal);
                        channel.transition_closed(close_reason, detail);
                        if let Some(p) = spawn_log_path.as_deref() {
                            let _ = std::fs::remove_file(p);
                        }
                        break;
                    }
                    Ok(_) => {}
                    Err(_) => {
                        while let Some(reply) = pending_lease_commits.pop_front() {
                            let _ = reply.send(Err(Error::ExecutionFailed {
                                reason: "keeper link closed".to_owned(),
                            }));
                        }
                        while let Some((_, tx)) = pending_up_acks.pop_front() {
                            let _ = tx.send(super::KeeperUpAck::Io(std::io::Error::new(
                                std::io::ErrorKind::BrokenPipe,
                                "keeper link closed",
                            )));
                        }
                        if !channel.is_detached_for_restart() {
                            channel.transition_closed(ChannelCloseReason::Interrupted, None);
                        }
                        break;
                    }
                }
            }
            _ = deadline_tick.tick() => {
                let current = session_deadline_snapshot(&sessions, channel.owner_session_id());
                if should_send_deadlines(last_deadlines, current, last_deadline_sent_at) {
                    last_deadlines = current;
                    last_deadline_sent_at = tokio::time::Instant::now();
                    let _ = send_control_async(
                        &mut stream,
                        &KeeperControl::Deadlines {
                            session_expires_at_ms: current.0,
                            session_idle_deadline_ms: current.1,
                        },
                    )
                    .await;
                }
            }
        }
    }

    while let Some(reply) = pending_lease_commits.pop_front() {
        let _ = reply.send(Err(Error::ExecutionFailed {
            reason: "keeper pump ended".to_owned(),
        }));
    }
    while let Some((_, tx)) = pending_up_acks.pop_front() {
        let _ = tx.send(super::KeeperUpAck::Io(std::io::Error::new(
            std::io::ErrorKind::BrokenPipe,
            "keeper pump ended",
        )));
    }
    if let Some(mut child) = keeper_child.take() {
        let _ = tokio::task::spawn_blocking(move || {
            let _ = child.wait();
        })
        .await;
    }
    drop(egress_proxy);
    channel.mark_source_finished();
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[tokio::test]
    async fn keeper_terminal_spawns_persists_detaches_and_restores_lease_table() {
        let root = tempfile::tempdir().expect("tempdir");
        let state_dir = root.path().join("state");
        let ws_dir = root.path().join("ws");
        std::fs::create_dir_all(&ws_dir).expect("ws dir");

        let store = Arc::new(
            crate::durable::DurableStore::open(&state_dir, "test-host").expect("durable store"),
        );
        let sessions = SessionStore::new();
        assert!(sessions.set_durable(Arc::clone(&store)));

        let session_id = SessionId("s_term_keeper".to_owned());
        let caps = CapabilitySet::new(vec![
            RuntimeCapability::ProcSpawn,
            RuntimeCapability::ChannelOpen {
                kind: "terminal".to_owned(),
            },
            RuntimeCapability::ChannelControl {
                kind: "terminal".to_owned(),
                channel_id: None,
            },
            RuntimeCapability::ChannelObserve {
                kind: "terminal".to_owned(),
                channel_id: None,
            },
        ]);
        let token = crate::auth::CapToken::generate().expect("token");
        sessions
            .open(
                session_id.clone(),
                Some(Workspace::new(&ws_dir).expect("ws")),
                EnforcementTier::DevNone,
                caps.clone(),
                token,
            )
            .expect("open durable session");

        let wrapper = crate::keeper::job_runner::write_test_keeper_wrapper(root.path());
        let registry = ChannelRegistry::new(sessions.clone(), ChannelLimitsPolicy::default())
            .with_reattach_config(Duration::from_secs(30), 8, wrapper);

        let open_resp = registry
            .open_terminal_channel(
                &session_id,
                Some(&Workspace::new(&ws_dir).expect("ws")),
                EnforcementTier::DevNone,
                &caps,
                true,
                false,
                true,
                None,
                Some(serde_json::json!({
                    "argv": ["/bin/sh", "-c", "sleep 30"],
                })),
                ChannelBindingSpec::ws(),
                None,
                None,
            )
            .await
            .expect("open keeper terminal");
        assert_eq!(registry.active_keepers(), 1);

        // Verify KeeperRef was persisted on ChannelRecord in DurableStore.
        let restored_before = store.load().expect("load");
        let ch_rec = restored_before
            .channels
            .iter()
            .find(|c| c.id() == &open_resp.channel_id)
            .expect("persisted channel record");
        assert!(ch_rec.keeper.is_some());
        assert!(ch_rec.close_reason.is_none());

        // Acquire an explicit lease; lease_acquire awaits LeaseCommitted synchronously.
        let _lease_resp = registry
            .lease_acquire(
                &session_id,
                &caps,
                &open_resp.channel_id,
                LeaseMode::IfFree,
                Some(60_000),
                None,
                None,
            )
            .expect("acquire lease");

        // Detach cleanly and verify close_all(Interrupted) skips the detached channel.
        let detached = registry.detach_all().await;
        assert_eq!(detached, 1);
        registry.close_all(ChannelCloseReason::Interrupted);

        let after_detach = store.load().expect("load after detach");
        let rec_after_detach = after_detach
            .channels
            .iter()
            .find(|c| c.id() == &open_resp.channel_id)
            .expect("channel record still open");
        assert!(rec_after_detach.close_reason.is_none());

        // Restore into a fresh ChannelRegistry and verify reattach preserves the lease table.
        let registry2 = ChannelRegistry::new(sessions, ChannelLimitsPolicy::default());
        registry2
            .restore_reattachable_channel(
                rec_after_detach,
                Arc::clone(&store),
                Duration::from_secs(30),
            )
            .expect("restore reattachable channel");

        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        loop {
            let status = registry2
                .channel_status(&session_id, &caps, &open_resp.channel_id)
                .expect("restored channel status");
            assert_eq!(status.state, axp_proto::ChannelState::Open);
            if status.lease.as_ref().is_some_and(|l| {
                l.status == axp_proto::LeaseStatus::Held
                    && l.holder == Some(axp_proto::LeaseHolderRelation::SelfHolder)
            }) {
                break;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "timed out waiting for restored lease table"
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        }

        // Close the restored channel cleanly.
        registry2
            .close_channel(&session_id, &caps, &open_resp.channel_id)
            .await
            .expect("close restored channel");
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while registry2.active_keepers() != 0 {
            assert!(
                tokio::time::Instant::now() < deadline,
                "timed out waiting for active_keepers to drop to 0"
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn lease_acquire_rolls_back_when_keeper_commit_fails() {
        let sessions = SessionStore::new();
        let owner = SessionId("s_owner_rb".to_owned());
        let caps = CapabilitySet::new(vec![
            RuntimeCapability::ChannelOpen {
                kind: "terminal".to_owned(),
            },
            RuntimeCapability::ChannelControl {
                kind: "terminal".to_owned(),
                channel_id: None,
            },
            RuntimeCapability::ChannelObserve {
                kind: "terminal".to_owned(),
                channel_id: None,
            },
        ]);
        let token = crate::auth::CapToken::generate().expect("token");
        sessions
            .open(
                owner.clone(),
                None,
                EnforcementTier::DevNone,
                caps.clone(),
                token,
            )
            .expect("open session");

        let registry = ChannelRegistry::new(sessions.clone(), ChannelLimitsPolicy::default());
        let (ch, _shutdown_rx) = Channel::new(
            ChannelId("c_rb".to_owned()),
            "terminal".to_owned(),
            owner.clone(),
            None,
            ChannelDirections {
                down: Some(ChannelDirectionSpec {
                    delivery: DeliveryClass::reliable(),
                }),
                up: Some(ChannelDirectionSpec {
                    delivery: DeliveryClass::reliable(),
                }),
            },
            ChannelBindingSpec::ws(),
            ChannelLimitsPolicy::default(),
            Arc::new(super::super::KeeperSource),
            sessions,
            None,
            None,
            true,
            true,
        )
        .expect("create channel");
        registry.insert_restored(vec![Arc::clone(&ch)]);

        // Attach a keeper bridge whose receiver rejects LeaseCommit by dropping `reply`.
        let (cmd_tx, mut cmd_rx) = tokio::sync::mpsc::unbounded_channel();
        ch.set_keeper_bridge(Some(super::super::KeeperChannelBridge::new(cmd_tx)));
        tokio::spawn(async move {
            while let Some(cmd) = cmd_rx.recv().await {
                if let super::super::KeeperChannelCmd::LeaseCommit { reply, .. } = cmd {
                    let _ = reply.send(Err(Error::ExecutionFailed {
                        reason: "simulated keeper commit failure".to_owned(),
                    }));
                }
            }
        });

        let err = registry
            .lease_acquire(
                &owner,
                &caps,
                &ChannelId("c_rb".to_owned()),
                LeaseMode::IfFree,
                Some(30_000),
                None,
                None,
            )
            .expect_err("lease_acquire must fail when LeaseCommit fails");
        assert!(err.to_string().contains("simulated keeper commit failure"));

        let view = ch.status_snapshot(&owner).lease.expect("lease view");
        assert_eq!(view.status, axp_proto::LeaseStatus::Free);
        assert_eq!(view.holder, None);
        assert!(
            registry
                .lease_index
                .read()
                .unwrap_or_else(|p| p.into_inner())
                .is_empty()
        );

        ch.transition_closed(ChannelCloseReason::Client, None);
        ch.mark_source_finished();
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn keeper_pump_pipelines_terminal_up_and_resolves_rejection() {
        use crate::keeper::job_runner::{recv_control_buffered, send_control_async};
        use crate::keeper::protocol::KeeperControl;

        let sessions = SessionStore::new();
        let owner = SessionId("s_pipe".to_owned());
        let caps = CapabilitySet::new(vec![
            RuntimeCapability::ChannelOpen {
                kind: "terminal".to_owned(),
            },
            RuntimeCapability::ChannelControl {
                kind: "terminal".to_owned(),
                channel_id: None,
            },
        ]);
        let token = crate::auth::CapToken::generate().expect("token");
        sessions
            .open(
                owner.clone(),
                None,
                EnforcementTier::DevNone,
                caps.clone(),
                token,
            )
            .expect("open session");

        let (ch, shutdown_rx) = Channel::new(
            ChannelId("c_pipe".to_owned()),
            "terminal".to_owned(),
            owner.clone(),
            None,
            ChannelDirections {
                down: Some(ChannelDirectionSpec {
                    delivery: DeliveryClass::reliable(),
                }),
                up: Some(ChannelDirectionSpec {
                    delivery: DeliveryClass::reliable(),
                }),
            },
            ChannelBindingSpec::ws(),
            ChannelLimitsPolicy::default(),
            Arc::new(super::super::KeeperSource),
            sessions.clone(),
            None,
            None,
            true,
            true,
        )
        .expect("create channel");

        let (server_stream, mut keeper_stream) = tokio::net::UnixStream::pair().expect("unix pair");
        let (cmd_tx, cmd_rx) = tokio::sync::mpsc::unbounded_channel();
        ch.set_keeper_bridge(Some(super::super::KeeperChannelBridge::new(cmd_tx)));

        let dir = tempfile::tempdir().expect("tempdir");
        let active_keepers = Arc::new(AtomicUsize::new(1));
        let slot_guard = ChannelKeeperSlotGuard(Arc::clone(&active_keepers));
        let pump_ch = Arc::clone(&ch);
        let pump_sessions = sessions.clone();
        let pump_dir = dir.path().to_path_buf();
        tokio::spawn(async move {
            run_keeper_terminal_pump(
                pump_ch,
                pump_sessions,
                server_stream,
                cmd_rx,
                shutdown_rx,
                None,
                pump_dir,
                None,
                slot_guard,
                None,
            )
            .await;
        });

        let ch_attach = Arc::clone(&ch);
        let attach_handle = tokio::task::spawn_blocking(move || {
            ch_attach.attach(owner, ChannelRole::Control, None, true, None)
        });

        // Wait for implicit LeaseCommit from attach and reply LeaseCommitted.
        let mut read_buf = Vec::new();
        match recv_control_buffered(&mut keeper_stream, &mut read_buf)
            .await
            .expect("recv LeaseCommit")
        {
            KeeperControl::LeaseCommit { .. } => {
                send_control_async(
                    &mut keeper_stream,
                    &KeeperControl::LeaseCommitted {
                        control_epoch: 0,
                        epoch_end_seq: None,
                    },
                )
                .await
                .expect("send LeaseCommitted");
            }
            other => panic!("expected LeaseCommit, got {other:?}"),
        }

        let att = attach_handle
            .await
            .expect("join attach")
            .expect("attach control");
        let up = att.up_writer();

        // Enqueue two TerminalUp frames back-to-back before keeper acks either.
        let rx0 = match up
            .try_enqueue_up_data(0, bytes::Bytes::from_static(b"one"))
            .expect("enqueue 0")
        {
            super::super::UpEnqueueOutcome::Queued(rx) => rx,
            other => panic!("expected Queued, got {other:?}"),
        };
        let rx1 = match up
            .try_enqueue_up_data(1, bytes::Bytes::from_static(b"two"))
            .expect("enqueue 1")
        {
            super::super::UpEnqueueOutcome::Queued(rx) => rx,
            other => panic!("expected Queued, got {other:?}"),
        };

        // Both frames must arrive on keeper_stream without serializing on seq 0's ack.
        let f0 = recv_control_buffered(&mut keeper_stream, &mut read_buf)
            .await
            .expect("recv f0");
        let f1 = recv_control_buffered(&mut keeper_stream, &mut read_buf)
            .await
            .expect("recv f1");
        assert_eq!(
            f0,
            KeeperControl::TerminalUp {
                seq: 0,
                control_epoch: 1,
                data: b"one".to_vec(),
            }
        );
        assert_eq!(
            f1,
            KeeperControl::TerminalUp {
                seq: 1,
                control_epoch: 1,
                data: b"two".to_vec(),
            }
        );

        // Ack seq 0 and reject seq 1; neither waiter may hang.
        send_control_async(
            &mut keeper_stream,
            &KeeperControl::TerminalWritten { ack_seq: 0 },
        )
        .await
        .expect("send written");
        send_control_async(
            &mut keeper_stream,
            &KeeperControl::TerminalUpRejected {
                seq: 1,
                up_next_seq: 1,
                reason: "window_full".to_owned(),
            },
        )
        .await
        .expect("send rejected");

        assert_eq!(
            rx0.await.expect("rx0"),
            super::super::UpApplyOutcome::Applied { seq: 0 }
        );
        assert!(matches!(
            rx1.await.expect("rx1"),
            super::super::UpApplyOutcome::SourceFailed { .. }
        ));

        ch.close_and_wait(ChannelCloseReason::Client).await;
    }
}
