//! Thread-safe channel registry, session reachability, and slot reservation.

use std::collections::{HashMap, HashSet};
#[cfg(unix)]
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex, RwLock, Weak, atomic::AtomicU64};

use axp_proto::{
    ChannelBindingSpec, ChannelCloseReason, ChannelCloseResponse, ChannelId, ChannelListResponse,
    ChannelOpenResponse, ChannelRole, ChannelStatusResponse, EnforcementTier, ResourceRef,
    SessionId,
};
#[cfg(unix)]
use axp_proto::{ChannelDirectionSpec, ChannelDirections, DeliveryClass};

#[cfg(unix)]
use super::record_session_audit;
use super::{
    Channel, ChannelAttachment, ChannelCloseHook, ChannelDetachReason, ChannelLimitsPolicy,
    ChannelOpenHook, DownChunkHook, TerminalResizeHook, has_covering_grant, required_grant_string,
    terminal,
};
#[cfg(unix)]
use crate::AuditEventKind;
use crate::{CapabilitySet, Error, Result, SessionStore, Workspace};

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

/// Thread-safe registry of live and retained-closed [`Channel`] instances.
///
/// Cheap to clone — all clones share the same underlying map, policy, and hooks.
#[derive(Clone)]
pub struct ChannelRegistry {
    sessions: SessionStore,
    policy: Arc<RwLock<ChannelLimitsPolicy>>,
    channels: Arc<RwLock<HashMap<ChannelId, Arc<Channel>>>>,
    reserved: Arc<Mutex<HashMap<SessionId, (usize, usize)>>>,
    #[cfg_attr(not(unix), allow(dead_code))]
    counter: Arc<AtomicU64>,
    down_chunk_hook: Arc<RwLock<Option<DownChunkHook>>>,
    resize_hook: Arc<RwLock<Option<TerminalResizeHook>>>,
    open_hook: Arc<RwLock<Option<ChannelOpenHook>>>,
    close_hook: Arc<RwLock<Option<ChannelCloseHook>>>,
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
        Self {
            sessions,
            policy: Arc::new(RwLock::new(policy)),
            channels: Arc::new(RwLock::new(HashMap::new())),
            reserved: Arc::new(Mutex::new(HashMap::new())),
            counter: Arc::new(AtomicU64::new(1)),
            down_chunk_hook: Arc::new(RwLock::new(None)),
            resize_hook: Arc::new(RwLock::new(None)),
            open_hook: Arc::new(RwLock::new(None)),
            close_hook: Arc::new(RwLock::new(None)),
        }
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

    #[cfg(unix)]
    fn next_channel_id(&self) -> ChannelId {
        let n = self.counter.fetch_add(1, Ordering::Relaxed);
        ChannelId(format!("c_{n}"))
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
    pub(crate) fn open_terminal_channel(
        &self,
        session_id: &SessionId,
        workspace: &Workspace,
        tier: EnforcementTier,
        capabilities: &CapabilitySet,
        is_v0_2: bool,
        opaque_workspace: bool,
        resource: Option<ResourceRef>,
        params: Option<serde_json::Value>,
        selected_binding: ChannelBindingSpec,
    ) -> Result<ChannelOpenResponse> {
        let policy = self.policy();
        let validated =
            terminal::parse_terminal_params(params, &policy, workspace, opaque_workspace)?;
        let slot_guard = self.reserve_session_slot(session_id, &policy)?;

        #[cfg(not(unix))]
        {
            let _ = (
                tier,
                capabilities,
                is_v0_2,
                resource,
                selected_binding,
                validated,
                slot_guard,
            );
            Err(terminal::spawn_terminal_unsupported())
        }

        #[cfg(unix)]
        {
            let (source, pty_handle) =
                terminal::spawn_terminal_pty(workspace, tier, capabilities, is_v0_2, &validated)?;

            let channel_id = self.next_channel_id();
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
            )?;

            // Insert channel into map and release the open reservation atomically.
            {
                let mut map = self.channels.write().unwrap_or_else(|p| p.into_inner());
                map.insert(channel_id.clone(), Arc::clone(&channel));
            }
            drop(slot_guard);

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
                terminal::run_terminal_pump(pump_channel, pty_handle, shutdown_rx).await;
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
        Ok(ch.status_snapshot())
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
            .map(|ch| ch.status_snapshot())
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
    pub fn attach_channel(
        &self,
        caller: &SessionId,
        caller_caps: &CapabilitySet,
        channel_id: &ChannelId,
        role: ChannelRole,
        from_seq: Option<u64>,
    ) -> Result<ChannelAttachment> {
        let ch = self.lookup_checked(caller, caller_caps, channel_id, role)?;
        ch.attach(caller.clone(), role, from_seq)
    }

    /// Session teardown hook invoked from `AxpRuntime::close_session`:
    ///
    /// 1. Closes every channel owned by `session_id` with [`ChannelCloseReason::SessionEnded`],
    ///    triggers source teardown, and removes those channels from the registry.
    /// 2. Detaches every live attachment held by `session_id` on any other channel
    ///    with [`ChannelDetachReason::Revoked`].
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
            ch.detach_session_attachments(session_id, ChannelDetachReason::Revoked);
        }
    }

    /// Close all live channels across all sessions (used on runtime shutdown).
    pub fn close_all(&self, reason: ChannelCloseReason) {
        let all: Vec<Arc<Channel>> = {
            let mut map = self.channels.write().unwrap_or_else(|p| p.into_inner());
            map.drain().map(|(_, ch)| ch).collect()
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
