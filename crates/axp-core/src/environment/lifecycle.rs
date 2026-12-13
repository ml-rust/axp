//! Environment lifecycle management: creation tasks, loss watchers,
//! teardown, and quota eviction.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use axp_proto::{
    ChannelCloseReason, EnvironmentRemoveReason, EnvironmentReport, EnvironmentState, SessionId,
};
use tokio::sync::Notify;
use tokio::time::Instant;

use super::provider::{EnvironmentHandle, EnvironmentLoss, EnvironmentProvider, EnvironmentSpec};
use super::registry::{
    EnvironmentJobStopMode, EnvironmentRegistry, failure_error_detail, fire_stop_hooks, log_host,
    notify_state_changed, populate_grant_reports, record_audit, validate_instance_result,
    wire_failure_cause,
};
use super::shares::ResolvedEnvGrant;
use super::state::environment_uri;
#[cfg(unix)]
use crate::NetConnectTarget;
use crate::egress::EgressProxyHandle;
use crate::{AuditEventKind, EnvironmentFailureCause, Error, Result};

pub(super) struct OwnedTempDir(pub(super) PathBuf);

impl OwnedTempDir {
    pub(super) fn create() -> Option<Self> {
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

impl EnvironmentRegistry {
    pub(super) fn evict_stale_entries(&self, closed_session_id: Option<&SessionId>) {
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

    pub(super) async fn run_creation_task(
        &self,
        provider: Arc<dyn EnvironmentProvider>,
        mut spec: EnvironmentSpec,
        generation: u64,
        cancel_create: Arc<Notify>,
        permit: Option<tokio::sync::OwnedSemaphorePermit>,
    ) {
        let env_id = spec.environment_id.clone();
        let _permit = match permit {
            Some(p) => p,
            None => {
                let sem = self.create_semaphore();
                tokio::select! {
                    biased;
                    _ = cancel_create.notified() => {
                        let mut envs = self
                            .inner
                            .environments
                            .write()
                            .unwrap_or_else(|p| p.into_inner());
                        if let Some(entry) = envs.get_mut(&env_id)
                            && entry.generation == generation
                        {
                            entry.provider_released = true;
                        }
                        return;
                    }
                    res = sem.acquire_owned() => match res {
                        Ok(p) => p,
                        Err(_) => return,
                    },
                }
            }
        };
        let (proxy, sock_path) = match self.setup_proxy_if_needed(
            &env_id,
            spec.has_network,
            &self.get_resolved_grants(&env_id),
            provider.uses_in_process_egress(),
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
        spec.egress_proxy = proxy.clone();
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
                    let _held_permit = _permit;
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
            Ok(Ok(Ok(h))) => {
                drop(_permit);
                h
            }
            Ok(Ok(Err(err))) => {
                drop(_permit);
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
                drop(_permit);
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
                    let _permit = _permit;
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
                    if let Some(actual_gen) = handle_arc.generation() {
                        entry.generation = actual_gen;
                    }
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

    pub(super) fn spawn_lost_watcher(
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

    pub(super) async fn fail_environment(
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

    pub(super) async fn begin_remove(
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

    fn get_resolved_grants(&self, env_id: &str) -> Vec<ResolvedEnvGrant> {
        self.inner
            .environments
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .get(env_id)
            .map(|e| e.resolved_grants.clone())
            .unwrap_or_default()
    }

    pub(super) fn setup_proxy_if_needed(
        &self,
        env_id: &str,
        has_network: bool,
        resolved_grants: &[ResolvedEnvGrant],
        in_process: bool,
    ) -> Result<(Option<Arc<EgressProxyHandle>>, Option<PathBuf>)> {
        if !has_network {
            return Ok((None, None));
        }
        let net_targets: Vec<NetConnectTarget> = resolved_grants
            .iter()
            .filter_map(|g| match g {
                ResolvedEnvGrant::NetConnect { target, .. } => Some(target.clone()),
                _ => None,
            })
            .collect();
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

        if in_process {
            let proxy =
                EgressProxyHandle::spawn_in_process(net_targets, policy, state, resolver, None);
            return Ok((Some(Arc::new(proxy)), None));
        }

        #[cfg(unix)]
        {
            let sock_dir = self
                .inner
                .socket_dir
                .read()
                .unwrap_or_else(|p| p.into_inner())
                .clone();
            let sock_path = sock_dir.join(format!("axp-egress-{env_id}.sock"));
            let _ = std::fs::remove_file(&sock_path);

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
            let _ = (env_id, net_targets, policy, state, resolver);
            Err(Error::EnvironmentBackendUnavailable {
                reason: "environment egress proxy requires Unix domain sockets".to_owned(),
                cause: None,
            })
        }
    }
}
