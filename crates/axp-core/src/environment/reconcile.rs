//! Startup reconciliation, host-managed environment adoption, and recreation
//! (RFC 0006 §§8.2, 9).

use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::Duration;

use axp_proto::{EnvironmentLimits, EnvironmentState, GrantReport, SessionId};
use tokio::sync::Notify;
use tokio::time::Instant;

use crate::{CapabilitySet, EnvironmentFailureCause, Error, Result, RuntimeCapability};

use super::config::{
    EnvironmentPolicy, EnvironmentTemplateConfig, HostEnvironmentConfig, validate_create_grants,
};
use super::provider::{
    BoxFuture, EnvironmentHandle, EnvironmentProvider, EnvironmentRecord, EnvironmentSpec,
    EnvironmentTemplate, ProbeReport, ShareSpec,
};
use super::registry::{
    DEFAULT_RETRY_INTERVAL_SECS, EnvironmentEntry, EnvironmentRegistry, check_quotas,
    compute_config_hash, failure_error_detail, grant_enforced_by, is_adopt_lock_error, log_host,
    notify_state_changed, now_millis, populate_grant_reports, root_session_id,
    validate_instance_result,
};
use super::shares::{
    ResolvedEnvGrant, check_grants_cover_environment, resolve_and_pin_shares,
    resolve_and_pin_shares_with_policy,
};
use super::state::environment_uri;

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

impl EnvironmentRegistry {
    pub async fn startup_reconcile(
        &self,
        host_id: &str,
        durable: bool,
        restored_sessions: &HashSet<SessionId>,
    ) -> Result<()> {
        self.startup_reconcile_with_trees(host_id, durable, restored_sessions, &HashSet::new())
            .await
    }

    pub async fn startup_reconcile_with_trees(
        &self,
        host_id: &str,
        durable: bool,
        restored_sessions: &HashSet<SessionId>,
        restored_trees: &HashSet<String>,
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
                        restored_trees,
                    )
                    .await;
                } else {
                    self.reconcile_host_record(
                        &provider,
                        &record,
                        &policy,
                        restored_trees,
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
        restored_trees: &HashSet<String>,
    ) {
        let owner_restored = durable
            && record
                .owner_session_id
                .as_ref()
                .is_some_and(|sid| restored_sessions.contains(sid));

        if !provider.survives_restart() {
            if owner_restored
                && let Some(tpl_cfg) = policy
                    .environment_templates
                    .iter()
                    .find(|t| t.name == record.template && t.provider == provider.id())
            {
                let template = tpl_cfg.to_template();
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
                    state: EnvironmentState::Failed,
                    tier: axp_proto::EnforcementTier::Container,
                    resolved_grants: Vec::new(),
                    shares: Vec::new(),
                    has_network: false,
                    grants_reports: Vec::new(),
                    guarantees: Vec::new(),
                    expected_guarantees: Vec::new(),
                    required_guarantees: Vec::new(),
                    runs_inside: Vec::new(),
                    limits: EnvironmentLimits {
                        cpus: template.cpus,
                        memory_bytes: template.memory_bytes,
                        pids: template.pids,
                        disk_bytes: template.disk_bytes,
                    },
                    memory_overhead_bytes: provider.memory_overhead_bytes(),
                    created_at_millis: now_millis(),
                    error: Some(failure_error_detail(
                        EnvironmentFailureCause::Lost,
                        None,
                        "environment provider does not survive runtime restart",
                    )),
                    provider_released: true,
                    ended_at: Some(Instant::now()),
                    state_revision: 1,
                    notify: Arc::new(Notify::new()),
                    cancel_create: Arc::new(Notify::new()),
                    handle: None,
                    proxy: None,
                    backoff_secs: DEFAULT_RETRY_INTERVAL_SECS,
                };
                self.inner
                    .environments
                    .write()
                    .unwrap_or_else(|p| p.into_inner())
                    .insert(record.environment_id.clone(), entry);
            }
            if let Err(err) = provider.remove_unadopted(record).await {
                log_host(
                    &self.inner,
                    &format!(
                        "skipping non-adopting session environment `{}` during sweep: {err}",
                        record.environment_id
                    ),
                );
            }
            return;
        }

        if !owner_restored {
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
            .map(|c| RuntimeCapability::parse_str_strict(&c.0))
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
        let (proxy, sock_path) = match self.setup_proxy_if_needed(
            &record.environment_id,
            has_network,
            &resolved_grants,
            provider.uses_in_process_egress(),
        ) {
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

        match provider
            .adopt_with_restored_trees(&adopt_record, restored_trees)
            .await
        {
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
                let cap_set = CapabilitySet::from_wire_strict_indexed(
                    &tpl_cfg.max_capabilities,
                    "/max_capabilities",
                )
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
                    memory_overhead_bytes: provider.memory_overhead_bytes(),
                    created_at_millis: now_millis(),
                    error: None,
                    provider_released: false,
                    ended_at: None,
                    state_revision: 1,
                    notify: Arc::new(Notify::new()),
                    cancel_create: Arc::new(Notify::new()),
                    handle: Some(Arc::clone(&handle_arc)),
                    proxy,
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
        restored_trees: &HashSet<String>,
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

        if !provider.survives_restart() {
            match provider.remove_unadopted(record).await {
                Ok(()) => {
                    let next_g = record.generation.saturating_add(1);
                    min_next_gen
                        .entry(host_cfg.id.clone())
                        .and_modify(|g| *g = (*g).max(next_g))
                        .or_insert(next_g);
                }
                Err(err) if is_adopt_lock_error(&err) => {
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
                        memory_overhead_bytes: provider.memory_overhead_bytes(),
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
                    self.inner
                        .environments
                        .write()
                        .unwrap_or_else(|p| p.into_inner())
                        .insert(host_cfg.id.clone(), entry);
                    log_host(
                        &self.inner,
                        &format!(
                            "host environment `{}` lock held ({}); scheduling retry",
                            host_cfg.id, err
                        ),
                    );
                    handled_host_envs.insert(host_cfg.id.clone());
                    let reg = self.clone();
                    let prov = Arc::clone(provider);
                    let rec = record.clone();
                    let cfg = host_cfg.clone();
                    tokio::spawn(async move {
                        reg.retry_host_adopt_loop(prov, rec, cfg, HashSet::new(), initial_backoff)
                            .await;
                    });
                }
                Err(err) => {
                    log_host(
                        &self.inner,
                        &format!(
                            "host environment `{}` sweep failed ({err}); recreating",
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
            return;
        }

        let proxy_res = self.setup_proxy_if_needed(
            &host_cfg.id,
            prepared.has_network,
            &prepared.resolved_grants,
            provider.uses_in_process_egress(),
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
        match provider
            .adopt_with_restored_trees(&adopt_record, restored_trees)
            .await
        {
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
                    memory_overhead_bytes: provider.memory_overhead_bytes(),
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
                        memory_overhead_bytes: provider.memory_overhead_bytes(),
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
                    let trees = restored_trees.clone();
                    tokio::spawn(async move {
                        reg.retry_host_adopt_loop(prov, rec, cfg, trees, initial_backoff)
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
                cause: None,
            });
        }
        let parsed = validate_create_grants(&host_cfg.capabilities)?;
        let policy_snapshot = self
            .inner
            .policy
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .clone();
        let pinned = resolve_and_pin_shares_with_policy(
            &parsed,
            None,
            false,
            &tpl_cfg.provider,
            &policy_snapshot,
        )?;
        if !probe.shares_supported && !pinned.shares.is_empty() {
            return Err(Error::EnvironmentBackendUnavailable {
                reason: format!(
                    "template `{}` does not support host directory shares",
                    tpl_cfg.name
                ),
                cause: Some("share_identity_unsupported".to_owned()),
            });
        }
        let max_caps = CapabilitySet::from_wire_strict_indexed(
            &tpl_cfg.max_capabilities,
            "/max_capabilities",
        )?;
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

    pub(super) async fn start_host_environment(
        &self,
        host_cfg: &HostEnvironmentConfig,
        generation: u64,
    ) {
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
                let template = tpl_cfg.to_template();
                let entry = EnvironmentEntry {
                    environment_id: host_cfg.id.clone(),
                    generation,
                    template: template.clone(),
                    host_managed: true,
                    owner_session_id: None,
                    root_session_id: None,
                    state: EnvironmentState::Failed,
                    tier: axp_proto::EnforcementTier::Container,
                    resolved_grants: Vec::new(),
                    shares: Vec::new(),
                    has_network: false,
                    grants_reports: Vec::new(),
                    guarantees: Vec::new(),
                    expected_guarantees: Vec::new(),
                    required_guarantees: Vec::new(),
                    runs_inside: Vec::new(),
                    limits: EnvironmentLimits {
                        cpus: template.cpus,
                        memory_bytes: template.memory_bytes,
                        pids: template.pids,
                        disk_bytes: template.disk_bytes,
                    },
                    memory_overhead_bytes: 0,
                    created_at_millis: now_millis(),
                    error: Some(failure_error_detail(
                        EnvironmentFailureCause::StartFailed,
                        None,
                        &err.to_string(),
                    )),
                    provider_released: true,
                    ended_at: Some(Instant::now()),
                    state_revision: 1,
                    notify: Arc::new(Notify::new()),
                    cancel_create: Arc::new(Notify::new()),
                    handle: None,
                    proxy: None,
                    backoff_secs: DEFAULT_RETRY_INTERVAL_SECS,
                };
                self.inner
                    .environments
                    .write()
                    .unwrap_or_else(|p| p.into_inner())
                    .insert(host_cfg.id.clone(), entry);
                notify_state_changed(&self.inner, environment_uri(&host_cfg.id), 1);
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
            .map(|g| GrantReport::new(g.wire_grant().clone(), grant_enforced_by(g)))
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
                provider.memory_overhead_bytes(),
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
                memory_overhead_bytes: provider.memory_overhead_bytes(),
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
            egress_proxy: None,
        };

        let reg = self.clone();
        tokio::spawn(async move {
            reg.run_creation_task(provider, spec, generation, cancel_create, None)
                .await;
        });
    }

    pub(super) fn schedule_host_recreate(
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
        restored_trees: HashSet<String>,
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

            if !provider.survives_restart() {
                match provider.remove_unadopted(&record).await {
                    Ok(()) => {
                        self.start_host_environment(&host_cfg, record.generation.saturating_add(1))
                            .await;
                        return;
                    }
                    Err(err) if is_adopt_lock_error(&err) => {
                        backoff = backoff.saturating_mul(2).min(max_backoff);
                        continue;
                    }
                    Err(_) => {
                        self.start_host_environment(&host_cfg, record.generation.saturating_add(1))
                            .await;
                        return;
                    }
                }
            }

            match provider
                .adopt_with_restored_trees(&record, &restored_trees)
                .await
            {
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
}

#[cfg(test)]
mod tests {
    use super::super::config::HostEnvironmentConfig;
    use super::super::provider::EnvironmentRecord;
    use super::super::registry::tests::{MockProvider, base_template};
    use super::*;
    use crate::{CapToken, SessionStore};
    use axp_proto::{Capability, EnforcementTier};
    use std::sync::Arc;
    use std::time::Duration;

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
                CapabilitySet::from_wire_lenient(&[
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

    #[tokio::test]
    async fn startup_reconcile_with_trees_forwards_restored_trees_to_provider_adopt() {
        let sessions = SessionStore::new();
        let kept_sid = SessionId("s_kept".into());
        sessions
            .open(
                kept_sid.clone(),
                None,
                EnforcementTier::KernelLsm,
                CapabilitySet::default(),
                CapToken::generate().unwrap(),
            )
            .unwrap();

        let policy = EnvironmentPolicy {
            environment_templates: vec![base_template("dev", vec![])],
            host_environments: vec![HostEnvironmentConfig {
                id: "host-box".to_owned(),
                template: "dev".to_owned(),
                capabilities: Vec::new(),
            }],
            ..EnvironmentPolicy::default()
        };
        let host_hash = compute_config_hash(&base_template("dev", vec![]).to_template(), &[]);

        let registry = EnvironmentRegistry::new(sessions, policy);
        let provider = Arc::new(MockProvider::new("mock"));
        *provider.existing_records.lock().unwrap() = vec![
            EnvironmentRecord {
                environment_id: "env_sess".to_owned(),
                generation: 1,
                template: "dev".to_owned(),
                config_hash: "h".to_owned(),
                host_managed: false,
                owner_session_id: Some(kept_sid.clone()),
                egress_socket_path: None,
            },
            EnvironmentRecord {
                environment_id: "host-box".to_owned(),
                generation: 1,
                template: "dev".to_owned(),
                config_hash: host_hash,
                host_managed: true,
                owner_session_id: None,
                egress_socket_path: None,
            },
        ];
        registry.register_provider(provider.clone()).unwrap();

        let restored_sessions = HashSet::from([kept_sid]);
        let restored_trees = HashSet::from(["t_keep_1".to_owned(), "t_keep_2".to_owned()]);
        registry
            .startup_reconcile_with_trees("host-1", true, &restored_sessions, &restored_trees)
            .await
            .unwrap();

        let calls = provider.adopted_trees.lock().unwrap().clone();
        assert_eq!(calls.len(), 2);
        assert!(calls.contains(&("env_sess".to_owned(), restored_trees.clone())));
        assert!(calls.contains(&("host-box".to_owned(), restored_trees)));
    }
}
