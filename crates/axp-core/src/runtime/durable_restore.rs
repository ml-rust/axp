//! Turning on durable host state and restoring it at startup (RFC 0002 §5).

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, SystemTime};

use axp_proto::{Capability, JobEventFrame, JobId, JobStatusProto, SessionId};

use super::{
    AxpRuntime, ChannelIdempotencyEntry, IdempotencyEntry, lock_channel_idempotency,
    lock_idempotency,
};
use crate::channel::Channel;
use crate::durable::{
    DurableStore, IdKind, JobEventFile, JobRecord, SessionRecord, from_millis, log_line, to_millis,
};
use crate::session::{AuditEventKind, Session, id_number};
use crate::state_store::STATE_SEQ_RESERVE;
use crate::{
    CapabilitySet, Error, FileJobReplayLog, Job, JobStatus, Result, RuntimeCapability, TokenDigest,
    Workspace,
};

/// Policy governing durable session restoration at startup (RFC 0010 §10).
#[derive(Debug, Clone)]
pub struct RestorePolicy {
    /// Minimum accepted protocol version when restoring stored sessions.
    pub min_protocol_version: String,
    /// Highest `1.<minor>.0` protocol minor version supported by this runtime.
    pub max_v1_minor: u32,
    /// Whether `code` jobs (`axp.code` / `"code"` execution member) remain enabled.
    pub allow_code_jobs: bool,
    /// Whether `command` jobs (`"command"` execution member) remain enabled.
    pub allow_command_jobs: bool,
}

impl Default for RestorePolicy {
    fn default() -> Self {
        Self {
            min_protocol_version: axp_proto::PROTOCOL_VERSION_0_2.to_owned(),
            max_v1_minor: axp_proto::MAX_V1_MINOR,
            allow_code_jobs: false,
            allow_command_jobs: true,
        }
    }
}

/// What a durable runtime restored at startup.
#[derive(Debug, Default, Clone)]
pub struct RestoredState {
    /// The ids of the restored sessions.
    pub session_ids: HashSet<SessionId>,
    /// The per-session directories of restored sessions, which the host
    /// removes when each session ends.
    pub ephemeral_workspaces: Vec<(SessionId, PathBuf)>,
    /// How many stored jobs were restored.
    pub jobs: usize,
    /// How many restored jobs had not ended and now report `interrupted`.
    pub interrupted_jobs: usize,
    /// How many stored channels were restored. Every restored channel is
    /// closed.
    pub channels: usize,
    /// How many restored channels were open and now report `interrupted`.
    pub interrupted_channels: usize,
    /// How many Unix process groups a crash left running, which the host
    /// killed.
    pub killed_process_groups: usize,
    /// How many stored sessions ended at restart: expired, idle too long,
    /// orphaned, or no longer valid.
    pub ended_sessions: usize,
    /// The per-session directories of sessions that ended at restart, which
    /// the host removes.
    pub ended_ephemeral_workspaces: Vec<PathBuf>,
    /// How many running keeper-supervised jobs were reattached at startup.
    pub reattached_jobs: usize,
    /// How many running keeper-supervised channels were reattached at startup.
    pub reattached_channels: usize,
    /// Owners (`j_N` / `c_N`) whose live keeper was retained for reattachment.
    pub reattached_owners: HashSet<String>,
    /// Stored sessions that ended during restore paired with their machine-readable
    /// end reason (such as `"reserved_path"`, `"expired"`, `"idle_timeout"`, or
    /// `"parent_ended"`).
    pub ended_session_reasons: Vec<(SessionId, String)>,
}

struct KeeperToStop {
    keeper_dir: PathBuf,
    key: Option<[u8; 32]>,
    spawn_dir: PathBuf,
    owner: String,
    spawn_log_owner_path: PathBuf,
    /// Ask over the link first, for up to 30 seconds. Only a server with
    /// window `0` does. A keeper whose session ended is stopped by identity at
    /// once (RFC 0009 §12).
    ask_first: bool,
}

async fn stop_one_keeper_async(k: KeeperToStop, kill_grace: Duration) {
    let has_endpoint = k.keeper_dir.join("sock").exists() || k.keeper_dir.join("pipe").exists();
    let retry_window = if k.ask_first && has_endpoint {
        Duration::from_secs(30)
    } else {
        Duration::ZERO
    };
    let stopped = crate::keeper::restart::stop_keeper_graceful_with_retry(
        &k.keeper_dir,
        k.key.as_ref(),
        Some(&k.spawn_log_owner_path),
        retry_window,
        kill_grace,
    )
    .await;
    if !stopped {
        let _ = tokio::task::spawn_blocking(move || {
            crate::keeper::restart::stop_keeper_and_tree(
                &k.keeper_dir,
                Some(&k.spawn_dir),
                &k.owner,
                kill_grace,
            )
        })
        .await;
    }
}

fn spawn_stop_keepers_background(keepers: Vec<KeeperToStop>, kill_grace: Duration) {
    if keepers.is_empty() {
        return;
    }
    if let Ok(rt) = tokio::runtime::Handle::try_current() {
        for k in keepers {
            rt.spawn(stop_one_keeper_async(k, kill_grace));
        }
        return;
    }
    std::thread::spawn(move || {
        let Ok(rt) = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
        else {
            for k in keepers {
                let _ = crate::keeper::restart::stop_keeper_and_tree(
                    &k.keeper_dir,
                    Some(&k.spawn_dir),
                    &k.owner,
                    kill_grace,
                );
            }
            return;
        };
        rt.block_on(async move {
            let mut set = tokio::task::JoinSet::new();
            for k in keepers {
                set.spawn(stop_one_keeper_async(k, kill_grace));
            }
            while set.join_next().await.is_some() {}
        });
    });
}

/// The first id number of each kind this boot issues: above the stored floor
/// and above every stored record's id.
struct IdFloors([u64; 4]);

impl IdFloors {
    fn new(stored: &crate::durable::StoredState) -> Self {
        let mut floors = [1; 4];
        for (slot, kind) in floors.iter_mut().zip(Self::KINDS) {
            *slot = stored.id_floor(kind).max(1);
        }
        Self(floors)
    }

    const KINDS: [IdKind; 4] = [IdKind::Session, IdKind::Job, IdKind::Channel, IdKind::Lease];

    fn slot(kind: IdKind) -> usize {
        Self::KINDS.iter().position(|k| *k == kind).unwrap_or(0)
    }

    fn see(&mut self, kind: IdKind, id: &str) {
        let slot = &mut self.0[Self::slot(kind)];
        *slot = (*slot).max(id_number(id).saturating_add(1));
    }

    fn get(&self, kind: IdKind) -> u64 {
        self.0[Self::slot(kind)]
    }
}

/// Why a stored session does not return (`(code, human_reason)`), or `None` when it does.
fn session_end_reason(record: &SessionRecord, now_ms: u64) -> Option<(&'static str, String)> {
    if record.ended {
        return Some(("closing", "it was closing".to_owned()));
    }
    if record.expires_at_ms.is_some_and(|exp| exp <= now_ms) {
        return Some(("expired", "it expired".to_owned()));
    }
    if let Some(idle) = record.idle_timeout_ms {
        let since = now_ms.saturating_sub(record.last_activity_ms.max(record.created_at_ms));
        if since >= idle {
            return Some(("idle_timeout", "its idle timeout elapsed".to_owned()));
        }
    }
    None
}

/// The session's workspace, capabilities and token digest, rebuilt and checked.
fn rebuild_parts(
    record: &SessionRecord,
) -> std::result::Result<(Option<Workspace>, CapabilitySet, TokenDigest), String> {
    let workspace = match &record.workspace {
        Some(root) => Some(Workspace::new(root).map_err(|e| {
            format!(
                "its workspace `{}` is no longer usable: {e}",
                root.display()
            )
        })?),
        None => None,
    };
    let is_v1 = axp_proto::is_v1_version(&record.protocol_version);
    let mut grants = Vec::with_capacity(record.capabilities.len());
    for wire in &record.capabilities {
        let cap = if is_v1 {
            RuntimeCapability::parse_str_strict(wire).or_else(|strict_err| {
                // why: the record holds the server's own `to_wire` text, with
                // `$workspace` resolved to an absolute path. The strict client
                // grammar refuses whitespace, so a workspace such as
                // `/home/me/My Project` would end the session at restart. Accept
                // the lenient parse only when it writes back the exact stored
                // text, so a non-canonical 1.x grant such as a bare `read_file`
                // is still refused.
                RuntimeCapability::parse(&Capability(wire.clone()))
                    .ok()
                    .filter(|cap| cap.to_wire().0 == *wire)
                    .ok_or(strict_err)
            })
        } else {
            RuntimeCapability::parse(&Capability(wire.clone()))
        }
        .map_err(|e| format!("its grant `{wire}` no longer parses: {e}"))?;
        grants.push(cap);
    }
    let digest = TokenDigest::from_hex(record.token_digest.clone())
        .map_err(|e| format!("its token digest is invalid: {e}"))?;
    Ok((workspace, CapabilitySet::new(grants), digest))
}

impl AxpRuntime {
    /// Whether this runtime keeps sessions and jobs across a restart.
    pub fn is_durable(&self) -> bool {
        self.sessions.is_durable()
    }

    /// The durable state directory, when durable state is enabled.
    pub fn durable_dir(&self) -> Option<&Path> {
        self.sessions.durable().map(|d| d.dir())
    }

    /// Turn on durable host state (RFC 0002 §5) and restore what `store` holds.
    ///
    /// Call it once, after the runtime's artifact store is set and before the
    /// first session opens. Live sessions return with their ids and token
    /// digests. Expired sessions, sessions idle past their timeout and children
    /// of sessions that ended stay ended. A job that had ended keeps its
    /// status, log and events. Any other job reports `interrupted` and never
    /// runs again. Stored idempotency entries keep returning their jobs.
    ///
    /// # Errors
    ///
    /// Returns [`Error::DurableState`] when durability is already on or the
    /// store cannot be read or written. After an error past the first read,
    /// the runtime keeps the store but restored nothing: drop it and start
    /// again.
    ///
    /// Called inside a Tokio runtime, it arms a timer that closes each
    /// restored session at its expiry. Outside one, call
    /// [`AxpRuntime::reap_expired_sessions`] to close expired sessions. Their
    /// tokens stop working at expiry either way.
    pub fn enable_durable(&self, store: DurableStore) -> Result<RestoredState> {
        self.enable_durable_with_reattach_and_policy(
            store,
            Duration::ZERO,
            0,
            None,
            RestorePolicy::default(),
        )
    }

    /// Turn on durable host state with optional keeper reattach support
    /// (RFC 0002 §5, RFC 0009 §12).
    ///
    /// # Errors
    ///
    /// Returns [`Error::DurableState`] when durability is already on or the
    /// store cannot be read or written.
    pub fn enable_durable_with_reattach(
        &self,
        store: DurableStore,
        reattach_window: Duration,
        max_keepers: usize,
        keeper_exe: Option<PathBuf>,
    ) -> Result<RestoredState> {
        self.enable_durable_with_reattach_and_policy(
            store,
            reattach_window,
            max_keepers,
            keeper_exe,
            RestorePolicy::default(),
        )
    }

    /// Turn on durable host state with optional keeper reattach support and
    /// restore policy gating (RFC 0002 §5, RFC 0009 §12, RFC 0010 §10).
    ///
    /// # Errors
    ///
    /// Returns [`Error::DurableState`] when durability is already on or the
    /// store cannot be read or written.
    pub fn enable_durable_with_reattach_and_policy(
        &self,
        store: DurableStore,
        reattach_window: Duration,
        max_keepers: usize,
        keeper_exe: Option<PathBuf>,
        policy: RestorePolicy,
    ) -> Result<RestoredState> {
        let store = Arc::new(store);
        if !self.artifacts.is_persistent() {
            return Err(Error::DurableState {
                path: store.dir().to_path_buf(),
                reason: "a durable host keeps its artifacts across a restart: set a persistent artifact store, such as `ArtifactStore::on_disk`, before enabling durable state".to_owned(),
            });
        }
        if self.sessions.is_durable() {
            return Err(Error::DurableState {
                path: store.dir().to_path_buf(),
                reason: "durable state is already enabled on this runtime".to_owned(),
            });
        }
        let stored = store.load()?;
        if !self.sessions.set_durable(Arc::clone(&store)) {
            return Err(Error::DurableState {
                path: store.dir().to_path_buf(),
                reason: "durable state is already enabled on this runtime".to_owned(),
            });
        }
        if !reattach_window.is_zero()
            && let Some(exe) = keeper_exe.as_ref()
        {
            self.engine
                .set_reattach_config(reattach_window, max_keepers, exe.clone());
            self.channels
                .set_reattach_config(reattach_window, max_keepers, exe.clone());
        }
        let mut floors = IdFloors::new(&stored);
        let now_ms = to_millis(SystemTime::now());
        let mut restored = RestoredState::default();

        // Decide which sessions return. A child returns only with its parent.
        let supported_versions = axp_proto::supported_versions_for_min(
            &policy.min_protocol_version,
            policy.max_v1_minor,
        );
        let mut candidates: HashMap<SessionId, SessionRecord> = HashMap::new();
        let all_ids: Vec<SessionId> = stored.sessions.iter().map(|r| r.id.clone()).collect();
        let ephemeral: HashMap<SessionId, PathBuf> = stored
            .sessions
            .iter()
            .filter_map(|r| Some((r.id.clone(), r.ephemeral_workspace.clone()?)))
            .collect();
        let mut ended_session_reasons: Vec<(SessionId, String)> = Vec::new();
        for record in stored.sessions {
            if let Some((code, reason)) = session_end_reason(&record, now_ms) {
                log_line(&format!(
                    "session `{}` ends at restart: {reason}",
                    record.id.as_str()
                ));
                ended_session_reasons.push((record.id, code.to_owned()));
                continue;
            }
            if !supported_versions
                .iter()
                .any(|v| v == &record.protocol_version)
            {
                log_line(&format!(
                    "session `{}` ends at restart: protocol version `{}` is not supported by policy (min `{}`)",
                    record.id.as_str(),
                    record.protocol_version,
                    policy.min_protocol_version
                ));
                ended_session_reasons.push((record.id, "unsupported_protocol_version".to_owned()));
                continue;
            }
            if let Some((bad_profile, bad_version)) =
                record.negotiated_profiles.iter().find_map(|(name, prof)| {
                    if axp_proto::is_preview_profile(name)
                        && axp_proto::profile_version_for_protocol(name, &record.protocol_version)
                            .as_deref()
                            != Some(prof.version.as_str())
                    {
                        Some((name, &prof.version))
                    } else {
                        None
                    }
                })
            {
                log_line(&format!(
                    "session `{}` ends at restart: preview profile `{bad_profile}` version `{bad_version}` is not supported for protocol `{}`",
                    record.id.as_str(),
                    record.protocol_version
                ));
                ended_session_reasons.push((record.id, "unsupported_preview_version".to_owned()));
                continue;
            }
            candidates.insert(record.id.clone(), record);
        }
        let mut parts = HashMap::new();
        for (id, record) in &candidates {
            match rebuild_parts(record) {
                Ok((workspace, caps, digest)) => {
                    if let Some(ws) = &workspace
                        && crate::capability::path_overlaps_reserved(ws.root(), store.dir())
                    {
                        log_line(&format!(
                            "session `{}` ends at restart: workspace overlaps state directory (audit cause: reserved_path)",
                            id.as_str()
                        ));
                        ended_session_reasons.push((id.clone(), "reserved_path".to_owned()));
                        continue;
                    }
                    let resolved_caps = match caps.resolve_workspace(workspace.as_ref()) {
                        Ok(resolved) => resolved,
                        Err(err) => {
                            log_line(&format!("session `{}` ends at restart: {err}", id.as_str()));
                            ended_session_reasons
                                .push((id.clone(), "invalid_workspace".to_owned()));
                            continue;
                        }
                    };
                    if crate::capability::check_grants_against_state_dir(
                        &resolved_caps,
                        workspace.as_ref(),
                        record.opaque_workspace,
                        store.dir(),
                    )
                    .is_err()
                    {
                        log_line(&format!(
                            "session `{}` ends at restart: grant overlaps state directory (audit cause: reserved_path)",
                            id.as_str()
                        ));
                        ended_session_reasons.push((id.clone(), "reserved_path".to_owned()));
                        continue;
                    }
                    parts.insert(id.clone(), (workspace, resolved_caps, digest));
                }
                Err(reason) => {
                    log_line(&format!(
                        "session `{}` ends at restart: {reason}",
                        id.as_str()
                    ));
                    ended_session_reasons.push((id.clone(), "invalid_record".to_owned()));
                }
            }
        }
        candidates.retain(|id, _| parts.contains_key(id));
        loop {
            let orphans: Vec<SessionId> = candidates
                .values()
                .filter(|r| {
                    r.parent_session_id
                        .as_ref()
                        .is_some_and(|p| !candidates.contains_key(p))
                })
                .map(|r| r.id.clone())
                .collect();
            if orphans.is_empty() {
                break;
            }
            for id in orphans {
                log_line(&format!(
                    "session `{}` ends at restart: its parent session ended",
                    id.as_str()
                ));
                ended_session_reasons.push((id.clone(), "parent_ended".to_owned()));
                candidates.remove(&id);
            }
        }
        let live: HashSet<SessionId> = candidates.keys().cloned().collect();
        let ended: Vec<SessionId> = all_ids
            .into_iter()
            .filter(|id| !live.contains(id))
            .collect();
        restored.ended_sessions = ended.len();
        restored.ended_session_reasons = ended_session_reasons;
        restored.ended_ephemeral_workspaces = ended
            .iter()
            .filter_map(|id| ephemeral.get(id).cloned())
            .collect();
        // RFC 0009 §12 Steps 1-2: classify live keepers before sweeping spawn logs.
        let mut alive_owners: HashSet<String> = HashSet::new();
        let mut stopping_owners: HashSet<String> = HashSet::new();
        let mut keepers_to_stop: Vec<KeeperToStop> = Vec::new();
        let mut reattached_env_trees: HashSet<String> = HashSet::new();
        let mut live_keeper_pids: Vec<u32> = Vec::new();
        let spawn_dir = store.dir().join("spawn");
        for record in &stored.jobs {
            let Some(kref) = &record.keeper else {
                continue;
            };
            let id = crate::keeper::records::read_identity(&kref.dir)
                .ok()
                .flatten();
            let alive = id
                .as_ref()
                .is_some_and(crate::keeper::records::is_keeper_identity_alive);
            if alive {
                if let Some(id) = id {
                    live_keeper_pids.push(id.pid);
                }
                if live.contains(&record.session_id)
                    && !reattach_window.is_zero()
                    && record.released_log_seq.is_none()
                {
                    alive_owners.insert(record.id.as_str().to_owned());
                    // The agent keeps a tree only while its keeper lives.
                    reattached_env_trees.extend(record.env_tree_id.clone());
                } else {
                    let spawn_path = spawn_dir.join(&kref.owner);
                    let key =
                        crate::keeper::records::read_and_verify_key(&kref.dir, &kref.key_sha256)
                            .ok();
                    stopping_owners.insert(record.id.as_str().to_owned());
                    stopping_owners.insert(kref.owner.clone());
                    keepers_to_stop.push(KeeperToStop {
                        keeper_dir: kref.dir.clone(),
                        key,
                        spawn_dir: spawn_dir.clone(),
                        owner: kref.owner.clone(),
                        spawn_log_owner_path: spawn_path,
                        ask_first: reattach_window.is_zero(),
                    });
                }
            }
        }
        for record in &stored.channels {
            let Some(kref) = &record.keeper else {
                continue;
            };
            let id = crate::keeper::records::read_identity(&kref.dir)
                .ok()
                .flatten();
            let alive = id
                .as_ref()
                .is_some_and(crate::keeper::records::is_keeper_identity_alive);
            if alive {
                if let Some(id) = id {
                    live_keeper_pids.push(id.pid);
                }
                if live.contains(&record.owner_session_id)
                    && !reattach_window.is_zero()
                    && record.close_reason.is_none()
                {
                    alive_owners.insert(record.id().as_str().to_owned());
                    reattached_env_trees.extend(record.env_tree_id.clone());
                } else {
                    let spawn_path = spawn_dir.join(&kref.owner);
                    let key =
                        crate::keeper::records::read_and_verify_key(&kref.dir, &kref.key_sha256)
                            .ok();
                    stopping_owners.insert(record.id().as_str().to_owned());
                    stopping_owners.insert(kref.owner.clone());
                    keepers_to_stop.push(KeeperToStop {
                        keeper_dir: kref.dir.clone(),
                        key,
                        spawn_dir: spawn_dir.clone(),
                        owner: kref.owner.clone(),
                        spawn_log_owner_path: spawn_path,
                        ask_first: reattach_window.is_zero(),
                    });
                }
            }
        }

        // RFC 0009 §12 Step 6: kill spawned groups excluding live reattachable
        // owners and keepers queued for graceful background Kill.
        let mut skip_spawn_owners = alive_owners.clone();
        skip_spawn_owners.extend(stopping_owners.iter().cloned());
        restored.killed_process_groups = store.kill_spawned_groups_excluding(&skip_spawn_owners);
        store.remove_sessions(&ended)?;
        // Rows whose session is gone, such as a job admitted while its
        // session closed, go now.
        let pruned = store.prune_rows_without_session()?;
        if !pruned.is_empty() {
            log_line(&format!(
                "removed {} stored jobs whose session was gone",
                pruned.len()
            ));
        }

        for id in ended.iter().chain(live.iter()) {
            floors.see(IdKind::Session, id.as_str());
        }
        for (id, mut record) in candidates {
            let Some((workspace, caps, digest)) = parts.remove(&id) else {
                continue;
            };
            if !policy.allow_code_jobs {
                if axp_proto::is_v1_version(&record.protocol_version) {
                    if record
                        .negotiated_profiles
                        .remove(axp_proto::PROFILE_CODE)
                        .is_some()
                    {
                        log_line(&format!(
                            "session `{}` keeps running without `{}` (`allow_code_jobs` is false)",
                            id.as_str(),
                            axp_proto::PROFILE_CODE
                        ));
                    }
                } else if record.protocol_version == axp_proto::PROTOCOL_VERSION_0_2
                    && let Some(exec_profile) = record
                        .negotiated_profiles
                        .get_mut(axp_proto::PROFILE_EXECUTION)
                {
                    let before = exec_profile.optional.len();
                    exec_profile.optional.retain(|m| m != "code");
                    if exec_profile.optional.len() != before {
                        log_line(&format!(
                            "session `{}` keeps running without `code` execution member (`allow_code_jobs` is false)",
                            id.as_str()
                        ));
                    }
                }
            }
            if !policy.allow_command_jobs
                && let Some(exec_profile) = record
                    .negotiated_profiles
                    .get_mut(axp_proto::PROFILE_EXECUTION)
            {
                let before = exec_profile.optional.len();
                exec_profile.optional.retain(|m| m != "command");
                if exec_profile.optional.len() != before {
                    log_line(&format!(
                        "session `{}` keeps running without `command` execution member (`allow_command_jobs` is false)",
                        id.as_str()
                    ));
                }
            }
            if let Some(dir) = &record.ephemeral_workspace {
                restored
                    .ephemeral_workspaces
                    .push((id.clone(), dir.clone()));
            }
            let expires_at = record.expires_at_ms.map(from_millis);
            let persisted_next_seq = record.next_audit_seq;
            let persisted_truncated = record.audit_truncated;
            let session = Session::from_record(record, workspace, caps, digest);
            if let Ok(audit_path) = store.session_audit_path(&id) {
                match crate::durable::SessionAuditFile::open_recovering(
                    &audit_path,
                    crate::DEFAULT_MAX_AUDIT_EVENTS,
                ) {
                    Ok((file, recovered)) => {
                        session.restore_durable_audit(
                            recovered,
                            persisted_next_seq,
                            persisted_truncated,
                            file,
                        );
                    }
                    Err(err) => {
                        log_line(&format!(
                            "cannot reopen audit log for session `{}`: {err}",
                            id.as_str()
                        ));
                    }
                }
            }
            self.sessions.insert_restored(session)?;
            if let Some(exp) = expires_at {
                self.schedule_expiry(id.clone(), exp);
            }
            restored.session_ids.insert(id);
        }

        // Restore the jobs of restored sessions.
        let reconnect_sem = Arc::new(tokio::sync::Semaphore::new(64));
        let mut kept_jobs: HashSet<JobId> = HashSet::new();
        for record in stored.jobs {
            floors.see(IdKind::Job, record.id.as_str());
            if !live.contains(&record.session_id) {
                continue;
            }
            let id = record.id.clone();
            let keeper_ref = record.keeper.clone();
            let env_tree_id = record.env_tree_id.clone();
            if alive_owners.contains(id.as_str()) {
                match self.restore_reattachable_job(
                    &store,
                    record,
                    reattach_window,
                    Arc::clone(&reconnect_sem),
                ) {
                    Ok(reattached) => {
                        restored.jobs += 1;
                        if reattached {
                            restored.reattached_jobs += 1;
                        }
                        kept_jobs.insert(id);
                    }
                    Err(err) => {
                        log_line(&format!(
                            "cannot restore reattachable job `{}`: {err}",
                            id.as_str()
                        ));
                        // Do not delete `<job_id>.log` while the live keeper may still be
                        // writing to it; stop the keeper in the background instead.
                        kept_jobs.insert(id.clone());
                        alive_owners.remove(id.as_str());
                        if let Some(tree_id) = &env_tree_id {
                            reattached_env_trees.remove(tree_id);
                        }
                        if let Some(kref) = keeper_ref {
                            let spawn_path = spawn_dir.join(&kref.owner);
                            let key = crate::keeper::records::read_and_verify_key(
                                &kref.dir,
                                &kref.key_sha256,
                            )
                            .ok();
                            keepers_to_stop.push(KeeperToStop {
                                keeper_dir: kref.dir,
                                key,
                                spawn_dir: spawn_dir.clone(),
                                owner: kref.owner,
                                spawn_log_owner_path: spawn_path,
                                ask_first: reattach_window.is_zero(),
                            });
                        }
                    }
                }
            } else {
                match self.restore_job(&store, record) {
                    Ok(interrupted) => {
                        restored.jobs += 1;
                        if interrupted {
                            restored.interrupted_jobs += 1;
                        }
                        kept_jobs.insert(id);
                    }
                    Err(err) => {
                        log_line(&format!("cannot restore job `{}`: {err}", id.as_str()));
                        if stopping_owners.contains(id.as_str()) {
                            kept_jobs.insert(id);
                        }
                    }
                }
            }
        }
        store.remove_orphan_job_files(&kept_jobs);

        // Restore the channels of restored sessions (reattachable when alive, closed otherwise).
        let base_limits = self.channels.policy();
        let mut channels = Vec::new();
        let mut reattachable_channels = Vec::new();
        {
            let mut map = lock_channel_idempotency(&self.channel_idempotency);
            for record in stored.channels {
                floors.see(IdKind::Channel, record.id().as_str());
                if !live.contains(&record.owner_session_id) {
                    continue;
                }
                if alive_owners.contains(record.id().as_str()) {
                    if let Some((key, fingerprint)) = record.idempotency.clone() {
                        map.insert_replace(
                            (record.owner_session_id.clone(), key),
                            ChannelIdempotencyEntry::Ready(
                                Box::new(record.open.clone()),
                                fingerprint,
                            ),
                        );
                    }
                    reattachable_channels.push(record);
                    continue;
                }
                if record.close_reason.is_none() {
                    restored.interrupted_channels += 1;
                }
                if let Some((key, fingerprint)) = record.idempotency.clone() {
                    let mut open = record.open.clone();
                    open.state = axp_proto::ChannelState::Closed;
                    map.insert_replace(
                        (record.owner_session_id.clone(), key),
                        ChannelIdempotencyEntry::Ready(Box::new(open), fingerprint),
                    );
                }
                channels.push(Channel::restored(
                    record,
                    &base_limits,
                    self.sessions.clone(),
                ));
            }
        }
        for record in reattachable_channels {
            let channel_id = record.id().clone();
            if let Err(err) = self.channels.restore_reattachable_channel(
                &record,
                Arc::clone(&store),
                reattach_window,
            ) {
                log_line(&format!(
                    "cannot restore reattachable channel `{}`: {err}",
                    channel_id.as_str()
                ));
                alive_owners.remove(channel_id.as_str());
                if let Some(tree_id) = &record.env_tree_id {
                    reattached_env_trees.remove(tree_id);
                }
                if record.close_reason.is_none() {
                    restored.interrupted_channels += 1;
                }
                if let Some((key, fingerprint)) = record.idempotency.clone() {
                    let mut open = record.open.clone();
                    open.state = axp_proto::ChannelState::Closed;
                    let mut map = lock_channel_idempotency(&self.channel_idempotency);
                    map.insert_replace(
                        (record.owner_session_id.clone(), key),
                        ChannelIdempotencyEntry::Ready(Box::new(open), fingerprint),
                    );
                }
                channels.push(Channel::restored(
                    record,
                    &base_limits,
                    self.sessions.clone(),
                ));
            } else {
                restored.channels += 1;
                restored.reattached_channels += 1;
            }
        }
        restored.channels += channels.len();
        self.channels.insert_restored(channels);
        restored.reattached_owners = alive_owners;
        restored.reattached_owners.extend(reattached_env_trees);

        // Ids continue above every id an earlier boot may have issued.
        for kind in [IdKind::Session, IdKind::Job, IdKind::Channel, IdKind::Lease] {
            store.start_ids(kind, floors.get(kind))?;
        }
        self.session_counter
            .fetch_max(floors.get(IdKind::Session), Ordering::SeqCst);
        self.engine.raise_next_job_id(floors.get(IdKind::Job));
        self.channels
            .raise_id_counters(floors.get(IdKind::Channel), floors.get(IdKind::Lease));

        // Stored idempotency entries keep returning their jobs.
        {
            let mut map = lock_idempotency(&self.idempotency);
            for (sid, key, entry) in stored.idempotency {
                if live.contains(&sid) {
                    map.insert_replace(
                        (sid, key),
                        IdempotencyEntry::Ready(entry.job_id, entry.fingerprint),
                    );
                }
            }
        }

        // State events continue above every seq an earlier boot issued.
        let floor = stored.state_seq_floor.max(1);
        let reserved = floor.saturating_add(STATE_SEQ_RESERVE);
        store.reserve_state_seq(reserved)?;
        let hook_store = Arc::clone(&store);
        self.state.continue_durable_seq(
            floor,
            reserved,
            Arc::new(move |bound| match hook_store.reserve_state_seq(bound) {
                Ok(()) => true,
                Err(err) => {
                    log_line(&format!("cannot reserve state event numbers: {err}"));
                    false
                }
            }),
        );

        for (sid, reason) in &restored.ended_session_reasons {
            if reason == "reserved_path" {
                self.state.notify_changed(
                    format!("state://host/audit/sessions/{}/reserved_path", sid.as_str()),
                    "application/json",
                    1,
                );
            }
        }

        // Stop non-reattachable live keepers asynchronously so startup never
        // blocks up to 30s per keeper talking to keepers synchronously.
        spawn_stop_keepers_background(keepers_to_stop, Duration::from_secs(5));

        // RFC 0009 §12 Step 7: sweep stale keeper binaries.
        let current_exe = keeper_exe.or_else(|| std::env::current_exe().ok());
        let _ = crate::keeper::restart::sweep_stale_keeper_binaries(
            store.dir(),
            current_exe.as_deref(),
            &live_keeper_pids,
        );

        Ok(restored)
    }

    /// Restore a running keeper-supervised job without truncating its log,
    /// and enqueue its background reconnect task (RFC 0009 §12 Steps 3-5).
    fn restore_reattachable_job(
        &self,
        store: &Arc<DurableStore>,
        record: JobRecord,
        reattach_window: Duration,
        reconnect_sem: Arc<tokio::sync::Semaphore>,
    ) -> Result<bool> {
        let Some(kref) = record.keeper.clone() else {
            return self.restore_job(store, record).map(|_| false);
        };
        let log_path = store.job_log_path(&record.id)?;
        let cap = self.engine.log_byte_cap();
        let (events, frames) = JobEventFile::open_recovering(&store.job_events_path(&record.id)?)?;
        let terminal = frames.iter().rev().find_map(|f| match f {
            JobEventFrame::Terminal {
                status, ts_millis, ..
            } => Some((status.clone(), *ts_millis)),
            _ => None,
        });
        if terminal.is_some() {
            drop(events);
            return self.restore_job(store, record).map(|_| false);
        }

        let created_at = from_millis(record.created_at_ms);
        let mut job = Job::new(
            record.id.clone(),
            record.session_id.clone(),
            record.payload,
            record.cwd,
            Box::new(crate::job::log::InMemoryJobReplayLog::with_cap(cap)),
        );
        job.created_at = created_at;
        job.started_at = Some(created_at);
        job.status = JobStatus::Running;
        job.reattachable = true;
        job.environment_binding = record.environment_binding;
        job.env_tree_id = record.env_tree_id;
        job.net_grants = record.net_grants;
        job.keyed = record.idempotency.is_some();
        job.next_event_seq = frames.last().map_or(1, |f| f.seq().saturating_add(1));
        job.set_structured_events(frames);
        job.event_file = Some(events);

        self.engine.register_reattached_keeper_job(
            job,
            Arc::clone(store),
            kref,
            log_path,
            None,
            reattach_window,
            reconnect_sem,
        );
        Ok(true)
    }

    /// Restore one job of a restored session. Returns whether the job had not
    /// ended and now reports `interrupted`.
    fn restore_job(&self, store: &DurableStore, record: JobRecord) -> Result<bool> {
        let log_path = store.job_log_path(&record.id)?;
        let cap = self.engine.log_byte_cap();
        let log: Box<dyn crate::job::JobReplayLog> = if let Some(n) = record.released_log_seq {
            Box::new(crate::job::ReleasedJobLog::new(n))
        } else if log_path.exists() {
            Box::new(FileJobReplayLog::open_recovering(&log_path, cap)?)
        } else {
            Box::new(FileJobReplayLog::with_cap(&log_path, cap)?)
        };
        let (events, frames) = JobEventFile::open_recovering(&store.job_events_path(&record.id)?)?;

        let created_at = from_millis(record.created_at_ms);
        let mut job = Job::new(
            record.id.clone(),
            record.session_id.clone(),
            record.payload,
            record.cwd,
            log,
        );
        job.created_at = created_at;
        job.started_at = Some(created_at);
        job.environment_binding = record.environment_binding;
        job.keyed = record.idempotency.is_some();
        job.next_event_seq = frames.last().map_or(1, |f| f.seq().saturating_add(1));
        let terminal = frames.iter().rev().find_map(|f| match f {
            JobEventFrame::Terminal {
                status, ts_millis, ..
            } => Some((status.clone(), *ts_millis)),
            _ => None,
        });
        job.set_structured_events(frames);
        job.event_file = Some(events);

        let interrupted = match terminal {
            Some((status, ts)) => {
                job.status = JobStatus::from(status);
                job.finished_at = Some(from_millis(ts));
                if let Some(n) = record.released_log_seq {
                    // Released before the stop. A crash can have come between
                    // the mark and the cut, so the files are cut again.
                    let kept = job.release_output();
                    job.replay_log = Box::new(crate::job::ReleasedJobLog::new(n));
                    store.write_kept_frames(&record.id, &kept)?;
                }
                false
            }
            None => {
                // If a dead keeper wrote a verified HMAC exit record, apply it;
                // otherwise mark the job interrupted.
                let verified_status = record.keeper.as_ref().and_then(|kref| {
                    let key =
                        crate::keeper::records::read_and_verify_key(&kref.dir, &kref.key_sha256)
                            .ok()?;
                    let exit =
                        crate::keeper::records::read_and_verify_exit(&kref.dir, &key, &kref.owner)
                            .ok()??;
                    Some(crate::keeper::job_runner::exit_record_to_job_status(&exit))
                });
                let final_status = verified_status.unwrap_or(JobStatus::Interrupted);
                let proto_status = JobStatusProto::from(final_status.clone());
                let is_interrupted = final_status == JobStatus::Interrupted;
                job.status = final_status;
                job.finished_at = Some(SystemTime::now());
                // The keeper logged on while no server ran.
                job.push_missing_structured_logs();
                let term_status = proto_status.clone();
                job.push_structured_event(|job_id, seq, ts_millis| JobEventFrame::Terminal {
                    job_id: job_id.clone(),
                    seq,
                    ts_millis,
                    status: term_status,
                });
                if let Some(file) = job.event_file.as_ref() {
                    file.sync()?;
                }
                if let Some(session) = self.sessions.get(&record.session_id) {
                    session
                        .read()
                        .unwrap_or_else(|p| p.into_inner())
                        .record_audit(AuditEventKind::JobFinished {
                            job_id: record.id.clone(),
                            status: proto_status,
                        });
                }
                is_interrupted
            }
        };
        self.jobs.insert(job);
        Ok(interrupted)
    }

    /// Close `session_id` when `expires_at` passes, as a delegated session's
    /// own timer does.
    fn schedule_expiry(&self, session_id: SessionId, expires_at: SystemTime) {
        let Ok(handle) = tokio::runtime::Handle::try_current() else {
            return;
        };
        let runtime = self.clone();
        let join = handle.spawn(async move {
            let delay = expires_at
                .duration_since(SystemTime::now())
                .unwrap_or(Duration::ZERO);
            tokio::time::sleep(delay).await;
            match runtime.close_session_async(&session_id).await {
                Ok(_) | Err(Error::SessionNotFound(_)) => {}
                Err(err) => log_line(&format!(
                    "cannot close expired session `{}`: {err}; the expired-session reaper retries it",
                    session_id.as_str()
                )),
            }
        });
        let mut tasks = self.expiry_tasks.lock().unwrap_or_else(|p| p.into_inner());
        tasks.retain(|h| !h.is_finished());
        tasks.push(join.abort_handle());
    }
}

#[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
mod tests {
    use std::os::unix::process::CommandExt;

    use axp_proto::JobPayload;

    use super::*;
    use axp_proto::EnforcementTier;

    use crate::{ArtifactStore, SessionOptions};

    fn durable_runtime(dir: &std::path::Path) -> (AxpRuntime, RestoredState) {
        let artifacts = ArtifactStore::on_disk(dir.join("artifacts"), 1 << 20).expect("artifacts");
        let runtime = AxpRuntime::new().with_artifacts(artifacts);
        let store = DurableStore::open(dir.join("state"), "orphan-host").expect("store");
        let restored = runtime.enable_durable(store).expect("enable");
        (runtime, restored)
    }

    /// Start `sleep 30` in its own group, recorded in `owner`'s spawn log.
    fn spawn_recorded_sleep(runtime: &AxpRuntime, owner: &str) -> std::process::Child {
        let log = runtime
            .sessions()
            .durable()
            .expect("store")
            .spawn_log(owner)
            .expect("spawn log")
            .expect("a Unix spawn log");
        let mut cmd = std::process::Command::new("sleep");
        cmd.arg("30").process_group(0);
        log.install(&mut cmd);
        cmd.spawn().expect("spawn sleep")
    }

    fn open_dev_session(runtime: &AxpRuntime, ws: &std::path::Path) -> SessionId {
        runtime
            .open_session(
                Some(Workspace::new(ws).expect("workspace")),
                EnforcementTier::DevNone,
                CapabilitySet::default(),
                SessionOptions {
                    protocol_version: axp_proto::PROTOCOL_VERSION_0_2.to_owned(),
                    ..SessionOptions::default()
                },
            )
            .expect("open session")
            .0
    }

    fn job_record(id: &str, sid: &SessionId, ws: &std::path::Path) -> JobRecord {
        JobRecord {
            id: JobId(id.to_owned()),
            session_id: sid.clone(),
            payload: JobPayload::Command {
                command: "sleep 30".to_owned(),
            },
            cwd: ws.to_path_buf(),
            created_at_ms: to_millis(SystemTime::now()),
            environment_binding: None,
            idempotency: Some(("k".to_owned(), "fp".to_owned())),
            released_log_seq: None,
            keeper: None,
            env_tree_id: None,
            net_grants: None,
        }
    }

    #[test]
    fn rebuild_parts_keeps_a_v1_grant_whose_path_has_a_space() {
        let dir = tempfile::tempdir().expect("tempdir");
        let ws = dir.path().join("My Project");
        std::fs::create_dir_all(&ws).expect("create ws");
        let root = Workspace::new(&ws).expect("ws").root().to_path_buf();
        let token = crate::CapToken::generate().expect("token");
        let now_ms = to_millis(SystemTime::now());
        let record = SessionRecord {
            id: SessionId("s_space".to_owned()),
            parent_session_id: None,
            token_digest: TokenDigest::of(&token).as_hex().to_owned(),
            workspace: Some(root.clone()),
            tier: EnforcementTier::DevNone,
            // As `Session::to_record` stores a resolved `fs.read($workspace)`.
            capabilities: vec![RuntimeCapability::FsRead(root.clone()).to_wire().0],
            allow_in_process_providers: false,
            protocol_version: axp_proto::PROTOCOL_VERSION_1_0.to_owned(),
            negotiated_profiles: Default::default(),
            resources: Vec::new(),
            opaque_workspace: false,
            current_revision: None,
            created_at_ms: now_ms,
            expires_at_ms: None,
            idle_timeout_ms: None,
            last_activity_ms: now_ms,
            max_egress_audit_events: 0,
            bound_environment: None,
            ephemeral_workspace: None,
            ended: false,
            audit_truncated: false,
            next_audit_seq: 0,
            extensions: Default::default(),
        };
        let (_, caps, _) = rebuild_parts(&record).expect("a stored grant must parse again");
        assert!(caps.permits(&RuntimeCapability::FsRead(root.join("a.txt"))));
    }

    #[test]
    fn restart_kills_the_process_group_of_a_job_that_never_ended() {
        let dir = tempfile::tempdir().expect("state dir");
        let ws = tempfile::tempdir().expect("workspace");

        let tokio = tokio::runtime::Runtime::new().expect("tokio");
        let mut orphan = tokio.block_on(async {
            let (runtime, _) = durable_runtime(dir.path());
            let sid = open_dev_session(&runtime, ws.path());
            // A job the crashed host started: admitted, with its group in its
            // spawn log, and no terminal frame.
            let store = runtime.sessions().durable().expect("store").clone();
            store
                .admit_job(&job_record("j_900", &sid, ws.path()))
                .expect("admit");
            spawn_recorded_sleep(&runtime, "j_900")
        });
        drop(tokio);

        let tokio = tokio::runtime::Runtime::new().expect("tokio");
        tokio.block_on(async {
            let (_runtime, restored) = durable_runtime(dir.path());
            assert_eq!(restored.killed_process_groups, 1);
            assert_eq!(restored.interrupted_jobs, 1);
        });
        let status = orphan.wait().expect("wait");
        assert!(!status.success(), "the orphan group was killed");
    }

    #[test]
    fn restart_kills_a_group_whose_owner_was_never_stored() {
        // The host crashed after the child started and before the channel's
        // record existed: only the spawn log names the group.
        let dir = tempfile::tempdir().expect("state dir");
        let tokio = tokio::runtime::Runtime::new().expect("tokio");
        let mut orphan = tokio.block_on(async {
            let (runtime, _) = durable_runtime(dir.path());
            spawn_recorded_sleep(&runtime, "c_77")
        });
        drop(tokio);

        let tokio = tokio::runtime::Runtime::new().expect("tokio");
        tokio.block_on(async {
            let (_runtime, restored) = durable_runtime(dir.path());
            assert_eq!(restored.killed_process_groups, 1);
        });
        let status = orphan.wait().expect("wait");
        assert!(!status.success(), "the orphan group was killed");
        assert!(
            std::fs::read_dir(dir.path().join("state").join("spawn"))
                .expect("spawn dir")
                .next()
                .is_none(),
            "every spawn log is removed at restart"
        );
    }

    #[test]
    fn restart_kills_the_processes_of_a_session_that_crashed_while_closing() {
        let dir = tempfile::tempdir().expect("state dir");
        let ws = tempfile::tempdir().expect("workspace");

        let tokio = tokio::runtime::Runtime::new().expect("tokio");
        let (sid, mut orphan) = tokio.block_on(async {
            let (runtime, _) = durable_runtime(dir.path());
            let sid = open_dev_session(&runtime, ws.path());
            let store = runtime.sessions().durable().expect("store").clone();
            store
                .admit_job(&job_record("j_901", &sid, ws.path()))
                .expect("admit");
            let orphan = spawn_recorded_sleep(&runtime, "j_901");
            // The close got as far as marking the session closing, then the
            // host crashed before it killed the job.
            runtime.sessions().mark_closing(&sid).expect("mark closing");
            (sid, orphan)
        });
        drop(tokio);

        let tokio = tokio::runtime::Runtime::new().expect("tokio");
        tokio.block_on(async {
            let (runtime, restored) = durable_runtime(dir.path());
            assert_eq!(restored.killed_process_groups, 1);
            assert_eq!(restored.ended_sessions, 1);
            assert!(restored.session_ids.is_empty(), "{restored:?}");
            assert!(runtime.sessions().get(&sid).is_none());
            let left = runtime
                .sessions()
                .durable()
                .expect("store")
                .load()
                .expect("load");
            assert!(left.sessions.is_empty() && left.jobs.is_empty());
            assert!(left.idempotency.is_empty());
        });
        let status = orphan.wait().expect("wait");
        assert!(!status.success(), "the orphan group was killed");
    }

    /// A server can die between dropping an ended session and stopping its
    /// keeper. The spawn log is then the only trace of the process.
    #[test]
    fn process_that_outlives_its_sessions_rows_is_killed_at_the_next_start() {
        let dir = tempfile::tempdir().expect("state dir");
        let ws = tempfile::tempdir().expect("workspace");
        let tokio = tokio::runtime::Runtime::new().expect("tokio");
        let mut orphan = tokio.block_on(async {
            let (runtime, _) = durable_runtime(dir.path());
            let sid = open_dev_session(&runtime, ws.path());
            let store = runtime.sessions().durable().expect("store").clone();
            store
                .admit_job(&job_record("j_904", &sid, ws.path()))
                .expect("admit");
            let orphan = spawn_recorded_sleep(&runtime, "j_904");
            store.remove_sessions(&[sid]).expect("remove the session");
            orphan
        });
        drop(tokio);

        let tokio = tokio::runtime::Runtime::new().expect("tokio");
        tokio.block_on(async {
            let (_runtime, restored) = durable_runtime(dir.path());
            assert_eq!(restored.killed_process_groups, 1);
        });
        assert!(!orphan.wait().expect("wait").success());
        let left = std::fs::read_dir(dir.path().join("spawn")).map_or(0, |entries| entries.count());
        assert_eq!(left, 0, "the next start removes the log");
    }

    #[test]
    fn a_released_keyed_job_returns_with_its_outcome_and_no_output() {
        let dir = tempfile::tempdir().expect("state dir");
        let ws = tempfile::tempdir().expect("workspace");
        let terminal = JobEventFrame::Terminal {
            job_id: JobId("j_902".to_owned()),
            seq: 3,
            ts_millis: 7,
            status: JobStatusProto::Exited { code: 0 },
        };

        let tokio = tokio::runtime::Runtime::new().expect("tokio");
        let sid = tokio.block_on(async {
            let (runtime, _) = durable_runtime(dir.path());
            let sid = open_dev_session(&runtime, ws.path());
            let store = runtime.sessions().durable().expect("store").clone();
            let id = JobId("j_902".to_owned());
            store
                .admit_job(&job_record("j_902", &sid, ws.path()))
                .expect("admit");
            std::fs::write(store.job_log_path(&id).expect("log"), b"output").expect("log");
            let mut events =
                JobEventFile::create(&store.job_events_path(&id).expect("events")).expect("events");
            events.append(&terminal).expect("append");
            store
                .release_job_outputs(&[crate::job::ReleasedJob {
                    id: id.clone(),
                    log_next_seq: 5,
                    kept_frames: vec![terminal.clone()],
                }])
                .expect("release");
            assert!(!store.job_log_path(&id).expect("log").exists());
            sid
        });
        drop(tokio);

        let tokio = tokio::runtime::Runtime::new().expect("tokio");
        tokio.block_on(async {
            let (runtime, restored) = durable_runtime(dir.path());
            assert_eq!(restored.interrupted_jobs, 0);
            let handle = runtime
                .jobs()
                .get(&JobId("j_902".to_owned()))
                .expect("the keyed job returns");
            let job = handle.read().expect("job");
            assert!(job.released && job.keyed);
            assert_eq!(job.replay_log.next_seq(), 5);
            assert_eq!(job.structured_events.len(), 1);
            assert!(matches!(job.status, JobStatus::Exited { code: 0 }));
            assert_eq!(job.session_id, sid);
        });
    }

    #[test]
    fn reserved_path_ended_session_records_reason_and_state_event() {
        let dir = tempfile::tempdir().expect("tempdir");
        let ws = dir.path().join("ws");
        std::fs::create_dir_all(&ws).expect("create ws");
        let state_dir = dir.path().join("state");
        let sid = SessionId("s_reserved".to_owned());
        let token = crate::CapToken::generate().expect("token");
        let now_ms = to_millis(SystemTime::now());

        {
            let store = DurableStore::open(&state_dir, "reserved-host").expect("store");
            let record = SessionRecord {
                id: sid.clone(),
                parent_session_id: None,
                token_digest: TokenDigest::of(&token).as_hex().to_owned(),
                workspace: Some(Workspace::new(&ws).expect("ws").root().to_path_buf()),
                tier: EnforcementTier::DevNone,
                capabilities: vec![format!("fs.read({})", state_dir.join("db").display())],
                allow_in_process_providers: false,
                protocol_version: axp_proto::PROTOCOL_VERSION.to_owned(),
                negotiated_profiles: Default::default(),
                resources: Vec::new(),
                opaque_workspace: false,
                current_revision: None,
                created_at_ms: now_ms,
                expires_at_ms: None,
                idle_timeout_ms: None,
                last_activity_ms: now_ms,
                max_egress_audit_events: 0,
                bound_environment: None,
                ephemeral_workspace: None,
                ended: false,
                audit_truncated: false,
                next_audit_seq: 0,
                extensions: Default::default(),
            };
            store.insert_session_for_test(&record).expect("seed");
        }

        let artifacts =
            ArtifactStore::on_disk(dir.path().join("artifacts"), 1 << 20).expect("artifacts");
        let runtime = AxpRuntime::new().with_artifacts(artifacts);
        let store = DurableStore::open(&state_dir, "reserved-host").expect("reopen");
        let restored = runtime.enable_durable(store).expect("enable_durable");
        assert_eq!(restored.ended_sessions, 1);
        assert!(
            restored
                .ended_session_reasons
                .iter()
                .any(|(id, reason)| id == &sid && reason == "reserved_path"),
            "expected reserved_path reason in {:?}",
            restored.ended_session_reasons
        );
        let tokio = tokio::runtime::Runtime::new().expect("tokio");
        let ev = tokio.block_on(async {
            let mut stream = runtime
                .state()
                .subscribe(Some("state://host/audit/sessions/".to_owned()), 0);
            tokio::time::timeout(Duration::from_secs(1), stream.next())
                .await
                .expect("timed out waiting for state audit event")
                .expect("state audit event present")
        });
        assert_eq!(
            ev.uri,
            format!("state://host/audit/sessions/{}/reserved_path", sid.as_str())
        );
    }

    #[test]
    fn failed_restore_of_live_keeper_job_does_not_delete_log_file() {
        let dir = tempfile::tempdir().expect("state dir");
        let ws = tempfile::tempdir().expect("workspace");
        let state_dir = dir.path().join("state");

        let mut keeper_proc = {
            use std::os::unix::process::CommandExt;
            std::process::Command::new("sleep")
                .arg("30")
                .process_group(0)
                .spawn()
                .expect("spawn dummy keeper")
        };
        let pg = axp_sandbox::process_group_identity(keeper_proc.id()).expect("pg identity");
        let keeper_id = crate::keeper::records::KeeperIdentity {
            pid: keeper_proc.id(),
            start_time: pg.leader_start,
            boot_id: pg.boot,
        };

        let log_path = {
            let artifacts =
                ArtifactStore::on_disk(dir.path().join("artifacts"), 1 << 20).expect("artifacts");
            let runtime = AxpRuntime::new().with_artifacts(artifacts);
            let store = DurableStore::open(&state_dir, "host").expect("store");
            let _ = runtime.enable_durable(store).expect("enable");
            let sid = open_dev_session(&runtime, ws.path());
            let store = runtime.sessions().durable().expect("store").clone();

            let keeper_dir = state_dir.join("keepers").join("j_903");
            std::fs::create_dir_all(&keeper_dir).expect("keeper dir");
            let key = crate::keeper::records::generate_keeper_key().expect("key");
            crate::keeper::records::write_key_file(&keeper_dir, &key).expect("write key");
            crate::keeper::records::write_identity_atomic(&keeper_dir, &keeper_id)
                .expect("write identity");

            let mut rec = job_record("j_903", &sid, ws.path());
            rec.keeper = Some(crate::durable::KeeperRef {
                dir: keeper_dir,
                owner: "j_903".to_owned(),
                key_sha256: crate::keeper::records::sha256_hex(&key),
                pipe_name: None,
                windows_profile: None,
            });
            store.admit_job(&rec).expect("admit");

            let log_path = store.job_log_path(&rec.id).expect("log path");
            std::fs::write(&log_path, b"live-keeper-log-bytes").expect("write log");
            // Replace `.events` with a directory so `restore_reattachable_job` fails (EISDIR)
            // while the keeper is alive.
            let events_path = store.job_events_path(&rec.id).expect("events path");
            std::fs::create_dir(&events_path).expect("create dir at events path");
            log_path
        };

        let tokio = tokio::runtime::Runtime::new().expect("tokio");
        tokio.block_on(async {
            let artifacts =
                ArtifactStore::on_disk(dir.path().join("artifacts"), 1 << 20).expect("artifacts");
            let runtime = AxpRuntime::new().with_artifacts(artifacts);
            let store = DurableStore::open(&state_dir, "host").expect("reopen");
            let keeper_exe = std::env::current_exe().expect("current_exe");
            let restored = runtime
                .enable_durable_with_reattach(store, Duration::from_secs(30), 4, Some(keeper_exe))
                .expect("enable with reattach");
            assert!(
                !restored.reattached_owners.contains("j_903"),
                "failed restore must remove j_903 from reattached_owners"
            );
            assert!(
                log_path.exists(),
                "live keeper log file must not be deleted on restore failure"
            );
        });
        let _ = keeper_proc.kill();
        let _ = keeper_proc.wait();
    }

    #[test]
    fn reattach_window_zero_with_live_keeper_does_not_block_startup() {
        let dir = tempfile::tempdir().expect("state dir");
        let ws = tempfile::tempdir().expect("workspace");
        let state_dir = dir.path().join("state");

        let mut keeper_proc = {
            use std::os::unix::process::CommandExt;
            std::process::Command::new("sleep")
                .arg("30")
                .process_group(0)
                .spawn()
                .expect("spawn dummy keeper")
        };
        let pg = axp_sandbox::process_group_identity(keeper_proc.id()).expect("pg identity");
        let keeper_id = crate::keeper::records::KeeperIdentity {
            pid: keeper_proc.id(),
            start_time: pg.leader_start,
            boot_id: pg.boot,
        };

        {
            let artifacts =
                ArtifactStore::on_disk(dir.path().join("artifacts"), 1 << 20).expect("artifacts");
            let runtime = AxpRuntime::new().with_artifacts(artifacts);
            let store = DurableStore::open(&state_dir, "host").expect("store");
            let _ = runtime.enable_durable(store).expect("enable");
            let sid = open_dev_session(&runtime, ws.path());
            let store = runtime.sessions().durable().expect("store").clone();

            let keeper_dir = state_dir.join("keepers").join("j_904");
            std::fs::create_dir_all(&keeper_dir).expect("keeper dir");
            let key = crate::keeper::records::generate_keeper_key().expect("key");
            crate::keeper::records::write_key_file(&keeper_dir, &key).expect("write key");
            crate::keeper::records::write_identity_atomic(&keeper_dir, &keeper_id)
                .expect("write identity");
            // Presence of `sock` used to trigger a synchronous 30s retry loop on startup.
            let _listener = std::os::unix::net::UnixListener::bind(keeper_dir.join("sock"))
                .expect("bind dummy sock");

            let mut rec = job_record("j_904", &sid, ws.path());
            rec.keeper = Some(crate::durable::KeeperRef {
                dir: keeper_dir,
                owner: "j_904".to_owned(),
                key_sha256: crate::keeper::records::sha256_hex(&key),
                pipe_name: None,
                windows_profile: None,
            });
            store.admit_job(&rec).expect("admit");
        }

        let start = std::time::Instant::now();
        let artifacts =
            ArtifactStore::on_disk(dir.path().join("artifacts"), 1 << 20).expect("artifacts");
        let runtime = AxpRuntime::new().with_artifacts(artifacts);
        let store = DurableStore::open(&state_dir, "host").expect("reopen");
        let restored = runtime.enable_durable(store).expect("enable_durable");
        assert!(
            start.elapsed() < Duration::from_secs(5),
            "startup blocked talking to live keeper when reattach_window == 0: {:?}",
            start.elapsed()
        );
        assert_eq!(restored.reattached_jobs, 0);
        let _ = keeper_proc.kill();
        let _ = keeper_proc.wait();
    }

    #[test]
    fn v01_session_with_live_keeper_stops_keeper_on_restore() {
        let dir = tempfile::tempdir().expect("state dir");
        let ws = tempfile::tempdir().expect("workspace");
        let state_dir = dir.path().join("state");

        let mut keeper_proc = {
            use std::os::unix::process::CommandExt;
            std::process::Command::new("sleep")
                .arg("30")
                .process_group(0)
                .spawn()
                .expect("spawn dummy keeper")
        };
        let pg = axp_sandbox::process_group_identity(keeper_proc.id()).expect("pg identity");
        let keeper_id = crate::keeper::records::KeeperIdentity {
            pid: keeper_proc.id(),
            start_time: pg.leader_start,
            boot_id: pg.boot,
        };

        let sid = {
            let artifacts =
                ArtifactStore::on_disk(dir.path().join("artifacts"), 1 << 20).expect("artifacts");
            let runtime = AxpRuntime::new().with_artifacts(artifacts);
            let store = DurableStore::open(&state_dir, "host").expect("store");
            let _ = runtime.enable_durable(store).expect("enable");
            let sid = runtime
                .open_session(
                    Some(Workspace::new(ws.path()).expect("workspace")),
                    EnforcementTier::DevNone,
                    CapabilitySet::default(),
                    SessionOptions::default(),
                )
                .expect("open session")
                .0;
            let store = runtime.sessions().durable().expect("store").clone();
            // A runtime refuses to open a 0.1.0 session, so rewrite the stored record.
            let mut stored = runtime
                .sessions()
                .get(&sid)
                .expect("session")
                .read()
                .unwrap_or_else(|p| p.into_inner())
                .to_record();
            stored.protocol_version = axp_proto::PROTOCOL_VERSION_0_1.to_owned();
            store.put_session(&stored).expect("rewrite as 0.1.0");

            let keeper_dir = state_dir.join("keepers").join("j_905");
            std::fs::create_dir_all(&keeper_dir).expect("keeper dir");
            let key = crate::keeper::records::generate_keeper_key().expect("key");
            crate::keeper::records::write_key_file(&keeper_dir, &key).expect("write key");
            crate::keeper::records::write_identity_atomic(&keeper_dir, &keeper_id)
                .expect("write identity");

            let mut rec = job_record("j_905", &sid, ws.path());
            rec.keeper = Some(crate::durable::KeeperRef {
                dir: keeper_dir,
                owner: "j_905".to_owned(),
                key_sha256: crate::keeper::records::sha256_hex(&key),
                pipe_name: None,
                windows_profile: None,
            });
            store.admit_job(&rec).expect("admit");
            sid
        };

        let tokio = tokio::runtime::Runtime::new().expect("tokio");
        tokio.block_on(async {
            let artifacts =
                ArtifactStore::on_disk(dir.path().join("artifacts"), 1 << 20).expect("artifacts");
            let runtime = AxpRuntime::new().with_artifacts(artifacts);
            let store = DurableStore::open(&state_dir, "host").expect("reopen");
            let keeper_exe = std::env::current_exe().expect("current_exe");
            let restored = runtime
                .enable_durable_with_reattach(store, Duration::from_secs(30), 4, Some(keeper_exe))
                .expect("enable with reattach");
            assert!(!restored.session_ids.contains(&sid));
            assert_eq!(restored.ended_sessions, 1);
            assert!(
                restored
                    .ended_session_reasons
                    .iter()
                    .any(|(id, r)| id == &sid && r == "unsupported_protocol_version"),
                "{:?}",
                restored.ended_session_reasons
            );
            assert_eq!(restored.reattached_jobs, 0);
            assert!(restored.reattached_owners.is_empty());

            let deadline = std::time::Instant::now() + Duration::from_secs(10);
            loop {
                if let Ok(Some(_)) = keeper_proc.try_wait() {
                    break;
                }
                assert!(
                    std::time::Instant::now() < deadline,
                    "keeper for ended 0.1.0 session was not stopped"
                );
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        });
    }
}
