//! Host keeper job lifecycle: spawn, live monitoring, reattach after server
//! restart, cancel/tree teardown, and clean detach (RFC 0009 §§3, 5, 7, 12).

use std::path::PathBuf;
#[cfg(windows)]
use std::pin::Pin;
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};
use std::time::Duration;
#[cfg(any(unix, windows))]
use std::time::SystemTime;

#[cfg(any(unix, windows))]
use axp_proto::{EnforcementTier, JobStartRequest};
use axp_proto::{JobId, SessionId};
#[cfg(any(unix, windows))]
use axp_sandbox::SandboxPolicy;
use tokio::sync::oneshot;

#[cfg(unix)]
use super::engine::sanitized_env_pairs;
#[cfg(any(unix, windows))]
use super::engine::{Admission, WAIT_TIMEOUT};
use super::engine::{CancelEntry, JobEngine, JobTask};
#[cfg(target_os = "windows")]
use super::engine::{map_windows_sandbox_error, sleep_or_pending};
#[cfg(unix)]
use super::keeper_link::{EnvJobTree, KeeperLink, LinkEnd};
#[cfg(target_os = "windows")]
use super::windows_profile;
#[cfg(unix)]
use crate::capability::NetConnectTarget;
#[cfg(unix)]
use crate::egress::EgressOwner;
#[cfg(any(unix, windows))]
use crate::egress::{EgressProxyHandle, generate_proxy_password};
#[cfg(any(unix, windows))]
use crate::job::AppendLogEvent;
use crate::job::log::InMemoryJobReplayLog;
use crate::job::{Job, JobStatus};
#[cfg(any(unix, windows))]
use crate::session::AuditEventKind;
#[cfg(any(unix, windows))]
use crate::{Error, Result, capability::CapabilitySet, workspace::Workspace};

#[cfg(any(unix, windows))]
pub(super) struct KeeperSlotGuard(pub(super) Arc<AtomicUsize>);

#[cfg(any(unix, windows))]
impl Drop for KeeperSlotGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

#[cfg(any(unix, windows))]
pub(super) struct KeeperDirGuard(pub(super) Option<PathBuf>);

#[cfg(any(unix, windows))]
impl KeeperDirGuard {
    fn disarm(&mut self) {
        self.0 = None;
    }
}

#[cfg(any(unix, windows))]
impl Drop for KeeperDirGuard {
    fn drop(&mut self) {
        if let Some(dir) = self.0.take() {
            let _ = std::fs::remove_dir_all(dir);
        }
    }
}

/// A job whose keeper confirmed `Spawned`, before the engine tracks it.
#[cfg(any(unix, windows))]
pub(super) struct StartedKeeperJob<'a> {
    pub(super) req: &'a JobStartRequest,
    pub(super) admission: Admission,
    pub(super) cwd: PathBuf,
    pub(super) events: crate::durable::JobEventFile,
    pub(super) conn: crate::keeper::job_runner::KeeperJobConnection,
    pub(super) keeper_dir_guard: KeeperDirGuard,
    pub(super) keeper_dir: PathBuf,
    pub(super) spawn_dir: Option<PathBuf>,
    pub(super) key: [u8; 32],
    pub(super) log_path: PathBuf,
    /// The session deadlines the tree started with.
    pub(super) deadlines: (Option<u64>, Option<u64>),
    pub(super) egress_proxy: Option<EgressProxyHandle>,
    #[cfg(unix)]
    pub(super) env: Option<EnvJobTree>,
    #[cfg(target_os = "windows")]
    pub(super) windows_profile: Option<Arc<windows_profile::SharedProfile>>,
    pub(super) slot_guard: KeeperSlotGuard,
    pub(super) timeout_retryable: bool,
}

impl JobEngine {
    /// Configure reattach-running keeper supervision (RFC 0009 §3).
    pub fn set_reattach_config(&self, window: Duration, max_keepers: usize, keeper_exe: PathBuf) {
        let mut cfg = self.reattach.write().unwrap_or_else(|p| p.into_inner());
        cfg.reattach_window = window;
        cfg.max_keepers = max_keepers;
        cfg.keeper_exe = Some(keeper_exe);
    }

    /// Builder variant of [`Self::set_reattach_config`].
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
    pub fn reattach_window(&self) -> Duration {
        self.reattach
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .reattach_window
    }

    /// Configured maximum concurrent keeper count.
    pub fn max_keepers(&self) -> usize {
        self.reattach
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .max_keepers
    }

    /// Current number of active keeper-supervised jobs.
    pub fn active_keepers(&self) -> usize {
        self.active_keepers.load(Ordering::Acquire)
    }

    #[cfg(any(unix, windows))]
    pub(super) fn try_acquire_keeper_slot(&self, max_keepers: usize) -> Option<KeeperSlotGuard> {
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
                Ok(_) => return Some(KeeperSlotGuard(Arc::clone(&self.active_keepers))),
                Err(actual) => cur = actual,
            }
        }
    }

    #[cfg(any(unix, windows))]
    #[allow(clippy::too_many_arguments)]
    pub(super) async fn spawn_host_job_via_keeper(
        &self,
        req: &JobStartRequest,
        cmd: tokio::process::Command,
        policy: SandboxPolicy,
        workspace: Option<Workspace>,
        cwd: Option<PathBuf>,
        effective_caps: CapabilitySet,
        store: Arc<crate::durable::DurableStore>,
        keeper_exe: PathBuf,
        reattach_window: Duration,
        slot_guard: KeeperSlotGuard,
        timeout_retryable: bool,
    ) -> Result<JobId> {
        use crate::keeper::job_runner::{
            KeeperJobConnection, KeeperSpawnRequest, spawn_keeper_job,
        };
        #[cfg(unix)]
        use crate::keeper::protocol::KeeperControl;
        use crate::keeper::protocol::KeeperSpawnSpec;
        #[cfg(unix)]
        use crate::keeper::records::KeeperExitReason;
        use crate::keeper::records::{KeeperRef, prepare_keeper_dir, sha256_hex};

        let egress_policy = self
            .egress_policy
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .clone();
        let use_egress = !cfg!(target_os = "windows")
            && policy.egress_proxy
            && policy.tier != EnforcementTier::DevNone;
        let (fd_guard, password) = if use_egress {
            let fd_guard = self
                .egress_state
                .try_reserve_tree(3)
                .ok_or_else(|| Error::grant_unenforced_with_cause("net.connect", "egress_limit"))?;
            let password = generate_proxy_password()?;
            (Some(fd_guard), Some(password))
        } else {
            (None, None)
        };

        let net_grants = effective_caps.net_connect_targets();
        let first_net_grant = net_grants
            .first()
            .map_or_else(|| "net.connect".to_owned(), |t| format!("net.connect({t})"));

        let job_id = self.next_job_id()?;
        let owner = job_id.as_str().to_owned();

        #[cfg(target_os = "windows")]
        let (windows_app_container, windows_profile, windows_dedicated_profile, env) = {
            windows_profile::require_windows_tier(policy.tier)?;
            let mut profile: Option<Arc<windows_profile::SharedProfile>> = None;
            let mut dedicated = false;
            let mut sandbox = self.windows_sandbox_of(&req.session_id)?;
            if sandbox.is_none()
                && matches!(
                    policy.tier,
                    EnforcementTier::ProcessToken | EnforcementTier::DevNone
                )
            {
                self.prepare_windows_session(&req.session_id, None, None)
                    .await?;
                sandbox = self.windows_sandbox_of(&req.session_id)?;
            }
            // A kept dev-none tree gets the keeper's own temp directory: the
            // session's one is removed when the runtime stops (RFC 0009 §14).
            let (session_profile, _session_tmp) = sandbox.unwrap_or((None, None));
            let mut ac_spec = None;
            if policy.tier == EnforcementTier::ProcessToken {
                let session_profile = session_profile.ok_or_else(|| Error::JobSpawn {
                    reason: "the session has no AppContainer profile".to_owned(),
                })?;
                let fs_key = windows_profile::FsKey::new(&policy.fs_read, &policy.fs_write);
                let active_profile = if fs_key == session_profile.fs_key {
                    session_profile
                } else {
                    let job_profile = windows_profile::create_profile(
                        &policy.fs_read,
                        &policy.fs_write,
                        req.session_id.as_str(),
                        Some(job_id.0.as_str()),
                        None,
                        Some(session_profile),
                        Self::windows_lpac(),
                    )
                    .await?;
                    job_profile.set_keep_on_drop(true);
                    self.audit_windows_partials(&req.session_id, &job_profile);
                    dedicated = true;
                    job_profile
                };
                let profile_name =
                    active_profile
                        .profile_name()
                        .ok_or_else(|| Error::JobSpawn {
                            reason: "the AppContainer profile handle has already been released"
                                .to_owned(),
                        })?;
                ac_spec = Some(axp_sandbox::WindowsAppContainerSpec {
                    profile_name,
                    lpac: active_profile.launch.lpac,
                });
                profile = Some(active_profile);
            }
            let system_root = axp_sandbox::windows::process::windows_system_root()
                .map_err(|e| map_windows_sandbox_error("proc.spawn", e))?;
            let system_path = axp_sandbox::windows::process::build_windows_system_path(
                &system_root,
                std::env::var("PATH").ok().as_deref(),
            );
            let home = workspace.as_ref().map(|ws| {
                axp_sandbox::windows::process::strip_verbatim_drive_prefix(ws.root())
                    .to_string_lossy()
                    .into_owned()
            });
            let mut env_pairs = axp_sandbox::windows::process::with_windows_tree_defaults(
                Vec::new(),
                home.as_deref(),
                &axp_sandbox::windows::process::host_windows_env_values(),
                "dumb",
            );
            env_pairs.push(("SystemRoot".to_owned(), system_root.clone()));
            env_pairs.push(("WINDIR".to_owned(), system_root));
            env_pairs.push(("PATH".to_owned(), system_path));
            if let Some(p) = &profile {
                env_pairs.push(("TEMP".to_owned(), p.temp_dir.clone()));
                env_pairs.push(("TMP".to_owned(), p.temp_dir.clone()));
            }
            (ac_spec, profile, dedicated, env_pairs)
        };
        #[cfg(not(target_os = "windows"))]
        let (windows_app_container, env) = (None, sanitized_env_pairs(workspace.as_ref()));

        let (keeper_dir, key) = prepare_keeper_dir(store.dir(), &owner).await?;
        let key_sha256 = sha256_hex(&key);
        let keeper_dir_guard = KeeperDirGuard(Some(keeper_dir.clone()));

        let cwd_path = cwd.clone().unwrap_or_default();
        let record = crate::durable::JobRecord {
            id: job_id.clone(),
            session_id: req.session_id.clone(),
            payload: req.payload.clone(),
            cwd: cwd_path.clone(),
            created_at_ms: crate::durable::to_millis(SystemTime::now()),
            environment_binding: None,
            idempotency: req
                .idempotency_key
                .clone()
                .map(|k| (k, crate::runtime::request_fingerprint(req))),
            released_log_seq: None,
            keeper: Some(KeeperRef {
                owner: owner.clone(),
                dir: keeper_dir.clone(),
                key_sha256,
                pipe_name: None,
                windows_profile: None,
            }),
            env_tree_id: None,
            net_grants: Some(net_grants.iter().map(ToString::to_string).collect()),
        };
        store.admit_job(&record)?;
        #[cfg(windows)]
        let mut admission = Admission {
            id: job_id.clone(),
            store: Some((Arc::clone(&store), record)),
        };
        #[cfg(not(windows))]
        let admission = Admission {
            id: job_id.clone(),
            store: Some((Arc::clone(&store), record)),
        };

        let log_path = store.job_log_path(&job_id)?;
        drop(crate::job::FileJobReplayLog::with_cap(
            &log_path,
            self.log_byte_cap,
        )?);
        let events = crate::durable::JobEventFile::create(&store.job_events_path(&job_id)?)?;

        let mut argv = vec![cmd.as_std().get_program().to_string_lossy().into_owned()];
        argv.extend(
            cmd.as_std()
                .get_args()
                .map(|a| a.to_string_lossy().into_owned()),
        );
        let spawn_dir = if cfg!(any(target_os = "linux", target_os = "macos")) {
            Some(store.dir().join("spawn"))
        } else {
            None
        };
        let spawn_log_path = spawn_dir.as_ref().map(|d| d.join(&owner));
        let (session_expires_at_ms, session_idle_deadline_ms) =
            self.session_deadline_snapshot(&req.session_id);

        let spec = KeeperSpawnSpec {
            argv,
            env,
            cwd: cwd_path.clone(),
            policy,
            tty: false,
            cols: 80,
            rows: 24,
            log_path: Some(log_path.clone()),
            log_cap_bytes: Some(self.log_byte_cap),
            spawn_log_path,
            terminal_retention_bytes: None,
            terminal_window_bytes: None,
            terminal_max_frame_bytes: None,
            terminal_snapshot: false,
            reattach_window_ms: u64::try_from(reattach_window.as_millis()).unwrap_or(u64::MAX),
            job_timeout_ms: self
                .job_timeout
                .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX)),
            session_expires_at_ms,
            session_idle_deadline_ms,
            egress_proxy: use_egress,
            egress_credential: password.clone(),
            windows_app_container,
            env_tree: false,
        };

        #[cfg_attr(not(unix), allow(unused_mut))]
        let mut conn: KeeperJobConnection = match spawn_keeper_job(KeeperSpawnRequest {
            keeper_exe,
            keeper_dir: keeper_dir.clone(),
            owner: owner.clone(),
            spec,
            first_net_grant: first_net_grant.clone(),
        })
        .await
        {
            Ok(c) => c,
            Err(err) => {
                #[cfg(target_os = "windows")]
                {
                    if let Some(p) = windows_profile {
                        p.release().await;
                    }
                }
                return Err(err);
            }
        };

        #[cfg(windows)]
        if let Some((store, record)) = &mut admission.store {
            let dedicated_name = windows_profile
                .as_ref()
                .filter(|_| windows_dedicated_profile)
                .and_then(|p| p.profile_name());
            if let Some(name) = dedicated_name.as_ref() {
                windows_profile::hand_profile_to_keeper(name, &keeper_dir).await;
            }
            if let Some(keeper) = record.keeper.as_mut() {
                keeper.pipe_name = conn.pipe_name.clone();
                keeper.windows_profile = dedicated_name.map(|n| n.as_str().to_owned());
            }
            if let Err(err) = store.admit_job(record) {
                crate::durable::log_line(&format!(
                    "cannot record keeper pipe of job `{}`: {err}",
                    job_id.as_str()
                ));
            }
        }

        #[cfg(unix)]
        let egress_proxy = if use_egress {
            let mut tokio_listeners = Vec::with_capacity(conn.egress_listeners.len());
            for std_listener in conn.egress_listeners.drain(..) {
                let Ok(l) = tokio::net::TcpListener::from_std(std_listener) else {
                    let _ = crate::keeper::job_runner::send_control_async(
                        &mut conn.link,
                        &KeeperControl::Kill {
                            reason: KeeperExitReason::Killed,
                        },
                    )
                    .await;
                    let mut child = conn.keeper_child;
                    let _ = tokio::task::spawn_blocking(move || child.wait()).await;
                    return Err(Error::grant_unenforced_with_cause(
                        &first_net_grant,
                        "egress_setup_failed",
                    ));
                };
                tokio_listeners.push(l);
            }
            let resolver = self.egress_state.resolver();
            Some(EgressProxyHandle::spawn(
                tokio_listeners,
                EgressOwner::Job(job_id.clone()),
                req.session_id.clone(),
                self.sessions.clone(),
                net_grants,
                password.unwrap_or_default(),
                egress_policy,
                (*self.egress_state).clone(),
                resolver,
                fd_guard,
            ))
        } else {
            None
        };
        #[cfg(not(unix))]
        let egress_proxy: Option<EgressProxyHandle> = {
            let _ = (fd_guard, password, egress_policy);
            None
        };

        self.run_started_keeper_job(StartedKeeperJob {
            req,
            admission,
            cwd: cwd_path,
            events,
            conn,
            keeper_dir_guard,
            keeper_dir,
            spawn_dir,
            key,
            log_path,
            deadlines: (session_expires_at_ms, session_idle_deadline_ms),
            egress_proxy,
            #[cfg(unix)]
            env: None,
            #[cfg(target_os = "windows")]
            windows_profile,
            slot_guard,
            timeout_retryable,
        })
        .await
    }

    /// Register a job whose keeper runs and serve its link in the background.
    #[cfg(any(unix, windows))]
    pub(super) async fn run_started_keeper_job(
        &self,
        started: StartedKeeperJob<'_>,
    ) -> Result<JobId> {
        let StartedKeeperJob {
            req,
            admission,
            cwd,
            events,
            #[cfg_attr(windows, allow(unused_mut))]
            mut conn,
            mut keeper_dir_guard,
            keeper_dir,
            spawn_dir,
            key,
            log_path,
            deadlines,
            egress_proxy,
            #[cfg(unix)]
            env,
            #[cfg(target_os = "windows")]
            windows_profile,
            slot_guard,
            timeout_retryable,
        } = started;
        use crate::keeper::protocol::KeeperControl;
        use crate::keeper::records::KeeperExitReason;

        let job_id = admission.id.clone();
        #[cfg(unix)]
        let (environment_binding, env_tree_id, env_stop_mode) = match &env {
            Some(env) => (
                Some(env.tree.binding()),
                Some(env.tree.tree_id().to_owned()),
                Some(Arc::clone(&env.stop_mode)),
            ),
            None => (None, None, None),
        };
        #[cfg(windows)]
        let (environment_binding, env_tree_id, env_stop_mode) = (None, None, None);

        let mut job = Job::new(
            job_id.clone(),
            req.session_id.clone(),
            req.payload.clone(),
            cwd,
            Box::new(InMemoryJobReplayLog::with_cap(self.log_byte_cap)),
        );
        job.event_file = Some(events);
        job.keyed = req.idempotency_key.is_some();
        job.reattachable = true;
        job.environment_binding = environment_binding.clone();
        job.env_tree_id = env_tree_id;
        job.status = JobStatus::Running;
        job.started_at = Some(SystemTime::now());

        let (cancel_tx, cancel_rx) = oneshot::channel();
        self.cancels().insert(
            job_id.clone(),
            CancelEntry {
                signal: cancel_tx,
                #[cfg(feature = "codemode")]
                code_interrupt: None,
                #[cfg(feature = "codemode")]
                host_capability_cancel: None,
                cancel_token: None,
                environment_binding,
                env_stop_mode,
            },
        );
        let (done_tx, _done_rx) = tokio::sync::watch::channel(false);
        self.active_tasks
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .insert(job_id.clone(), done_tx);
        let (detach_tx, detach_rx) = oneshot::channel();
        self.detach_senders
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .insert(job_id.clone(), detach_tx);

        let handle = self.jobs.insert(job);
        if !self.is_session_open(&req.session_id) {
            self.cancels().remove(&job_id);
            self.active_tasks
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .remove(&job_id);
            self.detach_senders
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .remove(&job_id);
            self.jobs.remove(&job_id);
            #[cfg(unix)]
            {
                if let Some(env) = &env {
                    env.tree.kill().await;
                    env.tree.finish_egress().await;
                }
                let _ = crate::keeper::job_runner::send_control_async(
                    &mut conn.link,
                    &KeeperControl::Kill {
                        reason: KeeperExitReason::Killed,
                    },
                )
                .await;
            }
            #[cfg(windows)]
            {
                let mut link = conn.link;
                let _ = tokio::task::spawn_blocking(move || {
                    link.send_control(&KeeperControl::Kill {
                        reason: KeeperExitReason::Killed,
                    })
                })
                .await;
            }
            if let Some(proxy) = egress_proxy {
                proxy.shutdown().await;
            }
            let mut child = conn.keeper_child;
            let _ = tokio::task::spawn_blocking(move || child.wait()).await;
            #[cfg(target_os = "windows")]
            {
                if let Some(p) = windows_profile {
                    p.release().await;
                }
            }
            return Err(Error::SessionNotFound(req.session_id.clone()));
        }

        admission.keep();
        keeper_dir_guard.disarm();
        self.record_session_audit(
            &req.session_id,
            AuditEventKind::JobStarted {
                job_id: job_id.clone(),
            },
        );

        let engine = self.clone();
        let task = JobTask {
            job_id: job_id.clone(),
            session_id: req.session_id.clone(),
            handle,
        };
        tokio::spawn(async move {
            engine
                .run_keeper_job_to_completion(
                    task,
                    conn,
                    keeper_dir,
                    spawn_dir,
                    key,
                    log_path,
                    deadlines,
                    cancel_rx,
                    detach_rx,
                    egress_proxy,
                    #[cfg(unix)]
                    env,
                    #[cfg(target_os = "windows")]
                    windows_profile,
                    slot_guard,
                    timeout_retryable,
                )
                .await;
        });

        Ok(job_id)
    }

    #[cfg(any(unix, windows))]
    pub(super) fn session_deadline_snapshot(
        &self,
        session_id: &SessionId,
    ) -> (Option<u64>, Option<u64>) {
        crate::keeper::deadlines::session_deadline_snapshot(&self.sessions, session_id)
    }

    #[cfg(any(unix, windows))]
    fn apply_tail_events_to_job(
        events: Vec<crate::job::LogEvent>,
        handle: &Arc<std::sync::RwLock<Job>>,
        job_id: &JobId,
    ) -> Result<()> {
        if events.is_empty() {
            return Ok(());
        }
        let mut job = handle.write().unwrap_or_else(|p| p.into_inner());
        for ev in events {
            let expected = job.replay_log.next_seq();
            if ev.seq < expected {
                continue;
            }
            if ev.seq != expected {
                return Err(Error::ReplayLogCorrupt {
                    path: PathBuf::from(job_id.as_str()),
                    offset: ev.seq,
                    reason: format!("tail sync seq gap: expected {expected}, found {}", ev.seq),
                });
            }
            job.replay_log.append(AppendLogEvent {
                stream: ev.stream,
                data: ev.data.clone(),
                timestamp: ev.timestamp,
            })?;
            if ev.seq >= job.log_frame_count {
                job.push_structured_log(&ev);
            }
        }
        Ok(())
    }

    #[cfg(any(unix, windows))]
    #[allow(dead_code)]
    fn sync_tail_reader_into_job_unlocked(
        reader: &mut crate::keeper::tail_reader::JobLogTailReader,
        handle: &Arc<std::sync::RwLock<Job>>,
        job_id: &JobId,
    ) -> Result<()> {
        let events = reader.poll()?;
        Self::apply_tail_events_to_job(events, handle, job_id)
    }

    #[cfg(any(unix, windows))]
    pub(super) async fn sync_tail_reader_async(
        tail_reader: &mut Option<crate::keeper::tail_reader::JobLogTailReader>,
        handle: &Arc<std::sync::RwLock<Job>>,
        job_id: &JobId,
    ) -> Result<()> {
        let Some(mut reader) = tail_reader.take() else {
            return Ok(());
        };
        let (reader, poll_res) = tokio::task::spawn_blocking(move || {
            let res = reader.poll();
            (reader, res)
        })
        .await
        .map_err(|e| Error::ExecutionFailed {
            reason: format!("tail reader poll task failed: {e}"),
        })?;
        *tail_reader = Some(reader);
        let events = poll_res?;
        Self::apply_tail_events_to_job(events, handle, job_id)
    }

    #[cfg(any(unix, windows))]
    pub(super) async fn stop_keeper_and_tree_async(
        keeper_dir: &std::path::Path,
        spawn_dir: Option<&std::path::Path>,
        owner: &str,
    ) -> bool {
        let kd = keeper_dir.to_path_buf();
        let sd = spawn_dir.map(std::path::Path::to_path_buf);
        let own = owner.to_owned();
        tokio::task::spawn_blocking(move || {
            crate::keeper::restart::stop_keeper_and_tree(
                &kd,
                sd.as_deref(),
                &own,
                Duration::from_secs(5),
            )
        })
        .await
        .unwrap_or(false)
    }

    #[cfg(any(unix, windows))]
    pub(super) async fn read_and_verify_exit_async(
        keeper_dir: &std::path::Path,
        key: [u8; 32],
        owner: &str,
    ) -> Result<Option<crate::keeper::records::KeeperExitRecord>> {
        let kd = keeper_dir.to_path_buf();
        let own = owner.to_owned();
        tokio::task::spawn_blocking(move || {
            crate::keeper::records::read_and_verify_exit(&kd, &key, &own)
        })
        .await
        .map_err(|e| Error::ExecutionFailed {
            reason: format!("read_and_verify_exit task failed: {e}"),
        })?
    }

    #[cfg(any(unix, windows))]
    #[allow(clippy::too_many_arguments)]
    pub(super) async fn run_keeper_job_to_completion(
        &self,
        task: JobTask,
        mut conn: crate::keeper::job_runner::KeeperJobConnection,
        keeper_dir: PathBuf,
        spawn_dir: Option<PathBuf>,
        key: [u8; 32],
        log_path: PathBuf,
        #[cfg_attr(unix, allow(unused_mut))] mut last_deadlines: (Option<u64>, Option<u64>),
        mut cancel_rx: oneshot::Receiver<()>,
        mut detach_rx: oneshot::Receiver<()>,
        egress_proxy: Option<EgressProxyHandle>,
        #[cfg(unix)] env: Option<EnvJobTree>,
        #[cfg(target_os = "windows")] windows_profile: Option<Arc<windows_profile::SharedProfile>>,
        slot_guard: KeeperSlotGuard,
        timeout_retryable: bool,
    ) {
        #[cfg(windows)]
        use crate::keeper::job_runner::exit_record_to_job_status_with_retryable;
        #[cfg(windows)]
        use crate::keeper::protocol::KeeperControl;
        #[cfg(windows)]
        use crate::keeper::records::KeeperExitReason;
        use crate::keeper::tail_reader::JobLogTailReader;

        let JobTask {
            job_id,
            session_id,
            handle,
        } = task;
        let owner = job_id.as_str().to_owned();

        let lp = log_path.clone();
        let cap = self.log_byte_cap;
        let mut tail_reader =
            match tokio::task::spawn_blocking(move || JobLogTailReader::open(&lp, cap)).await {
                Ok(Ok(r)) => Some(r),
                Ok(Err(err)) => {
                    crate::durable::log_line(&format!(
                        "cannot open tail reader for job `{}`: {err}",
                        job_id.as_str()
                    ));
                    None
                }
                Err(err) => {
                    crate::durable::log_line(&format!(
                        "cannot spawn tail reader open for job `{}`: {err}",
                        job_id.as_str()
                    ));
                    None
                }
            };

        let mut detached = false;
        let mut final_status: Option<JobStatus> = None;

        #[cfg(unix)]
        match self
            .run_keeper_link(KeeperLink {
                stream: conn.link,
                keeper_child: Some(&mut conn.keeper_child),
                keeper_dir: &keeper_dir,
                spawn_dir: spawn_dir.as_deref(),
                owner: &owner,
                key,
                job_id: &job_id,
                session_id: &session_id,
                handle: &handle,
                tail_reader: &mut tail_reader,
                last_deadlines,
                cancel_rx: &mut cancel_rx,
                detach_rx: &mut detach_rx,
                env: env.as_ref(),
                timeout_retryable,
            })
            .await
        {
            LinkEnd::Detached => detached = true,
            LinkEnd::Ended(status) => final_status = Some(status),
        }

        #[cfg(windows)]
        {
            let mut cancel_sent: Option<KeeperExitReason> = None;
            let mut cancel_deadline: Option<Pin<Box<tokio::time::Sleep>>> = None;
            let mut last_deadline_sent_at = tokio::time::Instant::now();
            let mut deadline_tick = tokio::time::interval(Duration::from_secs(15));
            deadline_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            let _ = deadline_tick.tick().await;
            let mut link = Some(conn.link);
            let mut poll_tick = tokio::time::interval(Duration::from_millis(100));
            poll_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                enum WinLiveAction {
                    Detach,
                    Cancel,
                    CancelTimeout,
                    PollTick,
                    DeadlineTick,
                }
                let action = tokio::select! {
                    biased;
                    _ = &mut detach_rx => WinLiveAction::Detach,
                    _ = &mut cancel_rx, if cancel_sent.is_none() => WinLiveAction::Cancel,
                    _ = sleep_or_pending(&mut cancel_deadline), if cancel_deadline.is_some() => WinLiveAction::CancelTimeout,
                    _ = poll_tick.tick() => WinLiveAction::PollTick,
                    _ = deadline_tick.tick() => WinLiveAction::DeadlineTick,
                };
                match action {
                    WinLiveAction::Detach => {
                        if let Some(mut l) = link.take() {
                            let _ = tokio::task::spawn_blocking(move || {
                                l.send_control(&KeeperControl::Detach)
                            })
                            .await;
                        }
                        detached = true;
                        break;
                    }
                    WinLiveAction::Cancel => {
                        let reason = if self.shutting_down.load(Ordering::SeqCst) {
                            KeeperExitReason::Interrupted
                        } else {
                            KeeperExitReason::Killed
                        };
                        cancel_sent = Some(reason);
                        let send_ok = if let Some(mut l) = link.take() {
                            let (l_back, res) = tokio::task::spawn_blocking(move || {
                                let res = l.send_control(&KeeperControl::Kill { reason });
                                (l, res)
                            })
                            .await
                            .ok()
                            .unzip();
                            if let (Some(l_back), Some(Ok(()))) = (l_back, res) {
                                link = Some(l_back);
                                true
                            } else {
                                false
                            }
                        } else {
                            false
                        };
                        if !send_ok {
                            Self::stop_keeper_and_tree_async(
                                &keeper_dir,
                                spawn_dir.as_deref(),
                                &owner,
                            )
                            .await;
                            let _ = conn.keeper_child.kill();
                            final_status = Some(if reason == KeeperExitReason::Interrupted {
                                JobStatus::Interrupted
                            } else {
                                JobStatus::Killed
                            });
                            break;
                        }
                        cancel_deadline = Some(Box::pin(tokio::time::sleep(
                            WAIT_TIMEOUT + Duration::from_secs(1),
                        )));
                    }
                    WinLiveAction::CancelTimeout => {
                        Self::stop_keeper_and_tree_async(&keeper_dir, spawn_dir.as_deref(), &owner)
                            .await;
                        let _ = conn.keeper_child.kill();
                        final_status = Some(match cancel_sent {
                            Some(KeeperExitReason::Interrupted) => JobStatus::Interrupted,
                            _ => JobStatus::Killed,
                        });
                        break;
                    }
                    WinLiveAction::PollTick => {
                        if let Err(err) =
                            Self::sync_tail_reader_async(&mut tail_reader, &handle, &job_id).await
                        {
                            crate::durable::log_line(&format!(
                                "tail reader error on job `{}`: {err}",
                                job_id.as_str()
                            ));
                        }
                        if matches!(conn.keeper_child.try_wait(), Ok(Some(_))) {
                            let _ =
                                Self::sync_tail_reader_async(&mut tail_reader, &handle, &job_id)
                                    .await;
                            final_status = Some(
                                match Self::read_and_verify_exit_async(&keeper_dir, key, &owner)
                                    .await
                                {
                                    Ok(Some(rec)) => exit_record_to_job_status_with_retryable(
                                        &rec,
                                        timeout_retryable,
                                    ),
                                    _ => match cancel_sent {
                                        Some(KeeperExitReason::Killed) => JobStatus::Killed,
                                        _ => JobStatus::Interrupted,
                                    },
                                },
                            );
                            break;
                        }
                    }
                    WinLiveAction::DeadlineTick => {
                        let current = self.session_deadline_snapshot(&session_id);
                        if crate::keeper::deadlines::should_send_deadlines(
                            last_deadlines,
                            current,
                            last_deadline_sent_at,
                        ) && let Some(mut l) = link.take()
                        {
                            last_deadlines = current;
                            last_deadline_sent_at = tokio::time::Instant::now();
                            let (l_back, res) = tokio::task::spawn_blocking(move || {
                                let res = l.send_control(&KeeperControl::Deadlines {
                                    session_expires_at_ms: current.0,
                                    session_idle_deadline_ms: current.1,
                                });
                                (l, res)
                            })
                            .await
                            .ok()
                            .unzip();
                            if let (Some(l_back), Some(Ok(()))) = (l_back, res) {
                                link = Some(l_back);
                            }
                        }
                    }
                }
            }
            drop(link);
        }

        self.detach_senders
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .remove(&job_id);

        #[cfg(unix)]
        if let Some(env) = env {
            env.tree.finish_egress().await;
        }

        if detached {
            if let Some(proxy) = egress_proxy {
                proxy.shutdown().await;
            }
            #[cfg(target_os = "windows")]
            {
                if let Some(p) = windows_profile {
                    p.set_keep_on_drop(true);
                }
            }
            self.cancels().remove(&job_id);
            if let Some(done_tx) = self
                .active_tasks
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .remove(&job_id)
            {
                let _ = done_tx.send(true);
            }
            drop(slot_guard);
            return;
        }

        if let Some(proxy) = egress_proxy {
            proxy.shutdown().await;
        }

        // Reap the exited keeper process cleanly without killing it on drop.
        let reap_deadline = tokio::time::Instant::now() + WAIT_TIMEOUT;
        while tokio::time::Instant::now() < reap_deadline {
            match conn.keeper_child.try_wait() {
                Ok(Some(_)) | Err(_) => break,
                Ok(None) => tokio::time::sleep(Duration::from_millis(5)).await,
            }
        }

        let status = final_status.unwrap_or(JobStatus::Interrupted);
        self.finish_job(job_id, session_id, handle, status);
        #[cfg(target_os = "windows")]
        {
            if let Some(p) = windows_profile {
                p.release().await;
            }
        }
        drop(slot_guard);
    }

    /// The `net.connect` targets of a restored job: the ones it was admitted
    /// with. A record of release `0.10.0` holds none, and its job gets the
    /// targets of its session, as that release gave it.
    #[cfg(unix)]
    fn restored_net_grants(&self, task: &JobTask) -> Vec<NetConnectTarget> {
        let stored = task
            .handle
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .net_grants
            .clone();
        if let Some(stored) = stored {
            return stored
                .iter()
                .filter_map(|raw| match NetConnectTarget::parse(raw) {
                    Ok(target) => Some(target),
                    Err(err) => {
                        crate::durable::log_line(&format!(
                            "job `{}` loses its stored grant net.connect({raw}): {err}",
                            task.job_id.as_str()
                        ));
                        None
                    }
                })
                .collect();
        }
        self.sessions
            .get(&task.session_id)
            .map(|s| {
                s.read()
                    .unwrap_or_else(|p| p.into_inner())
                    .capabilities
                    .net_connect_targets()
            })
            .unwrap_or_default()
    }

    /// Register a restored keeper-supervised job as `Running` and enqueue its
    /// background reconnect task (RFC 0009 §12).
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn register_reattached_keeper_job(
        &self,
        job: Job,
        store: Arc<crate::durable::DurableStore>,
        kref: crate::keeper::records::KeeperRef,
        log_path: PathBuf,
        tail_reader: Option<crate::keeper::tail_reader::JobLogTailReader>,
        reattach_window: Duration,
        reconnect_sem: Arc<tokio::sync::Semaphore>,
    ) {
        let window_deadline = tokio::time::Instant::now() + reattach_window;
        let job_id = job.id.clone();
        let session_id = job.session_id.clone();
        let env_stop_mode = job
            .env_tree_id
            .is_some()
            .then(|| Arc::new(std::sync::Mutex::new(None)));
        #[cfg(unix)]
        let env = match (
            &job.env_tree_id,
            &job.environment_binding,
            env_stop_mode.clone(),
        ) {
            (Some(tree_id), Some(binding), Some(stop_mode)) => Some(EnvJobTree {
                tree: crate::environment::kept_tree::KeptEnvTree::new(
                    self.environments
                        .read()
                        .unwrap_or_else(|p| p.into_inner())
                        .clone(),
                    binding.clone(),
                    tree_id.clone(),
                    None,
                ),
                stop_mode,
            }),
            _ => None,
        };
        let (cancel_tx, cancel_rx) = oneshot::channel();
        self.cancels().insert(
            job_id.clone(),
            CancelEntry {
                signal: cancel_tx,
                #[cfg(feature = "codemode")]
                code_interrupt: None,
                #[cfg(feature = "codemode")]
                host_capability_cancel: None,
                cancel_token: None,
                environment_binding: job.environment_binding.clone(),
                env_stop_mode,
            },
        );
        let (done_tx, _done_rx) = tokio::sync::watch::channel(false);
        self.active_tasks
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .insert(job_id.clone(), done_tx);
        let (detach_tx, detach_rx) = oneshot::channel();
        self.detach_senders
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .insert(job_id.clone(), detach_tx);

        let handle = self.jobs.insert(job);
        // why: the server takes requests as soon as restore returns, and the
        // spawned task reads the log file only later. Load what the keeper
        // already wrote now, so a resume with `Last-Event-ID` finds it
        // (RFC 0009: a resume within the window gets every chunk, no gap).
        let mut tail_reader = tail_reader;
        if tail_reader.is_none()
            && log_path.exists()
            && let Ok(mut reader) =
                crate::keeper::tail_reader::JobLogTailReader::open(&log_path, self.log_byte_cap)
        {
            if let Ok(events) = reader.poll() {
                let _ = Self::apply_tail_events_to_job(events, &handle, &job_id);
            }
            tail_reader = Some(reader);
        }
        self.active_keepers.fetch_add(1, Ordering::AcqRel);

        let Ok(rt) = tokio::runtime::Handle::try_current() else {
            self.active_keepers.fetch_sub(1, Ordering::AcqRel);
            return;
        };

        let engine = self.clone();
        let task = JobTask {
            job_id,
            session_id,
            handle,
        };
        #[cfg(any(unix, windows))]
        {
            let slot_guard = KeeperSlotGuard(Arc::clone(&self.active_keepers));
            #[cfg(unix)]
            let job_state = Arc::clone(&task.handle);
            rt.spawn(async move {
                engine
                    .reattach_keeper_job_task(
                        task,
                        store,
                        kref,
                        log_path,
                        tail_reader,
                        window_deadline,
                        reconnect_sem,
                        cancel_rx,
                        detach_rx,
                        slot_guard,
                        false,
                        #[cfg(unix)]
                        env.clone(),
                    )
                    .await;
                #[cfg(unix)]
                if let Some(env) = env {
                    // A job that ended without its keeper leaves the tree
                    // running in the environment. A detached job is `Running`.
                    let ended = job_state
                        .read()
                        .unwrap_or_else(|p| p.into_inner())
                        .status
                        .is_terminal();
                    if ended {
                        env.tree.kill().await;
                    }
                    env.tree.finish_egress().await;
                }
            });
        }
        #[cfg(not(any(unix, windows)))]
        {
            let _ = (
                store,
                kref,
                log_path,
                tail_reader,
                window_deadline,
                reconnect_sem,
                cancel_rx,
                detach_rx,
            );
            rt.spawn(async move {
                engine.finish_job(
                    task.job_id,
                    task.session_id,
                    task.handle,
                    JobStatus::Interrupted,
                );
                engine.active_keepers.fetch_sub(1, Ordering::AcqRel);
            });
        }
    }

    #[cfg(any(unix, windows))]
    fn cleanup_detached_reattach(&self, job_id: &JobId, slot_guard: KeeperSlotGuard) {
        self.detach_senders
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .remove(job_id);
        self.cancels().remove(job_id);
        if let Some(done_tx) = self
            .active_tasks
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .remove(job_id)
        {
            let _ = done_tx.send(true);
        }
        drop(slot_guard);
    }

    #[cfg(any(unix, windows))]
    #[allow(clippy::too_many_arguments)]
    async fn finalize_reattached_job_async(
        &self,
        task: JobTask,
        kref: &crate::keeper::records::KeeperRef,
        key: Option<[u8; 32]>,
        log_path: &std::path::Path,
        mut tail_reader: Option<crate::keeper::tail_reader::JobLogTailReader>,
        fallback_status: JobStatus,
        prefer_exit_record: bool,
        slot_guard: KeeperSlotGuard,
        timeout_retryable: bool,
    ) {
        self.detach_senders
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .remove(&task.job_id);
        if tail_reader.is_some() {
            let _ =
                Self::sync_tail_reader_async(&mut tail_reader, &task.handle, &task.job_id).await;
        } else {
            let lp = log_path.to_path_buf();
            let cap = self.log_byte_cap;
            let _ = tokio::task::spawn_blocking(move || {
                if lp.exists() {
                    let _ = crate::job::FileJobReplayLog::open_recovering(&lp, cap);
                }
            })
            .await;
        }
        let status = if prefer_exit_record {
            if let Some(k) = key {
                match Self::read_and_verify_exit_async(&kref.dir, k, &kref.owner).await {
                    Ok(Some(rec)) => {
                        crate::keeper::job_runner::exit_record_to_job_status_with_retryable(
                            &rec,
                            timeout_retryable,
                        )
                    }
                    _ => fallback_status,
                }
            } else {
                fallback_status
            }
        } else {
            fallback_status
        };
        self.finish_job(task.job_id, task.session_id, task.handle, status);
        #[cfg(windows)]
        if let Some(profile) = kref.windows_profile.as_deref() {
            super::windows_profile::remove_keeper_profile(profile).await;
        }
        drop(slot_guard);
    }

    #[cfg(any(unix, windows))]
    #[allow(clippy::too_many_arguments)]
    async fn reattach_keeper_job_task(
        &self,
        task: JobTask,
        store: Arc<crate::durable::DurableStore>,
        kref: crate::keeper::records::KeeperRef,
        log_path: PathBuf,
        mut tail_reader: Option<crate::keeper::tail_reader::JobLogTailReader>,
        window_deadline: tokio::time::Instant,
        reconnect_sem: Arc<tokio::sync::Semaphore>,
        mut cancel_rx: oneshot::Receiver<()>,
        mut detach_rx: oneshot::Receiver<()>,
        slot_guard: KeeperSlotGuard,
        timeout_retryable: bool,
        #[cfg(unix)] env: Option<EnvJobTree>,
    ) {
        #[cfg(windows)]
        use crate::keeper::job_runner::exit_record_to_job_status_with_retryable;
        use crate::keeper::link::{connect_and_authenticate_with_timeout, is_protocol_mismatch};
        use crate::keeper::protocol::KeeperControl;
        #[cfg(windows)]
        use crate::keeper::records::KeeperExitReason;
        use crate::keeper::records::{
            is_keeper_identity_alive, read_and_verify_key, read_identity,
        };

        let spawn_dir = store.dir().join("spawn");

        if tail_reader.is_none() {
            let lp = log_path.clone();
            let cap = self.log_byte_cap;
            if let Ok(Ok(Some(reader))) = tokio::task::spawn_blocking(move || {
                if lp.exists() {
                    crate::keeper::tail_reader::JobLogTailReader::open(&lp, cap).map(Some)
                } else {
                    Ok(None)
                }
            })
            .await
            {
                tail_reader = Some(reader);
            }
        }
        if tail_reader.is_some() {
            let _ =
                Self::sync_tail_reader_async(&mut tail_reader, &task.handle, &task.job_id).await;
        }

        let key_dir = kref.dir.clone();
        let key_sha = kref.key_sha256.clone();
        let key_res =
            tokio::task::spawn_blocking(move || read_and_verify_key(&key_dir, &key_sha)).await;
        let Ok(Ok(key)) = key_res else {
            Self::stop_keeper_and_tree_async(&kref.dir, Some(&spawn_dir), &kref.owner).await;
            self.finalize_reattached_job_async(
                task,
                &kref,
                None,
                &log_path,
                tail_reader,
                JobStatus::Interrupted,
                true,
                slot_guard,
                timeout_retryable,
            )
            .await;
            return;
        };

        enum ReattachedLink {
            #[cfg(unix)]
            Unix(
                tokio::net::UnixStream,
                Option<String>,
                Vec<std::net::TcpListener>,
            ),
            #[cfg(windows)]
            Windows(crate::keeper::link::AuthenticatedLink),
        }

        let mut backoff = Duration::from_millis(250);
        let mut connected: Option<ReattachedLink> = None;
        let mut prefer_exit_record = true;
        let mut logged_mismatch = false;

        loop {
            if tokio::time::Instant::now() >= window_deadline {
                break;
            }

            // Acquire a semaphore permit ONLY for this single connect+auth attempt,
            // and drop it before sleeping for retry backoff so dead/hung keepers
            // cannot starve healthy keepers.
            let permit = {
                let mut tail_poll = tokio::time::interval(Duration::from_millis(100));
                tail_poll.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                let acquire_fut = reconnect_sem.acquire();
                tokio::pin!(acquire_fut);
                let window_sleep = tokio::time::sleep_until(window_deadline);
                tokio::pin!(window_sleep);
                enum SemAction<'a> {
                    Acquired(tokio::sync::SemaphorePermit<'a>),
                    WindowExpired,
                    Closed,
                    Detach,
                    Cancel,
                    TailTick,
                }
                loop {
                    let action = tokio::select! {
                        biased;
                        _ = &mut detach_rx => SemAction::Detach,
                        _ = &mut cancel_rx => SemAction::Cancel,
                        _ = &mut window_sleep => SemAction::WindowExpired,
                        res = &mut acquire_fut => match res {
                            Ok(p) => SemAction::Acquired(p),
                            Err(_) => SemAction::Closed,
                        },
                        _ = tail_poll.tick(), if tail_reader.is_some() => SemAction::TailTick,
                    };
                    match action {
                        SemAction::Detach => {
                            self.cleanup_detached_reattach(&task.job_id, slot_guard);
                            return;
                        }
                        SemAction::Cancel => {
                            Self::stop_keeper_and_tree_async(
                                &kref.dir,
                                Some(&spawn_dir),
                                &kref.owner,
                            )
                            .await;
                            self.finalize_reattached_job_async(
                                task,
                                &kref,
                                Some(key),
                                &log_path,
                                tail_reader,
                                JobStatus::Killed,
                                false,
                                slot_guard,
                                timeout_retryable,
                            )
                            .await;
                            return;
                        }
                        SemAction::WindowExpired | SemAction::Closed => break None,
                        SemAction::Acquired(p) => break Some(p),
                        SemAction::TailTick => {
                            let _ = Self::sync_tail_reader_async(
                                &mut tail_reader,
                                &task.handle,
                                &task.job_id,
                            )
                            .await;
                        }
                    }
                }
            };

            let Some(permit) = permit else {
                break;
            };

            let remaining = window_deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                drop(permit);
                break;
            }
            let attempt_timeout = Duration::from_secs(2).min(remaining);

            let dir = kref.dir.clone();
            let owner_for_log = kref.owner.clone();
            #[cfg(unix)]
            let env_tree = env.is_some();
            let attempt = tokio::task::spawn_blocking(move || -> Result<_> {
                let mut link = connect_and_authenticate_with_timeout(&dir, &key, attempt_timeout)?;
                #[cfg(unix)]
                {
                    let _ = link.stream().set_read_timeout(Some(attempt_timeout));
                    let _ = link.stream().set_write_timeout(Some(attempt_timeout));
                }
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
                    egress_credential,
                    ..
                } = status
                else {
                    return Err(Error::ExecutionFailed {
                        reason: format!("expected keeper StatusResp, got {status:?}"),
                    });
                };
                #[cfg(unix)]
                {
                    let _ = link.stream().set_read_timeout(None);
                    let _ = link.stream().set_write_timeout(None);
                    let mut listeners = Vec::new();
                    // An environment tree's credential comes without listeners:
                    // the environment has one shared proxy (RFC 0009 §10).
                    if egress_credential.is_some() && !env_tree {
                        match link.recv_fds(4) {
                            Ok(fds) => {
                                for fd in fds {
                                    listeners.push(std::net::TcpListener::from(fd));
                                }
                            }
                            Err(err) => {
                                crate::durable::log_line(&format!(
                                    "egress FD handoff failed on reattached job `{owner_for_log}`: {err}"
                                ));
                            }
                        }
                    }
                    let std_stream = link.into_stream();
                    std_stream
                        .set_nonblocking(true)
                        .map_err(|e| Error::ExecutionFailed {
                            reason: format!(
                                "failed setting reattached keeper stream nonblocking: {e}"
                            ),
                        })?;
                    Ok((std_stream, running, egress_credential, listeners))
                }
                #[cfg(windows)]
                {
                    let _ = (running, egress_credential, owner_for_log);
                    Ok(link)
                }
            });

            enum AttemptAction<T> {
                Detach,
                Cancel,
                Done(std::result::Result<Result<T>, tokio::task::JoinError>),
            }
            let attempt_action = tokio::select! {
                biased;
                _ = &mut detach_rx => AttemptAction::Detach,
                _ = &mut cancel_rx => AttemptAction::Cancel,
                res = attempt => AttemptAction::Done(res),
            };

            drop(permit);

            match attempt_action {
                AttemptAction::Detach => {
                    self.cleanup_detached_reattach(&task.job_id, slot_guard);
                    return;
                }
                AttemptAction::Cancel => {
                    Self::stop_keeper_and_tree_async(&kref.dir, Some(&spawn_dir), &kref.owner)
                        .await;
                    self.finalize_reattached_job_async(
                        task,
                        &kref,
                        Some(key),
                        &log_path,
                        tail_reader,
                        JobStatus::Killed,
                        false,
                        slot_guard,
                        timeout_retryable,
                    )
                    .await;
                    return;
                }
                AttemptAction::Done(res) => match res {
                    #[cfg(unix)]
                    Ok(Ok((std_stream, _running, egress_cred, listeners))) => {
                        if let Ok(tokio_stream) = tokio::net::UnixStream::from_std(std_stream) {
                            connected =
                                Some(ReattachedLink::Unix(tokio_stream, egress_cred, listeners));
                            break;
                        }
                    }
                    #[cfg(windows)]
                    Ok(Ok(link)) => {
                        connected = Some(ReattachedLink::Windows(link));
                        break;
                    }
                    Ok(Err(Error::InvalidToken { .. })) => {
                        eprintln!(
                            "[axp-keeper] auth failed (frame 2) for `{}` — stopping by identity",
                            task.job_id.as_str()
                        );
                        prefer_exit_record = false;
                        break;
                    }
                    Ok(Err(err)) if is_protocol_mismatch(&err) => {
                        if !logged_mismatch {
                            logged_mismatch = true;
                            crate::durable::log_line(&format!(
                                "protocol version mismatch for `{}` (owner `{}`): {err} — retrying until reattach window expires",
                                task.job_id.as_str(),
                                kref.owner
                            ));
                            eprintln!(
                                "[axp-keeper] protocol version mismatch for `{}` (owner `{}`): {err} — retrying until reattach window expires",
                                task.job_id.as_str(),
                                kref.owner
                            );
                        }
                    }
                    Ok(Err(_)) | Err(_) => {}
                },
            }

            let id_dir = kref.dir.clone();
            let alive = tokio::task::spawn_blocking(move || {
                read_identity(&id_dir)
                    .ok()
                    .flatten()
                    .is_some_and(|id| is_keeper_identity_alive(&id))
            })
            .await
            .unwrap_or(false);
            if !alive || tokio::time::Instant::now() >= window_deadline {
                break;
            }

            let sleep_dur =
                backoff.min(window_deadline.saturating_duration_since(tokio::time::Instant::now()));
            let sleep_fut = tokio::time::sleep(sleep_dur);
            tokio::pin!(sleep_fut);
            let mut retry_poll = tokio::time::interval(Duration::from_millis(100));
            retry_poll.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                enum RetryAction {
                    Detach,
                    Cancel,
                    Slept,
                    TailTick,
                }
                let action = tokio::select! {
                    biased;
                    _ = &mut detach_rx => RetryAction::Detach,
                    _ = &mut cancel_rx => RetryAction::Cancel,
                    _ = &mut sleep_fut => RetryAction::Slept,
                    _ = retry_poll.tick(), if tail_reader.is_some() => RetryAction::TailTick,
                };
                match action {
                    RetryAction::Detach => {
                        self.cleanup_detached_reattach(&task.job_id, slot_guard);
                        return;
                    }
                    RetryAction::Cancel => {
                        Self::stop_keeper_and_tree_async(&kref.dir, Some(&spawn_dir), &kref.owner)
                            .await;
                        self.finalize_reattached_job_async(
                            task,
                            &kref,
                            Some(key),
                            &log_path,
                            tail_reader,
                            JobStatus::Killed,
                            false,
                            slot_guard,
                            timeout_retryable,
                        )
                        .await;
                        return;
                    }
                    RetryAction::Slept => break,
                    RetryAction::TailTick => {
                        let _ = Self::sync_tail_reader_async(
                            &mut tail_reader,
                            &task.handle,
                            &task.job_id,
                        )
                        .await;
                    }
                }
            }
            backoff = (backoff * 2).min(Duration::from_secs(5));
        }

        let Some(reattached_link) = connected else {
            Self::stop_keeper_and_tree_async(&kref.dir, Some(&spawn_dir), &kref.owner).await;
            self.finalize_reattached_job_async(
                task,
                &kref,
                Some(key),
                &log_path,
                tail_reader,
                JobStatus::Interrupted,
                prefer_exit_record,
                slot_guard,
                timeout_retryable,
            )
            .await;
            return;
        };

        let _ = Self::sync_tail_reader_async(&mut tail_reader, &task.handle, &task.job_id).await;

        match reattached_link {
            #[cfg(unix)]
            ReattachedLink::Unix(mut stream, egress_cred, listeners) => {
                let egress_proxy = if let Some(env) = &env {
                    // The environment's shared proxy serves the tree.
                    if let Some(password) = egress_cred {
                        tokio::spawn(Arc::clone(&env.tree).restore_egress(
                            EgressOwner::Job(task.job_id.clone()),
                            task.session_id.clone(),
                            password,
                        ));
                    }
                    None
                } else if let Some(password) = egress_cred {
                    if listeners.is_empty() {
                        crate::durable::log_line(&format!(
                            "reattached job `{}` reported egress credential with no handoff listeners",
                            task.job_id.as_str()
                        ));
                        None
                    } else {
                        let mut tokio_listeners = Vec::with_capacity(listeners.len());
                        for std_listener in listeners {
                            match tokio::net::TcpListener::from_std(std_listener) {
                                Ok(l) => tokio_listeners.push(l),
                                Err(err) => {
                                    crate::durable::log_line(&format!(
                                        "failed converting handoff listener on reattached job `{}`: {err}",
                                        task.job_id.as_str()
                                    ));
                                }
                            }
                        }
                        if tokio_listeners.is_empty() {
                            None
                        } else if let Some(fd_guard) =
                            self.egress_state.try_reserve_tree(tokio_listeners.len())
                        {
                            let grants = self.restored_net_grants(&task);
                            let egress_policy = self
                                .egress_policy
                                .read()
                                .unwrap_or_else(|p| p.into_inner())
                                .clone();
                            let resolver = self.egress_state.resolver();
                            Some(EgressProxyHandle::spawn(
                                tokio_listeners,
                                EgressOwner::Job(task.job_id.clone()),
                                task.session_id.clone(),
                                self.sessions.clone(),
                                grants,
                                password,
                                egress_policy,
                                (*self.egress_state).clone(),
                                resolver,
                                Some(fd_guard),
                            ))
                        } else {
                            crate::durable::log_line(&format!(
                                "cannot reserve egress FD budget on reattached job `{}` (egress_limit)",
                                task.job_id.as_str()
                            ));
                            None
                        }
                    }
                } else {
                    None
                };

                let last_deadlines = self.session_deadline_snapshot(&task.session_id);
                let _ = crate::keeper::job_runner::send_control_async(
                    &mut stream,
                    &KeeperControl::Deadlines {
                        session_expires_at_ms: last_deadlines.0,
                        session_idle_deadline_ms: last_deadlines.1,
                    },
                )
                .await;

                let end = self
                    .run_keeper_link(KeeperLink {
                        stream,
                        keeper_child: None,
                        keeper_dir: &kref.dir,
                        spawn_dir: Some(&spawn_dir),
                        owner: &kref.owner,
                        key,
                        job_id: &task.job_id,
                        session_id: &task.session_id,
                        handle: &task.handle,
                        tail_reader: &mut tail_reader,
                        last_deadlines,
                        cancel_rx: &mut cancel_rx,
                        detach_rx: &mut detach_rx,
                        env: env.as_ref(),
                        timeout_retryable,
                    })
                    .await;

                let LinkEnd::Ended(status) = end else {
                    if let Some(proxy) = egress_proxy {
                        proxy.shutdown().await;
                    }
                    self.cleanup_detached_reattach(&task.job_id, slot_guard);
                    return;
                };

                self.detach_senders
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .remove(&task.job_id);
                if let Some(proxy) = egress_proxy {
                    proxy.shutdown().await;
                }
                drop(store);
                self.finish_job(task.job_id, task.session_id, task.handle, status);
                drop(slot_guard);
            }
            #[cfg(windows)]
            ReattachedLink::Windows(link) => {
                let mut link = Some(link);
                let mut last_deadlines = self.session_deadline_snapshot(&task.session_id);
                let mut last_deadline_sent_at = tokio::time::Instant::now();
                if let Some(mut l) = link.take() {
                    let (l_back, res) = tokio::task::spawn_blocking(move || {
                        let res = l.send_control(&KeeperControl::Deadlines {
                            session_expires_at_ms: last_deadlines.0,
                            session_idle_deadline_ms: last_deadlines.1,
                        });
                        (l, res)
                    })
                    .await
                    .ok()
                    .unzip();
                    if let (Some(l_back), Some(Ok(()))) = (l_back, res) {
                        link = Some(l_back);
                    }
                }

                let mut cancel_sent: Option<KeeperExitReason> = None;
                let mut cancel_deadline: Option<Pin<Box<tokio::time::Sleep>>> = None;
                let mut detached = false;
                let mut final_status: Option<JobStatus> = None;
                let mut poll_tick = tokio::time::interval(Duration::from_millis(100));
                poll_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                let mut deadline_tick = tokio::time::interval(Duration::from_secs(15));
                deadline_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                let _ = deadline_tick.tick().await;

                loop {
                    enum WinConnectedAction {
                        Detach,
                        Cancel,
                        CancelTimeout,
                        PollTick,
                        DeadlineTick,
                    }
                    let action = tokio::select! {
                        biased;
                        _ = &mut detach_rx => WinConnectedAction::Detach,
                        _ = &mut cancel_rx, if cancel_sent.is_none() => WinConnectedAction::Cancel,
                        _ = sleep_or_pending(&mut cancel_deadline), if cancel_deadline.is_some() => WinConnectedAction::CancelTimeout,
                        _ = poll_tick.tick() => WinConnectedAction::PollTick,
                        _ = deadline_tick.tick() => WinConnectedAction::DeadlineTick,
                    };
                    match action {
                        WinConnectedAction::Detach => {
                            if let Some(mut l) = link.take() {
                                let _ = tokio::task::spawn_blocking(move || {
                                    l.send_control(&KeeperControl::Detach)
                                })
                                .await;
                            }
                            detached = true;
                            break;
                        }
                        WinConnectedAction::Cancel => {
                            let reason = if self.shutting_down.load(Ordering::SeqCst) {
                                KeeperExitReason::Interrupted
                            } else {
                                KeeperExitReason::Killed
                            };
                            cancel_sent = Some(reason);
                            let send_ok = if let Some(mut l) = link.take() {
                                let (l_back, res) = tokio::task::spawn_blocking(move || {
                                    let res = l.send_control(&KeeperControl::Kill { reason });
                                    (l, res)
                                })
                                .await
                                .ok()
                                .unzip();
                                if let (Some(l_back), Some(Ok(()))) = (l_back, res) {
                                    link = Some(l_back);
                                    true
                                } else {
                                    false
                                }
                            } else {
                                false
                            };
                            if !send_ok {
                                Self::stop_keeper_and_tree_async(
                                    &kref.dir,
                                    Some(&spawn_dir),
                                    &kref.owner,
                                )
                                .await;
                                final_status = Some(if reason == KeeperExitReason::Interrupted {
                                    JobStatus::Interrupted
                                } else {
                                    JobStatus::Killed
                                });
                                break;
                            }
                            cancel_deadline = Some(Box::pin(tokio::time::sleep(
                                WAIT_TIMEOUT + Duration::from_secs(1),
                            )));
                        }
                        WinConnectedAction::CancelTimeout => {
                            Self::stop_keeper_and_tree_async(
                                &kref.dir,
                                Some(&spawn_dir),
                                &kref.owner,
                            )
                            .await;
                            final_status = Some(match cancel_sent {
                                Some(KeeperExitReason::Interrupted) => JobStatus::Interrupted,
                                _ => JobStatus::Killed,
                            });
                            break;
                        }
                        WinConnectedAction::PollTick => {
                            let _ = Self::sync_tail_reader_async(
                                &mut tail_reader,
                                &task.handle,
                                &task.job_id,
                            )
                            .await;
                            if let Ok(Some(rec)) =
                                Self::read_and_verify_exit_async(&kref.dir, key, &kref.owner).await
                            {
                                final_status = Some(exit_record_to_job_status_with_retryable(
                                    &rec,
                                    timeout_retryable,
                                ));
                                break;
                            }
                            let id_dir = kref.dir.clone();
                            let alive = tokio::task::spawn_blocking(move || {
                                read_identity(&id_dir)
                                    .ok()
                                    .flatten()
                                    .is_some_and(|id| is_keeper_identity_alive(&id))
                            })
                            .await
                            .unwrap_or(false);
                            if !alive {
                                final_status = Some(
                                    match Self::read_and_verify_exit_async(
                                        &kref.dir,
                                        key,
                                        &kref.owner,
                                    )
                                    .await
                                    {
                                        Ok(Some(rec)) => exit_record_to_job_status_with_retryable(
                                            &rec,
                                            timeout_retryable,
                                        ),
                                        _ => match cancel_sent {
                                            Some(KeeperExitReason::Killed) => JobStatus::Killed,
                                            _ => JobStatus::Interrupted,
                                        },
                                    },
                                );
                                break;
                            }
                        }
                        WinConnectedAction::DeadlineTick => {
                            let current = self.session_deadline_snapshot(&task.session_id);
                            if crate::keeper::deadlines::should_send_deadlines(
                                last_deadlines,
                                current,
                                last_deadline_sent_at,
                            ) && let Some(mut l) = link.take()
                            {
                                last_deadlines = current;
                                last_deadline_sent_at = tokio::time::Instant::now();
                                let (l_back, res) = tokio::task::spawn_blocking(move || {
                                    let res = l.send_control(&KeeperControl::Deadlines {
                                        session_expires_at_ms: current.0,
                                        session_idle_deadline_ms: current.1,
                                    });
                                    (l, res)
                                })
                                .await
                                .ok()
                                .unzip();
                                if let (Some(l_back), Some(Ok(()))) = (l_back, res) {
                                    link = Some(l_back);
                                }
                            }
                        }
                    }
                }

                drop(link);
                if detached {
                    self.cleanup_detached_reattach(&task.job_id, slot_guard);
                    return;
                }

                self.detach_senders
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .remove(&task.job_id);
                drop(store);
                let status = final_status.unwrap_or(JobStatus::Interrupted);
                self.finish_job(task.job_id, task.session_id, task.handle, status);
                drop(slot_guard);
            }
        }
    }

    /// Detach every running keeper-supervised job cleanly so a server restart
    /// with `reattach_window > 0` leaves supervised process trees running
    /// (RFC 0009 §12).
    pub async fn detach_all(&self) -> usize {
        let senders: Vec<(JobId, oneshot::Sender<()>)> = {
            let mut map = self
                .detach_senders
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            map.drain().collect()
        };
        let rxs: Vec<tokio::sync::watch::Receiver<bool>> = {
            let tasks = self.active_tasks.lock().unwrap_or_else(|p| p.into_inner());
            senders
                .iter()
                .filter_map(|(id, _)| tasks.get(id).map(tokio::sync::watch::Sender::subscribe))
                .collect()
        };
        let count = senders.len();
        for (_, tx) in senders {
            let _ = tx.send(());
        }
        for mut rx in rxs {
            let _ = rx.wait_for(|&done| done).await;
        }
        count
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::RwLock;

    use axp_proto::{
        EnforcementTier, JobAttachRequest, JobPayload, JobStatusRequest, LogStreamProto, SessionId,
    };

    use crate::{
        capability::{CapabilitySet, RuntimeCapability},
        job::{JobStore, LogStream, log::InMemoryJobReplayLog},
        session::SessionStore,
        workspace::Workspace,
    };

    struct Harness {
        engine: JobEngine,
        session_id: SessionId,
        _dir: tempfile::TempDir,
    }

    fn fresh_token() -> crate::CapToken {
        crate::CapToken::generate().expect("entropy")
    }

    fn harness() -> Harness {
        let dir = tempfile::tempdir().expect("tempdir");
        let ws = Workspace::new(dir.path()).expect("workspace");
        let sessions = SessionStore::new();
        let session_id = SessionId("s_keeper_test".into());
        sessions
            .open(
                session_id.clone(),
                Some(ws),
                EnforcementTier::DevNone,
                CapabilitySet::new(vec![RuntimeCapability::ProcSpawn]),
                fresh_token(),
            )
            .expect("open session");
        let engine = JobEngine::new(
            sessions,
            JobStore::new(),
            Arc::new(RwLock::new(crate::ProviderRegistry::new())),
        );
        Harness {
            engine,
            session_id,
            _dir: dir,
        }
    }

    fn command_req(session_id: &SessionId, command: &str) -> JobStartRequest {
        JobStartRequest::new(
            session_id.clone(),
            "ct_test",
            JobPayload::Command {
                command: command.into(),
            },
        )
    }

    #[cfg_attr(not(unix), allow(dead_code))]
    fn attach_req(session_id: &SessionId, job_id: &JobId, from_offset: u64) -> JobAttachRequest {
        JobAttachRequest::new(session_id.clone(), "ct_test", job_id.clone())
            .with_from_offset(from_offset)
    }

    fn status_req(session_id: &SessionId, job_id: &JobId) -> JobStatusRequest {
        JobStatusRequest::new(session_id.clone(), "ct_test", job_id.clone())
    }

    #[cfg_attr(not(unix), allow(dead_code))]
    fn stdout_of(frames: &[axp_proto::LogEventFrame]) -> Vec<u8> {
        let mut out = Vec::new();
        for f in frames {
            if f.stream == LogStreamProto::Stdout {
                out.extend_from_slice(&f.data);
            }
        }
        out
    }

    async fn poll_terminal(engine: &JobEngine, id: &JobId) -> JobStatus {
        for _ in 0..500 {
            if let Some(handle) = engine.jobs().get(id) {
                let status = handle.read().unwrap().status.clone();
                if status.is_terminal() {
                    return status;
                }
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("job {id:?} did not reach a terminal state within timeout");
    }

    #[tokio::test]
    async fn reattach_disabled_omits_reattachable_from_status() {
        let h = harness();
        assert_eq!(h.engine.reattach_window(), Duration::ZERO);
        let id = h
            .engine
            .start(&command_req(&h.session_id, "echo plain"))
            .await
            .expect("start");
        let st = h
            .engine
            .status(&status_req(&h.session_id, &id))
            .expect("status");
        assert_eq!(st.reattachable, None);
        let json = serde_json::to_string(&st).expect("json");
        assert!(!json.contains("reattachable"), "json={json}");
        poll_terminal(&h.engine, &id).await;
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn reattach_enabled_keeper_job_streams_resumes_and_falls_back_beyond_max_keepers() {
        let root = tempfile::tempdir().expect("tempdir");
        let state_dir = root.path().join("state");
        let ws_dir = root.path().join("ws");
        std::fs::create_dir_all(&ws_dir).expect("ws dir");

        let store = Arc::new(
            crate::durable::DurableStore::open(&state_dir, "test-host").expect("durable store"),
        );
        let sessions = SessionStore::new();
        assert!(sessions.set_durable(Arc::clone(&store)));
        let session_id = SessionId("s_keeper_eng".to_owned());
        sessions
            .open(
                session_id.clone(),
                Some(Workspace::new(&ws_dir).expect("ws")),
                EnforcementTier::DevNone,
                CapabilitySet::new(vec![RuntimeCapability::ProcSpawn]),
                fresh_token(),
            )
            .expect("open durable session");

        let wrapper = crate::keeper::job_runner::write_test_keeper_wrapper(root.path());
        let engine = JobEngine::new(
            sessions,
            JobStore::new(),
            Arc::new(RwLock::new(crate::ProviderRegistry::new())),
        )
        .with_reattach_config(Duration::from_secs(30), 1, wrapper);

        // Start job 1 -> runs via keeper (active_keepers becomes 1).
        let id1 = engine
            .start(&command_req(
                &session_id,
                "echo first-line; sleep 0.35; echo second-line",
            ))
            .await
            .expect("start keeper job");
        let st1 = engine
            .status(&status_req(&session_id, &id1))
            .expect("status 1");
        assert_eq!(st1.reattachable, Some(true));
        assert_eq!(engine.active_keepers(), 1);

        // While job 1 holds the single keeper slot, job 2 exceeds max_keepers=1
        // and falls back to direct spawn with `reattachable: Some(false)`.
        let id2 = engine
            .start(&command_req(&session_id, "echo direct-fallback"))
            .await
            .expect("start fallback job");
        let st2 = engine
            .status(&status_req(&session_id, &id2))
            .expect("status 2");
        assert_eq!(st2.reattachable, Some(false));
        assert_eq!(
            poll_terminal(&engine, &id2).await,
            JobStatus::Exited { code: 0 }
        );

        // Wait until first-line is synced into job 1's log, then attach with Last-Event-ID=1.
        let wait_dl = tokio::time::Instant::now() + Duration::from_secs(3);
        loop {
            if engine
                .status(&status_req(&session_id, &id1))
                .expect("st")
                .seq
                >= 1
            {
                break;
            }
            assert!(
                tokio::time::Instant::now() < wait_dl,
                "timed out waiting for seq 1"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let mut resumed = engine
            .attach(&attach_req(&session_id, &id1, 1))
            .expect("attach resume");
        let mut resumed_frames = Vec::new();
        while let Some(frame) = resumed.next().await {
            resumed_frames.push(frame);
        }
        assert_eq!(
            poll_terminal(&engine, &id1).await,
            JobStatus::Exited { code: 0 }
        );
        assert!(
            resumed_frames.iter().all(|f| f.seq >= 1),
            "resumed stream must skip seq 0"
        );
        let resumed_bytes = stdout_of(&resumed_frames);
        assert!(
            String::from_utf8_lossy(&resumed_bytes).contains("second-line"),
            "resumed stream must receive second-line: {:?}",
            String::from_utf8_lossy(&resumed_bytes)
        );

        // Wait briefly for keeper slot cleanup after job finish.
        let slot_dl = tokio::time::Instant::now() + Duration::from_secs(2);
        while engine.active_keepers() != 0 {
            assert!(tokio::time::Instant::now() < slot_dl);
            tokio::time::sleep(Duration::from_millis(5)).await;
        }

        // Start job 3 and cancel it -> keeper runs teardown and records Killed.
        let id3 = engine
            .start(&command_req(&session_id, "sleep 30"))
            .await
            .expect("start cancel job");
        assert_eq!(
            engine
                .status(&status_req(&session_id, &id3))
                .expect("st3")
                .reattachable,
            Some(true)
        );
        let cancel_resp = engine
            .cancel(&axp_proto::JobCancelRequest::new(
                session_id.clone(),
                "ct_test",
                id3.clone(),
            ))
            .expect("cancel");
        assert!(cancel_resp.ok);
        assert_eq!(poll_terminal(&engine, &id3).await, JobStatus::Killed);
    }

    #[cfg(any(unix, windows))]
    #[tokio::test(flavor = "current_thread")]
    async fn a_reattached_job_serves_its_logged_output_before_the_task_runs() {
        use crate::keeper::records::{
            KeeperRef, create_keeper_dir, generate_keeper_key, sha256_hex, write_key_file,
        };

        let dir = tempfile::tempdir().expect("tempdir");
        let h = harness();
        let store = Arc::new(
            crate::durable::DurableStore::open(dir.path().join("state"), "h_test").expect("store"),
        );
        let log_path = dir.path().join("j_re.log");
        drop(crate::job::log::FileJobReplayLog::with_cap(&log_path, 4096).expect("init log"));
        let mut appender =
            crate::job::log::JobLogAppender::open(&log_path, 4096).expect("open appender");
        for chunk in [&b"one\n"[..], b"two\n", b"three\n"] {
            appender
                .append(LogStream::Stdout, chunk, SystemTime::now())
                .expect("append");
        }
        drop(appender);
        let kdir = create_keeper_dir(dir.path(), "j_re").expect("kdir");
        let key = generate_keeper_key().expect("key");
        write_key_file(&kdir, &key).expect("write key");
        let kref = KeeperRef {
            owner: "j_re".to_owned(),
            dir: kdir,
            key_sha256: sha256_hex(&key),
            pipe_name: None,
            windows_profile: None,
        };
        let job_id = JobId("j_re".to_owned());
        let mut job = Job::new(
            job_id.clone(),
            h.session_id.clone(),
            JobPayload::Command {
                command: "sleep 30".to_owned(),
            },
            dir.path().to_path_buf(),
            Box::new(InMemoryJobReplayLog::with_cap(4096)),
        );
        job.status = JobStatus::Running;
        job.reattachable = true;

        h.engine.register_reattached_keeper_job(
            job,
            store,
            kref,
            log_path,
            None,
            Duration::from_secs(5),
            Arc::new(tokio::sync::Semaphore::new(1)),
        );
        // No await before this: the reattach task has not run yet, as when a
        // client resumes the moment the restarted server accepts requests.
        let resumed = h.engine.attach(&attach_req(&h.session_id, &job_id, 2));
        assert!(
            resumed.is_ok(),
            "a resume from seq 2 must not report a gap: {:?}",
            resumed.err()
        );
    }

    #[cfg(any(unix, windows))]
    #[tokio::test]
    async fn finalize_reattached_job_respects_prefer_exit_record() {
        use crate::keeper::records::{
            KeeperExitReason, KeeperExitRecord, KeeperRef, create_keeper_dir, generate_keeper_key,
            sha256_hex, write_exit_atomic, write_key_file,
        };

        let dir = tempfile::tempdir().expect("tempdir");
        let h = harness();
        let make_job = |id: &str| -> (JobTask, KeeperRef, [u8; 32], PathBuf) {
            let job_id = JobId(id.to_owned());
            let kdir = create_keeper_dir(dir.path(), id).expect("kdir");
            let key = generate_keeper_key().expect("key");
            write_key_file(&kdir, &key).expect("write key");
            let mut rec = KeeperExitRecord {
                owner: id.to_owned(),
                exit_code: None,
                signal: None,
                reason: KeeperExitReason::Interrupted,
                retained_frames: Vec::new(),
                hmac_hex: String::new(),
            };
            write_exit_atomic(&kdir, &key, &mut rec).expect("write exit");
            let kref = KeeperRef {
                owner: id.to_owned(),
                dir: kdir,
                key_sha256: sha256_hex(&key),
                pipe_name: None,
                windows_profile: None,
            };
            let log_path = dir.path().join(format!("{id}.log"));
            let mut job = Job::new(
                job_id.clone(),
                h.session_id.clone(),
                JobPayload::Command {
                    command: "sleep 30".to_owned(),
                },
                dir.path().to_path_buf(),
                Box::new(InMemoryJobReplayLog::with_cap(1024)),
            );
            job.status = JobStatus::Running;
            let handle = h.engine.jobs.insert(job);
            h.engine.active_keepers.fetch_add(1, Ordering::AcqRel);
            (
                JobTask {
                    job_id,
                    session_id: h.session_id.clone(),
                    handle,
                },
                kref,
                key,
                log_path,
            )
        };

        // Cancel / untrusted keeper: fallback status wins over exit record.
        let (t1, kref1, key1, lp1) = make_job("j_fin_1");
        let slot1 = KeeperSlotGuard(Arc::clone(&h.engine.active_keepers));
        h.engine
            .finalize_reattached_job_async(
                t1,
                &kref1,
                Some(key1),
                &lp1,
                None,
                JobStatus::Killed,
                false,
                slot1,
                false,
            )
            .await;
        assert_eq!(
            h.engine
                .jobs
                .get(&JobId("j_fin_1".to_owned()))
                .unwrap()
                .read()
                .unwrap()
                .status,
            JobStatus::Killed
        );

        // Normal completion / window expiry: verified exit record wins over fallback.
        let (t2, kref2, key2, lp2) = make_job("j_fin_2");
        let slot2 = KeeperSlotGuard(Arc::clone(&h.engine.active_keepers));
        h.engine
            .finalize_reattached_job_async(
                t2,
                &kref2,
                Some(key2),
                &lp2,
                None,
                JobStatus::Killed,
                true,
                slot2,
                false,
            )
            .await;
        assert_eq!(
            h.engine
                .jobs
                .get(&JobId("j_fin_2".to_owned()))
                .unwrap()
                .read()
                .unwrap()
                .status,
            JobStatus::Interrupted
        );
    }

    #[cfg(any(unix, windows))]
    #[test]
    fn sync_tail_reader_into_job_unlocked_appends_frames() {
        use crate::job::log::{FileJobReplayLog, JobLogAppender};
        use crate::keeper::tail_reader::JobLogTailReader;

        let dir = tempfile::tempdir().expect("tempdir");
        let log_path = dir.path().join("j_tail.log");
        drop(FileJobReplayLog::with_cap(&log_path, 64 * 1024).expect("init log"));

        let mut appender = JobLogAppender::open(&log_path, 64 * 1024).expect("open appender");
        appender
            .append(LogStream::Stdout, b"hello tail\n", SystemTime::now())
            .expect("append");
        appender.sync_all().expect("sync");

        let mut reader = JobLogTailReader::open(&log_path, 64 * 1024).expect("open reader");
        let job_id = JobId("j_tail".to_owned());
        let job = Job::new(
            job_id.clone(),
            SessionId("s_tail".to_owned()),
            JobPayload::Command {
                command: "echo".to_owned(),
            },
            dir.path().to_path_buf(),
            Box::new(InMemoryJobReplayLog::with_cap(64 * 1024)),
        );
        let handle = Arc::new(RwLock::new(job));
        JobEngine::sync_tail_reader_into_job_unlocked(&mut reader, &handle, &job_id)
            .expect("sync unlocked");
        let guard = handle.read().unwrap();
        assert_eq!(guard.replay_log.next_seq(), 1);
        assert_eq!(guard.structured_events.len(), 1);
    }

    #[cfg(unix)]
    struct ChildCleanup(Option<std::process::Child>);

    #[cfg(unix)]
    impl Drop for ChildCleanup {
        fn drop(&mut self) {
            if let Some(mut c) = self.0.take() {
                let _ = c.kill();
                let _ = c.wait();
            }
        }
    }

    #[cfg(unix)]
    fn spawn_dummy_keeper_identity(keeper_dir: &std::path::Path) -> ChildCleanup {
        use crate::keeper::records::{KeeperIdentity, write_identity_atomic};

        // A leader of its own group, so that its start time can be read.
        let child = std::os::unix::process::CommandExt::process_group(
            std::process::Command::new("sleep").arg("30"),
            0,
        )
        .spawn()
        .expect("spawn sleep");
        let pid = child.id();
        let start_time = axp_sandbox::process_group_identity(pid)
            .expect("the child's start time")
            .leader_start;
        let cur = KeeperIdentity::current().expect("current identity");

        write_identity_atomic(
            keeper_dir,
            &KeeperIdentity {
                pid,
                start_time,
                boot_id: cur.boot_id,
            },
        )
        .expect("write identity");
        ChildCleanup(Some(child))
    }

    #[cfg(unix)]
    fn accept_mock_keeper_handshake(
        stream: &mut std::os::unix::net::UnixStream,
        key: &[u8; 32],
        proto_min: u16,
        proto_max: u16,
        send_exit_after_status: bool,
    ) -> bool {
        use crate::keeper::link::ChallengeStore;
        use crate::keeper::protocol::{
            AuthFrame1, AuthFrame2, FrameKind, KeeperControl, compute_auth2_proof, read_frame,
            verify_auth1_proof, write_frame,
        };
        use crate::keeper::records::KeeperExitReason;

        let _ = ChallengeStore::read_challenge;
        let Ok((kind, payload)) = read_frame(stream) else {
            return false;
        };
        if kind != FrameKind::Auth {
            return false;
        }
        let Ok(f1) = serde_json::from_slice::<AuthFrame1>(&payload) else {
            return false;
        };
        let _ = verify_auth1_proof;
        let keeper_nonce = [0x42u8; 32];
        let frame2 = AuthFrame2 {
            proto_min,
            proto_max,
            keeper_nonce,
            proof: compute_auth2_proof(key, &f1.server_nonce, &keeper_nonce),
        };
        let f2_json = serde_json::to_vec(&frame2).expect("f2 json");
        if write_frame(stream, FrameKind::Auth, &f2_json).is_err() {
            return false;
        }
        if !send_exit_after_status {
            return true;
        }

        let hello = serde_json::to_vec(&KeeperControl::Hello {
            proto_min,
            proto_max,
            owner: "mock".to_owned(),
            kind: crate::keeper::protocol::KeeperKind::Job,
        })
        .expect("hello");
        if write_frame(stream, FrameKind::Control, &hello).is_err() {
            return false;
        }
        let Ok((k, p)) = read_frame(stream) else {
            return false;
        };
        if k != FrameKind::Control
            || !matches!(serde_json::from_slice(&p), Ok(KeeperControl::StatusReq))
        {
            return false;
        }
        let resp = serde_json::to_vec(&KeeperControl::StatusResp {
            running: false,
            seq: 0,
            up_next_seq: 0,
            last_written_seq: None,
            up_queued: None,
            control_epoch: 0,
            lease_table_json: None,
            egress_credential: None,
        })
        .expect("status resp");
        if write_frame(stream, FrameKind::Control, &resp).is_err() {
            return false;
        }
        let exited = serde_json::to_vec(&KeeperControl::Exited {
            reason: KeeperExitReason::Exited,
            exit_code: Some(0),
            signal: None,
        })
        .expect("exited");
        let _ = write_frame(stream, FrameKind::Control, &exited);
        true
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn reattach_window_anchored_before_semaphore_acquire() {
        use crate::keeper::link::ChallengeStore;
        use crate::keeper::protocol::{KEEPER_PROTO_MAX, KEEPER_PROTO_MIN};
        use crate::keeper::records::{
            KeeperRef, create_keeper_dir, generate_keeper_key, sha256_hex, write_key_file,
        };

        let dir = tempfile::tempdir().expect("tempdir");
        let store = Arc::new(
            crate::durable::DurableStore::open(dir.path(), "test-host").expect("durable store"),
        );
        let sessions = SessionStore::new();
        assert!(sessions.set_durable(Arc::clone(&store)));
        let sid = SessionId("s_anchor".to_owned());
        sessions
            .open(
                sid.clone(),
                None,
                EnforcementTier::DevNone,
                CapabilitySet::new(vec![RuntimeCapability::ProcSpawn]),
                fresh_token(),
            )
            .expect("open");
        let engine = JobEngine::new(
            sessions,
            JobStore::new(),
            Arc::new(RwLock::new(crate::ProviderRegistry::new())),
        );

        let kdir = create_keeper_dir(store.dir(), "j_anchor").expect("kdir");
        let key = generate_keeper_key().expect("key");
        write_key_file(&kdir, &key).expect("write key");
        ChallengeStore::init(&kdir).expect("challenge");
        let _child = spawn_dummy_keeper_identity(&kdir);

        let listener = std::os::unix::net::UnixListener::bind(kdir.join("sock")).expect("bind");
        let accepted = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let accepted_bg = Arc::clone(&accepted);
        std::thread::spawn(move || {
            if let Ok((mut s, _)) = listener.accept() {
                accepted_bg.store(true, Ordering::SeqCst);
                let _ = accept_mock_keeper_handshake(
                    &mut s,
                    &key,
                    KEEPER_PROTO_MIN,
                    KEEPER_PROTO_MAX,
                    true,
                );
            }
        });

        // Saturate the 1-permit semaphore longer than the 200ms reattach window.
        let sem = Arc::new(tokio::sync::Semaphore::new(1));
        let held = sem.clone().acquire_owned().await.expect("acquire");

        let mut job = Job::new(
            JobId("j_anchor".to_owned()),
            sid,
            JobPayload::Command {
                command: "sleep 1".to_owned(),
            },
            dir.path().to_path_buf(),
            Box::new(InMemoryJobReplayLog::with_cap(1024)),
        );
        job.status = JobStatus::Running;
        engine.register_reattached_keeper_job(
            job,
            store,
            KeeperRef {
                owner: "j_anchor".to_owned(),
                dir: kdir,
                key_sha256: sha256_hex(&key),
                pipe_name: None,
                windows_profile: None,
            },
            dir.path().join("j_anchor.log"),
            None,
            Duration::from_millis(200),
            sem,
        );

        // Wait past the 200ms reattach window while still holding the permit.
        tokio::time::sleep(Duration::from_millis(300)).await;
        drop(held);

        assert_eq!(
            poll_terminal(&engine, &JobId("j_anchor".to_owned())).await,
            JobStatus::Interrupted
        );
        assert!(
            !accepted.load(Ordering::SeqCst),
            "must not connect after reattach window anchored at restore time expired"
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn reattach_backoff_releases_semaphore_permit_for_other_jobs() {
        use crate::keeper::link::ChallengeStore;
        use crate::keeper::protocol::{KEEPER_PROTO_MAX, KEEPER_PROTO_MIN};
        use crate::keeper::records::{
            KeeperRef, create_keeper_dir, generate_keeper_key, sha256_hex, write_key_file,
        };

        let dir = tempfile::tempdir().expect("tempdir");
        let store = Arc::new(
            crate::durable::DurableStore::open(dir.path(), "test-host").expect("durable store"),
        );
        let sessions = SessionStore::new();
        assert!(sessions.set_durable(Arc::clone(&store)));
        let sid = SessionId("s_sem".to_owned());
        sessions
            .open(
                sid.clone(),
                None,
                EnforcementTier::DevNone,
                CapabilitySet::new(vec![RuntimeCapability::ProcSpawn]),
                fresh_token(),
            )
            .expect("open");
        let engine = JobEngine::new(
            sessions,
            JobStore::new(),
            Arc::new(RwLock::new(crate::ProviderRegistry::new())),
        );

        // Keeper A accepts and immediately closes, triggering 250ms+ retry backoff.
        let kdir_a = create_keeper_dir(store.dir(), "j_sem_a").expect("kdir a");
        let key_a = generate_keeper_key().expect("key a");
        write_key_file(&kdir_a, &key_a).expect("write key a");
        ChallengeStore::init(&kdir_a).expect("challenge a");
        let _child_a = spawn_dummy_keeper_identity(&kdir_a);
        let listener_a =
            std::os::unix::net::UnixListener::bind(kdir_a.join("sock")).expect("bind a");
        std::thread::spawn(move || {
            for stream in listener_a.incoming().flatten() {
                drop(stream);
            }
        });

        // Keeper B completes handshake immediately.
        let kdir_b = create_keeper_dir(store.dir(), "j_sem_b").expect("kdir b");
        let key_b = generate_keeper_key().expect("key b");
        write_key_file(&kdir_b, &key_b).expect("write key b");
        ChallengeStore::init(&kdir_b).expect("challenge b");
        let _child_b = spawn_dummy_keeper_identity(&kdir_b);
        let listener_b =
            std::os::unix::net::UnixListener::bind(kdir_b.join("sock")).expect("bind b");
        std::thread::spawn(move || {
            if let Ok((mut s, _)) = listener_b.accept() {
                let _ = accept_mock_keeper_handshake(
                    &mut s,
                    &key_b,
                    KEEPER_PROTO_MIN,
                    KEEPER_PROTO_MAX,
                    true,
                );
                std::thread::sleep(Duration::from_millis(50));
            }
        });

        // Only 1 permit in the semaphore: A must drop it before sleeping backoff so B succeeds!
        let sem = Arc::new(tokio::sync::Semaphore::new(1));

        let mut job_a = Job::new(
            JobId("j_sem_a".to_owned()),
            sid.clone(),
            JobPayload::Command {
                command: "sleep 1".to_owned(),
            },
            dir.path().to_path_buf(),
            Box::new(InMemoryJobReplayLog::with_cap(1024)),
        );
        job_a.status = JobStatus::Running;
        engine.register_reattached_keeper_job(
            job_a,
            Arc::clone(&store),
            KeeperRef {
                owner: "j_sem_a".to_owned(),
                dir: kdir_a,
                key_sha256: sha256_hex(&key_a),
                pipe_name: None,
                windows_profile: None,
            },
            dir.path().join("j_sem_a.log"),
            None,
            Duration::from_secs(5),
            Arc::clone(&sem),
        );

        let mut job_b = Job::new(
            JobId("j_sem_b".to_owned()),
            sid,
            JobPayload::Command {
                command: "echo ok".to_owned(),
            },
            dir.path().to_path_buf(),
            Box::new(InMemoryJobReplayLog::with_cap(1024)),
        );
        job_b.status = JobStatus::Running;
        engine.register_reattached_keeper_job(
            job_b,
            store,
            KeeperRef {
                owner: "j_sem_b".to_owned(),
                dir: kdir_b,
                key_sha256: sha256_hex(&key_b),
                pipe_name: None,
                windows_profile: None,
            },
            dir.path().join("j_sem_b.log"),
            None,
            Duration::from_secs(5),
            sem,
        );

        // B must succeed well before A's 5s window expires.
        let status_b = tokio::time::timeout(
            Duration::from_secs(2),
            poll_terminal(&engine, &JobId("j_sem_b".to_owned())),
        )
        .await
        .expect("job B must not be starved by job A's backoff");
        assert_eq!(status_b, JobStatus::Exited { code: 0 });

        let _ = engine.detach_all().await;
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn reattach_protocol_mismatch_retries_until_window_expires() {
        use crate::keeper::link::ChallengeStore;
        use crate::keeper::protocol::{KEEPER_PROTO_MAX, KEEPER_PROTO_MIN};
        use crate::keeper::records::{
            KeeperRef, create_keeper_dir, generate_keeper_key, sha256_hex, write_key_file,
        };

        let dir = tempfile::tempdir().expect("tempdir");
        let store = Arc::new(
            crate::durable::DurableStore::open(dir.path(), "test-host").expect("durable store"),
        );
        let sessions = SessionStore::new();
        assert!(sessions.set_durable(Arc::clone(&store)));
        let sid = SessionId("s_mismatch".to_owned());
        sessions
            .open(
                sid.clone(),
                None,
                EnforcementTier::DevNone,
                CapabilitySet::new(vec![RuntimeCapability::ProcSpawn]),
                fresh_token(),
            )
            .expect("open");
        let engine = JobEngine::new(
            sessions,
            JobStore::new(),
            Arc::new(RwLock::new(crate::ProviderRegistry::new())),
        );

        // Case 1: first connection returns incompatible protocol range, second returns compatible -> succeeds!
        let kdir1 = create_keeper_dir(store.dir(), "j_mm_recover").expect("kdir1");
        let key1 = generate_keeper_key().expect("key1");
        write_key_file(&kdir1, &key1).expect("write key1");
        ChallengeStore::init(&kdir1).expect("challenge1");
        let _child1 = spawn_dummy_keeper_identity(&kdir1);
        let listener1 = std::os::unix::net::UnixListener::bind(kdir1.join("sock")).expect("bind1");
        std::thread::spawn(move || {
            if let Ok((mut s1, _)) = listener1.accept() {
                let _ = accept_mock_keeper_handshake(&mut s1, &key1, 999, 1000, false);
            }
            if let Ok((mut s2, _)) = listener1.accept() {
                let _ = accept_mock_keeper_handshake(
                    &mut s2,
                    &key1,
                    KEEPER_PROTO_MIN,
                    KEEPER_PROTO_MAX,
                    true,
                );
                std::thread::sleep(Duration::from_millis(50));
            }
        });

        let mut job1 = Job::new(
            JobId("j_mm_recover".to_owned()),
            sid.clone(),
            JobPayload::Command {
                command: "echo ok".to_owned(),
            },
            dir.path().to_path_buf(),
            Box::new(InMemoryJobReplayLog::with_cap(1024)),
        );
        job1.status = JobStatus::Running;
        engine.register_reattached_keeper_job(
            job1,
            Arc::clone(&store),
            KeeperRef {
                owner: "j_mm_recover".to_owned(),
                dir: kdir1,
                key_sha256: sha256_hex(&key1),
                pipe_name: None,
                windows_profile: None,
            },
            dir.path().join("j_mm_recover.log"),
            None,
            Duration::from_secs(2),
            Arc::new(tokio::sync::Semaphore::new(64)),
        );
        assert_eq!(
            poll_terminal(&engine, &JobId("j_mm_recover".to_owned())).await,
            JobStatus::Exited { code: 0 }
        );

        // Case 2: persistent mismatch retries multiple times until window expires, then marks Interrupted.
        let kdir2 = create_keeper_dir(store.dir(), "j_mm_expire").expect("kdir2");
        let key2 = generate_keeper_key().expect("key2");
        write_key_file(&kdir2, &key2).expect("write key2");
        ChallengeStore::init(&kdir2).expect("challenge2");
        let _child2 = spawn_dummy_keeper_identity(&kdir2);
        let listener2 = std::os::unix::net::UnixListener::bind(kdir2.join("sock")).expect("bind2");
        let attempts = Arc::new(AtomicUsize::new(0));
        let attempts_bg = Arc::clone(&attempts);
        std::thread::spawn(move || {
            for stream in listener2.incoming() {
                let Ok(mut s) = stream else { break };
                attempts_bg.fetch_add(1, Ordering::SeqCst);
                let _ = accept_mock_keeper_handshake(&mut s, &key2, 999, 1000, false);
            }
        });

        let mut job2 = Job::new(
            JobId("j_mm_expire".to_owned()),
            sid,
            JobPayload::Command {
                command: "sleep 30".to_owned(),
            },
            dir.path().to_path_buf(),
            Box::new(InMemoryJobReplayLog::with_cap(1024)),
        );
        job2.status = JobStatus::Running;
        engine.register_reattached_keeper_job(
            job2,
            store,
            KeeperRef {
                owner: "j_mm_expire".to_owned(),
                dir: kdir2,
                key_sha256: sha256_hex(&key2),
                pipe_name: None,
                windows_profile: None,
            },
            dir.path().join("j_mm_expire.log"),
            None,
            Duration::from_millis(600),
            Arc::new(tokio::sync::Semaphore::new(64)),
        );
        assert_eq!(
            poll_terminal(&engine, &JobId("j_mm_expire".to_owned())).await,
            JobStatus::Interrupted
        );
        assert!(
            attempts.load(Ordering::SeqCst) >= 2,
            "expected multiple retries on protocol mismatch before window expiry, got {}",
            attempts.load(Ordering::SeqCst)
        );
    }
}
