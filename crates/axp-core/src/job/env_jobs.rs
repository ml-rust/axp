//! Bound-environment job startup, completion, stop, and reattach recovery
//! (RFC 0006, RFC 0009 §11).

use std::pin::Pin;
use std::sync::{Arc, Mutex};
#[cfg(unix)]
use std::time::Duration;
use std::time::SystemTime;

use bytes::Bytes;
use tokio::sync::oneshot;

#[cfg(unix)]
use super::engine::Admission;
use super::engine::{
    CancelEntry, DRAIN_BUF_SIZE, DRAIN_GRACE_TIMEOUT, JobEngine, JobTask, WAIT_TIMEOUT, read_into,
    sleep_or_pending,
};
use crate::{
    Error, Result,
    egress::{EgressOwner, EnvironmentTreeGuard, proxy_env_vars},
    environment::{
        BoundEnvironmentInfo, EnvironmentExec, EnvironmentJobStopMode, EnvironmentProcess,
        EnvironmentRegistry, ProcessOutput,
    },
    job::{JobStatus, LogStream},
    session::AuditEventKind,
};
use axp_proto::{JobId, JobStartRequest};

#[cfg(unix)]
use super::{
    keeper_jobs::{KeeperDirGuard, KeeperSlotGuard, StartedKeeperJob},
    keeper_link::EnvJobTree,
};
#[cfg(unix)]
use crate::{
    environment::{TreeReattachSpec, kept_tree::KeptEnvTree},
    keeper::protocol::KeeperSpawnSpec,
};

impl JobEngine {
    pub(super) async fn start_env_command_job(
        &self,
        req: &JobStartRequest,
        env_reg: EnvironmentRegistry,
        env: BoundEnvironmentInfo,
        env_cwd: std::path::PathBuf,
        command: &str,
        pre_spawn_approval: Option<super::approval::ApprovalRequirement>,
    ) -> Result<JobId> {
        let binding = (env.environment_id.clone(), env.generation);
        if let Some(approval) = pre_spawn_approval {
            let cancel_token = crate::provider::CancellationToken::new();
            let env_stop_mode = Arc::new(Mutex::new(None));
            let admission = self.admit(req, &env_cwd, Some(binding.clone()))?;
            let (task, cancel_rx, pending) = self.register_awaiting_approval_entry(
                &admission,
                req,
                env_cwd.clone(),
                Some(binding.clone()),
                &approval,
                |signal| CancelEntry {
                    signal,
                    #[cfg(feature = "codemode")]
                    code_interrupt: None,
                    #[cfg(feature = "codemode")]
                    host_capability_cancel: None,
                    cancel_token: Some(cancel_token.clone()),
                    environment_binding: Some(binding.clone()),
                    env_stop_mode: Some(Arc::clone(&env_stop_mode)),
                },
            )?;
            admission.keep();
            let id = task.job_id.clone();
            let session_id = req.session_id.clone();
            let command = command.to_owned();
            let engine = self.clone();
            tokio::spawn(async move {
                if !engine
                    .wait_pre_spawn_approval(&task, &cancel_token, pending)
                    .await
                {
                    return;
                }
                // Re-verify the bound environment is still live at the same
                // generation after the approval wait before spawning.
                if let Some(session_handle) = engine.sessions.get(&session_id) {
                    let (session_caps, session_ws) = {
                        let s = session_handle.read().unwrap_or_else(|p| p.into_inner());
                        (s.capabilities.clone(), s.workspace.clone())
                    };
                    if let Err(err) = env_reg.check_binding_invariant(
                        &binding.0,
                        &session_id,
                        &session_caps,
                        session_ws.as_ref(),
                    ) {
                        engine.finish_job(
                            task.job_id,
                            task.session_id,
                            task.handle,
                            JobStatus::Failed {
                                reason: err.to_string(),
                                detail: None,
                            },
                        );
                        return;
                    }
                } else {
                    engine.finish_job(task.job_id, task.session_id, task.handle, JobStatus::Killed);
                    return;
                }
                let mut env_vars = Vec::new();
                let (proxy_password, tree_guard) = if env.has_network {
                    match env_reg.register_egress_tree(
                        &env.environment_id,
                        EgressOwner::Job(task.job_id.clone()),
                        session_id.clone(),
                    ) {
                        Ok(Some((pw, guard))) => {
                            env_vars.extend(
                                proxy_env_vars(3128, &pw)
                                    .into_iter()
                                    .map(|(k, v)| (k.to_owned(), v)),
                            );
                            (Some(pw), Some(guard))
                        }
                        Ok(None) => (None, None),
                        Err(err) => {
                            engine.finish_job(
                                task.job_id,
                                task.session_id,
                                task.handle,
                                JobStatus::Failed {
                                    reason: err.to_string(),
                                    detail: None,
                                },
                            );
                            return;
                        }
                    }
                } else {
                    (None, None)
                };
                let exec_spec = EnvironmentExec {
                    argv: vec!["sh".to_owned(), "-c".to_owned(), command],
                    env: env_vars,
                    cwd: env_cwd,
                    tty: false,
                    terminal_size: None,
                    stdin: false,
                    proxy_password,
                };
                let mut proc = match env.spawn(exec_spec).await {
                    Ok(p) => p,
                    Err(err) => {
                        if let Some(guard) = tree_guard {
                            guard.finish().await;
                        }
                        engine.finish_job(
                            task.job_id,
                            task.session_id,
                            task.handle,
                            JobStatus::Failed {
                                reason: err.to_string(),
                                detail: None,
                            },
                        );
                        return;
                    }
                };
                let (stdout, stderr) = match proc.output() {
                    ProcessOutput::Pipes { stdout, stderr } => (Some(stdout), Some(stderr)),
                    ProcessOutput::Terminal(term) => (Some(term), None),
                };
                engine
                    .run_env_process_to_completion(
                        task,
                        proc,
                        stdout,
                        stderr,
                        cancel_rx,
                        env_stop_mode,
                        tree_guard,
                    )
                    .await;
            });
            return Ok(id);
        }
        let admission = self.admit(req, &env_cwd, Some(binding.clone()))?;
        let id = admission.id.clone();
        let mut env_vars = Vec::new();
        let (proxy_password, tree_guard) = if env.has_network {
            match env_reg.register_egress_tree(
                &env.environment_id,
                EgressOwner::Job(id.clone()),
                req.session_id.clone(),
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
        };

        let exec_spec = EnvironmentExec {
            argv: vec!["sh".to_owned(), "-c".to_owned(), command.to_owned()],
            env: env_vars,
            cwd: env_cwd.clone(),
            tty: false,
            terminal_size: None,
            stdin: false,
            proxy_password,
        };
        #[cfg(unix)]
        {
            let reattach = self
                .reattach
                .read()
                .unwrap_or_else(|p| p.into_inner())
                .clone();
            if !reattach.reattach_window.is_zero()
                && admission.store.is_some()
                && env.handle.supports_reattach_trees()
                && let Some(keeper_exe) = reattach.keeper_exe
                && let Some(slot_guard) = self.try_acquire_keeper_slot(reattach.max_keepers)
            {
                return self
                    .start_env_job_via_keeper(
                        req,
                        admission,
                        env_reg,
                        env,
                        env_cwd,
                        exec_spec,
                        tree_guard,
                        keeper_exe,
                        reattach.reattach_window,
                        slot_guard,
                    )
                    .await;
            }
        }
        let mut proc = match env.spawn(exec_spec).await {
            Ok(p) => p,
            Err(e) => {
                if let Some(guard) = tree_guard {
                    guard.finish().await;
                }
                return Err(e);
            }
        };

        let mut job = match self.new_job(&admission, req, env_cwd) {
            Ok(job) => job,
            Err(err) => {
                let _ = proc.kill_tree().await;
                if let Some(guard) = tree_guard {
                    guard.finish().await;
                }
                return Err(err);
            }
        };
        let env_stop_mode = Arc::new(Mutex::new(None));
        let (cancel_tx, cancel_rx) = oneshot::channel();
        self.cancels().insert(
            id.clone(),
            CancelEntry {
                signal: cancel_tx,
                #[cfg(feature = "codemode")]
                code_interrupt: None,
                #[cfg(feature = "codemode")]
                host_capability_cancel: None,
                cancel_token: None,
                environment_binding: Some(binding.clone()),
                env_stop_mode: Some(Arc::clone(&env_stop_mode)),
            },
        );
        let (done_tx, _done_rx) = tokio::sync::watch::channel(false);
        self.active_tasks
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .insert(id.clone(), done_tx);
        job.status = JobStatus::Running;
        job.started_at = Some(SystemTime::now());
        job.environment_binding = Some(binding);
        let handle = self.jobs.insert(job);

        if !self.is_session_open(&req.session_id) {
            self.cancels().remove(&id);
            self.active_tasks
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .remove(&id);
            self.jobs.remove(&id);
            let _ = proc.kill_tree().await;
            if let Some(guard) = tree_guard {
                guard.finish().await;
            }
            return Err(Error::SessionNotFound(req.session_id.clone()));
        }
        admission.keep();

        self.record_session_audit(
            &req.session_id,
            AuditEventKind::JobStarted { job_id: id.clone() },
        );

        let (stdout, stderr) = match proc.output() {
            ProcessOutput::Pipes { stdout, stderr } => (Some(stdout), Some(stderr)),
            ProcessOutput::Terminal(term) => (Some(term), None),
        };

        let task = JobTask {
            job_id: id.clone(),
            session_id: req.session_id.clone(),
            handle,
        };
        let engine = self.clone();
        tokio::spawn(async move {
            engine
                .run_env_process_to_completion(
                    task,
                    proc,
                    stdout,
                    stderr,
                    cancel_rx,
                    env_stop_mode,
                    tree_guard,
                )
                .await;
        });

        Ok(id)
    }

    /// Start a job tree that its environment agent keeps across a runtime
    /// restart, and hand its streams to a keeper (RFC 0009 §11).
    #[cfg(unix)]
    #[allow(clippy::too_many_arguments)]
    async fn start_env_job_via_keeper(
        &self,
        req: &JobStartRequest,
        mut admission: Admission,
        env_reg: EnvironmentRegistry,
        env: BoundEnvironmentInfo,
        env_cwd: std::path::PathBuf,
        exec: EnvironmentExec,
        tree_guard: Option<EnvironmentTreeGuard>,
        keeper_exe: std::path::PathBuf,
        reattach_window: Duration,
        slot_guard: KeeperSlotGuard,
    ) -> Result<JobId> {
        use crate::keeper::job_runner::{KeeperSpawnRequest, spawn_env_tree_keeper};
        use crate::keeper::records::{KeeperRef, prepare_keeper_dir, sha256_hex};

        let owner = admission.id.as_str().to_owned();
        let log_cap = self.log_byte_cap;
        let deadlines = self.session_deadline_snapshot(&req.session_id);
        let egress_credential = exec.proxy_password.clone();
        let Some((store, record)) = &mut admission.store else {
            return Err(Error::ExecutionFailed {
                reason: "a kept environment job needs a durable session".to_owned(),
            });
        };

        let (keeper_dir, key) = prepare_keeper_dir(store.dir(), &owner).await?;
        let keeper_dir_guard = KeeperDirGuard(Some(keeper_dir.clone()));
        record.keeper = Some(KeeperRef {
            owner: owner.clone(),
            dir: keeper_dir.clone(),
            key_sha256: sha256_hex(&key),
            pipe_name: None,
            windows_profile: None,
        });
        let log_path = store.job_log_path(&record.id)?;
        drop(crate::job::FileJobReplayLog::with_cap(&log_path, log_cap)?);
        let events = crate::durable::JobEventFile::create(&store.job_events_path(&record.id)?)?;

        let spec = KeeperSpawnSpec::for_env_job(
            log_path.clone(),
            log_cap,
            reattach_window,
            egress_credential,
        );
        let kept = env
            .handle
            .spawn_kept(
                exec,
                TreeReattachSpec {
                    reattach_window_secs: Some(reattach_window.as_secs()),
                    session_expires_at_ms: deadlines.0,
                    session_idle_deadline_ms: deadlines.1,
                    job_timeout_ms: self
                        .job_timeout
                        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX)),
                },
            )
            .await;
        let kept = match kept {
            Ok(kept) => kept,
            Err(err) => {
                if let Some(guard) = tree_guard {
                    guard.finish().await;
                }
                return Err(err);
            }
        };
        record.env_tree_id = Some(kept.tree_id.clone());
        let tree = KeptEnvTree::new(
            Some(env_reg),
            (env.environment_id, env.generation),
            kept.tree_id,
            tree_guard,
        );

        let conn = match store.admit_job(record) {
            Ok(()) => {
                spawn_env_tree_keeper(
                    KeeperSpawnRequest {
                        keeper_exe,
                        keeper_dir: keeper_dir.clone(),
                        owner,
                        spec,
                        first_net_grant: "net.connect".to_owned(),
                    },
                    kept.streams,
                )
                .await
            }
            Err(err) => Err(err),
        };
        let conn = match conn {
            Ok(conn) => conn,
            Err(err) => {
                tree.kill().await;
                tree.finish_egress().await;
                return Err(err);
            }
        };

        self.run_started_keeper_job(StartedKeeperJob {
            req,
            admission,
            cwd: env_cwd,
            events,
            conn,
            keeper_dir_guard,
            keeper_dir,
            spawn_dir: None,
            key,
            log_path,
            deadlines,
            egress_proxy: None,
            env: Some(EnvJobTree {
                tree,
                stop_mode: Arc::new(Mutex::new(None)),
            }),
            slot_guard,
        })
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn run_env_process_to_completion(
        &self,
        task: JobTask,
        mut proc: Box<dyn EnvironmentProcess>,
        mut stdout: Option<Pin<Box<dyn tokio::io::AsyncRead + Send>>>,
        mut stderr: Option<Pin<Box<dyn tokio::io::AsyncRead + Send>>>,
        mut cancel_rx: oneshot::Receiver<()>,
        env_stop_mode: Arc<Mutex<Option<EnvironmentJobStopMode>>>,
        tree_guard: Option<EnvironmentTreeGuard>,
    ) {
        let JobTask {
            job_id,
            session_id,
            handle,
        } = task;

        let mut out_done = stdout.is_none();
        let mut err_done = stderr.is_none();
        let mut cancelled = false;
        let mut timed_out = false;
        let mut overflowed = false;
        let mut drain_sleep: Option<Pin<Box<tokio::time::Sleep>>> = None;
        let mut timeout_sleep: Option<Pin<Box<tokio::time::Sleep>>> =
            self.job_timeout.map(|d| Box::pin(tokio::time::sleep(d)));

        let mut buf_out = [0u8; DRAIN_BUF_SIZE];
        let mut buf_err = [0u8; DRAIN_BUF_SIZE];

        loop {
            tokio::select! {
                biased;

                res = (&mut cancel_rx), if !cancelled => {
                    let _ = res;
                    cancelled = true;
                    timeout_sleep = None;
                    let _ = proc.kill_tree().await;
                    drain_sleep = Some(Box::pin(tokio::time::sleep(DRAIN_GRACE_TIMEOUT)));
                }

                _ = sleep_or_pending(&mut timeout_sleep), if timeout_sleep.is_some() => {
                    timed_out = true;
                    timeout_sleep = None;
                    let _ = proc.kill_tree().await;
                    drain_sleep = Some(Box::pin(tokio::time::sleep(DRAIN_GRACE_TIMEOUT)));
                }

                _ = sleep_or_pending(&mut drain_sleep), if drain_sleep.is_some() => {
                    out_done = true;
                    err_done = true;
                    drain_sleep = None;
                }

                n = read_into(&mut stdout, &mut buf_out), if !out_done => {
                    match n {
                        Ok(0) | Err(_) => out_done = true,
                        Ok(n) => {
                            if self
                                .push_log(
                                    &handle,
                                    LogStream::Stdout,
                                    Bytes::copy_from_slice(&buf_out[..n]),
                                )
                                .is_err()
                            {
                                overflowed = true;
                                let _ = proc.kill_tree().await;
                                out_done = true;
                                err_done = true;
                                drain_sleep = None;
                                timeout_sleep = None;
                            }
                        }
                    }
                }

                n = read_into(&mut stderr, &mut buf_err), if !err_done => {
                    match n {
                        Ok(0) | Err(_) => err_done = true,
                        Ok(n) => {
                            if self
                                .push_log(
                                    &handle,
                                    LogStream::Stderr,
                                    Bytes::copy_from_slice(&buf_err[..n]),
                                )
                                .is_err()
                            {
                                overflowed = true;
                                let _ = proc.kill_tree().await;
                                out_done = true;
                                err_done = true;
                                drain_sleep = None;
                                timeout_sleep = None;
                            }
                        }
                    }
                }
            }

            if out_done && err_done {
                break;
            }
        }

        let wait_result = tokio::time::timeout(WAIT_TIMEOUT, proc.wait()).await;
        if wait_result.is_err() {
            let _ = proc.kill_tree().await;
        }

        if let Some(guard) = tree_guard {
            guard.finish().await;
        }

        let final_status = if overflowed {
            JobStatus::Failed {
                reason: "log buffer overflow".into(),
                detail: None,
            }
        } else if timed_out {
            JobStatus::Failed {
                reason: "job timed out".into(),
                detail: Some(
                    axp_proto::ErrorDetail::new(axp_proto::ErrorKind::Timeout).with_retryable(true),
                ),
            }
        } else if cancelled {
            let mode = *env_stop_mode.lock().unwrap_or_else(|p| p.into_inner());
            match mode {
                Some(EnvironmentJobStopMode::Interrupted) => JobStatus::Interrupted,
                Some(EnvironmentJobStopMode::Killed) | None => JobStatus::Killed,
            }
        } else {
            match wait_result {
                Ok(Ok(es)) => match es.code {
                    Some(c) => JobStatus::Exited { code: c },
                    None => JobStatus::Killed,
                },
                Ok(Err(_)) => {
                    let mode = *env_stop_mode.lock().unwrap_or_else(|p| p.into_inner());
                    match mode {
                        Some(EnvironmentJobStopMode::Killed) => JobStatus::Killed,
                        Some(EnvironmentJobStopMode::Interrupted) | None => JobStatus::Interrupted,
                    }
                }
                Err(_) => JobStatus::Failed {
                    reason: "timed out waiting for child exit".into(),
                    detail: Some(
                        axp_proto::ErrorDetail::new(axp_proto::ErrorKind::Timeout)
                            .with_retryable(true),
                    ),
                },
            }
        };

        self.finish_job(job_id, session_id, handle, final_status);
    }

    /// Stop all running jobs bound to `(environment_id, generation)` using `mode`.
    pub fn stop_jobs_for_environment(
        &self,
        environment_id: &str,
        generation: u64,
        mode: EnvironmentJobStopMode,
    ) -> usize {
        let job_ids: Vec<JobId> = {
            let cancels = self.cancels();
            let mut ids = Vec::new();
            for (id, entry) in cancels.iter() {
                if entry
                    .environment_binding
                    .as_ref()
                    .is_some_and(|(eid, g)| eid == environment_id && *g == generation)
                {
                    if let Some(stop_mode) = &entry.env_stop_mode {
                        *stop_mode.lock().unwrap_or_else(|p| p.into_inner()) = Some(mode);
                    }
                    ids.push(id.clone());
                }
            }
            ids
        };
        let mut n = 0;
        for id in job_ids {
            if self.kill_job(&id).is_ok() {
                n += 1;
            }
        }
        n
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::RwLock;

    use crate::{job::JobStore, registry::ProviderRegistry, session::SessionStore};

    #[tokio::test]
    async fn stop_jobs_for_environment_signals_matching_binding_only() {
        let engine = JobEngine::new(
            SessionStore::new(),
            JobStore::new(),
            Arc::new(RwLock::new(ProviderRegistry::new())),
        );
        let (tx_match, mut rx_match) = oneshot::channel();
        let (tx_other, mut rx_other) = oneshot::channel();
        let mode_match = Arc::new(Mutex::new(None));
        let mode_other = Arc::new(Mutex::new(None));

        engine.cancels().insert(
            JobId("j_match".to_owned()),
            CancelEntry {
                signal: tx_match,
                #[cfg(feature = "codemode")]
                code_interrupt: None,
                #[cfg(feature = "codemode")]
                host_capability_cancel: None,
                cancel_token: None,
                environment_binding: Some(("env_a".to_owned(), 2)),
                env_stop_mode: Some(Arc::clone(&mode_match)),
            },
        );
        engine.cancels().insert(
            JobId("j_other".to_owned()),
            CancelEntry {
                signal: tx_other,
                #[cfg(feature = "codemode")]
                code_interrupt: None,
                #[cfg(feature = "codemode")]
                host_capability_cancel: None,
                cancel_token: None,
                environment_binding: Some(("env_a".to_owned(), 1)),
                env_stop_mode: Some(Arc::clone(&mode_other)),
            },
        );

        let stopped =
            engine.stop_jobs_for_environment("env_a", 2, EnvironmentJobStopMode::Interrupted);
        assert_eq!(stopped, 1);
        assert!(rx_match.try_recv().is_ok());
        assert!(rx_other.try_recv().is_err());
        assert_eq!(
            *mode_match.lock().unwrap(),
            Some(EnvironmentJobStopMode::Interrupted)
        );
        assert_eq!(*mode_other.lock().unwrap(), None);
    }
}
