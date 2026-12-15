//! Bound-environment job startup, completion, stop, and reattach recovery
//! (RFC 0006, RFC 0009 §11).

use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use bytes::Bytes;
use tokio::sync::oneshot;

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
    job::{Job, JobStatus, LogStream},
    session::AuditEventKind,
};
use axp_proto::{JobId, JobStartRequest};

impl JobEngine {
    pub(super) async fn start_env_command_job(
        &self,
        req: &JobStartRequest,
        env_reg: EnvironmentRegistry,
        env: BoundEnvironmentInfo,
        env_cwd: std::path::PathBuf,
        command: &str,
    ) -> Result<JobId> {
        let binding = (env.environment_id.clone(), env.generation);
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

        let reattach_window = self.reattach_window();
        let reattach_env = !reattach_window.is_zero()
            && admission.store.is_some()
            && env.handle.supports_reattach_trees();
        let exec_spec = EnvironmentExec {
            argv: vec!["sh".to_owned(), "-c".to_owned(), command.to_owned()],
            env: env_vars,
            cwd: env_cwd.clone(),
            tty: false,
            terminal_size: None,
            stdin: false,
            proxy_password,
        };
        let spawn_res = if reattach_env {
            let (session_expires_at_ms, session_idle_deadline_ms) =
                self.session_deadline_snapshot(&req.session_id);
            let reattach_spec = crate::environment::provider::TreeReattachSpec {
                reattach: true,
                reattach_window_secs: Some(reattach_window.as_secs()),
                session_expires_at_ms,
                session_idle_deadline_ms,
                job_timeout_ms: self
                    .job_timeout
                    .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX)),
            };
            env.handle
                .spawn_with_reattach(exec_spec, reattach_spec)
                .await
        } else {
            env.spawn(exec_spec).await
        };
        let mut proc = match spawn_res {
            Ok(p) => p,
            Err(e) => {
                if let Some(guard) = tree_guard {
                    guard.finish().await;
                }
                return Err(e);
            }
        };
        let env_tree_id = if reattach_env {
            proc.tree_id().map(str::to_owned)
        } else {
            None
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
        if let Some(tree_id) = &env_tree_id {
            job.reattachable = true;
            if let Some((store, record)) = &admission.store {
                let mut updated = record.clone();
                updated.env_tree_id = Some(tree_id.clone());
                let _ = store.admit_job(&updated);
            }
        }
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
        let detach_rx = if env_tree_id.is_some() {
            let (detach_tx, detach_rx) = oneshot::channel();
            self.detach_senders
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .insert(id.clone(), detach_tx);
            Some(detach_rx)
        } else {
            None
        };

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
            self.detach_senders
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
                    detach_rx,
                    env_stop_mode,
                    tree_guard,
                )
                .await;
        });

        Ok(id)
    }

    /// Restore an unfinished reattachable environment job as `Running` and
    /// spawn a background task that waits briefly for environment adoption,
    /// drains recovered stream FDs into the replay log, and finalizes the job
    /// (RFC 0009 §11).
    pub fn restore_reattachable_env_job(
        &self,
        record: &crate::durable::JobRecord,
        store: Arc<crate::durable::DurableStore>,
    ) -> Result<()> {
        let Some(tree_id) = record.env_tree_id.clone() else {
            return Err(Error::InvalidParams {
                reason: "job record has no env_tree_id".to_owned(),
            });
        };
        let log_path = store.job_log_path(&record.id)?;
        let log = crate::job::log::FileJobReplayLog::open_recovering(&log_path, self.log_byte_cap)?;
        let (events, recovered) =
            crate::durable::JobEventFile::open_recovering(&store.job_events_path(&record.id)?)?;
        let mut job = Job::new(
            record.id.clone(),
            record.session_id.clone(),
            record.payload.clone(),
            record.cwd.clone(),
            Box::new(log),
        );
        job.status = JobStatus::Running;
        job.reattachable = true;
        job.environment_binding = record.environment_binding.clone();
        job.next_event_seq = recovered.last().map_or(1, |f| f.seq().saturating_add(1));
        job.structured_events = recovered;
        job.event_file = Some(events);
        let job_id = job.id.clone();
        let session_id = job.session_id.clone();
        let (cancel_tx, mut cancel_rx) = oneshot::channel();
        self.cancels().insert(
            job_id.clone(),
            CancelEntry {
                signal: cancel_tx,
                #[cfg(feature = "codemode")]
                code_interrupt: None,
                #[cfg(feature = "codemode")]
                host_capability_cancel: None,
                cancel_token: None,
                environment_binding: record.environment_binding.clone(),
                env_stop_mode: None,
            },
        );
        let (done_tx, _done_rx) = tokio::sync::watch::channel(false);
        self.active_tasks
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .insert(job_id.clone(), done_tx);
        let (detach_tx, mut detach_rx) = oneshot::channel();
        self.detach_senders
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .insert(job_id.clone(), detach_tx);
        let handle = self.jobs.insert(job);
        let engine = self.clone();
        let env_binding = record.environment_binding.clone();
        let env_reg = self
            .environments
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .clone();
        tokio::spawn(async move {
            let mut adopted_handle: Option<Arc<dyn crate::environment::EnvironmentHandle>> = None;
            let mut cancelled = false;
            let mut detached = false;

            if let (Some(reg), Some((env_id, _gen))) = (env_reg.as_ref(), env_binding.as_ref()) {
                for _ in 0..600 {
                    if let Some(h) = reg.get_handle(env_id) {
                        adopted_handle = Some(h);
                        break;
                    }
                    tokio::select! {
                        biased;
                        res = &mut detach_rx => {
                            if res.is_ok() {
                                detached = true;
                                break;
                            }
                        }
                        _ = &mut cancel_rx => {
                            cancelled = true;
                            adopted_handle = reg.get_handle(env_id);
                            break;
                        }
                        _ = tokio::time::sleep(Duration::from_millis(50)) => {}
                    }
                }
            }

            if detached {
                engine
                    .detach_senders
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .remove(&job_id);
                engine.cancels().remove(&job_id);
                if let Some(done_tx) = engine
                    .active_tasks
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .remove(&job_id)
                {
                    let _ = done_tx.send(true);
                }
                return;
            }

            if cancelled {
                if let Some(env_handle) = adopted_handle {
                    let _ = env_handle.kill_kept_tree(tree_id).await;
                }
                engine
                    .detach_senders
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .remove(&job_id);
                engine.finish_job(job_id, session_id, handle, JobStatus::Killed);
                return;
            }

            let final_status = if let Some(env_handle) = adopted_handle {
                #[cfg_attr(not(unix), allow(unused_mut))]
                let mut drain_tasks: Vec<tokio::task::JoinHandle<()>> = Vec::new();
                #[cfg(unix)]
                if let Some((stdout_fd, stderr_fd)) = env_handle.take_kept_tree_fds(&tree_id) {
                    use std::io::Read as _;
                    if let Some(fd) = stdout_fd {
                        let job_handle = Arc::clone(&handle);
                        let eng = engine.clone();
                        drain_tasks.push(tokio::task::spawn_blocking(move || {
                            let mut file = std::fs::File::from(fd);
                            let mut buf = [0u8; 8192];
                            while let Ok(n) = file.read(&mut buf) {
                                if n == 0 {
                                    break;
                                }
                                let _ = eng.push_log(
                                    &job_handle,
                                    LogStream::Stdout,
                                    Bytes::copy_from_slice(&buf[..n]),
                                );
                            }
                        }));
                    }
                    if let Some(fd) = stderr_fd {
                        let job_handle = Arc::clone(&handle);
                        let eng = engine.clone();
                        drain_tasks.push(tokio::task::spawn_blocking(move || {
                            let mut file = std::fs::File::from(fd);
                            let mut buf = [0u8; 8192];
                            while let Ok(n) = file.read(&mut buf) {
                                if n == 0 {
                                    break;
                                }
                                let _ = eng.push_log(
                                    &job_handle,
                                    LogStream::Stderr,
                                    Bytes::copy_from_slice(&buf[..n]),
                                );
                            }
                        }));
                    }
                }

                let wait_and_drain = async {
                    let exit_res = env_handle.wait_kept_tree_exit(tree_id.clone()).await;
                    for t in drain_tasks {
                        let _ = t.await;
                    }
                    exit_res
                };

                tokio::select! {
                    biased;
                    res = &mut detach_rx => {
                        if res.is_ok() {
                            engine
                                .detach_senders
                                .lock()
                                .unwrap_or_else(|p| p.into_inner())
                                .remove(&job_id);
                            engine.cancels().remove(&job_id);
                            if let Some(done_tx) = engine
                                .active_tasks
                                .lock()
                                .unwrap_or_else(|p| p.into_inner())
                                .remove(&job_id)
                            {
                                let _ = done_tx.send(true);
                            }
                            return;
                        }
                        JobStatus::Interrupted
                    }
                    _ = &mut cancel_rx => {
                        let _ = env_handle.kill_kept_tree(tree_id).await;
                        JobStatus::Killed
                    }
                    exit_res = wait_and_drain => match exit_res {
                        Ok(es) => match es.code {
                            Some(c) => JobStatus::Exited { code: c },
                            None => JobStatus::Killed,
                        },
                        Err(_) => JobStatus::Interrupted,
                    }
                }
            } else {
                JobStatus::Interrupted
            };

            engine
                .detach_senders
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .remove(&job_id);
            engine.finish_job(job_id, session_id, handle, final_status);
        });
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    async fn run_env_process_to_completion(
        &self,
        task: JobTask,
        mut proc: Box<dyn EnvironmentProcess>,
        mut stdout: Option<Pin<Box<dyn tokio::io::AsyncRead + Send>>>,
        mut stderr: Option<Pin<Box<dyn tokio::io::AsyncRead + Send>>>,
        mut cancel_rx: oneshot::Receiver<()>,
        mut detach_rx: Option<oneshot::Receiver<()>>,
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
        let mut detached = false;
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

                res = async {
                    match detach_rx.as_mut() {
                        Some(rx) => rx.await,
                        None => std::future::pending().await,
                    }
                }, if detach_rx.is_some() => {
                    if res.is_ok() {
                        detached = true;
                        break;
                    }
                    detach_rx = None;
                }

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

        if detached {
            if let Some(guard) = tree_guard {
                guard.finish().await;
            }
            self.detach_senders
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .remove(&job_id);
            self.cancels().remove(&job_id);
            if let Some(done_tx) = self
                .active_tasks
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .remove(&job_id)
            {
                let _ = done_tx.send(true);
            }
            return;
        }

        self.detach_senders
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .remove(&job_id);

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
                detail: Some(axp_proto::ErrorDetail {
                    kind: axp_proto::ErrorKind::Timeout,
                    retryable: true,
                    retry_after_ms: None,
                    field_path: None,
                    details: None,
                }),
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
                    detail: Some(axp_proto::ErrorDetail {
                        kind: axp_proto::ErrorKind::Timeout,
                        retryable: true,
                        retry_after_ms: None,
                        field_path: None,
                        details: None,
                    }),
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
    use std::path::PathBuf;
    use std::sync::RwLock;

    use axp_proto::{JobPayload, SessionId};

    use crate::{
        durable::{DurableStore, JobRecord},
        job::JobStore,
        registry::ProviderRegistry,
        session::SessionStore,
    };

    #[test]
    fn restore_reattachable_env_job_requires_env_tree_id() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = Arc::new(DurableStore::open(dir.path(), "host-env").expect("durable store"));
        let engine = JobEngine::new(
            SessionStore::new(),
            JobStore::new(),
            Arc::new(RwLock::new(ProviderRegistry::new())),
        );
        let record = JobRecord {
            id: JobId("j_env_missing".to_owned()),
            session_id: SessionId("s_env".to_owned()),
            payload: JobPayload::Command {
                command: "echo hi".to_owned(),
            },
            cwd: PathBuf::from("/"),
            created_at_ms: 1,
            environment_binding: Some(("env_1".to_owned(), 1)),
            idempotency: None,
            released_log_seq: None,
            keeper: None,
            env_tree_id: None,
        };
        let err = engine
            .restore_reattachable_env_job(&record, store)
            .expect_err("missing env_tree_id must error");
        assert!(matches!(err, Error::InvalidParams { .. }));
    }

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
