//! Embeddable AXP runtime facade.
//!
//! [`AxpRuntime`] composes [`SessionStore`], [`JobStore`], [`JobEngine`],
//! [`ProviderRegistry`], and [`ArtifactStore`] behind a single in-process API
//! without requiring HTTP, JSON-RPC, or wire capability tokens.

use std::collections::HashMap;
use std::path::Path;
use std::sync::{
    Arc, Mutex, MutexGuard, RwLock,
    atomic::{AtomicU64, Ordering},
};

use axp_proto::{
    ApprovalDecision, CapabilityDetail, EnforcementTier, IndexResponse, JobAttachRequest,
    JobCancelRequest, JobCancelResponse, JobId, JobRespondRequest, JobRespondResponse,
    JobStartRequest, JobStatusRequest, JobStatusResponse, SessionId,
};
use tokio::sync::Notify;

use crate::{
    ArtifactStore, AuditEvent, CapToken, CapabilitySet, Error, JobEngine, JobEventStream,
    JobLogStream, JobStore, Provider, ProviderRegistry, Result, SessionOptions, SessionStore,
    Workspace, builtin_registry,
};

enum IdempotencyEntry {
    Pending(Arc<Notify>),
    Ready(JobId),
}

type IdempotencyMap = HashMap<(SessionId, String), IdempotencyEntry>;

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
        let removed = {
            let mut map = lock_idempotency(self.idempotency);
            match map.get(&self.key) {
                Some(IdempotencyEntry::Pending(current)) if Arc::ptr_eq(current, &self.notify) => {
                    map.remove(&self.key);
                    true
                }
                _ => false,
            }
        };
        if removed {
            self.notify.notify_waiters();
        }
    }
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
    session_counter: Arc<AtomicU64>,
    idempotency: Arc<Mutex<IdempotencyMap>>,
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
        let engine = JobEngine::new(sessions.clone(), jobs.clone(), Arc::clone(&registry))
            .with_artifacts(artifacts.clone());
        Self {
            sessions,
            jobs,
            engine,
            registry,
            artifacts,
            session_counter: Arc::new(AtomicU64::new(1)),
            idempotency: Arc::new(Mutex::new(HashMap::new())),
        }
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
    pub fn next_session_id(&self) -> SessionId {
        let n = self.session_counter.fetch_add(1, Ordering::Relaxed);
        SessionId(format!("s_{n}"))
    }

    /// Open a new session scoped to `workspace`, returning its id and minted [`CapToken`].
    pub fn open_session(
        &self,
        workspace: impl AsRef<Path>,
        tier: EnforcementTier,
        capabilities: CapabilitySet,
        options: SessionOptions,
    ) -> Result<(SessionId, CapToken)> {
        let workspace = Workspace::new(workspace)?;
        let cap_token = CapToken::generate()?;
        let id = self.next_session_id();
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

    /// Close a live session, cancel its running jobs, and purge its idempotency cache.
    ///
    /// Returns the number of running jobs signalled for cancellation.
    pub fn close_session(&self, session_id: &SessionId) -> Result<usize> {
        self.sessions.mark_closing(session_id)?;
        let cancelled = self.engine.cancel_for_session(session_id);
        self.sessions.close(session_id)?;

        let waiters = {
            let mut map = lock_idempotency(&self.idempotency);
            let mut waiters = Vec::new();
            map.retain(|(sid, _), entry| {
                if sid == session_id {
                    if let IdempotencyEntry::Pending(notify) = entry {
                        waiters.push(Arc::clone(notify));
                    }
                    false
                } else {
                    true
                }
            });
            waiters
        };
        for notify in waiters {
            notify.notify_waiters();
        }

        Ok(cancelled)
    }

    fn session_capabilities(&self, session_id: &SessionId) -> Result<CapabilitySet> {
        let session = self
            .sessions
            .get(session_id)
            .ok_or_else(|| Error::SessionNotFound(session_id.clone()))?;
        let guard = session.read().unwrap_or_else(|p| p.into_inner());
        if guard.closing {
            return Err(Error::SessionNotFound(session_id.clone()));
        }
        Ok(guard.capabilities.clone())
    }

    /// Return the session-scoped capability index for `session_id`.
    pub fn index(&self, session_id: &SessionId) -> Result<IndexResponse> {
        let capabilities = self.session_capabilities(session_id)?;
        let reg = self.registry.read().unwrap_or_else(|p| p.into_inner());
        reg.index_for_capabilities(&capabilities)
    }

    /// Describe a single session-visible capability by exposed catalog `name`.
    pub fn describe(&self, session_id: &SessionId, name: &str) -> Result<CapabilityDetail> {
        let capabilities = self.session_capabilities(session_id)?;
        let reg = self.registry.read().unwrap_or_else(|p| p.into_inner());
        reg.describe_for_capabilities(name, &capabilities)
    }

    /// Start a job directly without wire token authentication.
    pub async fn start_job(&self, req: &JobStartRequest) -> Result<JobId> {
        self.start_job_idempotent(req, req.idempotency_key.as_deref())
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
        let Some(key) = idempotency_key else {
            return self.engine.start(req).await;
        };

        let map_key = (req.session_id.clone(), key.to_owned());
        loop {
            enum Action {
                Return(JobId),
                Wait(Arc<Notify>),
                Lead(Arc<Notify>),
            }

            let action = {
                let mut map = lock_idempotency(&self.idempotency);
                match map.get(&map_key) {
                    Some(IdempotencyEntry::Ready(job_id)) => Action::Return(job_id.clone()),
                    Some(IdempotencyEntry::Pending(notify)) => Action::Wait(Arc::clone(notify)),
                    None => {
                        let notify = Arc::new(Notify::new());
                        map.insert(
                            map_key.clone(),
                            IdempotencyEntry::Pending(Arc::clone(&notify)),
                        );
                        Action::Lead(notify)
                    }
                }
            };

            match action {
                Action::Return(job_id) => return Ok(job_id),
                Action::Wait(notify) => {
                    // Register before re-checking map state so a concurrent wake
                    // after dropping the lock above is never missed.
                    let notified = notify.notified();
                    tokio::pin!(notified);
                    notified.as_mut().enable();

                    {
                        let map = lock_idempotency(&self.idempotency);
                        match map.get(&map_key) {
                            Some(IdempotencyEntry::Pending(current))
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
                                        IdempotencyEntry::Pending(current)
                                            if Arc::ptr_eq(current, &notify)
                                    )
                                }) {
                                    *entry = IdempotencyEntry::Ready(job_id.clone());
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
        self.engine.status(&JobStatusRequest {
            session_id: session_id.clone(),
            cap_token: String::new(),
            job_id: job_id.clone(),
        })
    }

    /// Cancel a running job owned by `session_id`.
    pub fn cancel_job(&self, session_id: &SessionId, job_id: &JobId) -> Result<JobCancelResponse> {
        self.engine.cancel(&JobCancelRequest {
            session_id: session_id.clone(),
            cap_token: String::new(),
            job_id: job_id.clone(),
        })
    }

    /// Attach to a job's log stream starting from sequence `from_offset`.
    pub fn attach_job(
        &self,
        session_id: &SessionId,
        job_id: &JobId,
        from_offset: u64,
    ) -> Result<JobLogStream> {
        self.engine.attach(&JobAttachRequest {
            session_id: session_id.clone(),
            cap_token: String::new(),
            job_id: job_id.clone(),
            from_offset,
        })
    }

    /// Attach to a job's structured event stream starting from sequence `from_offset`.
    pub fn attach_job_events(
        &self,
        session_id: &SessionId,
        job_id: &JobId,
        from_offset: u64,
    ) -> Result<JobEventStream> {
        self.engine.attach_events(&JobAttachRequest {
            session_id: session_id.clone(),
            cap_token: String::new(),
            job_id: job_id.clone(),
            from_offset,
        })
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
        self.engine.respond(&JobRespondRequest {
            session_id: session_id.clone(),
            cap_token: String::new(),
            job_id: job_id.clone(),
            approval_id: approval_id.into(),
            decision,
            input,
        })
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

    /// Cancel all active jobs across all sessions.
    pub fn shutdown(&self) -> usize {
        self.engine.cancel_all()
    }
}

impl Default for AxpRuntime {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use axp_proto::{JobPayload, JobStatusProto};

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
                dir.path(),
                EnforcementTier::DevNone,
                caps,
                SessionOptions {
                    allow_in_process_providers: true,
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

        let greet_req = JobStartRequest {
            session_id: sid.clone(),
            cap_token: String::new(),
            payload: JobPayload::Capability {
                name: "greet".into(),
                params: serde_json::json!({ "name": "axp" }),
            },
            cwd: None,
            capabilities: vec![],
            idempotency_key: None,
            dry_run: false,
            expected_revision: None,
        };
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
        let wait_req = JobStartRequest {
            session_id: sid.clone(),
            cap_token: String::new(),
            payload: JobPayload::Capability {
                name: "wait_cancel".into(),
                params: serde_json::json!({}),
            },
            cwd: None,
            capabilities: vec![],
            idempotency_key: None,
            dry_run: false,
            expected_revision: None,
        };
        let wait_id = runtime
            .start_job(&wait_req)
            .await
            .expect("start wait_cancel");
        wait_started.await;

        let cancelled = runtime.close_session(&sid).expect("close_session");
        assert_eq!(cancelled, 1);
        assert_eq!(
            wait_for_terminal(&runtime, &wait_id).await,
            JobStatus::Killed
        );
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
                dir.path(),
                EnforcementTier::DevNone,
                caps,
                SessionOptions {
                    allow_in_process_providers: true,
                },
            )
            .expect("open session");

        let req = JobStartRequest {
            session_id: sid.clone(),
            cap_token: String::new(),
            payload: JobPayload::Capability {
                name: "greet".into(),
                params: serde_json::json!({ "name": "idem" }),
            },
            cwd: None,
            capabilities: vec![],
            idempotency_key: None,
            dry_run: false,
            expected_revision: None,
        };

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
            map.insert(
                (sid.clone(), "pending-key".to_owned()),
                IdempotencyEntry::Pending(Arc::clone(&pending_notify)),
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
            map.insert(
                (sid.clone(), "pending-key".to_owned()),
                IdempotencyEntry::Ready(expected_id.clone()),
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
                dir.path(),
                EnforcementTier::DevNone,
                caps,
                SessionOptions {
                    allow_in_process_providers: true,
                },
            )
            .expect("open session");

        // Invalid params fail schema validation before spawning a job.
        let bad_req = JobStartRequest {
            session_id: sid.clone(),
            cap_token: String::new(),
            payload: JobPayload::Capability {
                name: "greet".into(),
                params: serde_json::json!({}),
            },
            cwd: None,
            capabilities: vec![],
            idempotency_key: None,
            dry_run: false,
            expected_revision: None,
        };
        let err = runtime
            .start_job_idempotent(&bad_req, Some("retry-key"))
            .await
            .expect_err("invalid params must fail");
        assert!(matches!(err, Error::SchemaValidation { .. }));

        // Retrying with the same key and valid params must succeed cleanly.
        let good_req = JobStartRequest {
            session_id: sid.clone(),
            cap_token: String::new(),
            payload: JobPayload::Capability {
                name: "greet".into(),
                params: serde_json::json!({ "name": "ok" }),
            },
            cwd: None,
            capabilities: vec![],
            idempotency_key: None,
            dry_run: false,
            expected_revision: None,
        };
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
                dir.path(),
                EnforcementTier::DevNone,
                caps,
                SessionOptions {
                    allow_in_process_providers: true,
                },
            )
            .expect("open session");

        let wait_started = started.notified();
        tokio::pin!(wait_started);
        let req = JobStartRequest {
            session_id: sid,
            cap_token: String::new(),
            payload: JobPayload::Capability {
                name: "wait_cancel".into(),
                params: serde_json::json!({}),
            },
            cwd: None,
            capabilities: vec![],
            idempotency_key: None,
            dry_run: false,
            expected_revision: None,
        };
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
                    let handler_called_clone = Arc::clone(&handler_called_clone);
                    Box::pin(async move {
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
                dir.path(),
                EnforcementTier::DevNone,
                caps,
                SessionOptions {
                    allow_in_process_providers: true,
                },
            )
            .expect("open session");

        // 1. expected_revision mismatch before any revision is set returns RevisionConflict.
        let conflict_err = runtime
            .start_job(&JobStartRequest {
                session_id: sid.clone(),
                cap_token: String::new(),
                payload: JobPayload::Capability {
                    name: "solve".into(),
                    params: serde_json::json!({ "steps": 4 }),
                },
                cwd: None,
                capabilities: vec![],
                idempotency_key: None,
                dry_run: false,
                expected_revision: Some("rev_1".into()),
            })
            .await
            .expect_err("stale revision must fail");
        assert!(matches!(
            conflict_err,
            Error::RevisionConflict { ref expected, current: None } if expected == "rev_1"
        ));

        // 2. dry_run validates without invoking handler and emits Result + Terminal.
        let dry_id = runtime
            .start_job(&JobStartRequest {
                session_id: sid.clone(),
                cap_token: String::new(),
                payload: JobPayload::Capability {
                    name: "solve".into(),
                    params: serde_json::json!({ "steps": 4 }),
                },
                cwd: None,
                capabilities: vec![],
                idempotency_key: None,
                dry_run: true,
                expected_revision: None,
            })
            .await
            .expect("dry_run succeeds");
        assert!(
            !handler_called.load(Ordering::Acquire),
            "dry_run must not invoke in-process handler"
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
            JobEventFrame::Result { value, revision: None, .. } if value["dry_run"] == true
        ));
        assert!(matches!(
            &dry_frames[1],
            JobEventFrame::Terminal {
                status: JobStatusProto::Exited { code: 0 },
                ..
            }
        ));

        // 3. Full run: Progress -> Artifact -> AwaitingApproval -> respond_approval -> Result -> Terminal.
        let job_id = runtime
            .start_job(&JobStartRequest {
                session_id: sid.clone(),
                cap_token: String::new(),
                payload: JobPayload::Capability {
                    name: "solve".into(),
                    params: serde_json::json!({ "steps": 8 }),
                },
                cwd: None,
                capabilities: vec![],
                idempotency_key: None,
                dry_run: false,
                expected_revision: None,
            })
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
            .start_job(&JobStartRequest {
                session_id: sid.clone(),
                cap_token: String::new(),
                payload: JobPayload::Capability {
                    name: "solve".into(),
                    params: serde_json::json!({ "steps": 1 }),
                },
                cwd: None,
                capabilities: vec![],
                idempotency_key: None,
                dry_run: true,
                expected_revision: Some("rev_1".into()),
            })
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
            .start_job(&JobStartRequest {
                session_id: sid.clone(),
                cap_token: String::new(),
                payload: JobPayload::Capability {
                    name: "solve".into(),
                    params: serde_json::json!({ "steps": 1 }),
                },
                cwd: None,
                capabilities: vec![],
                idempotency_key: None,
                dry_run: true,
                expected_revision: Some("rev_2".into()),
            })
            .await
            .expect("matching revision succeeds");
        assert_eq!(
            wait_for_terminal(&runtime, &matching_ok).await,
            JobStatus::Exited { code: 0 }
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
                dir.path(),
                EnforcementTier::DevNone,
                CapabilitySet::new(vec![RuntimeCapability::Tool("pause_for_approval".into())]),
                SessionOptions {
                    allow_in_process_providers: true,
                },
            )
            .expect("open session");

        let job_id = runtime
            .start_job(&JobStartRequest {
                session_id: sid.clone(),
                cap_token: String::new(),
                payload: JobPayload::Capability {
                    name: "pause_for_approval".into(),
                    params: serde_json::json!({}),
                },
                cwd: None,
                capabilities: vec![],
                idempotency_key: None,
                dry_run: false,
                expected_revision: None,
            })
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
}
